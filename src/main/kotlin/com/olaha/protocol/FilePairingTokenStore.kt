package com.olaha.protocol

import java.io.IOException
import java.io.UncheckedIOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.concurrent.locks.ReentrantLock

/**
 * Durable [PairingTokenStore] backed by one small state file per token.
 *
 * Every read-modify-write runs under an exclusive lock:
 * 1. a JVM-wide striped [ReentrantLock], because JVM file locks are process-wide
 *    and overlapping locks in one JVM throw instead of blocking;
 * 2. an OS-level [java.nio.channels.FileLock] on a sibling `.lock` file, which
 *    serialises other processes (and survives the state file being replaced).
 *
 * A new state is written to a temporary file in the same directory, fsynced,
 * then atomically renamed over the old state (with a non-atomic replace fallback
 * only when the file system reports that atomic moves are unsupported). The
 * containing directory is fsynced where the platform allows it, so the rename
 * itself is durable. On Windows directory fsync is not supported and is skipped.
 *
 * Trade-off - one file per token instead of a single index:
 * - Pairing tokens are few and short-lived, so the file count stays small.
 * - Unrelated tokens never contend on a shared index, and a damaged file only
 *   affects its own token.
 * - The cost is a directory entry plus a lock file per token and one directory
 *   fsync per write, which is irrelevant at pairing frequency.
 *
 * Decoding is strict. A truncated, oversized, unknown-version or internally
 * inconsistent file is reported as a consumed tombstone by [get] and is never
 * overwritten by [compareAndSet]. That fails closed: a corrupt file can brick a
 * token, but it can never resurrect one. Lock files are intentionally left in
 * place; deleting them would race with another process holding the lock.
 */
class FilePairingTokenStore(directory: Path) : PairingTokenStore {
    private val directory: Path = directory.toAbsolutePath().normalize()

    init {
        Files.createDirectories(this.directory)
    }

    override fun get(tokenId: ByteArray): PairingTokenState? {
        val id = requireTokenId(tokenId)
        return withTokenLock(id) {
            when (val stored = read(id)) {
                StoredState.Absent -> null
                is StoredState.Valid -> stored.state
                StoredState.Corrupt -> CORRUPT_STATE
            }
        }
    }

    override fun compareAndSet(
        tokenId: ByteArray,
        expected: PairingTokenState?,
        new: PairingTokenState,
    ): Boolean {
        val id = requireTokenId(tokenId)
        return withTokenLock(id) {
            val stored = read(id)
            if (stored is StoredState.Corrupt) return@withTokenLock false
            val current = (stored as? StoredState.Valid)?.state
            if (current != expected) return@withTokenLock false
            if (current?.status == PairingTokenStatus.CONSUMED &&
                new.status != PairingTokenStatus.CONSUMED
            ) {
                return@withTokenLock false
            }
            write(id, new)
            true
        }
    }

    /**
     * Runs [action] while holding both the in-process and the cross-process
     * lock for [tokenId].
     */
    private fun <T> withTokenLock(tokenId: ByteArray, action: () -> T): T {
        val key = tokenId.toHex()
        val mutex = IN_PROCESS_LOCKS[lockStripe(directory.toString(), key)]
        mutex.lock()
        try {
            val lockFile = directory.resolve(key + LOCK_SUFFIX)
            FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE)
                .use { channel ->
                    val lock = channel.lock()
                    try {
                        return action()
                    } finally {
                        lock.release()
                    }
                }
        } finally {
            mutex.unlock()
        }
    }

    private fun read(tokenId: ByteArray): StoredState {
        val file = stateFile(tokenId)
        val size = try {
            Files.size(file)
        } catch (_: NoSuchFileException) {
            return StoredState.Absent
        } catch (e: IOException) {
            throw UncheckedIOException(e)
        }
        if (size <= 0 || size > MAX_STATE_BYTES) return StoredState.Corrupt
        val bytes = try {
            Files.readAllBytes(file)
        } catch (_: NoSuchFileException) {
            return StoredState.Absent
        } catch (e: IOException) {
            throw UncheckedIOException(e)
        }
        return when (val state = decode(bytes)) {
            null -> StoredState.Corrupt
            else -> StoredState.Valid(state)
        }
    }

    private fun write(tokenId: ByteArray, state: PairingTokenState) {
        val key = tokenId.toHex()
        val target = stateFile(tokenId)
        val temp = Files.createTempFile(directory, key + ".", TMP_SUFFIX)
        try {
            val bytes = encode(state)
            FileChannel.open(temp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)
                .use { channel ->
                    val buffer = ByteBuffer.wrap(bytes)
                    while (buffer.hasRemaining()) channel.write(buffer)
                    channel.force(true)
                }
            try {
                Files.move(
                    temp, target,
                    StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING,
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING)
            }
            fsyncDirectory()
        } catch (e: IOException) {
            throw UncheckedIOException(e)
        } finally {
            try {
                Files.deleteIfExists(temp)
            } catch (_: IOException) {
                // The rename already moved it, or cleanup is best effort.
            }
        }
    }

    /** Best-effort fsync of the directory entry created by the rename. */
    private fun fsyncDirectory() {
        try {
            FileChannel.open(directory, StandardOpenOption.READ).use { it.force(true) }
        } catch (_: IOException) {
            // Windows and some file systems refuse to open or fsync a directory.
        }
    }

    private fun stateFile(tokenId: ByteArray): Path = directory.resolve(tokenId.toHex() + STATE_SUFFIX)

    private sealed interface StoredState {
        data object Absent : StoredState
        data class Valid(val state: PairingTokenState) : StoredState
        data object Corrupt : StoredState
    }

    private companion object {
        private const val MAGIC = "OLAPAIRSTATE"
        private const val VERSION = 1
        private const val STATE_SUFFIX = ".state"
        private const val LOCK_SUFFIX = ".lock"
        private const val TMP_SUFFIX = ".tmp"
        private const val MAX_STATE_BYTES = 4096L
        private const val LOCK_STRIPES = 64

        private val STATE_FIELDS = setOf(
            "status", "expires", "attempts", "lockedUntil", "leaseId", "leaseExpires",
        )

        /**
         * Fail-closed value returned for undecodable state. It is `CONSUMED`, so
         * every session-level check rejects it as already used, and it can never
         * equal a real state written by this store.
         */
        private val CORRUPT_STATE = PairingTokenState(
            status = PairingTokenStatus.CONSUMED,
            expiresAtUnixSeconds = 0,
            attempts = Int.MAX_VALUE,
            lockedUntilUnixSeconds = Long.MAX_VALUE,
        )

        private val IN_PROCESS_LOCKS = Array(LOCK_STRIPES) { ReentrantLock() }

        /**
         * Fixed-size stripe table: bounded memory even after years of tokens,
         * at the cost of occasional contention between unrelated tokens.
         */
        private fun lockStripe(directory: String, key: String): Int =
            (directory.hashCode() * 31 + key.hashCode()) and (LOCK_STRIPES - 1)

        private fun encode(state: PairingTokenState): ByteArray = buildString {
            append(MAGIC).append(' ').append(VERSION).append('\n')
            append("status=").append(state.status.name).append('\n')
            append("expires=").append(state.expiresAtUnixSeconds).append('\n')
            append("attempts=").append(state.attempts).append('\n')
            append("lockedUntil=").append(state.lockedUntilUnixSeconds).append('\n')
            append("leaseId=").append(state.leaseId?.toHex() ?: "-").append('\n')
            append("leaseExpires=").append(state.leaseExpiresAtUnixSeconds).append('\n')
        }.toByteArray(StandardCharsets.UTF_8)

        /** Strict decoder; any doubt yields `null`, which the caller treats as corrupt. */
        private fun decode(bytes: ByteArray): PairingTokenState? {
            if (bytes.isEmpty() || bytes.size > MAX_STATE_BYTES) return null
            val lines = String(bytes, StandardCharsets.UTF_8).split('\n')
            val content = if (lines.isNotEmpty() && lines.last().isEmpty()) lines.dropLast(1) else lines
            if (content.size != STATE_FIELDS.size + 1) return null
            if (content[0] != "$MAGIC $VERSION") return null

            val fields = HashMap<String, String>()
            for (line in content.drop(1)) {
                val separator = line.indexOf('=')
                if (separator <= 0) return null
                val name = line.substring(0, separator)
                if (fields.put(name, line.substring(separator + 1)) != null) return null
            }
            if (fields.keys != STATE_FIELDS) return null

            val status = try {
                PairingTokenStatus.valueOf(fields.getValue("status"))
            } catch (_: IllegalArgumentException) {
                return null
            }
            val expires = fields.getValue("expires").toNonNegativeLong() ?: return null
            val attempts = fields.getValue("attempts").toNonNegativeLong() ?: return null
            if (attempts > Int.MAX_VALUE) return null
            val lockedUntil = fields.getValue("lockedUntil").toNonNegativeLong() ?: return null
            val leaseField = fields.getValue("leaseId")
            val leaseId = if (leaseField == NO_LEASE) null else leaseField.hexToBytes() ?: return null
            val leaseExpires = fields.getValue("leaseExpires").toNonNegativeLong() ?: return null

            return try {
                PairingTokenState(
                    status = status,
                    expiresAtUnixSeconds = expires,
                    attempts = attempts.toInt(),
                    lockedUntilUnixSeconds = lockedUntil,
                    leaseId = leaseId,
                    leaseExpiresAtUnixSeconds = leaseExpires,
                )
            } catch (_: IllegalArgumentException) {
                null
            }
        }

        private fun String.toNonNegativeLong(): Long? {
            if (isEmpty() || any { it !in '0'..'9' }) return null
            return toLongOrNull()
        }
    }
}

private const val NO_LEASE = "-"
