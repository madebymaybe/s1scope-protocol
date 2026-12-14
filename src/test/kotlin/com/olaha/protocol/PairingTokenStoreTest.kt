package com.olaha.protocol

import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PairingTokenStoreTest {
    private val crypto = SodiumCrypto()
    private val now = 1_800_000_000L
    private val tokenId = crypto.randomBytes(16)

    private fun initialState(expiresAt: Long = now + 60) =
        PairingTokenState(PairingTokenStatus.UNUSED, expiresAt)

    private fun leasedState(initial: PairingTokenState) = initial.copy(
        status = PairingTokenStatus.IN_PROGRESS,
        leaseId = crypto.randomBytes(16),
        leaseExpiresAtUnixSeconds = now + 10,
    )

    private fun withTempStore(block: (Path) -> Unit) {
        val directory = createTempDirectory("pairing-token-store")
        try {
            block(directory)
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    private fun onlyStateFile(directory: Path): Path =
        Files.list(directory).use { files ->
            files.filter { it.fileName.toString().endsWith(".state") }.findFirst().orElseThrow()
        }

    @Test
    fun fileStorePersistsAcrossInstances() {
        withTempStore { directory ->
            val first = FilePairingTokenStore(directory)
            val initial = initialState()
            assertTrue(first.compareAndSet(tokenId, null, initial))

            val second = FilePairingTokenStore(directory)
            assertEquals(initial, second.get(tokenId))

            val leased = leasedState(initial)
            assertTrue(second.compareAndSet(tokenId, initial, leased))
            assertEquals(leased, first.get(tokenId))

            val consumed = leased.copy(
                status = PairingTokenStatus.CONSUMED,
                leaseId = null,
                leaseExpiresAtUnixSeconds = 0,
            )
            assertTrue(first.compareAndSet(tokenId, leased, consumed))
            // Consumed is terminal, across instances too.
            assertFalse(second.compareAndSet(tokenId, consumed, initial))
            assertEquals(consumed, second.get(tokenId))
            assertNull(second.get(crypto.randomBytes(16)))
        }
    }

    @Test
    fun fileStoreFailsClosedOnCorruptState() {
        withTempStore { directory ->
            val store = FilePairingTokenStore(directory)
            val initial = initialState()
            assertTrue(store.compareAndSet(tokenId, null, initial))

            val stateFile = onlyStateFile(directory)
            Files.write(stateFile, "not a pairing state".toByteArray())

            val corrupt = assertNotNull(store.get(tokenId))
            assertEquals(PairingTokenStatus.CONSUMED, corrupt.status)
            // Neither "absent" nor "the corrupt snapshot" may re-initialise it.
            assertFalse(store.compareAndSet(tokenId, null, initial))
            assertFalse(store.compareAndSet(tokenId, corrupt, initial))
            assertEquals(PairingTokenStatus.CONSUMED, assertNotNull(store.get(tokenId)).status)
        }
    }

    @Test
    fun fileStoreFailsClosedOnTruncatedState() {
        withTempStore { directory ->
            val store = FilePairingTokenStore(directory)
            val initial = initialState()
            assertTrue(store.compareAndSet(tokenId, null, initial))

            val stateFile = onlyStateFile(directory)
            val valid = Files.readAllBytes(stateFile)
            Files.write(stateFile, valid.copyOf(valid.size / 2))

            assertEquals(PairingTokenStatus.CONSUMED, assertNotNull(store.get(tokenId)).status)
            assertFalse(store.compareAndSet(tokenId, null, initial))
        }
    }

    @Test
    fun inMemoryCasHasExactlyOneWinner() {
        casStress(InMemoryPairingTokenStore(), threads = 16)
    }

    @Test
    fun fileCasHasExactlyOneWinner() {
        withTempStore { directory ->
            casStress(FilePairingTokenStore(directory), threads = 16)
        }
    }

    /**
     * N threads race to move the same expected state to distinct leases; the
     * store's CAS must let exactly one of them win.
     */
    private fun casStress(store: PairingTokenStore, threads: Int) {
        val initial = initialState()
        assertTrue(store.compareAndSet(tokenId, null, initial))

        val winners = AtomicInteger()
        val ready = CountDownLatch(threads)
        val go = CountDownLatch(1)
        val done = CountDownLatch(threads)

        repeat(threads) {
            thread {
                val contender = leasedState(initial)
                ready.countDown()
                go.await()
                try {
                    if (store.compareAndSet(tokenId, initial, contender)) winners.incrementAndGet()
                } finally {
                    done.countDown()
                }
            }
        }

        assertTrue(ready.await(10, TimeUnit.SECONDS))
        go.countDown()
        assertTrue(done.await(60, TimeUnit.SECONDS))
        assertEquals(1, winners.get())
    }
}
