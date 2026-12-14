package com.olaha.protocol

/** Longest token ID accepted by the stores; keeps derived file names well within OS limits. */
internal const val MAX_TOKEN_ID_BYTES = 64

/**
 * Lifecycle of one pairing token.
 *
 * `UNUSED` is the initial state, `IN_PROGRESS` means a single pairing session
 * holds a lease, and `CONSUMED` is terminal: a token that reached it can never
 * be paired again, even after the QR expiry or a lease timeout.
 */
enum class PairingTokenStatus {
    UNUSED,
    IN_PROGRESS,
    CONSUMED,
}

/**
 * Immutable snapshot of a pairing token's durable state.
 *
 * @property status current lifecycle phase.
 * @property expiresAtUnixSeconds wall-clock expiry of the token (from the QR).
 * @property attempts number of failed or abandoned attempts. It drives the
 *   lockout: a reclaim of an expired lease counts as one abandoned attempt, as
 *   does a confirmation tag that fails to verify.
 * @property lockedUntilUnixSeconds if greater than "now", further attempts are
 *   rejected with `locked`; `0` means not locked.
 * @property leaseId random identifier of the session holding the lease, or
 *   `null` unless [status] is [PairingTokenStatus.IN_PROGRESS]. Treated as an
 *   immutable value; stores copy it at their boundaries.
 * @property leaseExpiresAtUnixSeconds wall-clock expiry of the lease, or `0`
 *   when there is no lease. An expired lease may be reclaimed, which recovers
 *   from a crashed session without reviving a consumed token.
 */
data class PairingTokenState(
    val status: PairingTokenStatus,
    val expiresAtUnixSeconds: Long,
    val attempts: Int = 0,
    val lockedUntilUnixSeconds: Long = 0,
    val leaseId: ByteArray? = null,
    val leaseExpiresAtUnixSeconds: Long = 0,
) {
    init {
        require(expiresAtUnixSeconds >= 0) { "token expiry must not be negative" }
        require(attempts >= 0) { "attempts must not be negative" }
        require(lockedUntilUnixSeconds >= 0) { "lockout deadline must not be negative" }
        require((status == PairingTokenStatus.IN_PROGRESS) == (leaseId != null)) {
            "only an in-progress token may hold a lease"
        }
        if (leaseId == null) {
            require(leaseExpiresAtUnixSeconds == 0L) { "lease expiry requires a lease ID" }
        } else {
            require(leaseExpiresAtUnixSeconds > 0L) { "a lease must have a positive expiry" }
        }
    }

    /** True when [id] is this state's lease identifier (content comparison). */
    fun leaseMatches(id: ByteArray?): Boolean {
        val own = leaseId ?: return false
        return id != null && own.contentEquals(id)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PairingTokenState) return false
        return status == other.status &&
            expiresAtUnixSeconds == other.expiresAtUnixSeconds &&
            attempts == other.attempts &&
            lockedUntilUnixSeconds == other.lockedUntilUnixSeconds &&
            java.util.Arrays.equals(leaseId, other.leaseId) &&
            leaseExpiresAtUnixSeconds == other.leaseExpiresAtUnixSeconds
    }

    override fun hashCode(): Int {
        var result = status.hashCode()
        result = 31 * result + expiresAtUnixSeconds.hashCode()
        result = 31 * result + attempts
        result = 31 * result + lockedUntilUnixSeconds.hashCode()
        result = 31 * result + (leaseId?.contentHashCode() ?: 0)
        result = 31 * result + leaseExpiresAtUnixSeconds.hashCode()
        return result
    }

    override fun toString(): String =
        "PairingTokenState(status=$status, expires=$expiresAtUnixSeconds, attempts=$attempts, " +
            "lockedUntil=$lockedUntilUnixSeconds, leaseId=${leaseId?.toHex() ?: "-"}, " +
            "leaseExpires=$leaseExpiresAtUnixSeconds)"
}

/**
 * Durable, atomic state for single-use pairing tokens.
 *
 * The atomic primitive is [compareAndSet]: a caller reads a snapshot with [get],
 * decides a transition, and only commits it if nobody else changed the state in
 * between. That is what makes a token usable by at most one pairing session,
 * across threads, processes and crashes.
 *
 * Contract for implementations:
 * - `tokenId` is compared by content, never by array identity.
 * - [get] returns an immutable snapshot, or `null` only if the token was never stored.
 * - [compareAndSet] is atomic: it returns `true` and stores `new` if and only if
 *   the current value equals `expected` ([PairingTokenState] equality, including
 *   lease-ID content). `expected == null` means "no state stored yet".
 * - [PairingTokenStatus.CONSUMED] is terminal. Implementations MUST refuse a CAS
 *   that would move a consumed token to any non-consumed state. A consumed token
 *   is never resurrected, not even after expiry or a lease timeout.
 * - Corrupt durable state must fail closed: it must never be reported as absent,
 *   because an absent token could be re-initialised and thereby resurrected.
 */
interface PairingTokenStore {
    /** Current state of [tokenId], or `null` if it has never been stored. */
    fun get(tokenId: ByteArray): PairingTokenState?

    /**
     * Atomically replaces the state of [tokenId] with [new] if it currently
     * equals [expected]. Returns whether the swap happened.
     */
    fun compareAndSet(tokenId: ByteArray, expected: PairingTokenState?, new: PairingTokenState): Boolean
}

/**
 * Thread-safe in-memory [PairingTokenStore] for tests and for callers that do
 * not need durability (for example a single-process session).
 *
 * A single monitor guards a hash map, so [compareAndSet] is atomic and [get]
 * never observes a torn state. It deliberately implements the same terminal
 * `CONSUMED` rule as the durable store so tests exercise production semantics.
 */
class InMemoryPairingTokenStore : PairingTokenStore {
    private val states = HashMap<String, PairingTokenState>()

    override fun get(tokenId: ByteArray): PairingTokenState? {
        val key = requireTokenId(tokenId).toHex()
        return synchronized(states) { states[key] }
    }

    override fun compareAndSet(
        tokenId: ByteArray,
        expected: PairingTokenState?,
        new: PairingTokenState,
    ): Boolean {
        val key = requireTokenId(tokenId).toHex()
        return synchronized(states) {
            val current = states[key]
            if (current != expected) return@synchronized false
            if (current?.status == PairingTokenStatus.CONSUMED &&
                new.status != PairingTokenStatus.CONSUMED
            ) {
                return@synchronized false
            }
            states[key] = new
            true
        }
    }
}

/** Validates and returns [tokenId]; IDs become file names in the durable store. */
internal fun requireTokenId(tokenId: ByteArray): ByteArray {
    require(tokenId.isNotEmpty()) { "token ID must not be empty" }
    require(tokenId.size <= MAX_TOKEN_ID_BYTES) {
        "token ID must be at most $MAX_TOKEN_ID_BYTES bytes"
    }
    return tokenId
}

private const val HEX_DIGITS = "0123456789abcdef"

/** Lower-case hex encoding, used for map keys and state file names. */
internal fun ByteArray.toHex(): String {
    val out = StringBuilder(size * 2)
    for (byte in this) {
        val value = byte.toInt() and 0xff
        out.append(HEX_DIGITS[value ushr 4]).append(HEX_DIGITS[value and 0x0f])
    }
    return out.toString()
}

/** Strict hex decoding; returns `null` for odd length or non-hex input. */
internal fun String.hexToBytes(): ByteArray? {
    if (length % 2 != 0) return null
    val out = ByteArray(length / 2)
    for (index in out.indices) {
        val high = HEX_DIGITS.indexOf(this[index * 2])
        val low = HEX_DIGITS.indexOf(this[index * 2 + 1])
        if (high < 0 || low < 0) return null
        out[index] = ((high shl 4) or low).toByte()
    }
    return out
}
