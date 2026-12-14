package com.olaha.protocol

import java.security.MessageDigest
import javax.crypto.AEADBadTagException

/** QR payload shown by the scooter for companion pairing. */
data class PairingQr(
    val host: String,
    val port: Int,
    val relayOrigin: String,
    val relayId: ByteArray,
    val relayPublicKey: ByteArray,
    val scooterId: ByteArray,
    val scooterPublicKey: ByteArray,
    val token: ByteArray,
    val expiresAtUnixSeconds: Long,
) {
    init {
        require(relayId.size == 16) { "relay ID must be 16 bytes" }
        require(relayPublicKey.size == 32) { "relay public key must be 32 bytes" }
        require(scooterId.size == 16) { "scooter ID must be 16 bytes" }
        require(scooterPublicKey.size == 32) { "scooter public key must be 32 bytes" }
        require(token.size == 16) { "pairing token must be 16 bytes" }
        require(port in 1..65535) { "port out of range" }
    }

    override fun equals(other: Any?): Boolean = this === other
    override fun hashCode(): Int = System.identityHashCode(this)
}

data class PairStart(
    val scooterId: ByteArray,
    val phoneId: ByteArray,
    val phoneIdentityPublicKey: ByteArray,
    val phoneEphemeralPublicKey: ByteArray,
    val tokenCommitment: ByteArray,
)

data class PairChallenge(
    val scooterEphemeralPublicKey: ByteArray,
    val nonce: ByteArray,
    val confirmationTag: ByteArray,
)

data class PairComplete(
    val nonce: ByteArray,
    val confirmationTag: ByteArray,
)

data class PairResult(val paired: Boolean, val errorCode: String)

data class PairedPhone(val phoneId: ByteArray, val phoneIdentityPublicKey: ByteArray)

/**
 * Thrown by [ScooterPairing.start] when the pairing token cannot be used.
 *
 * It extends [IllegalArgumentException] so existing callers that only checked
 * for an illegal argument keep working, while new callers can branch on
 * [errorCode] (`expired`, `locked`, `already_used`, `invalid_token`).
 */
class PairingTokenException(
    val errorCode: String,
    message: String = errorCode,
) : IllegalArgumentException(message)

/**
 * Scooter side of the local pairing handshake from docs/SECURITY_CONTRACT.md.
 *
 * Single use is enforced by a [PairingTokenStore], not by this object: every
 * session claims an atomic lease for [tokenId] before doing any handshake work,
 * and [complete] only commits `CONSUMED` after the phone's confirmation tag
 * verifies. Two concurrent instances sharing a store therefore cannot both
 * complete with the same token, and a crash cannot re-enable it - the lease
 * expires, but a consumed token never does.
 *
 * The four-argument constructor is a convenience for callers that only need a
 * process-local session; it seeds a fresh [InMemoryPairingTokenStore] from the
 * QR expiry. Production callers pass a durable store and a token ID.
 *
 * @param nowUnixSeconds wall-clock time for this session. It is fixed, so a
 *   long-running session should be re-created rather than expected to observe
 *   time passing.
 * @param maxAttempts failed attempts before a lockout.
 * @param lockoutSeconds cooldown once [maxAttempts] is reached.
 * @param leaseSeconds how long a claimed session may hold the token before a
 *   crashed/abandoned lease can be reclaimed.
 */
class ScooterPairing(
    private val qr: PairingQr,
    private val scooterIdentityPrivateKey: ByteArray,
    private val nowUnixSeconds: Long,
    private val crypto: SodiumCrypto,
    private val tokenId: ByteArray,
    private val tokenStore: PairingTokenStore,
    private val maxAttempts: Int = DEFAULT_MAX_ATTEMPTS,
    private val lockoutSeconds: Long = DEFAULT_LOCKOUT_SECONDS,
    private val leaseSeconds: Long = DEFAULT_LEASE_SECONDS,
) {
    /** Process-local convenience constructor with a seeded in-memory store. */
    constructor(
        qr: PairingQr,
        scooterIdentityPrivateKey: ByteArray,
        nowUnixSeconds: Long,
        crypto: SodiumCrypto,
    ) : this(
        qr,
        scooterIdentityPrivateKey,
        nowUnixSeconds,
        crypto,
        defaultTokenId(crypto, qr),
        seededInMemoryStore(defaultTokenId(crypto, qr), qr),
    )

    private var phoneId: ByteArray? = null
    private var phoneIdentityPublicKey: ByteArray? = null
    private var phoneEphemeralPublicKey: ByteArray? = null
    private var scooterEphemeralPrivateKey: ByteArray? = null
    private var sessionKey: ByteArray? = null
    private var transcript: ByteArray? = null

    /** Lease held by this session, if [start] succeeded. */
    private var leaseId: ByteArray? = null

    /** Set only after this session's `IN_PROGRESS -> CONSUMED` CAS succeeded. */
    private var completed = false

    init {
        require(maxAttempts > 0) { "maxAttempts must be positive" }
        require(lockoutSeconds >= 0) { "lockoutSeconds must not be negative" }
        require(leaseSeconds > 0) { "leaseSeconds must be positive" }
    }

    fun start(start: PairStart): PairChallenge {
        require(MessageDigest.isEqual(start.scooterId, qr.scooterId)) { "wrong scooter" }
        require(start.phoneId.size == 16) { "phone ID must be 16 bytes" }
        require(start.phoneIdentityPublicKey.size == 32) { "phone identity key must be 32 bytes" }
        require(start.phoneEphemeralPublicKey.size == 32) { "phone ephemeral key must be 32 bytes" }
        val expectedCommitment = ProtocolKdf.pairTokenCommitment(crypto, qr.token, start.phoneId)
        require(MessageDigest.isEqual(expectedCommitment, start.tokenCommitment)) {
            "invalid pairing token"
        }

        claimLease()

        val ephemeralPrivate = crypto.randomBytes(32)
        val ephemeralPublic = crypto.x25519PublicKey(ephemeralPrivate)
        val transcript = ProtocolKdf.pairingTranscript(qr, start, ephemeralPublic, start.phoneEphemeralPublicKey)
        val dhE = crypto.x25519(ephemeralPrivate, start.phoneEphemeralPublicKey)
        val dhS = crypto.x25519(scooterIdentityPrivateKey, start.phoneIdentityPublicKey)
        val sessionKey = ProtocolKdf.pairKey(crypto, dhE, dhS, transcript, qr.token)

        val nonce = crypto.randomBytes(12)
        val tag = crypto.aeadEncrypt(
            sessionKey, nonce, ByteArray(0),
            ProtocolKdf.scooterConfirmationAad(transcript, ephemeralPublic, start.phoneEphemeralPublicKey),
        )
        phoneId = start.phoneId
        phoneIdentityPublicKey = start.phoneIdentityPublicKey
        phoneEphemeralPublicKey = start.phoneEphemeralPublicKey
        scooterEphemeralPrivateKey = ephemeralPrivate
        this.sessionKey = sessionKey
        this.transcript = transcript
        return PairChallenge(ephemeralPublic, nonce, tag)
    }

    fun complete(complete: PairComplete): PairResult {
        // Re-check the durable state: it may have changed since start(), and a
        // lockout or consumption elsewhere always wins over this session.
        val state = tokenStore.get(tokenId) ?: return PairResult(false, ERROR_INVALID_TOKEN)
        if (state.status == PairingTokenStatus.CONSUMED) return PairResult(false, ERROR_ALREADY_USED)
        if (nowUnixSeconds >= effectiveExpiry(state)) return PairResult(false, ERROR_EXPIRED)
        if (state.lockedUntilUnixSeconds > nowUnixSeconds) return PairResult(false, ERROR_LOCKED)
        val ownLease = leaseId ?: return PairResult(false, ERROR_INVALID_TOKEN)
        if (state.status != PairingTokenStatus.IN_PROGRESS ||
            !state.leaseMatches(ownLease) ||
            state.leaseExpiresAtUnixSeconds <= nowUnixSeconds
        ) {
            return PairResult(false, ERROR_INVALID_TOKEN)
        }

        val transcript = transcript ?: return PairResult(false, "no_start")
        val sessionKey = sessionKey ?: return PairResult(false, "no_start")
        val scooterEphemeral = scooterEphemeralPrivateKey ?: return PairResult(false, "no_start")
        val phoneEphemeral = phoneEphemeralPublicKey ?: return PairResult(false, "no_start")

        // Verify the tag before touching the token: a bad tag must never consume it.
        val aad = ProtocolKdf.phoneConfirmationAad(transcript, crypto.x25519PublicKey(scooterEphemeral), phoneEphemeral)
        val verified = try {
            crypto.aeadDecrypt(sessionKey, complete.nonce, complete.confirmationTag, aad)
            true
        } catch (_: AEADBadTagException) {
            false
        }
        if (!verified) {
            registerFailure(ownLease)
            return PairResult(false, "invalid_confirmation")
        }

        val consumed = state.copy(
            status = PairingTokenStatus.CONSUMED,
            leaseId = null,
            leaseExpiresAtUnixSeconds = 0,
        )
        if (tokenStore.compareAndSet(tokenId, state, consumed)) {
            completed = true
            return PairResult(true, "")
        }
        return PairResult(false, classifyRejectedCas())
    }

    fun pairedPhone(): PairedPhone? {
        if (!completed) return null
        return PairedPhone(phoneId ?: return null, phoneIdentityPublicKey ?: return null)
    }

    /**
     * Atomically claims `UNUSED -> IN_PROGRESS` or reclaims an expired lease.
     * An expired lease counts as a failed attempt, so repeated crashes cannot
     * reset the lockout counter.
     */
    private fun claimLease(): ByteArray {
        while (true) {
            val state = tokenStore.get(tokenId)
                ?: throw PairingTokenException(ERROR_INVALID_TOKEN, "unknown pairing token")
            when {
                state.status == PairingTokenStatus.CONSUMED ->
                    throw PairingTokenException(ERROR_ALREADY_USED, "pairing token already used")
                nowUnixSeconds >= effectiveExpiry(state) ->
                    throw PairingTokenException(ERROR_EXPIRED, "pairing token has expired")
                state.lockedUntilUnixSeconds > nowUnixSeconds ->
                    throw PairingTokenException(ERROR_LOCKED, "pairing token is locked out")
            }

            val newLease = crypto.randomBytes(LEASE_ID_BYTES)
            val leaseExpires = minOf(nowUnixSeconds + leaseSeconds, effectiveExpiry(state))
            val next = when (state.status) {
                PairingTokenStatus.UNUSED -> state.copy(
                    status = PairingTokenStatus.IN_PROGRESS,
                    leaseId = newLease,
                    leaseExpiresAtUnixSeconds = leaseExpires,
                )
                PairingTokenStatus.IN_PROGRESS -> {
                    if (state.leaseExpiresAtUnixSeconds > nowUnixSeconds) {
                        if (!state.leaseMatches(leaseId)) {
                            throw PairingTokenException(ERROR_LOCKED, "pairing already in progress")
                        }
                        // Same session starting again: renew its lease.
                        state.copy(leaseExpiresAtUnixSeconds = leaseExpires)
                    } else {
                        val attempts = state.attempts + 1
                        if (attempts >= maxAttempts) {
                            val locked = state.copy(
                                status = PairingTokenStatus.UNUSED,
                                attempts = attempts,
                                lockedUntilUnixSeconds = nowUnixSeconds + lockoutSeconds,
                                leaseId = null,
                                leaseExpiresAtUnixSeconds = 0,
                            )
                            if (tokenStore.compareAndSet(tokenId, state, locked)) {
                                throw PairingTokenException(ERROR_LOCKED, "too many failed attempts")
                            }
                            continue
                        }
                        state.copy(
                            attempts = attempts,
                            leaseId = newLease,
                            leaseExpiresAtUnixSeconds = leaseExpires,
                        )
                    }
                }
                PairingTokenStatus.CONSUMED -> error("unreachable: consumed handled above")
            }

            if (tokenStore.compareAndSet(tokenId, state, next)) {
                leaseId = next.leaseId
                return next.leaseId ?: error("claimed state has no lease")
            }
        }
    }

    /** Records a failed confirmation and locks the token out after N failures. */
    private fun registerFailure(ownLease: ByteArray) {
        while (true) {
            val state = tokenStore.get(tokenId) ?: return
            if (state.status != PairingTokenStatus.IN_PROGRESS || !state.leaseMatches(ownLease)) return
            val attempts = state.attempts + 1
            val lockedOut = attempts >= maxAttempts
            val next = state.copy(
                status = PairingTokenStatus.UNUSED,
                attempts = attempts,
                lockedUntilUnixSeconds = if (lockedOut) {
                    nowUnixSeconds + lockoutSeconds
                } else {
                    state.lockedUntilUnixSeconds
                },
                leaseId = null,
                leaseExpiresAtUnixSeconds = 0,
            )
            if (tokenStore.compareAndSet(tokenId, state, next)) return
        }
    }

    private fun classifyRejectedCas(): String {
        val state = tokenStore.get(tokenId) ?: return ERROR_INVALID_TOKEN
        return when {
            state.status == PairingTokenStatus.CONSUMED -> ERROR_ALREADY_USED
            nowUnixSeconds >= effectiveExpiry(state) -> ERROR_EXPIRED
            state.lockedUntilUnixSeconds > nowUnixSeconds -> ERROR_LOCKED
            else -> ERROR_INVALID_TOKEN
        }
    }

    /** The QR expiry is an upper bound even if the store was seeded later. */
    private fun effectiveExpiry(state: PairingTokenState): Long =
        minOf(state.expiresAtUnixSeconds, qr.expiresAtUnixSeconds)

    companion object {
        const val ERROR_EXPIRED = "expired"
        const val ERROR_LOCKED = "locked"
        const val ERROR_ALREADY_USED = "already_used"
        const val ERROR_INVALID_TOKEN = "invalid_token"

        const val DEFAULT_MAX_ATTEMPTS = 5
        const val DEFAULT_LOCKOUT_SECONDS = 60L
        const val DEFAULT_LEASE_SECONDS = 30L

        private const val LEASE_ID_BYTES = 16

        private fun defaultTokenId(crypto: SodiumCrypto, qr: PairingQr): ByteArray =
            crypto.blake2b256(qr.token)

        private fun seededInMemoryStore(tokenId: ByteArray, qr: PairingQr): InMemoryPairingTokenStore =
            InMemoryPairingTokenStore().apply {
                compareAndSet(
                    tokenId,
                    null,
                    PairingTokenState(
                        status = PairingTokenStatus.UNUSED,
                        expiresAtUnixSeconds = qr.expiresAtUnixSeconds,
                    ),
                )
            }
    }
}

/** Phone side of the local pairing handshake. */
class PhonePairing(
    private val qr: PairingQr,
    private val phoneIdentityPrivateKey: ByteArray,
    private val phoneId: ByteArray,
    private val phoneEphemeralPrivateKey: ByteArray,
    private val crypto: SodiumCrypto,
) {
    fun start(): PairStart {
        require(phoneId.size == 16) { "phone ID must be 16 bytes" }
        val phoneEphemeralPublic = crypto.x25519PublicKey(phoneEphemeralPrivateKey)
        return PairStart(
            scooterId = qr.scooterId,
            phoneId = phoneId,
            phoneIdentityPublicKey = crypto.x25519PublicKey(phoneIdentityPrivateKey),
            phoneEphemeralPublicKey = phoneEphemeralPublic,
            tokenCommitment = ProtocolKdf.pairTokenCommitment(crypto, qr.token, phoneId),
        )
    }

    fun handleChallenge(challenge: PairChallenge): PairComplete {
        val start = start()
        val transcript = ProtocolKdf.pairingTranscript(
            qr, start, challenge.scooterEphemeralPublicKey, start.phoneEphemeralPublicKey,
        )
        val dhE = crypto.x25519(phoneEphemeralPrivateKey, challenge.scooterEphemeralPublicKey)
        val dhS = crypto.x25519(phoneIdentityPrivateKey, qr.scooterPublicKey)
        val sessionKey = ProtocolKdf.pairKey(crypto, dhE, dhS, transcript, qr.token)
        crypto.aeadDecrypt(
            sessionKey, challenge.nonce, challenge.confirmationTag,
            ProtocolKdf.scooterConfirmationAad(transcript, challenge.scooterEphemeralPublicKey, start.phoneEphemeralPublicKey),
        )

        val nonce = crypto.randomBytes(12)
        val tag = crypto.aeadEncrypt(
            sessionKey, nonce, ByteArray(0),
            ProtocolKdf.phoneConfirmationAad(transcript, challenge.scooterEphemeralPublicKey, start.phoneEphemeralPublicKey),
        )
        return PairComplete(nonce, tag)
    }
}

/** Domain-separated derivations shared by both pairing roles. */
object ProtocolKdf {
    fun pairTokenCommitment(crypto: SodiumCrypto, token: ByteArray, phoneId: ByteArray): ByteArray =
        crypto.blake2b256(
            OlaTlv.encode(
                OlaTlv.text(1, ProtocolLabels.PAIR_TOKEN),
                OlaTlv.field(2, token),
                OlaTlv.field(3, phoneId),
            ),
        )

    fun pairingTranscript(
        qr: PairingQr,
        start: PairStart,
        scooterEphemeralPublicKey: ByteArray,
        phoneEphemeralPublicKey: ByteArray,
    ): ByteArray = OlaTlv.encode(
        OlaTlv.text(1, "ola-pair-transcript-v1"),
        OlaTlv.uint16(2, 1),
        OlaTlv.text(3, qr.host),
        OlaTlv.uint16(4, qr.port),
        OlaTlv.text(5, qr.relayOrigin),
        OlaTlv.field(6, qr.relayId),
        OlaTlv.field(7, qr.relayPublicKey),
        OlaTlv.field(8, qr.scooterId),
        OlaTlv.field(9, qr.scooterPublicKey),
        OlaTlv.field(10, start.phoneId),
        OlaTlv.field(11, start.phoneIdentityPublicKey),
        OlaTlv.field(12, scooterEphemeralPublicKey),
        OlaTlv.field(13, phoneEphemeralPublicKey),
        OlaTlv.uint(14, qr.expiresAtUnixSeconds),
    )

    fun pairKey(
        crypto: SodiumCrypto,
        ephemeralSharedSecret: ByteArray,
        staticSharedSecret: ByteArray,
        transcript: ByteArray,
        token: ByteArray,
    ): ByteArray = crypto.deriveKey(
        ephemeralSharedSecret,
        OlaTlv.encode(
            OlaTlv.text(1, ProtocolLabels.PAIR_KEY),
            OlaTlv.field(2, staticSharedSecret),
            OlaTlv.field(3, transcript),
            OlaTlv.field(4, token),
        ),
    )

    fun scooterConfirmationAad(
        transcript: ByteArray,
        scooterEphemeralPublicKey: ByteArray,
        phoneEphemeralPublicKey: ByteArray,
    ): ByteArray = OlaTlv.encode(
        OlaTlv.text(1, ProtocolLabels.SCOOTER_CONFIRM),
        OlaTlv.field(2, transcript),
        OlaTlv.field(3, scooterEphemeralPublicKey),
        OlaTlv.field(4, phoneEphemeralPublicKey),
    )

    fun phoneConfirmationAad(
        transcript: ByteArray,
        scooterEphemeralPublicKey: ByteArray,
        phoneEphemeralPublicKey: ByteArray,
    ): ByteArray = OlaTlv.encode(
        OlaTlv.text(1, ProtocolLabels.PHONE_CONFIRM),
        OlaTlv.field(2, transcript),
        OlaTlv.field(3, scooterEphemeralPublicKey),
        OlaTlv.field(4, phoneEphemeralPublicKey),
    )
}
