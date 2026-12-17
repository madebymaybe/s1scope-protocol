package com.olaha.protocol

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.Blake2bDigest
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.nio.ByteBuffer
import java.security.SecureRandom

/**
 * Relay stream identity proof shared by the scooter and phone apps.
 *
 * This is routing authentication only. It proves possession of the device
 * identity key to the relay; it is not an end-to-end acknowledgement or
 * deletion authorization. The relay's public key must be provisioned and
 * pinned by the device before calling [deviceConfirmation].
 */
object RelayAuth {
    const val KEY_BYTES = 32
    const val NONCE_BYTES = 12
    const val TAG_BYTES = 16
    const val CHALLENGE_BYTES = 32

    const val ROLE_SCOOTER = "scooter"
    const val ROLE_PHONE = "phone"

    private const val MAGIC = "OLATLV1"
    private const val AUTH_LABEL = "ola-relay-auth-v1"
    private const val ACK_LABEL = "ola-relay-auth-ack-v1"
    private const val TAG_LABEL = 1
    private const val TAG_ROLE = 2
    private const val TAG_DEVICE_ID = 3
    private const val TAG_RELAY_ID = 4
    private const val TAG_CHALLENGE = 5
    private const val TAG_NONCE = 6

    private val secureRandom = SecureRandom()

    class KeyPair(val privateKey: ByteArray, val publicKey: ByteArray) {
        init {
            require(privateKey.size == KEY_BYTES) { "identity private key must be 32 bytes" }
            require(publicKey.size == KEY_BYTES) { "identity public key must be 32 bytes" }
        }
    }

    fun generateKeyPair(): KeyPair {
        val privateKey = X25519PrivateKeyParameters(secureRandom)
        return KeyPair(privateKey.encoded, privateKey.generatePublicKey().encoded)
    }

    fun publicKeyOf(privateKey: ByteArray): ByteArray {
        require(privateKey.size == KEY_BYTES) { "identity private key must be 32 bytes" }
        return X25519PrivateKeyParameters(privateKey, 0).generatePublicKey().encoded
    }

    fun randomNonce(): ByteArray = ByteArray(NONCE_BYTES).also(secureRandom::nextBytes)

    /** X25519 shared secret, rejecting malformed keys and the all-zero result. */
    fun sharedSecret(privateKey: ByteArray, publicKey: ByteArray): ByteArray? {
        if (privateKey.size != KEY_BYTES || publicKey.size != KEY_BYTES) return null
        return try {
            val private = X25519PrivateKeyParameters(privateKey, 0)
            val public = X25519PublicKeyParameters(publicKey, 0)
            val agreement = X25519Agreement()
            agreement.init(private)
            val secret = ByteArray(agreement.agreementSize)
            agreement.calculateAgreement(public, secret, 0)
            secret.takeIf { it.any { byte -> byte != 0.toByte() } }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Returns the nonce and confirmation tag for a relay challenge, or null
     * when the pinned relay key or challenge is malformed.
     */
    fun deviceConfirmation(
        role: String,
        deviceId: ByteArray,
        devicePrivateKey: ByteArray,
        relayId: ByteArray,
        relayPublicKey: ByteArray,
        challenge: ByteArray,
        nonce: ByteArray = randomNonce(),
    ): Pair<ByteArray, ByteArray>? {
        if (nonce.size != NONCE_BYTES || challenge.size != CHALLENGE_BYTES) return null
        if (deviceId.isEmpty() || relayId.isEmpty()) return null
        val shared = sharedSecret(devicePrivateKey, relayPublicKey) ?: return null
        val transcript = authTranscript(role, deviceId, relayId, challenge)
        val authKey = deriveAuthKey(shared, transcript)
        val aad = ackAad(role, deviceId, relayId, challenge, nonce)
        return nonce to confirmationTag(authKey, nonce, aad)
    }

    internal fun authTranscript(
        role: String,
        deviceId: ByteArray,
        relayId: ByteArray,
        challenge: ByteArray,
    ): ByteArray = encode(
        TAG_LABEL to AUTH_LABEL.toByteArray(Charsets.US_ASCII),
        TAG_ROLE to role.toByteArray(Charsets.US_ASCII),
        TAG_DEVICE_ID to deviceId,
        TAG_RELAY_ID to relayId,
        TAG_CHALLENGE to challenge,
    )

    internal fun ackAad(
        role: String,
        deviceId: ByteArray,
        relayId: ByteArray,
        challenge: ByteArray,
        nonce: ByteArray,
    ): ByteArray = encode(
        TAG_LABEL to ACK_LABEL.toByteArray(Charsets.US_ASCII),
        TAG_ROLE to role.toByteArray(Charsets.US_ASCII),
        TAG_DEVICE_ID to deviceId,
        TAG_RELAY_ID to relayId,
        TAG_CHALLENGE to challenge,
        TAG_NONCE to nonce,
    )

    internal fun deriveAuthKey(sharedSecret: ByteArray, transcript: ByteArray): ByteArray {
        val digest = Blake2bDigest(sharedSecret, 32, null, null)
        digest.update(transcript, 0, transcript.size)
        return ByteArray(32).also { digest.doFinal(it, 0) }
    }

    internal fun confirmationTag(authKey: ByteArray, nonce: ByteArray, aad: ByteArray): ByteArray {
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(authKey), TAG_BYTES * 8, nonce, aad))
        val output = ByteArray(cipher.getOutputSize(0))
        val length = cipher.doFinal(output, 0)
        return output.copyOf(length)
    }

    /** OLATLV1: big-endian uint16 tag, uint32 length, then bytes. */
    private fun encode(vararg fields: Pair<Int, ByteArray>): ByteArray {
        val size = MAGIC.toByteArray(Charsets.US_ASCII).size + fields.sumOf { 6 + it.second.size }
        val buffer = ByteBuffer.allocate(size)
        buffer.put(MAGIC.toByteArray(Charsets.US_ASCII))
        for ((tag, value) in fields) {
            buffer.putShort(tag.toShort())
            buffer.putInt(value.size)
            buffer.put(value)
        }
        return buffer.array()
    }
}
