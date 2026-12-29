package com.olaha.protocol

import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import java.security.MessageDigest
import javax.crypto.AEADBadTagException

/**
 * Thin wrapper around libsodium (via lazysodium) exposing exactly the
 * primitives pinned by docs/SECURITY_CONTRACT.md. Callers never touch
 * lazysodium directly, which keeps the primitive suite replaceable and
 * auditable in one place.
 *
 * On Android, `SodiumJava` prefers the system library (`System.loadLibrary`
 * finds the `libsodium.so` packaged in the APK's JNI libs); desktop JVM tests
 * fall back to the bundled library inside lazysodium-java.
 */
class SodiumCrypto {
    private val sodium = LazySodiumJava(SodiumJava())

    fun randomBytes(size: Int): ByteArray {
        require(size >= 0)
        return sodium.randomBytesBuf(size)
    }

    /** X25519 scalar multiplication; rejects the all-zero shared secret. */
    fun x25519(privateKey: ByteArray, publicKey: ByteArray): ByteArray {
        require(privateKey.size == X25519_KEY_BYTES) { "X25519 private key must be 32 bytes" }
        require(publicKey.size == X25519_KEY_BYTES) { "X25519 public key must be 32 bytes" }
        val sharedSecret = ByteArray(X25519_KEY_BYTES)
        if (!sodium.cryptoScalarMult(sharedSecret, privateKey, publicKey)) {
            throw IllegalArgumentException("X25519 produced an all-zero shared secret")
        }
        return sharedSecret
    }

    /** Derives the X25519 public key for a private scalar. */
    fun x25519PublicKey(privateKey: ByteArray): ByteArray {
        require(privateKey.size == X25519_KEY_BYTES) { "X25519 private key must be 32 bytes" }
        val publicKey = ByteArray(X25519_KEY_BYTES)
        check(sodium.cryptoScalarMultBase(publicKey, privateKey)) { "X25519 base multiplication failed" }
        return publicKey
    }

    /** Keyed or unkeyed BLAKE2b-256, as specified by the security contract. */
    fun blake2b256(message: ByteArray, key: ByteArray = ByteArray(0)): ByteArray {
        require(key.size <= BLAKE2B_MAX_KEY_BYTES) { "BLAKE2b key must be at most 64 bytes" }
        val digest = ByteArray(BLAKE2B_256_BYTES)
        check(
            sodium.cryptoGenericHash(
                digest, digest.size, message, message.size.toLong(), key, key.size,
            ),
        ) { "BLAKE2b failed" }
        return digest
    }

    /**
     * Keyed BLAKE2b-256 as used for all protocol KDFs: the input keying
     * material is the BLAKE2b key and the transcript is the message.
     */
    fun deriveKey(inputKeyingMaterial: ByteArray, transcript: ByteArray): ByteArray {
        require(inputKeyingMaterial.size == 32) { "KDF input keying material must be 32 bytes" }
        return blake2b256(transcript, inputKeyingMaterial)
    }

    /** IETF ChaCha20-Poly1305; returns ciphertext with the 16-byte tag appended. */
    fun aeadEncrypt(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        associatedData: ByteArray,
    ): ByteArray {
        require(key.size == AEAD_KEY_BYTES) { "AEAD key must be 32 bytes" }
        require(nonce.size == AEAD_NONCE_BYTES) { "AEAD nonce must be 12 bytes" }
        val ciphertext = ByteArray(plaintext.size + AEAD_TAG_BYTES)
        val ciphertextLength = longArrayOf(0)
        check(
            sodium.cryptoAeadChaCha20Poly1305IetfEncrypt(
                ciphertext, ciphertextLength,
                plaintext, plaintext.size.toLong(),
                associatedData, associatedData.size.toLong(),
                null, nonce, key,
            ),
        ) { "ChaCha20-Poly1305 encryption failed" }
        return ciphertext.copyOf(ciphertextLength[0].toInt())
    }

    /** Verifies and decrypts IETF ChaCha20-Poly1305 ciphertext with appended tag. */
    fun aeadDecrypt(
        key: ByteArray,
        nonce: ByteArray,
        ciphertext: ByteArray,
        associatedData: ByteArray,
    ): ByteArray {
        require(key.size == AEAD_KEY_BYTES) { "AEAD key must be 32 bytes" }
        require(nonce.size == AEAD_NONCE_BYTES) { "AEAD nonce must be 12 bytes" }
        require(ciphertext.size >= AEAD_TAG_BYTES) { "ciphertext is shorter than the tag" }
        val plaintext = ByteArray(ciphertext.size)
        val plaintextLength = longArrayOf(0)
        val ok = sodium.cryptoAeadChaCha20Poly1305IetfDecrypt(
            plaintext, plaintextLength, null,
            ciphertext, ciphertext.size.toLong(),
            associatedData, associatedData.size.toLong(),
            nonce, key,
        )
        if (!ok) throw AEADBadTagException("ChaCha20-Poly1305 authentication failed")
        return plaintext.copyOf(plaintextLength[0].toInt())
    }

    /**
     * Constant-time equality for tags, authenticators, MACs and carried hashes.
     *
     * Both inputs are hashed with SHA-256 first: [MessageDigest.isEqual] is only
     * constant-time for equal-length inputs, so the digest hides the length as
     * well as the content. Use this for every tag/authenticator/MAC comparison;
     * never use `contentEquals` or `==` for secret-dependent comparisons.
     */
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        val digest = MessageDigest.getInstance("SHA-256")
        return MessageDigest.isEqual(digest.digest(a), digest.digest(b))
    }

    companion object {
        const val X25519_KEY_BYTES = 32
        const val BLAKE2B_256_BYTES = 32
        const val BLAKE2B_MAX_KEY_BYTES = 64
        const val AEAD_KEY_BYTES = 32
        const val AEAD_NONCE_BYTES = 12
        const val AEAD_TAG_BYTES = 16
    }
}
