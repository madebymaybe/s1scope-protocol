package com.olaha.protocol

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.interfaces.XECPrivateKey
import java.security.interfaces.XECPublicKey
import java.security.spec.NamedParameterSpec
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import javax.crypto.AEADBadTagException

/**
 * Cross-checks libsodium against independent implementations: the JDK's X25519
 * and ChaCha20-Poly1305, and Python `hashlib`-generated BLAKE2b-256 digests.
 */
class CryptoPrimitivesTest {
    private val crypto = SodiumCrypto()

    @Test
    fun blake2b256MatchesKnownAnswers() {
        assertContentEquals(
            hex("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"),
            crypto.blake2b256(ByteArray(0)),
        )
        assertContentEquals(
            hex("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"),
            crypto.blake2b256("abc".toByteArray()),
        )
        assertContentEquals(
            hex("01e83c4f76c731477f4d1fe720c4d200efb6743c37da29df2f4e3eba37bcdce5"),
            crypto.blake2b256("ola-batch-v1".toByteArray(), ByteArray(32) { it.toByte() }),
        )
    }

    @Test
    fun x25519MatchesJdk() {
        repeat(8) {
            val a = jdkKeyPair()
            val b = jdkKeyPair()
            val expected = jdkSharedSecret(a, b)
            assertContentEquals(expected, crypto.x25519(a.scalar, b.publicKey))
            assertContentEquals(expected, crypto.x25519(b.scalar, a.publicKey))
            assertContentEquals(a.publicKey, crypto.x25519PublicKey(a.scalar))
        }
    }

    @Test
    fun rejectsAllZeroSharedSecret() {
        assertFailsWith<IllegalArgumentException> {
            crypto.x25519(ByteArray(32), ByteArray(32))
        }
    }

    @Test
    fun chacha20Poly1305MatchesJdk() {
        repeat(8) { index ->
            val key = crypto.randomBytes(32)
            val nonce = crypto.randomBytes(12)
            val aad = crypto.randomBytes(index)
            val plaintext = crypto.randomBytes(index * 37)

            val expected = jdkEncrypt(key, nonce, aad, plaintext)
            val actual = crypto.aeadEncrypt(key, nonce, plaintext, aad)
            assertContentEquals(expected, actual)
            assertContentEquals(plaintext, crypto.aeadDecrypt(key, nonce, actual, aad))
        }
    }

    @Test
    fun rejectsTamperedCiphertext() {
        val key = crypto.randomBytes(32)
        val nonce = crypto.randomBytes(12)
        val aad = byteArrayOf(1, 2, 3)
        val ciphertext = crypto.aeadEncrypt(key, nonce, "telemetry".toByteArray(), aad)
        ciphertext[0] = (ciphertext[0].toInt() xor 1).toByte()

        assertFailsWith<AEADBadTagException> {
            crypto.aeadDecrypt(key, nonce, ciphertext, aad)
        }
        assertFailsWith<AEADBadTagException> {
            crypto.aeadDecrypt(key, nonce, ciphertext, byteArrayOf(1, 2, 4))
        }
    }

    @Test
    fun constantTimeEqualsAcceptsEqualInputs() {
        assertTrue(crypto.constantTimeEquals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2, 3)))
        val tag = crypto.randomBytes(SodiumCrypto.AEAD_TAG_BYTES)
        assertTrue(crypto.constantTimeEquals(tag, tag.copyOf()))
    }

    @Test
    fun constantTimeEqualsRejectsDifferentContent() {
        assertFalse(crypto.constantTimeEquals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2, 4)))
        assertFalse(
            crypto.constantTimeEquals(ByteArray(32) { 0 }, ByteArray(32) { if (it == 31) 1 else 0 }),
        )
    }

    @Test
    fun constantTimeEqualsRejectsDifferentLengths() {
        assertFalse(crypto.constantTimeEquals(byteArrayOf(1), byteArrayOf(1, 2)))
        assertFalse(crypto.constantTimeEquals(byteArrayOf(1, 2), byteArrayOf(1)))
        assertFalse(crypto.constantTimeEquals(ByteArray(0), byteArrayOf(0)))
    }

    @Test
    fun constantTimeEqualsHandlesEmptyInputs() {
        assertTrue(crypto.constantTimeEquals(ByteArray(0), ByteArray(0)))
    }

    private class JdkKey(val scalar: ByteArray, val publicKey: ByteArray)

    private fun jdkKeyPair(): JdkKey {
        val generator = KeyPairGenerator.getInstance("X25519")
        generator.initialize(NamedParameterSpec.X25519)
        val pair = generator.generateKeyPair()
        val scalar = (pair.private as XECPrivateKey).scalar.get()
        val u = (pair.public as XECPublicKey).u
        return JdkKey(scalar, bigIntegerToLittleEndian32(u))
    }

    private fun jdkSharedSecret(a: JdkKey, b: JdkKey): ByteArray {
        val factory = KeyFactory.getInstance("X25519")
        val privateKey = factory.generatePrivate(
            java.security.spec.XECPrivateKeySpec(NamedParameterSpec.X25519, a.scalar),
        )
        val publicKey = factory.generatePublic(
            java.security.spec.XECPublicKeySpec(NamedParameterSpec.X25519, littleEndian32ToBigInteger(b.publicKey)),
        )
        val agreement = javax.crypto.KeyAgreement.getInstance("X25519")
        agreement.init(privateKey)
        agreement.doPhase(publicKey, true)
        return agreement.generateSecret()
    }

    private fun jdkEncrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    private fun bigIntegerToLittleEndian32(value: BigInteger): ByteArray {
        val bigEndian = value.toByteArray()
        val result = ByteArray(32)
        for (i in bigEndian.indices) {
            val index = bigEndian.size - 1 - i
            if (index < 32) result[index] = bigEndian[i]
        }
        return result
    }

    private fun littleEndian32ToBigInteger(value: ByteArray): BigInteger {
        require(value.size == 32)
        return BigInteger(1, value.reversedArray())
    }

    private fun hex(value: String): ByteArray =
        ByteArray(value.length / 2) { value.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}
