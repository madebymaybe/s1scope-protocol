package com.olaha.protocol

import javax.crypto.AEADBadTagException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * Normative ChaCha20-Poly1305 (IETF construction) known-answer tests.
 *
 * [SodiumCrypto.aeadEncrypt] returns ciphertext with the 16-byte Poly1305 tag
 * appended, which is exactly how RFC 8439 presents the AEAD output.
 */
class ChaCha20Poly1305Rfc8439KatTest {
    private val crypto = SodiumCrypto()

    @Test
    fun section2_8_2AeadVector() {
        // RFC 8439, Section 2.8.2.
        val key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        val nonce = hex("070000004041424344454647")
        val aad = hex("50515253c0c1c2c3c4c5c6c7")
        val plaintext =
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
                .toByteArray(Charsets.UTF_8)
        val ciphertext = hexConcat(
            "d31a8d34648e60db7b86afbc53ef7ec2",
            "a4aded51296e08fea9e2b5a736ee62d6",
            "3dbea45e8ca9671282fafb69da92728b",
            "1a71de0a9e060b2905d6a5b67ecd3b36",
            "92ddbd7f2d778b8c9803aee328091b58",
            "fab324e4fad675945585808b4831d7bc",
            "3ff4def08e4b7a9de576d26586cec64b",
            "6116",
        )
        val tag = hex("1ae10b594f09e26a7e902ecbd0600691")

        assertEquals(114, plaintext.size)
        val actual = crypto.aeadEncrypt(key, nonce, plaintext, aad)
        assertContentEquals(ciphertext + tag, actual)
        assertContentEquals(plaintext, crypto.aeadDecrypt(key, nonce, actual, aad))
    }

    @Test
    fun appendixA5DecryptionVector() {
        // RFC 8439, Appendix A.5.
        val key = hex("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0")
        val nonce = hex("000000000102030405060708")
        val aad = hex("f33388860000000000004e91")
        val ciphertext = hexConcat(
            "64a0861575861af460f062c79be643bd",
            "5e805cfd345cf389f108670ac76c8cb2",
            "4c6cfc18755d43eea09ee94e382d26b0",
            "bdb7b73c321b0100d4f03b7f355894cf",
            "332f830e710b97ce98c8a84abd0b9481",
            "14ad176e008d33bd60f982b1ff37c855",
            "9797a06ef4f0ef61c186324e2b350638",
            "3606907b6a7c02b0f9f6157b53c867e4",
            "b9166c767b804d46a59b5216cde7a4e9",
            "9040c5a40433225ee282a1b0a06c523e",
            "af4534d7f83fa1155b0047718cbc546a",
            "0d072b04b3564eea1b422273f548271a",
            "0bb2316053fa76991955ebd63159434e",
            "cebb4e466dae5a1073a6727627097a10",
            "49e617d91d361094fa68f0ff77987130",
            "305beaba2eda04df997b714d6c6f2c29",
            "a6ad5cb4022b02709b",
        )
        val tag = hex("eead9d67890cbb22392336fea1851f38")
        val plaintext = hexConcat(
            "496e7465726e65742d44726166747320",
            "61726520647261667420646f63756d65",
            "6e74732076616c696420666f72206120",
            "6d6178696d756d206f6620736978206d",
            "6f6e74687320616e64206d6179206265",
            "20757064617465642c207265706c6163",
            "65642c206f72206f62736f6c65746564",
            "206279206f7468657220646f63756d65",
            "6e747320617420616e792074696d652e",
            "20497420697320696e617070726f7072",
            "6961746520746f2075736520496e7465",
            "726e65742d4472616674732061732072",
            "65666572656e6365206d617465726961",
            "6c206f7220746f206369746520746865",
            "6d206f74686572207468616e20617320",
            "2fe2809c776f726b20696e2070726f67",
            "726573732e2fe2809d",
        )

        assertContentEquals(plaintext, crypto.aeadDecrypt(key, nonce, ciphertext + tag, aad))
        // Encryption must reproduce the RFC's ciphertext and tag byte-for-byte.
        assertContentEquals(ciphertext + tag, crypto.aeadEncrypt(key, nonce, plaintext, aad))
    }

    @Test
    fun emptyPlaintextWithNonEmptyAad() {
        // Same key/nonce/AAD as RFC 8439 Section 2.8.2 but an empty plaintext.
        // There is no RFC vector for this edge case, so the expected tag was
        // computed with the JDK's independent ChaCha20-Poly1305 implementation.
        val key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        val nonce = hex("070000004041424344454647")
        val aad = hex("50515253c0c1c2c3c4c5c6c7")
        val expectedTag = hex("e622e5647a38d967a7ecbcb46c7f675c")

        val actual = crypto.aeadEncrypt(key, nonce, ByteArray(0), aad)
        assertContentEquals(expectedTag, actual)
        assertEquals(SodiumCrypto.AEAD_TAG_BYTES, actual.size)
        assertContentEquals(ByteArray(0), crypto.aeadDecrypt(key, nonce, actual, aad))
    }

    @Test
    fun rejectsTruncatedOrTamperedTags() {
        val key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        val nonce = hex("070000004041424344454647")
        val aad = hex("50515253c0c1c2c3c4c5c6c7")
        val plaintext = "telemetry".toByteArray()
        val valid = crypto.aeadEncrypt(key, nonce, plaintext, aad)

        // Tag truncated to 15 bytes: the remaining buffer is long enough to
        // attempt decryption, but the tag window no longer matches.
        assertFailsWith<AEADBadTagException> {
            crypto.aeadDecrypt(key, nonce, valid.copyOf(valid.size - 1), aad)
        }

        // Shorter than the 16-byte tag at all: rejected before decryption.
        assertFailsWith<IllegalArgumentException> {
            crypto.aeadDecrypt(key, nonce, valid.copyOf(15), aad)
        }
        assertFailsWith<IllegalArgumentException> {
            crypto.aeadDecrypt(key, nonce, ByteArray(0), aad)
        }

        // Full-length tag with one flipped bit: authentication failure.
        val tamperedTag = valid.copyOf()
        tamperedTag[tamperedTag.size - 1] =
            (tamperedTag[tamperedTag.size - 1].toInt() xor 1).toByte()
        assertFailsWith<AEADBadTagException> {
            crypto.aeadDecrypt(key, nonce, tamperedTag, aad)
        }
    }
}
