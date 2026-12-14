package com.olaha.protocol

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith

/**
 * BLAKE2b-256 known-answer tests.
 *
 * RFC 7693 defines BLAKE2b and its keyed mode (Section 3.3, parameter block in
 * Section 2.5) but only prints a BLAKE2b-512 example. The 256-bit digests below
 * were produced with Python's `hashlib.blake2b(digest_size=32)`, an independent
 * implementation of RFC 7693; the unkeyed empty and "abc" values are the
 * widely published BLAKE2b-256 vectors and match the existing cross-checks in
 * CryptoPrimitivesTest.
 */
class Blake2b256Rfc7693KatTest {
    private val crypto = SodiumCrypto()

    @Test
    fun unkeyedVectors() {
        assertContentEquals(
            hex("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"),
            crypto.blake2b256(ByteArray(0)),
        )
        assertContentEquals(
            hex("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"),
            crypto.blake2b256("abc".toByteArray()),
        )
    }

    @Test
    fun keyedVectorsWith32ByteKey() {
        val key = ByteArray(32) { it.toByte() }

        assertContentEquals(
            hex("4e51e7a913fc80137da52880fecca175bf81e117d5c68126dc2774033517ea0d"),
            crypto.blake2b256(ByteArray(0), key),
        )
        assertContentEquals(
            hex("d63a32d3e44738d7907f964316c241adaba0abfeabc32349677578a15a203f7f"),
            crypto.blake2b256("abc".toByteArray(), key),
        )
        assertContentEquals(
            hex("01e83c4f76c731477f4d1fe720c4d200efb6743c37da29df2f4e3eba37bcdce5"),
            crypto.blake2b256("ola-batch-v1".toByteArray(), key),
        )
    }

    @Test
    fun keyedVectorsWith64ByteKey() {
        // 64 bytes is the maximum BLAKE2b key length (RFC 7693, Section 2.1).
        val key = ByteArray(64) { it.toByte() }

        assertContentEquals(
            hex("2fa9fbd9be36437de204e139e97d402bce68c828f43391608c891b5faed8a98a"),
            crypto.blake2b256(ByteArray(0), key),
        )
        assertContentEquals(
            hex("dff38c978666dff5631db35ca15535520d134f5c8060ea569c6a178ad393719f"),
            crypto.blake2b256("abc".toByteArray(), key),
        )
    }

    @Test
    fun emptyKeyIsEquivalentToUnkeyed() {
        assertContentEquals(
            crypto.blake2b256("abc".toByteArray()),
            crypto.blake2b256("abc".toByteArray(), ByteArray(0)),
        )
    }

    @Test
    fun rejectsOverlongKey() {
        assertFailsWith<IllegalArgumentException> {
            crypto.blake2b256(ByteArray(0), ByteArray(SodiumCrypto.BLAKE2B_MAX_KEY_BYTES + 1))
        }
    }
}
