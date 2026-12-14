package com.olaha.protocol

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith

/**
 * Normative X25519 known-answer tests from RFC 7748.
 *
 * All inputs and outputs are little-endian byte strings, exactly as printed
 * in the RFC. The implementation clamps the scalar and masks the high bit of
 * the u-coordinate internally, as RFC 7748 Section 5 requires.
 */
class X25519Rfc7748KatTest {
    private val crypto = SodiumCrypto()

    @Test
    fun section5_2ScalarMultiplicationVectors() {
        // RFC 7748, Section 5.2: (input scalar, input u-coordinate) -> output u-coordinate.
        val vectors = listOf(
            Triple(
                "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            ),
            Triple(
                "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            ),
        )

        for ((scalar, uCoordinate, expected) in vectors) {
            assertContentEquals(
                hex(expected),
                crypto.x25519(hex(scalar), hex(uCoordinate)),
                "RFC 7748 5.2 vector for u=${uCoordinate.take(8)}...",
            )
        }
    }

    @Test
    fun section5_2IteratedVectors() {
        // RFC 7748, Section 5.2: start k = u = 0900...00, then repeat
        // (k, u) = (X25519(k, u), k). The 1,000,000-fold vector is skipped
        // because it is too slow for a unit test; 1,000 iterations is cheap.
        var k = hexConcat("09", "00".repeat(31))
        var u = k.copyOf()

        for (iteration in 1..1000) {
            val result = crypto.x25519(k, u)
            u = k
            k = result
            if (iteration == 1) {
                assertContentEquals(
                    hex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"),
                    k,
                    "RFC 7748 5.2 iterated vector after 1 iteration",
                )
            }
        }

        assertContentEquals(
            hex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"),
            k,
            "RFC 7748 5.2 iterated vector after 1,000 iterations",
        )
    }

    @Test
    fun section6_1DiffieHellmanVector() {
        // RFC 7748, Section 6.1: Alice and Bob exchange X25519 public keys.
        val alicePrivate =
            hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val alicePublic =
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        val bobPrivate =
            hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        val bobPublic =
            hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        val sharedSecret =
            hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

        assertContentEquals(alicePublic, crypto.x25519PublicKey(alicePrivate))
        assertContentEquals(bobPublic, crypto.x25519PublicKey(bobPrivate))

        // Diffie-Hellman symmetry: both sides derive the same secret.
        assertContentEquals(sharedSecret, crypto.x25519(alicePrivate, bobPublic))
        assertContentEquals(sharedSecret, crypto.x25519(bobPrivate, alicePublic))
    }

    @Test
    fun rejectsLowOrderPointsInsteadOfReturningZeros() {
        // RFC 7748, Section 6.1 and Section 7: a small-order public key makes
        // the shared secret all-zero. The implementation must reject it rather
        // than return 32 zero bytes. The points below are the standard
        // Curve25519 low-order blacklist (orders 1, 2, 4 and 8).
        val scalar =
            hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val lowOrderPoints = listOf(
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        )

        for (point in lowOrderPoints) {
            assertFailsWith<IllegalArgumentException>("low-order point $point") {
                crypto.x25519(scalar, hex(point))
            }
        }

        // The all-zero private key is also rejected (it still clamps to a
        // valid scalar, but the resulting point is the identity).
        assertFailsWith<IllegalArgumentException> {
            crypto.x25519(ByteArray(SodiumCrypto.X25519_KEY_BYTES), ByteArray(SodiumCrypto.X25519_KEY_BYTES))
        }
    }
}
