package com.olaha.protocol

import java.io.ByteArrayOutputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * Golden byte-level tests for the OLATLV1 canonical encoding.
 *
 * Layout (OlaTlv): ASCII magic "OLATLV1", then fields in strictly ascending
 * tag order, each `tag:u16be || length:u32be || value`.
 */
class OlaTlvGoldenTest {
    @Test
    fun emptyMessageIsMagicOnly() {
        assertContentEquals(hex("4f4c41544c5631"), OlaTlv.encode())
        assertEquals(0, OlaTlv.decode(OlaTlv.encode()).size)
    }

    @Test
    fun integerWidthGoldenEncodings() {
        // u16: tag 1, length 2, big-endian value.
        assertContentEquals(
            hex("4f4c41544c5631" + "0001" + "00000002" + "0102"),
            OlaTlv.encode(OlaTlv.uint16(1, 0x0102)),
        )
        // u32: tag 2, length 4.
        assertContentEquals(
            hex("4f4c41544c5631" + "0002" + "00000004" + "deadbeef"),
            OlaTlv.encode(OlaTlv.uint32(2, 0xDEADBEEFL)),
        )
        // u64: tag 3, length 8.
        assertContentEquals(
            hex("4f4c41544c5631" + "0003" + "00000008" + "0102030405060708"),
            OlaTlv.encode(OlaTlv.uint(3, 0x0102030405060708L)),
        )
    }

    @Test
    fun boundaryValues() {
        assertContentEquals(
            hex("4f4c41544c5631" + "0001" + "00000002" + "0000"),
            OlaTlv.encode(OlaTlv.uint16(1, 0)),
        )
        assertContentEquals(
            hex("4f4c41544c5631" + "0001" + "00000002" + "ffff"),
            OlaTlv.encode(OlaTlv.uint16(1, 0xFFFF)),
        )
        assertContentEquals(
            hex("4f4c41544c5631" + "0001" + "00000004" + "ffffffff"),
            OlaTlv.encode(OlaTlv.uint32(1, 0xFFFF_FFFFL)),
        )
        // The API takes a signed Long, so the largest encodable u64 is 2^63-1.
        assertContentEquals(
            hex("4f4c41544c5631" + "0001" + "00000008" + "7fffffffffffffff"),
            OlaTlv.encode(OlaTlv.uint(1, Long.MAX_VALUE)),
        )
        assertContentEquals(
            hex("4f4c41544c5631" + "0001" + "00000001" + "00"),
            OlaTlv.encode(OlaTlv.boolean(1, false)),
        )
        assertContentEquals(
            hex("4f4c41544c5631" + "0001" + "00000001" + "01"),
            OlaTlv.encode(OlaTlv.boolean(1, true)),
        )
        // Maximum tag is 0xFFFF and encodes as a two-byte big-endian tag.
        assertContentEquals(
            hex("4f4c41544c5631" + "ffff" + "00000000"),
            OlaTlv.encode(OlaTlv.field(0xFFFF, ByteArray(0))),
        )

        assertFailsWith<IllegalArgumentException> { OlaTlv.field(0, ByteArray(0)) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.field(0x10000, ByteArray(0)) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint16(1, 0x10000) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint32(1, 0x1_0000_0000L) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint(1, -1) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint(1, Long.MIN_VALUE) }
    }

    @Test
    fun unicodeTextGoldenEncoding() {
        // "scooter-é-🚀" is 15 UTF-8 bytes: ASCII, 0xc3 0xa9, '-', 0xf0 0x9f 0x9a 0x80.
        assertContentEquals(
            hex("4f4c41544c5631" + "0001" + "0000000f" + "73636f6f7465722dc3a92df09f9a80"),
            OlaTlv.encode(OlaTlv.text(1, "scooter-é-🚀")),
        )
        // Embedded NUL is preserved: values are length-prefixed, not NUL-terminated.
        assertContentEquals(
            hex("4f4c41544c5631" + "0001" + "00000003" + "610062"),
            OlaTlv.encode(OlaTlv.text(1, "a\u0000b")),
        )
    }

    @Test
    fun comprehensiveVectorRoundTrips() {
        val encoded = hexConcat(
            "4f4c41544c5631",
            "0001", "0000000c", "6f6c612d62617463682d7631",
            "0002", "00000002", "0007",
            "0003", "00000004", "deadbeef",
            "0004", "00000008", "0000010000000000",
            "0005", "00000001", "01",
            "0006", "00000003", "000102",
        )

        val actual = OlaTlv.encode(
            OlaTlv.text(1, "ola-batch-v1"),
            OlaTlv.uint16(2, 7),
            OlaTlv.uint32(3, 0xDEADBEEFL),
            OlaTlv.uint(4, 1L shl 40),
            OlaTlv.boolean(5, true),
            OlaTlv.field(6, byteArrayOf(0, 1, 2)),
        )
        assertContentEquals(encoded, actual)

        val decoded = OlaTlv.decode(encoded)
        assertEquals(6, decoded.size)
        assertEquals("ola-batch-v1", OlaTlv.textOf(decoded, 1))
        assertEquals(7L, OlaTlv.uintOf(decoded, 2))
        assertEquals(0xDEADBEEFL, OlaTlv.uintOf(decoded, 3))
        assertEquals(1L shl 40, OlaTlv.uintOf(decoded, 4))
        assertEquals(1L, OlaTlv.uintOf(decoded, 5))
        assertContentEquals(byteArrayOf(0, 1, 2), decoded[5].value)
    }

    @Test
    fun maximumFieldLengthIsAcceptedAndOneMoreIsRejected() {
        val maxLength = OlaTlv.MAX_FIELD_LENGTH
        val value = ByteArray(maxLength) { (it and 0xFF).toByte() }

        val encoded = OlaTlv.encode(OlaTlv.field(1, value))
        assertEquals(7 + 6 + maxLength, encoded.size)
        assertContentEquals(header(1, maxLength.toLong()), encoded.copyOfRange(7, 13))
        assertContentEquals(value, OlaTlv.decode(encoded).single().value)

        // Existing cap: MAX_FIELD_LENGTH bytes is the maximum.
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.field(1, ByteArray(maxLength + 1))
        }
        // A header claiming more than the cap is rejected before reading the value.
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.decode(message(header(1, maxLength + 1L)))
        }
    }

    @Test
    fun maximumFieldCountIsAcceptedAndOneMoreIsRejected() {
        val exactlyMax = message(*Array(OlaTlv.MAX_FIELDS) { rawField(it + 1, ByteArray(0)) })
        assertEquals(OlaTlv.MAX_FIELDS, OlaTlv.decode(exactlyMax).size)

        val fields = (1..OlaTlv.MAX_FIELDS).map { OlaTlv.field(it, ByteArray(0)) }
        assertEquals(OlaTlv.MAX_FIELDS, OlaTlv.decode(OlaTlv.encode(fields)).size)

        val oneTooMany = (1..(OlaTlv.MAX_FIELDS + 1)).map { OlaTlv.field(it, ByteArray(0)) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.encode(oneTooMany) }

        val tooManyEncoded = message(*Array(OlaTlv.MAX_FIELDS + 1) { rawField(it + 1, ByteArray(0)) })
        assertFailsWith<IllegalArgumentException> { OlaTlv.decode(tooManyEncoded) }
    }

    @Test
    fun rejectsNonAscendingAndDuplicateTags() {
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.encode(OlaTlv.text(2, "a"), OlaTlv.text(1, "b"))
        }
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.encode(OlaTlv.text(1, "a"), OlaTlv.text(1, "b"))
        }
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.decode(message(rawField(2, "a".toByteArray()), rawField(1, "b".toByteArray())))
        }
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.decode(message(rawField(1, "a".toByteArray()), rawField(1, "b".toByteArray())))
        }
        // Tag zero is never canonical: tags start at 1 and must exceed the previous tag.
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.decode(message(rawField(0, ByteArray(0))))
        }
    }

    @Test
    fun rejectsBadMagicAndTruncatedInput() {
        assertFailsWith<IllegalArgumentException> { OlaTlv.decode(ByteArray(0)) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.decode("OLATLV".toByteArray()) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.decode("OLATLV2".toByteArray()) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.decode("OLATLV1x".toByteArray()) }

        // Five bytes where a six-byte field header is required.
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.decode(message(byteArrayOf(0, 1, 0, 0, 0)))
        }
        // Header declares five value bytes but only one is present.
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.decode(message(header(1, 5), byteArrayOf(1)))
        }
        // Header cut off in the middle of the length field.
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.decode(message(header(1, 0).copyOf(5)))
        }
    }

    private fun message(vararg fields: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(OlaTlv.MAGIC)
        fields.forEach { out.write(it) }
        return out.toByteArray()
    }

    private fun rawField(tag: Int, value: ByteArray): ByteArray =
        header(tag, value.size.toLong()) + value

    private fun header(tag: Int, length: Long): ByteArray = byteArrayOf(
        (tag ushr 8).toByte(),
        tag.toByte(),
        (length ushr 24).toByte(),
        (length ushr 16).toByte(),
        (length ushr 8).toByte(),
        length.toByte(),
    )
}
