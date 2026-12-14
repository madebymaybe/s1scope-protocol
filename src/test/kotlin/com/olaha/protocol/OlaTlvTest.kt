package com.olaha.protocol

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class OlaTlvTest {
    @Test
    fun encodesCanonicalLayout() {
        val encoded = OlaTlv.encode(
            OlaTlv.text(1, "ola-batch-v1"),
            OlaTlv.uint16(2, 7),
            OlaTlv.uint32(3, 0xDEADBEEFL),
            OlaTlv.uint(4, 1L shl 40),
            OlaTlv.boolean(5, true),
            OlaTlv.field(6, byteArrayOf(0, 1, 2)),
        )
        assertContentEquals(
            byteArrayOf(
                'O'.code.toByte(), 'L'.code.toByte(), 'A'.code.toByte(),
                'T'.code.toByte(), 'L'.code.toByte(), 'V'.code.toByte(),
                '1'.code.toByte(),
                0, 1, 0, 0, 0, 12,
            ) + "ola-batch-v1".toByteArray(),
            encoded.copyOfRange(0, 7 + 6 + 12),
        )
        val decoded = OlaTlv.decode(encoded)
        assertEquals("ola-batch-v1", OlaTlv.textOf(decoded, 1))
        assertEquals(0xDEADBEEFL, OlaTlv.uintOf(decoded, 3))
        assertEquals(1L shl 40, OlaTlv.uintOf(decoded, 4))
    }

    @Test
    fun roundTripsEmptyMessage() {
        assertEquals("OLATLV1", String(OlaTlv.encode()))
        assertTrue(OlaTlv.decode(OlaTlv.encode()).isEmpty())
    }

    @Test
    fun roundTripsUnicodeText() {
        val decoded = OlaTlv.decode(OlaTlv.encode(OlaTlv.text(1, "scooter-é-🚀")))
        assertEquals("scooter-é-🚀", OlaTlv.textOf(decoded, 1))
    }

    @Test
    fun rejectsNonAscendingOrDuplicateTags() {
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.encode(OlaTlv.text(2, "a"), OlaTlv.text(1, "b"))
        }
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.encode(OlaTlv.text(1, "a"), OlaTlv.text(1, "b"))
        }
    }

    @Test
    fun rejectsInvalidTagsAndValues() {
        assertFailsWith<IllegalArgumentException> { OlaTlv.field(0, byteArrayOf()) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.field(0x10000, byteArrayOf()) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint(1, -1) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint32(1, 0x1_0000_0000L) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint16(1, 0x10000) }
    }

    @Test
    fun rejectsMalformedInput() {
        assertFailsWith<IllegalArgumentException> { OlaTlv.decode(byteArrayOf()) }
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.decode("OLATLV2".toByteArray())
        }
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.decode("OLATLV1".toByteArray() + byteArrayOf(0, 1))
        }
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.decode("OLATLV1".toByteArray() + byteArrayOf(0, 1, 0, 0, 0, 5, 1))
        }
        assertFailsWith<IllegalArgumentException> {
            OlaTlv.decode(
                "OLATLV1".toByteArray() +
                    byteArrayOf(0, 2, 0, 0, 0, 1, 9, 0, 1, 0, 0, 0, 1, 8),
            )
        }
    }

    @Test
    fun strictAccessorsAcceptExactWidths() {
        val decoded = OlaTlv.decode(
            OlaTlv.encode(
                OlaTlv.uint16(1, 0x0102),
                OlaTlv.uint32(2, 0xDEADBEEFL),
                OlaTlv.uint(3, 0x0102030405060708L),
            ),
        )
        assertEquals(0x0102L, OlaTlv.uint16Of(decoded, 1))
        assertEquals(0xDEADBEEFL, OlaTlv.uint32Of(decoded, 2))
        assertEquals(0x0102030405060708L, OlaTlv.uint64Of(decoded, 3))
    }

    @Test
    fun strictAccessorsRejectShortAndLongWidths() {
        fun oneField(value: ByteArray) = listOf(OlaTlv.field(1, value))

        assertFailsWith<IllegalArgumentException> { OlaTlv.uint16Of(oneField(byteArrayOf(1)), 1) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint16Of(oneField(ByteArray(3)), 1) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint32Of(oneField(ByteArray(3)), 1) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint32Of(oneField(ByteArray(5)), 1) }
        // A 1-byte encoding of a u64 is rejected, as is a 9-byte one.
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint64Of(oneField(byteArrayOf(1)), 1) }
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint64Of(oneField(ByteArray(9)), 1) }
    }

    @Test
    fun strictAccessorsRejectMissingAndDuplicateTags() {
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint16Of(emptyList(), 1) }
        val duplicate = listOf(OlaTlv.field(1, ByteArray(2)), OlaTlv.field(1, ByteArray(2)))
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint16Of(duplicate, 1) }
    }

    @Test
    fun lenientUintOfStillAcceptsShortEncodings() {
        // Compatibility only: uintOf accepts what the strict accessors reject.
        val short = listOf(OlaTlv.field(1, byteArrayOf(7)))
        assertEquals(7L, OlaTlv.uintOf(short, 1))
        assertFailsWith<IllegalArgumentException> { OlaTlv.uint64Of(short, 1) }
    }

    @Test
    fun isDeterministicAndDefensive() {
        val source = byteArrayOf(1, 2, 3)
        val field = OlaTlv.field(1, source)
        source[0] = 9
        assertContentEquals(byteArrayOf(1, 2, 3), field.value)

        val first = OlaTlv.encode(field, OlaTlv.uint(2, 42))
        val second = OlaTlv.encode(field, OlaTlv.uint(2, 42))
        assertContentEquals(first, second)
        assertNull(OlaTlv.textOf(OlaTlv.decode(first), 3))
    }
}
