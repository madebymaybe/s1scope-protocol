package com.olaha.protocol

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.charset.StandardCharsets

/**
 * Canonical binary encoding for cryptographic transcripts: OLATLV1.
 *
 * Layout: the 7-byte ASCII magic `OLATLV1`, then zero or more fields in
 * strictly ascending tag order. Each field is `tag:u16be || length:u32be ||
 * value`. Integers are unsigned big-endian; text is UTF-8.
 *
 * Rejecting duplicate or out-of-order tags keeps the encoding canonical: one
 * logical message has exactly one byte representation.
 */
object OlaTlv {
    val MAGIC: ByteArray = "OLATLV1".toByteArray(StandardCharsets.US_ASCII)
    const val MAX_FIELD_LENGTH: Int = 1 shl 20
    const val MAX_FIELDS: Int = 64

    class Field internal constructor(val tag: Int, value: ByteArray) {
        val value: ByteArray = value.copyOf()
    }


    fun field(tag: Int, value: ByteArray): Field {
        require(tag in 1..0xFFFF) { "tag must be in 1..65535" }
        require(value.size <= MAX_FIELD_LENGTH) { "field exceeds $MAX_FIELD_LENGTH bytes" }
        return Field(tag, value)
    }

    fun text(tag: Int, value: String): Field =
        field(tag, value.toByteArray(StandardCharsets.UTF_8))

    fun uint(tag: Int, value: Long): Field {
        require(value >= 0) { "only unsigned values are supported" }
        return field(tag, ByteArray(8).also { bytes ->
            for (i in 0 until 8) bytes[i] = ((value ushr (56 - 8 * i)) and 0xFF).toByte()
        })
    }

    fun uint32(tag: Int, value: Long): Field {
        require(value in 0..0xFFFF_FFFFL) { "value does not fit in u32" }
        return field(tag, ByteArray(4).also { bytes ->
            for (i in 0 until 4) bytes[i] = ((value ushr (24 - 8 * i)) and 0xFF).toByte()
        })
    }

    fun uint16(tag: Int, value: Int): Field {
        require(value in 0..0xFFFF) { "value does not fit in u16" }
        return field(tag, byteArrayOf((value ushr 8).toByte(), value.toByte()))
    }

    fun boolean(tag: Int, value: Boolean): Field =
        field(tag, byteArrayOf(if (value) 1 else 0))

    fun encode(vararg fields: Field): ByteArray = encode(fields.asList())

    fun encode(fields: List<Field>): ByteArray {
        require(fields.size <= MAX_FIELDS) { "too many fields" }
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { data ->
            data.write(MAGIC)
            var previous = 0
            for (field in fields) {
                require(field.tag > previous) { "tags must be unique and strictly ascending" }
                previous = field.tag
                data.writeShort(field.tag)
                data.writeInt(field.value.size)
                data.write(field.value)
            }
        }
        return out.toByteArray()
    }

    fun decode(encoded: ByteArray): List<Field> {
        require(encoded.size >= MAGIC.size) { "missing OLATLV1 magic" }
        for (i in MAGIC.indices) {
            require(encoded[i] == MAGIC[i]) { "missing OLATLV1 magic" }
        }
        val fields = ArrayList<Field>()
        var offset = MAGIC.size
        var previous = 0
        while (offset < encoded.size) {
            require(encoded.size - offset >= 6) { "truncated field header" }
            val tag = ((encoded[offset].toInt() and 0xFF) shl 8) or
                (encoded[offset + 1].toInt() and 0xFF)
            val length = ((encoded[offset + 2].toLong() and 0xFF) shl 24) or
                ((encoded[offset + 3].toLong() and 0xFF) shl 16) or
                ((encoded[offset + 4].toLong() and 0xFF) shl 8) or
                (encoded[offset + 5].toLong() and 0xFF)
            offset += 6
            require(tag > previous) { "tags must be unique and strictly ascending" }
            require(length <= MAX_FIELD_LENGTH) { "field exceeds $MAX_FIELD_LENGTH bytes" }
            require(length <= encoded.size - offset) { "truncated field value" }
            previous = tag
            fields += Field(tag, encoded.copyOfRange(offset, offset + length.toInt()))
            offset += length.toInt()
            require(fields.size <= MAX_FIELDS) { "too many fields" }
        }
        return fields
    }

    fun textOf(fields: List<Field>, tag: Int): String? =
        fields.firstOrNull { it.tag == tag }?.value?.toString(StandardCharsets.UTF_8)

    /**
     * Lenient unsigned big-endian integer accessor: accepts any width from 1 to
     * 8 bytes and returns null when the tag is absent.
     *
     * It exists for compatibility only and MUST NOT be used for protocol
     * verification. Use [uint16Of], [uint32Of] or [uint64Of], which require the
     * exact field width.
     */
    fun uintOf(fields: List<Field>, tag: Int): Long? {
        val value = fields.firstOrNull { it.tag == tag }?.value ?: return null
        require(value.size in 1..8) { "field $tag is not an unsigned big-endian integer" }
        var result = 0L
        for (byte in value) result = (result shl 8) or (byte.toLong() and 0xFF)
        return result
    }

    /** Strict u16 accessor: the field must be present exactly once and be 2 bytes. */
    fun uint16Of(fields: List<Field>, tag: Int): Long = uintExactOf(fields, tag, 2)

    /** Strict u32 accessor: the field must be present exactly once and be 4 bytes. */
    fun uint32Of(fields: List<Field>, tag: Int): Long = uintExactOf(fields, tag, 4)

    /** Strict u64 accessor: the field must be present exactly once and be 8 bytes. */
    fun uint64Of(fields: List<Field>, tag: Int): Long = uintExactOf(fields, tag, 8)

    private fun uintExactOf(fields: List<Field>, tag: Int, width: Int): Long {
        val matches = fields.filter { it.tag == tag }
        require(matches.size == 1) {
            if (matches.isEmpty()) "missing field $tag" else "duplicate field $tag"
        }
        val value = matches.single().value
        require(value.size == width) {
            "field $tag must be exactly $width bytes, got ${value.size}"
        }
        var result = 0L
        for (byte in value) result = (result shl 8) or (byte.toLong() and 0xFF)
        return result
    }
}
