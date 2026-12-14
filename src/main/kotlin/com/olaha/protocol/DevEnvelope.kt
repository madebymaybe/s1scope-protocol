package com.olaha.protocol

import java.io.ByteArrayOutputStream

/**
 * **Development-only plaintext envelope. This is NOT encryption and NOT
 * authentication.**
 *
 * The production envelope (CONTRACT_SPEC §2.2, `EncryptedBatch.ciphertext`) is
 * pending security review: no algorithm, key schedule, nonce, or tag is chosen
 * yet. Until that exists the sync client ships the queued records as-is so the
 * relay and phone plumbing can be exercised end to end. A phone must reject
 * this envelope outside development, and nothing here may be treated as
 * confidential or tamper-proof.
 *
 * Wire layout (`envelope_version = [VERSION]`):
 *
 * ```
 * bytes 0..3   magic "OLAD"
 * byte  4      envelope format version (1)
 * byte  5      flags (0)
 * bytes 6..7   record count, big-endian u16
 * then         record frames, exactly as RecordCodec.encodeFrame produced them
 * ```
 *
 * The record frames are self-framing (`u32 bodyLength, u32 crc32, body`), so the
 * envelope can be decoded without any length bookkeeping beyond the count.
 */
object DevEnvelope {
    /**
     * A deliberately unmistakable dev value. Real envelope versions are
     * assigned only after the security review; this one is reserved for the
     * plaintext development envelope and must never be treated as secure.
     */
    const val VERSION: Int = 0x0DE00001

    const val FORMAT_VERSION: Int = 1
    private const val FLAGS_NONE: Int = 0
    private val MAGIC = byteArrayOf(0x4F, 0x4C, 0x41, 0x44) // "OLAD"
    private const val HEADER_BYTES: Int = 4 + 1 + 1 + 2

    fun encode(records: List<TelemetryRecord>): ByteArray {
        require(records.size <= 0xFFFF) { "too many records for one dev envelope: ${records.size}" }
        val frames = records.map { RecordCodec.encodeFrame(it) }
        val out = ByteArrayOutputStream(HEADER_BYTES + frames.sumOf { it.size })
        out.write(MAGIC)
        out.write(FORMAT_VERSION)
        out.write(FLAGS_NONE)
        out.write((records.size ushr 8) and 0xff)
        out.write(records.size and 0xff)
        for (frame in frames) out.write(frame)
        return out.toByteArray()
    }

    fun decode(bytes: ByteArray): List<TelemetryRecord> {
        if (bytes.size < HEADER_BYTES) {
            throw RecordFormatException("dev envelope is truncated")
        }
        for (index in MAGIC.indices) {
            if (bytes[index] != MAGIC[index]) {
                throw RecordFormatException("dev envelope magic mismatch")
            }
        }
        val format = bytes[4].toInt() and 0xff
        if (format != FORMAT_VERSION) {
            throw RecordFormatException("unsupported dev envelope format $format")
        }
        if ((bytes[5].toInt() and 0xff) != FLAGS_NONE) {
            throw RecordFormatException("unsupported dev envelope flags")
        }
        val count = ((bytes[6].toInt() and 0xff) shl 8) or (bytes[7].toInt() and 0xff)
        val out = ArrayList<TelemetryRecord>(count)
        var offset = HEADER_BYTES
        repeat(count) {
            val record = RecordCodec.decodeFrame(bytes, offset)
            val bodyLength = RecordCodec.peekBodyLength(bytes, offset)
                ?: throw RecordFormatException("dev envelope record header is invalid")
            out.add(record)
            offset += RecordFormat.FRAME_HEADER_BYTES + bodyLength
        }
        if (offset != bytes.size) {
            throw RecordFormatException("trailing bytes in dev envelope")
        }
        return out
    }
}
