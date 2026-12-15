package com.olaha.protocol

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32

/**
 * Companion record schema, version 2.
 *
 * A record is the unit stored in the durable queue and eventually shipped to a
 * paired phone. It is self-describing and versioned so a future encrypted
 * envelope can wrap the exact same bytes. See `docs/RECORD_SCHEMA.md`.
 *
 * Frame layout (all integers big-endian):
 *
 * ```
 * u32 bodyLength
 * u32 crc32(body)
 * body[bodyLength]
 * ```
 *
 * Body layout (v1 and v2 share it):
 *
 * ```
 * u8  version        (1 = legacy, 2 = current)
 * u8  kind           (1 = sample, 2 = gap)
 * u8  flags          (reserved, must be 0)
 * [16] scooter_id
 * u64 sequence       (>= 1, monotonically increasing per scooter)
 * u64 monotonic_ns   (device monotonic clock, for ordering within a boot)
 * u64 wall_ms        (Unix epoch milliseconds, for human/ride time)
 * u16 payloadLength
 * payload[payloadLength]
 * ```
 *
 * Version 2 only extends the sample field-id registry ([SampleFieldId]); the
 * wire layout is unchanged, so decoders accept both versions. A v1 record is
 * never rewritten: old queued records stay readable forever.
 */
object RecordFormat {
    /** Version written by this encoder. */
    const val VERSION: Int = 2

    /** Oldest version the decoder still accepts (records queued before v2). */
    const val MIN_SUPPORTED_VERSION: Int = 1

    /** Newest version the decoder accepts; anything above is rejected. */
    const val MAX_SUPPORTED_VERSION: Int = 2

    const val FLAGS_NONE: Int = 0

    /** length + crc32 prefix of a frame. */
    const val FRAME_HEADER_BYTES: Int = 8

    /**
     * version + kind + flags + scooter_id + sequence + monotonic + wall +
     * payload length.
     */
    const val BODY_HEADER_BYTES: Int = 1 + 1 + 1 + ScooterId.LENGTH + 8 + 8 + 8 + 2

    /** Defensive bound so a corrupt length prefix cannot allocate unbounded memory. */
    const val MAX_BODY_BYTES: Int = 1 shl 20
}

enum class RecordKind(val code: Int) {
    SAMPLE(1),
    GAP(2);

    companion object {
        fun fromCode(code: Int): RecordKind? = values().firstOrNull { it.code == code }
    }
}

enum class GapReason(val code: Int) {
    /** The bounded queue evicted the oldest records to stay under its cap. */
    QUEUE_EVICTION(1),

    /** A retention window dropped the records (reserved; not enforced in v1). */
    RETENTION_EXPIRED(2),

    /** An operator or factory reset discarded them (reserved). */
    OPERATOR_RESET(3),

    /** The queue was full, eviction was not allowed, and the sample was dropped. */
    BACKPRESSURE_DROP(4),

    /** A corrupt or truncated tail was discarded on restart; those sequences are gone. */
    RECOVERY_TRUNCATED(5);

    companion object {
        fun fromCode(code: Int): GapReason? = values().firstOrNull { it.code == code }
    }
}

/** Wire type of one sampled signal. Unknown types are rejected: their length is unknowable. */
enum class FieldType(val code: Int) {
    NULL(0),
    F64(1),
    I64(2),
    BOOL(3),
    ENUM(4),
    STRING(5);

    companion object {
        fun fromCode(code: Int): FieldType? = values().firstOrNull { it.code == code }
    }
}

sealed class FieldValue {
    object Null : FieldValue()
    data class F64(val value: Double) : FieldValue()
    data class I64(val value: Long) : FieldValue()
    data class Bool(val value: Boolean) : FieldValue()
    data class Enum(val code: Int) : FieldValue()
    data class Str(val value: String) : FieldValue()

    val type: FieldType
        get() = when (this) {
            Null -> FieldType.NULL
            is F64 -> FieldType.F64
            is I64 -> FieldType.I64
            is Bool -> FieldType.BOOL
            is Enum -> FieldType.ENUM
            is Str -> FieldType.STRING
        }
}

/** One changed (or refreshed) signal inside a sample payload. */
data class SampleField(val id: Int, val value: FieldValue) {
    init {
        require(id in 0..255) { "field id must fit in one byte: $id" }
    }
}

sealed class RecordPayload {
    /** Delta-encoded sample: only changed signals plus periodic full refreshes. */
    data class Sample(val fields: List<SampleField>) : RecordPayload()

    /** Explicitly accounts for a sequence range that carries no telemetry. */
    data class Gap(
        val firstMissingSequence: Long,
        val lastMissingSequence: Long,
        val reason: GapReason
    ) : RecordPayload() {
        init {
            require(firstMissingSequence >= 1) { "gap must start at sequence >= 1" }
            require(lastMissingSequence >= firstMissingSequence) {
                "gap end must be >= gap start"
            }
        }
    }
}

data class TelemetryRecord(
    val kind: RecordKind,
    val scooterId: ScooterId,
    val sequence: Long,
    val monotonicNanos: Long,
    val wallClockMillis: Long,
    val payload: RecordPayload
) {
    init {
        require(sequence >= 1) { "sequence 0 is reserved" }
        require(wallClockMillis >= 0) { "wall clock must be non-negative" }
        val payloadKind = when (payload) {
            is RecordPayload.Sample -> RecordKind.SAMPLE
            is RecordPayload.Gap -> RecordKind.GAP
        }
        require(kind == payloadKind) { "record kind $kind does not match payload $payload" }
    }
}

open class RecordFormatException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

class UnsupportedRecordVersionException(val version: Int) :
    RecordFormatException(
        "unsupported record version $version " +
            "(supported: ${RecordFormat.MIN_SUPPORTED_VERSION}.." +
            "${RecordFormat.MAX_SUPPORTED_VERSION})"
    )

/** Encodes and decodes records. The decoder rejects anything it cannot trust. */
object RecordCodec {

    // --- framing ----------------------------------------------------------

    fun encodeFrame(record: TelemetryRecord): ByteArray {
        val body = encodeBody(record)
        val crc = CRC32().apply { update(body) }.value.toInt()
        return ByteBuffer.allocate(RecordFormat.FRAME_HEADER_BYTES + body.size)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(body.size)
            .putInt(crc)
            .put(body)
            .array()
    }

    /**
     * Reads the body length from a frame header, or returns null when the
     * header is incomplete or the length is out of bounds. Used by queue
     * recovery to find the last complete record.
     */
    fun peekBodyLength(frame: ByteArray, offset: Int): Int? {
        if (offset < 0 || frame.size - offset < RecordFormat.FRAME_HEADER_BYTES) return null
        val buffer = ByteBuffer.wrap(frame, offset, RecordFormat.FRAME_HEADER_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
        val length = buffer.int
        return length.takeIf { it in 1..RecordFormat.MAX_BODY_BYTES }
    }

    fun decodeFrame(frame: ByteArray, offset: Int = 0): TelemetryRecord {
        val length = peekBodyLength(frame, offset)
            ?: throw RecordFormatException("frame header is incomplete or invalid")
        val total = RecordFormat.FRAME_HEADER_BYTES + length
        if (frame.size - offset < total) {
            throw RecordFormatException(
                "frame is truncated: need $total bytes, have ${frame.size - offset}"
            )
        }
        val buffer = ByteBuffer.wrap(frame, offset + 4, 4).order(ByteOrder.BIG_ENDIAN)
        val expectedCrc = buffer.int
        val body = frame.copyOfRange(offset + RecordFormat.FRAME_HEADER_BYTES, offset + total)
        val actualCrc = CRC32().apply { update(body) }.value.toInt()
        if (expectedCrc != actualCrc) {
            throw RecordFormatException("frame checksum mismatch")
        }
        return decodeBody(body)
    }

    // --- body -------------------------------------------------------------

    fun encodeBody(record: TelemetryRecord): ByteArray {
        val payload = encodePayload(record.payload)
        if (payload.size > 0xFFFF) {
            throw RecordFormatException("payload too large: ${payload.size} bytes")
        }
        val out = ByteArrayOutputStream(RecordFormat.BODY_HEADER_BYTES + payload.size)
        out.write(RecordFormat.VERSION)
        out.write(record.kind.code)
        out.write(RecordFormat.FLAGS_NONE)
        out.write(record.scooterId.bytes)
        writeLong(out, record.sequence)
        writeLong(out, record.monotonicNanos)
        writeLong(out, record.wallClockMillis)
        out.write((payload.size ushr 8) and 0xff)
        out.write(payload.size and 0xff)
        out.write(payload)
        return out.toByteArray()
    }

    fun decodeBody(body: ByteArray): TelemetryRecord {
        if (body.isEmpty()) throw RecordFormatException("empty record body")
        val version = body[0].toInt() and 0xff
        // v1 and v2 share the body layout; v2 only adds field ids, which are
        // self-describing. Accept both so old queued records survive an update.
        if (version < RecordFormat.MIN_SUPPORTED_VERSION ||
            version > RecordFormat.MAX_SUPPORTED_VERSION
        ) {
            throw UnsupportedRecordVersionException(version)
        }
        if (body.size < RecordFormat.BODY_HEADER_BYTES) {
            throw RecordFormatException("record header is truncated")
        }
        val buffer = ByteBuffer.wrap(body).order(ByteOrder.BIG_ENDIAN)
        buffer.position(1)
        val kindCode = buffer.get().toInt() and 0xff
        val kind = RecordKind.fromCode(kindCode)
            ?: throw RecordFormatException("unknown record kind $kindCode")
        val flags = buffer.get().toInt() and 0xff
        if (flags != RecordFormat.FLAGS_NONE) {
            throw RecordFormatException("unsupported record flags 0x${flags.toString(16)}")
        }
        val idBytes = ByteArray(ScooterId.LENGTH)
        buffer.get(idBytes)
        val scooterId = try {
            ScooterId(idBytes)
        } catch (error: IllegalArgumentException) {
            throw RecordFormatException("invalid scooter id", error)
        }
        val sequence = buffer.long
        if (sequence < 1) throw RecordFormatException("sequence 0 is reserved")
        val monotonic = buffer.long
        val wall = buffer.long
        if (wall < 0) throw RecordFormatException("negative wall clock")
        val payloadLength = buffer.short.toInt() and 0xffff
        if (payloadLength != body.size - RecordFormat.BODY_HEADER_BYTES) {
            throw RecordFormatException(
                "payload length mismatch: header says $payloadLength, " +
                    "body has ${body.size - RecordFormat.BODY_HEADER_BYTES}"
            )
        }
        val payloadBytes = body.copyOfRange(RecordFormat.BODY_HEADER_BYTES, body.size)
        val payload = decodePayload(kind, payloadBytes)
        return TelemetryRecord(
            kind = kind,
            scooterId = scooterId,
            sequence = sequence,
            monotonicNanos = monotonic,
            wallClockMillis = wall,
            payload = payload
        )
    }

    // --- payloads ---------------------------------------------------------

    private const val PAYLOAD_VERSION = 1

    private fun encodePayload(payload: RecordPayload): ByteArray = when (payload) {
        is RecordPayload.Sample -> encodeSample(payload)
        is RecordPayload.Gap -> encodeGap(payload)
    }

    private fun decodePayload(kind: RecordKind, bytes: ByteArray): RecordPayload {
        if (bytes.isEmpty()) throw RecordFormatException("empty payload")
        val version = bytes[0].toInt() and 0xff
        if (version != PAYLOAD_VERSION) {
            throw RecordFormatException("unsupported payload version $version")
        }
        return when (kind) {
            RecordKind.SAMPLE -> decodeSample(bytes)
            RecordKind.GAP -> decodeGap(bytes)
        }
    }

    private fun encodeSample(sample: RecordPayload.Sample): ByteArray {
        if (sample.fields.size > 0xFF) {
            throw RecordFormatException("too many fields: ${sample.fields.size}")
        }
        val out = ByteArrayOutputStream()
        out.write(PAYLOAD_VERSION)
        out.write(sample.fields.size)
        for (field in sample.fields) {
            out.write(field.id and 0xff)
            val type = field.value.type
            out.write(type.code)
            when (val value = field.value) {
                is FieldValue.Null -> Unit
                is FieldValue.F64 -> writeLong(out, java.lang.Double.doubleToLongBits(value.value))
                is FieldValue.I64 -> writeLong(out, value.value)
                is FieldValue.Bool -> out.write(if (value.value) 1 else 0)
                is FieldValue.Enum -> out.write(value.code and 0xff)
                is FieldValue.Str -> {
                    val utf8 = value.value.toByteArray(Charsets.UTF_8)
                    if (utf8.size > 0xFF) {
                        throw RecordFormatException("string field ${field.id} is too long")
                    }
                    out.write(utf8.size)
                    out.write(utf8)
                }
            }
        }
        return out.toByteArray()
    }

    private fun decodeSample(bytes: ByteArray): RecordPayload.Sample {
        var index = 1
        if (index >= bytes.size) throw RecordFormatException("sample payload is truncated")
        val count = bytes[index].toInt() and 0xff
        index++
        val fields = ArrayList<SampleField>(count)
        repeat(count) {
            if (index + 2 > bytes.size) {
                throw RecordFormatException("sample field header is truncated")
            }
            val id = bytes[index].toInt() and 0xff
            val typeCode = bytes[index + 1].toInt() and 0xff
            index += 2
            val type = FieldType.fromCode(typeCode)
                ?: throw RecordFormatException("unknown field type $typeCode")
            val value: FieldValue = when (type) {
                FieldType.NULL -> FieldValue.Null
                FieldType.F64 -> {
                    requireBytes(bytes, index, 8)
                    FieldValue.F64(java.lang.Double.longBitsToDouble(readLong(bytes, index)))
                        .also { index += 8 }
                }
                FieldType.I64 -> {
                    requireBytes(bytes, index, 8)
                    FieldValue.I64(readLong(bytes, index)).also { index += 8 }
                }
                FieldType.BOOL -> {
                    requireBytes(bytes, index, 1)
                    FieldValue.Bool(bytes[index].toInt() != 0).also { index += 1 }
                }
                FieldType.ENUM -> {
                    requireBytes(bytes, index, 1)
                    FieldValue.Enum(bytes[index].toInt() and 0xff).also { index += 1 }
                }
                FieldType.STRING -> {
                    requireBytes(bytes, index, 1)
                    val length = bytes[index].toInt() and 0xff
                    index += 1
                    requireBytes(bytes, index, length)
                    val text = String(bytes, index, length, Charsets.UTF_8)
                    index += length
                    FieldValue.Str(text)
                }
            }
            fields.add(SampleField(id, value))
        }
        if (index != bytes.size) {
            throw RecordFormatException("trailing bytes in sample payload")
        }
        return RecordPayload.Sample(fields)
    }

    private fun encodeGap(gap: RecordPayload.Gap): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(PAYLOAD_VERSION)
        out.write(gap.reason.code)
        writeLong(out, gap.firstMissingSequence)
        writeLong(out, gap.lastMissingSequence)
        return out.toByteArray()
    }

    private fun decodeGap(bytes: ByteArray): RecordPayload.Gap {
        if (bytes.size != 1 + 1 + 8 + 8) {
            throw RecordFormatException("gap payload has unexpected length ${bytes.size}")
        }
        val reasonCode = bytes[1].toInt() and 0xff
        val reason = GapReason.fromCode(reasonCode)
            ?: throw RecordFormatException("unknown gap reason $reasonCode")
        val first = readLong(bytes, 2)
        val last = readLong(bytes, 10)
        return try {
            RecordPayload.Gap(first, last, reason)
        } catch (error: IllegalArgumentException) {
            throw RecordFormatException("invalid gap payload", error)
        }
    }

    // --- byte helpers -----------------------------------------------------

    private fun writeLong(out: ByteArrayOutputStream, value: Long) {
        for (shift in 56 downTo 0 step 8) {
            out.write(((value ushr shift) and 0xff).toInt())
        }
    }

    private fun readLong(bytes: ByteArray, offset: Int): Long {
        var value = 0L
        for (i in 0 until 8) {
            value = (value shl 8) or (bytes[offset + i].toLong() and 0xff)
        }
        return value
    }

    private fun requireBytes(bytes: ByteArray, offset: Int, count: Int) {
        if (offset < 0 || count < 0 || offset + count > bytes.size) {
            throw RecordFormatException("payload is truncated")
        }
    }
}
