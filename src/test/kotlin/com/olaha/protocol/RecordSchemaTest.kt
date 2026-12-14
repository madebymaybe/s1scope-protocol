package com.olaha.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/** `VehicleMode.ECO.code` in the scooter-service app (the enum is not part of the protocol). */
private const val VEHICLE_MODE_ECO = 6

class RecordSchemaTest {
    private val scooterId = ScooterId.fromHex("000102030405060708090a0b0c0d0e0f")

    private fun sampleRecord(sequence: Long = 7): TelemetryRecord = TelemetryRecord(
        kind = RecordKind.SAMPLE,
        scooterId = scooterId,
        sequence = sequence,
        monotonicNanos = 123_456_789L,
        wallClockMillis = 1_700_000_000_000L,
        payload = RecordPayload.Sample(
            listOf(
                SampleField(SampleFieldId.BATTERY_PERCENT, FieldValue.F64(63.5)),
                SampleField(SampleFieldId.CONNECTED, FieldValue.Bool(true)),
                SampleField(SampleFieldId.FRAMES_PER_SECOND, FieldValue.I64(42)),
                SampleField(SampleFieldId.TELEMETRY_STATUS, FieldValue.Enum(3)),
                SampleField(SampleFieldId.VEHICLE_MODE, FieldValue.Enum(VEHICLE_MODE_ECO)),
                SampleField(250, FieldValue.Str("experimental")),
                SampleField(251, FieldValue.Null)
            )
        )
    )

    private fun gapRecord(sequence: Long = 9): TelemetryRecord = TelemetryRecord(
        kind = RecordKind.GAP,
        scooterId = scooterId,
        sequence = sequence,
        monotonicNanos = 1L,
        wallClockMillis = 2L,
        payload = RecordPayload.Gap(3, 8, GapReason.QUEUE_EVICTION)
    )

    @Test
    fun sampleRoundTripsExactly() {
        val record = sampleRecord()
        val decoded = RecordCodec.decodeFrame(RecordCodec.encodeFrame(record))
        assertEquals(record, decoded)
        val payload = decoded.payload as RecordPayload.Sample
        assertEquals(7, payload.fields.size)
        assertEquals(FieldValue.F64(63.5), payload.fields[0].value)
        assertEquals(FieldValue.Str("experimental"), payload.fields[5].value)
        assertEquals(FieldValue.Null, payload.fields[6].value)
    }

    @Test
    fun gapRoundTripsExactly() {
        val record = gapRecord()
        val decoded = RecordCodec.decodeFrame(RecordCodec.encodeFrame(record))
        assertEquals(record, decoded)
        val gap = decoded.payload as RecordPayload.Gap
        assertEquals(3, gap.firstMissingSequence)
        assertEquals(8, gap.lastMissingSequence)
        assertEquals(GapReason.QUEUE_EVICTION, gap.reason)
    }

    @Test
    fun heartbeatIsCompact() {
        val heartbeat = TelemetryRecord(
            kind = RecordKind.SAMPLE,
            scooterId = scooterId,
            sequence = 1,
            monotonicNanos = 1,
            wallClockMillis = 1,
            payload = RecordPayload.Sample(emptyList())
        )
        val frame = RecordCodec.encodeFrame(heartbeat)
        assertTrue(frame.size < 80, "heartbeat should stay tiny, was ${frame.size} bytes")
    }

    @Test
    fun rejectsUnknownVersion() {
        val body = RecordCodec.encodeBody(sampleRecord())
        body[0] = 2
        try {
            RecordCodec.decodeBody(body)
            fail("expected version rejection")
        } catch (error: UnsupportedRecordVersionException) {
            assertEquals(2, error.version)
        }
    }

    @Test
    fun rejectsChecksumMismatch() {
        val frame = RecordCodec.encodeFrame(sampleRecord())
        frame[frame.size - 1] = (frame[frame.size - 1].toInt() xor 0xff).toByte()
        try {
            RecordCodec.decodeFrame(frame)
            fail("expected checksum rejection")
        } catch (error: RecordFormatException) {
            assertTrue(error.message!!.contains("checksum"))
        }
    }

    @Test
    fun rejectsTruncatedFrame() {
        val frame = RecordCodec.encodeFrame(sampleRecord())
        try {
            RecordCodec.decodeFrame(frame.copyOf(frame.size - 3))
            fail("expected truncation rejection")
        } catch (error: RecordFormatException) {
            assertTrue(error.message!!.contains("truncated"))
        }
    }

    @Test
    fun rejectsUnknownFieldType() {
        val body = RecordCodec.encodeBody(sampleRecord())
        // payload starts after the fixed body header: version, field_count, id, type
        body[RecordFormat.BODY_HEADER_BYTES + 3] = 99
        try {
            RecordCodec.decodeBody(body)
            fail("expected unknown type rejection")
        } catch (error: RecordFormatException) {
            assertTrue(error.message!!.contains("field type"))
        }
    }

    @Test
    fun rejectsSequenceZero() {
        val body = RecordCodec.encodeBody(sampleRecord())
        // sequence is a u64 at offset 1 + 1 + 1 + 16
        for (i in 0 until 8) body[19 + i] = 0
        try {
            RecordCodec.decodeBody(body)
            fail("expected sequence rejection")
        } catch (error: RecordFormatException) {
            assertTrue(error.message!!.contains("sequence"))
        }
    }

    @Test
    fun rejectsNegativeGapRange() {
        try {
            RecordPayload.Gap(5, 4, GapReason.QUEUE_EVICTION)
            fail("expected range validation")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun peekBodyLengthRejectsGarbage() {
        assertNull(RecordCodec.peekBodyLength(ByteArray(4), 0))
        val garbage = ByteArray(8)
        garbage[0] = 0x7f
        assertNull(RecordCodec.peekBodyLength(garbage, 0))
    }

    @Test
    fun differentScooterIdsAreDifferentRecords() {
        val other = TelemetryRecord(
            kind = RecordKind.SAMPLE,
            scooterId = ScooterId.fromHex("ffeeddccbbaa99887766554433221100"),
            sequence = 7,
            monotonicNanos = 123_456_789L,
            wallClockMillis = 1_700_000_000_000L,
            payload = sampleRecord().payload
        )
        assertNotEquals(sampleRecord(), other)
        assertNotEquals(
            RecordCodec.decodeFrame(RecordCodec.encodeFrame(sampleRecord())),
            RecordCodec.decodeFrame(RecordCodec.encodeFrame(other))
        )
    }
}
