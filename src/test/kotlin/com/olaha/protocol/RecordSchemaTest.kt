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

    private fun sampleRecordWithNewFields(sequence: Long = 11): TelemetryRecord =
        TelemetryRecord(
            kind = RecordKind.SAMPLE,
            scooterId = scooterId,
            sequence = sequence,
            monotonicNanos = 42L,
            wallClockMillis = 1_700_000_001_000L,
            payload = RecordPayload.Sample(
                listOf(
                    SampleField(SampleFieldId.BATTERY_CURRENT, FieldValue.F64(-7.5)),
                    SampleField(SampleFieldId.PACK_TEMPERATURE_C, FieldValue.F64(29.0)),
                    SampleField(SampleFieldId.CHARGING_CURRENT_A, FieldValue.F64(8.5)),
                    SampleField(SampleFieldId.CELL_VOLTAGE_MIN_V, FieldValue.F64(3.61)),
                    SampleField(SampleFieldId.CELL_VOLTAGE_MAX_V, FieldValue.F64(3.68)),
                    SampleField(SampleFieldId.CHARGING_VOLTAGE_V, FieldValue.F64(54.2))
                )
            )
        )

    private fun locationRecord(sequence: Long = 12): TelemetryRecord =
        TelemetryRecord(
            kind = RecordKind.SAMPLE,
            scooterId = scooterId,
            sequence = sequence,
            monotonicNanos = 43L,
            wallClockMillis = 1_700_000_002_000L,
            payload = RecordPayload.Sample(
                listOf(
                    SampleField(SampleFieldId.LATITUDE_DEG, FieldValue.F64(16.991393)),
                    SampleField(SampleFieldId.LONGITUDE_DEG, FieldValue.F64(73.308865)),
                    SampleField(SampleFieldId.LOCATION_ACCURACY_M, FieldValue.F64(10.0)),
                    SampleField(SampleFieldId.LOCATION_ALTITUDE_M, FieldValue.F64(612.5)),
                    SampleField(SampleFieldId.LOCATION_BEARING_DEG, FieldValue.F64(123.25))
                )
            )
        )

    @Test
    fun locationFieldsRoundTripAsF64() {
        val record = locationRecord()
        val decoded = RecordCodec.decodeFrame(RecordCodec.encodeFrame(record))
        assertEquals(record, decoded)
        val fields = (decoded.payload as RecordPayload.Sample).fields
        assertEquals(
            FieldValue.F64(16.991393),
            fields.first { it.id == SampleFieldId.LATITUDE_DEG }.value
        )
        assertEquals(
            FieldValue.F64(73.308865),
            fields.first { it.id == SampleFieldId.LONGITUDE_DEG }.value
        )
        assertEquals(
            FieldValue.F64(10.0),
            fields.first { it.id == SampleFieldId.LOCATION_ACCURACY_M }.value
        )
        assertEquals(
            FieldValue.F64(612.5),
            fields.first { it.id == SampleFieldId.LOCATION_ALTITUDE_M }.value
        )
        assertEquals(
            FieldValue.F64(123.25),
            fields.first { it.id == SampleFieldId.LOCATION_BEARING_DEG }.value
        )
    }

    /**
     * Adding ids to the registry is not a wire change: the body layout is
     * untouched, so the encoder still writes v2 and v1/v2 records keep
     * decoding. No v3 bump is needed or wanted.
     */
    @Test
    fun locationIdsDoNotChangeTheWireVersion() {
        assertEquals(2, RecordFormat.VERSION)
        assertEquals(2, RecordFormat.MAX_SUPPORTED_VERSION)
        assertEquals(
            2,
            RecordCodec.encodeFrame(locationRecord())[RecordFormat.FRAME_HEADER_BYTES].toInt()
        )
    }

    @Test
    fun locationFieldIdsAreAppendedAndDistinct() {
        val ids = listOf(
            SampleFieldId.LATITUDE_DEG,
            SampleFieldId.LONGITUDE_DEG,
            SampleFieldId.LOCATION_ACCURACY_M,
            SampleFieldId.LOCATION_ALTITUDE_M,
            SampleFieldId.LOCATION_BEARING_DEG
        )
        assertEquals(ids.distinct(), ids)
        assertTrue(
            ids.all { it > SampleFieldId.CHARGING_VOLTAGE_V },
            "new ids must come after the existing registry"
        )
    }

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
    fun encoderWritesVersionTwo() {
        assertEquals(2, RecordFormat.VERSION)
        val frame = RecordCodec.encodeFrame(sampleRecord())
        // The body starts after the 8-byte length + checksum frame header.
        assertEquals(2, frame[RecordFormat.FRAME_HEADER_BYTES].toInt())
    }

    @Test
    fun v2RoundTripsNewSohFields() {
        val record = sampleRecordWithNewFields()
        val decoded = RecordCodec.decodeFrame(RecordCodec.encodeFrame(record))
        assertEquals(record, decoded)
        val fields = (decoded.payload as RecordPayload.Sample).fields
        assertEquals(
            FieldValue.F64(8.5),
            fields.first { it.id == SampleFieldId.CHARGING_CURRENT_A }.value
        )
        assertEquals(
            FieldValue.F64(3.61),
            fields.first { it.id == SampleFieldId.CELL_VOLTAGE_MIN_V }.value
        )
        assertEquals(
            FieldValue.F64(3.68),
            fields.first { it.id == SampleFieldId.CELL_VOLTAGE_MAX_V }.value
        )
    }

    /**
     * Legacy bytes from a v1 build: version 1, four fields (battery percent,
     * battery current, pack temperature, connected). These exact bytes were
     * produced before v2 existed and must keep decoding forever.
     */
    @Test
    fun legacyV1FrameStillDecodes() {
        val frame = hex(
            "00000050" + "3537c130" +
                "010100000102030405060708090a0b0c0d0e0f" +
                "0000000000000007" + "00000000075bcd15" + "0000018bcfe56800" +
                "0023" + "0104" +
                "0101" + "404fc00000000000" +
                "0901" + "c028800000000000" +
                "1301" + "403f800000000000" +
                "190301"
        )
        val record = RecordCodec.decodeFrame(frame)
        assertEquals(RecordKind.SAMPLE, record.kind)
        assertEquals(scooterId, record.scooterId)
        assertEquals(7L, record.sequence)
        assertEquals(123_456_789L, record.monotonicNanos)
        assertEquals(1_700_000_000_000L, record.wallClockMillis)
        val fields = (record.payload as RecordPayload.Sample).fields
        assertEquals(listOf(1, 9, 19, 25), fields.map { it.id })
        assertEquals(FieldValue.F64(63.5), fields[0].value)
        assertEquals(FieldValue.F64(-12.25), fields[1].value)
        assertEquals(FieldValue.F64(31.5), fields[2].value)
        assertEquals(FieldValue.Bool(true), fields[3].value)

        // A v1 record read after the update re-encodes as v2 and still matches.
        val migrated = RecordCodec.decodeFrame(RecordCodec.encodeFrame(record))
        assertEquals(record, migrated)
    }

    @Test
    fun unknownFieldIdsAndValuesArePreserved() {
        val decoded = RecordCodec.decodeFrame(RecordCodec.encodeFrame(sampleRecord()))
        val fields = (decoded.payload as RecordPayload.Sample).fields
        assertEquals(FieldValue.Str("experimental"), fields.first { it.id == 250 }.value)
        assertEquals(FieldValue.Null, fields.first { it.id == 251 }.value)
        // Re-encoding an unknown id must not drop or remap it.
        val redecoded = RecordCodec.decodeFrame(RecordCodec.encodeFrame(decoded))
        assertEquals(decoded, redecoded)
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
    fun rejectsFutureVersion() {
        val body = RecordCodec.encodeBody(sampleRecord())
        body[0] = 3
        try {
            RecordCodec.decodeBody(body)
            fail("expected version rejection")
        } catch (error: UnsupportedRecordVersionException) {
            assertEquals(3, error.version)
        }
    }

    @Test
    fun rejectsVersionZero() {
        val body = RecordCodec.encodeBody(sampleRecord())
        body[0] = 0
        try {
            RecordCodec.decodeBody(body)
            fail("expected version rejection")
        } catch (error: UnsupportedRecordVersionException) {
            assertEquals(0, error.version)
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
