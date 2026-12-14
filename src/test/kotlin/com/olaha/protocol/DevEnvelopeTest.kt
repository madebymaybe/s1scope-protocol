package com.olaha.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

class DevEnvelopeTest {
    private val scooterId = ScooterId.fromHex("000102030405060708090a0b0c0d0e0f")

    private fun sample(sequence: Long): TelemetryRecord = TelemetryRecord(
        kind = RecordKind.SAMPLE,
        scooterId = scooterId,
        sequence = sequence,
        monotonicNanos = sequence * 10,
        wallClockMillis = 1_700_000_000_000L + sequence,
        payload = RecordPayload.Sample(
            listOf(SampleField(SampleFieldId.BATTERY_PERCENT, FieldValue.F64(50.0 + sequence)))
        )
    )

    private fun gap(sequence: Long): TelemetryRecord = TelemetryRecord(
        kind = RecordKind.GAP,
        scooterId = scooterId,
        sequence = sequence,
        monotonicNanos = 1,
        wallClockMillis = 2,
        payload = RecordPayload.Gap(3, 8, GapReason.QUEUE_EVICTION)
    )

    @Test
    fun roundTripsRecordsInOrder() {
        val records = listOf(sample(1), sample(2), gap(3), sample(4))
        val decoded = DevEnvelope.decode(DevEnvelope.encode(records))
        assertEquals(records, decoded)
    }

    @Test
    fun emptyEnvelopeIsValid() {
        assertTrue(DevEnvelope.decode(DevEnvelope.encode(emptyList())).isEmpty())
    }

    @Test
    fun rejectsForeignMagic() {
        val bytes = DevEnvelope.encode(listOf(sample(1)))
        bytes[0] = 'X'.code.toByte()
        expectFormatError(bytes)
    }

    @Test
    fun rejectsTruncatedEnvelope() {
        val bytes = DevEnvelope.encode(listOf(sample(1), sample(2)))
        expectFormatError(bytes.copyOfRange(0, bytes.size - 3))
    }

    @Test
    fun rejectsTrailingBytes() {
        val bytes = DevEnvelope.encode(listOf(sample(1)))
        expectFormatError(bytes + byteArrayOf(0))
    }

    private fun expectFormatError(bytes: ByteArray) {
        try {
            DevEnvelope.decode(bytes)
            fail("expected a RecordFormatException")
        } catch (_: RecordFormatException) {
            // expected
        }
    }
}
