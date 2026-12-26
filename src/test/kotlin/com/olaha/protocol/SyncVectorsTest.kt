package com.olaha.protocol

import java.util.Properties
import javax.crypto.AEADBadTagException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull

/**
 * Cross-implementation conformance vectors from
 * `tools/generate_sync_vectors.py` (Python hashlib + PyNaCl/libsodium, an
 * independent implementation of the same SECURITY_CONTRACT.md constructions).
 *
 * Regenerate with:
 * `python tools/generate_sync_vectors.py > src/test/resources/sync-vectors.properties`
 */
class SyncVectorsTest {
    private val vectors: Properties = load()

    private val crypto = SodiumCrypto()

    private fun load(): Properties {
        val stream = assertNotNull(
            javaClass.classLoader.getResourceAsStream("sync-vectors.properties"),
            "sync-vectors.properties is missing; regenerate it with tools/generate_sync_vectors.py",
        )
        return Properties().also { stream.use(it::load) }
    }

    private fun text(name: String): String =
        assertNotNull(vectors.getProperty(name), "missing vector $name")

    private fun bytes(name: String): ByteArray = hex(text(name))

    private fun number(name: String): Long = text(name).trim().toLong()

    private fun int(name: String): Int = text(name).trim().toInt()

    // --- pairing -----------------------------------------------------------

    private fun qr(): PairingQr = PairingQr(
        host = text("pairing.host"),
        port = int("pairing.port"),
        relayOrigin = text("pairing.relay_origin"),
        relayId = bytes("pairing.relay_id"),
        relayPublicKey = bytes("pairing.relay_public_key"),
        scooterId = bytes("pairing.scooter_id"),
        scooterPublicKey = bytes("pairing.scooter_public_key"),
        token = bytes("pairing.token"),
        expiresAtUnixSeconds = number("pairing.expires_at"),
    )

    @Test
    fun `pairing vectors match an independent implementation`() {
        val qr = qr()
        val phonePrivate = bytes("pairing.phone_identity_private_key")
        val phoneId = bytes("pairing.phone_id")
        val phoneEphemeral = bytes("pairing.phone_ephemeral_public_key")
        val scooterEphemeral = bytes("pairing.scooter_ephemeral_public_key")

        assertContentEquals(
            bytes("pairing.token_commitment"),
            ProtocolKdf.pairTokenCommitment(crypto, qr.token, phoneId),
        )

        // PhonePairing uses the fixture's ephemeral private key, so `start()`
        // reproduces the vector's PairStart and `handleChallenge` reproduces
        // the phone confirmation (with the fixture's fixed nonce below).
        val phone = PhonePairing(
            qr = qr,
            phoneIdentityPrivateKey = phonePrivate,
            phoneId = phoneId,
            phoneEphemeralPrivateKey = bytes("pairing.phone_ephemeral_private_key"),
            crypto = crypto,
        )
        val start = phone.start()
        assertContentEquals(phoneEphemeral, start.phoneEphemeralPublicKey)
        assertContentEquals(bytes("pairing.phone_identity_public_key"), start.phoneIdentityPublicKey)
        assertContentEquals(bytes("pairing.token_commitment"), start.tokenCommitment)

        val transcript = ProtocolKdf.pairingTranscript(qr, start, scooterEphemeral, phoneEphemeral)
        assertContentEquals(bytes("pairing.transcript"), transcript)

        val dhE = crypto.x25519(bytes("pairing.phone_ephemeral_private_key"), scooterEphemeral)
        val dhS = crypto.x25519(phonePrivate, qr.scooterPublicKey)
        assertContentEquals(bytes("pairing.dh_e"), dhE)
        assertContentEquals(bytes("pairing.dh_s"), dhS)
        val sessionKey = ProtocolKdf.pairKey(crypto, dhE, dhS, transcript, qr.token)
        assertContentEquals(bytes("pairing.session_key"), sessionKey)

        val scooterAad = ProtocolKdf.scooterConfirmationAad(transcript, scooterEphemeral, phoneEphemeral)
        val scooterTag = crypto.aeadEncrypt(
            sessionKey,
            bytes("pairing.scooter_confirm_nonce"),
            ByteArray(0),
            scooterAad,
        )
        assertContentEquals(bytes("pairing.scooter_confirm_tag"), scooterTag)

        val phoneAad = ProtocolKdf.phoneConfirmationAad(transcript, scooterEphemeral, phoneEphemeral)
        val phoneTag = crypto.aeadEncrypt(
            sessionKey,
            bytes("pairing.phone_confirm_nonce"),
            ByteArray(0),
            phoneAad,
        )
        assertContentEquals(bytes("pairing.phone_confirm_tag"), phoneTag)

        // The phone handshake verifies the fixture's scooter confirmation tag.
        val complete = phone.handleChallenge(
            PairChallenge(scooterEphemeral, bytes("pairing.scooter_confirm_nonce"), scooterTag),
        )
        assertEquals(12, complete.nonce.size)
        assertEquals(16, complete.confirmationTag.size)
    }

    // --- batch envelope ----------------------------------------------------

    private fun batchHeader(prefix: String): BatchEnvelope.Header = BatchEnvelope.Header(
        envelopeVersion = int("$prefix.envelope_version"),
        scooterId = bytes("$prefix.scooter_id"),
        phoneId = bytes("$prefix.phone_id"),
        batchId = bytes("$prefix.batch_id"),
        firstSequence = number("$prefix.first_sequence"),
        lastSequence = number("$prefix.last_sequence"),
        kind = int("$prefix.kind"),
    )

    @Test
    fun `batch envelope vector decrypts on the phone`() {
        val header = batchHeader("batch")
        val plaintext = BatchEnvelope.decrypt(
            crypto = crypto,
            header = header,
            phoneIdentityPrivateKey = bytes("batch.phone_identity_private_key"),
            scooterIdentityPublicKey = bytes("batch.scooter_identity_public_key"),
            envelopeBytes = bytes("batch.envelope"),
        )
        assertContentEquals(bytes("batch.plaintext"), plaintext)
        assertContentEquals(
            bytes("batch.aad"),
            BatchEnvelope.aad(header, bytes("batch.ephemeral_public_key"), bytes("batch.nonce")),
        )
        assertContentEquals(
            bytes("batch.dh_e"),
            crypto.x25519(bytes("batch.ephemeral_private_key"), bytes("batch.phone_identity_public_key")),
        )
        assertContentEquals(
            bytes("batch.dh_s"),
            crypto.x25519(bytes("batch.scooter_identity_private_key"), bytes("batch.phone_identity_public_key")),
        )
        assertContentEquals(
            bytes("batch.key"),
            BatchEnvelope.batchKey(crypto, bytes("batch.dh_e"), bytes("batch.dh_s"), bytes("batch.aad")),
        )
    }

    @Test
    fun `batch envelope encryption reproduces the vector bytes`() {
        val header = batchHeader("batch")
        val sealed = BatchEnvelope.encrypt(
            crypto = crypto,
            header = header,
            scooterIdentityPrivateKey = bytes("batch.scooter_identity_private_key"),
            phoneIdentityPublicKey = bytes("batch.phone_identity_public_key"),
            plaintext = bytes("batch.plaintext"),
            ephemeralPrivateKey = bytes("batch.ephemeral_private_key"),
            nonce = bytes("batch.nonce"),
        )
        assertContentEquals(bytes("batch.ephemeral_public_key"), sealed.ephemeralPublicKey)
        assertContentEquals(bytes("batch.ciphertext"), sealed.ciphertext)
        assertContentEquals(bytes("batch.envelope"), sealed.toBytes())
    }

    @Test
    fun `gap batch vector round-trips`() {
        val header = batchHeader("batch_gap")
        val sealed = BatchEnvelope.encrypt(
            crypto = crypto,
            header = header,
            scooterIdentityPrivateKey = bytes("batch.scooter_identity_private_key"),
            phoneIdentityPublicKey = bytes("batch.phone_identity_public_key"),
            plaintext = bytes("batch_gap.plaintext"),
            ephemeralPrivateKey = bytes("batch_gap.ephemeral_private_key"),
            nonce = bytes("batch_gap.nonce"),
        )
        assertContentEquals(bytes("batch_gap.envelope"), sealed.toBytes())
        val opened = BatchEnvelope.decrypt(
            crypto,
            header,
            bytes("batch.phone_identity_private_key"),
            bytes("batch.scooter_identity_public_key"),
            bytes("batch_gap.envelope"),
        )
        assertContentEquals(bytes("batch_gap.plaintext"), opened)
    }

    @Test
    fun `altered routing metadata or ciphertext fails authentication`() {
        val base = batchHeader("batch")
        val envelope = bytes("batch.envelope")
        fun header(
            batchId: ByteArray = base.batchId,
            lastSequence: Long = base.lastSequence,
            kind: Int = base.kind,
            phoneId: ByteArray = base.phoneId,
        ) = BatchEnvelope.Header(
            envelopeVersion = base.envelopeVersion,
            scooterId = base.scooterId,
            phoneId = phoneId,
            batchId = batchId,
            firstSequence = base.firstSequence,
            lastSequence = lastSequence,
            kind = kind,
        )
        val phonePrivate = bytes("batch.phone_identity_private_key")
        val scooterPublic = bytes("batch.scooter_identity_public_key")

        for (altered in listOf(
            header(batchId = base.batchId.copyOf().also { it[0] = (it[0] + 1).toByte() }),
            header(lastSequence = base.lastSequence + 1),
            header(kind = 2),
            header(phoneId = base.phoneId.copyOf().also { it[0] = (it[0] + 1).toByte() }),
        )) {
            assertFailsWith<AEADBadTagException> {
                BatchEnvelope.decrypt(crypto, altered, phonePrivate, scooterPublic, envelope)
            }
        }

        val tampered = envelope.copyOf().also { it[it.lastIndex] = (it[it.lastIndex] + 1).toByte() }
        assertFailsWith<AEADBadTagException> {
            BatchEnvelope.decrypt(crypto, base, phonePrivate, scooterPublic, tampered)
        }
        // A different identity key (wrong recipient) cannot open it either.
        assertFailsWith<AEADBadTagException> {
            BatchEnvelope.decrypt(
                crypto, base, bytes("batch.scooter_identity_private_key"), scooterPublic, envelope,
            )
        }
    }

    // --- live telemetry ----------------------------------------------------

    @Test
    fun `live telemetry vector matches and decrypts`() {
        val header = LiveTelemetryEnvelope.Header(
            payloadVersion = int("live.payload_version"),
            scooterId = bytes("live.scooter_id"),
            phoneId = bytes("live.phone_id"),
            sentAtUnixMs = number("live.sent_at_unix_ms"),
            latestSequence = number("live.latest_sequence"),
        )
        val shared = crypto.x25519(
            bytes("live.scooter_identity_private_key"),
            bytes("live.phone_identity_public_key"),
        )
        assertContentEquals(bytes("live.dh_s"), shared)
        val key = LiveTelemetryEnvelope.key(crypto, shared, header.scooterId, header.phoneId)
        assertContentEquals(bytes("live.key"), key)
        assertContentEquals(bytes("live.aad"), LiveTelemetryEnvelope.aad(header, bytes("live.nonce")))

        val payload = LiveTelemetryEnvelope.encrypt(
            crypto, header, key, bytes("live.plaintext"), nonce = bytes("live.nonce"),
        )
        assertContentEquals(
            bytes("live.ciphertext"),
            payload.copyOfRange(LiveTelemetryEnvelope.NONCE_BYTES, payload.size),
        )
        assertContentEquals(bytes("live.payload"), payload)
        assertContentEquals(
            bytes("live.plaintext"),
            LiveTelemetryEnvelope.decrypt(crypto, header, key, bytes("live.payload")),
        )

        val altered = LiveTelemetryEnvelope.Header(
            payloadVersion = header.payloadVersion,
            scooterId = header.scooterId,
            phoneId = header.phoneId,
            sentAtUnixMs = header.sentAtUnixMs + 1,
            latestSequence = header.latestSequence,
        )
        assertFailsWith<AEADBadTagException> {
            LiveTelemetryEnvelope.decrypt(crypto, altered, key, bytes("live.payload"))
        }
    }
}
