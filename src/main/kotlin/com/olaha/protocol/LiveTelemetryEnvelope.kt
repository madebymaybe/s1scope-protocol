package com.olaha.protocol

/**
 * End-to-end encryption for ephemeral live-telemetry frames
 * (`LiveTelemetryFrame.payload`, CONTRACT_SPEC §3.6).
 *
 * Live frames carry the latest vehicle state (JSON shaped like
 * `GET /api/v1/state`, including GPS when known) and are never stored or
 * acknowledged. They reuse the scooter/phone identity keys that already
 * authenticate the devices:
 *
 * ```
 * dh_s = X25519(scooter_ik_priv, phone_ik_pub) = X25519(phone_ik_priv, scooter_ik_pub)
 * k_live = BLAKE2b-256(key=dh_s,
 *                      message=OLATLV1("ola-live-telemetry-key-v1", scooter_id, phone_id))
 * aad    = OLATLV1("ola-live-telemetry-v1", payload_version, scooter_id, phone_id,
 *                  sent_at_unix_ms, latest_sequence, nonce)
 * payload = nonce || ChaCha20-Poly1305(k_live, nonce, json, aad)
 * ```
 *
 * `payload_version` is [PAYLOAD_VERSION] (2). Legacy v1 frames are plaintext
 * UTF-8 JSON and remain accepted by the phone during the transition; the node
 * only switches to v2 once the phone has told it (via companion provisioning)
 * that it understands envelope v2.
 *
 * A fresh random 12-byte nonce is used per frame; frames are latest-wins and
 * never retried or re-encrypted, so nonce reuse is not a concern at this
 * volume.
 *
 * Field tags:
 *
 * | tag | AAD field                     | key transcript field        |
 * |-----|-------------------------------|-----------------------------|
 * | 1   | label `ola-live-telemetry-v1` | label `ola-live-telemetry-key-v1` |
 * | 2   | payload_version (u32)         | scooter_id (16 bytes)       |
 * | 3   | scooter_id (16 bytes)         | phone_id (16 bytes)         |
 * | 4   | phone_id (16 bytes)           |                             |
 * | 5   | sent_at_unix_ms (u64)         |                             |
 * | 6   | latest_sequence (u64)         |                             |
 * | 7   | nonce (12 bytes)              |                             |
 */
object LiveTelemetryEnvelope {
    /** Payload version of the plaintext JSON frame (legacy / pre-capability). */
    const val PLAINTEXT_PAYLOAD_VERSION: Int = 1

    /** Payload version of the encrypted frame. */
    const val PAYLOAD_VERSION: Int = 2

    const val NONCE_BYTES: Int = 12

    private const val TAG_LABEL = 1
    private const val TAG_PAYLOAD_VERSION = 2
    private const val TAG_SCOOTER_ID = 3
    private const val TAG_PHONE_ID = 4
    private const val TAG_SENT_AT = 5
    private const val TAG_LATEST_SEQUENCE = 6
    private const val TAG_NONCE = 7

    private const val KEY_TAG_LABEL = 1
    private const val KEY_TAG_SCOOTER_ID = 2
    private const val KEY_TAG_PHONE_ID = 3

    /** The frame metadata bound into the AEAD associated data. */
    class Header(
        val payloadVersion: Int,
        val scooterId: ByteArray,
        val phoneId: ByteArray,
        val sentAtUnixMs: Long,
        val latestSequence: Long,
    ) {
        init {
            require(scooterId.size == 16) { "scooter_id must be 16 bytes" }
            require(phoneId.size == 16) { "phone_id must be 16 bytes" }
            require(sentAtUnixMs >= 0) { "sent_at_unix_ms must be non-negative" }
            require(latestSequence >= 0) { "latest_sequence must be non-negative" }
        }
    }

    /** Derives `k_live` from the static-static X25519 shared secret. */
    fun key(
        crypto: SodiumCrypto,
        staticSharedSecret: ByteArray,
        scooterId: ByteArray,
        phoneId: ByteArray,
    ): ByteArray {
        require(staticSharedSecret.size == 32) { "shared secret must be 32 bytes" }
        require(scooterId.size == 16) { "scooter_id must be 16 bytes" }
        require(phoneId.size == 16) { "phone_id must be 16 bytes" }
        return crypto.deriveKey(
            staticSharedSecret,
            OlaTlv.encode(
                OlaTlv.text(KEY_TAG_LABEL, ProtocolLabels.LIVE_TELEMETRY_KEY),
                OlaTlv.field(KEY_TAG_SCOOTER_ID, scooterId),
                OlaTlv.field(KEY_TAG_PHONE_ID, phoneId),
            ),
        )
    }

    /** Associated data for [header] and [nonce]. */
    fun aad(header: Header, nonce: ByteArray): ByteArray {
        require(header.payloadVersion == PAYLOAD_VERSION) {
            "payload_version must be $PAYLOAD_VERSION for encrypted frames"
        }
        require(nonce.size == NONCE_BYTES) { "nonce must be 12 bytes" }
        return OlaTlv.encode(
            OlaTlv.text(TAG_LABEL, ProtocolLabels.LIVE_TELEMETRY),
            OlaTlv.uint32(TAG_PAYLOAD_VERSION, header.payloadVersion.toLong()),
            OlaTlv.field(TAG_SCOOTER_ID, header.scooterId),
            OlaTlv.field(TAG_PHONE_ID, header.phoneId),
            OlaTlv.uint(TAG_SENT_AT, header.sentAtUnixMs),
            OlaTlv.uint(TAG_LATEST_SEQUENCE, header.latestSequence),
            OlaTlv.field(TAG_NONCE, nonce),
        )
    }

    /**
     * Seals [plaintext] for [header]; returns `nonce || ciphertext+tag`.
     * [nonce] and [keyBytes] are injectable for known-answer fixtures.
     */
    fun encrypt(
        crypto: SodiumCrypto,
        header: Header,
        keyBytes: ByteArray,
        plaintext: ByteArray,
        nonce: ByteArray = crypto.randomBytes(NONCE_BYTES),
    ): ByteArray {
        require(nonce.size == NONCE_BYTES) { "nonce must be 12 bytes" }
        val ciphertext = crypto.aeadEncrypt(keyBytes, nonce, plaintext, aad(header, nonce))
        return nonce + ciphertext
    }

    /** Opens `nonce || ciphertext+tag` for [header]. */
    fun decrypt(
        crypto: SodiumCrypto,
        header: Header,
        keyBytes: ByteArray,
        payload: ByteArray,
    ): ByteArray {
        if (payload.size < NONCE_BYTES + 16) {
            throw IllegalArgumentException("live telemetry envelope is truncated")
        }
        val nonce = payload.copyOfRange(0, NONCE_BYTES)
        val ciphertext = payload.copyOfRange(NONCE_BYTES, payload.size)
        return crypto.aeadDecrypt(keyBytes, nonce, ciphertext, aad(header, nonce))
    }
}
