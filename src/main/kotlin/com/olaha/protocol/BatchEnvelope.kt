package com.olaha.protocol

import java.io.ByteArrayOutputStream
import javax.crypto.AEADBadTagException

/**
 * End-to-end authenticated encryption for queued sync batches
 * (docs/SECURITY_CONTRACT.md, "Batch envelope").
 *
 * The scooter encrypts every batch for one paired phone; the relay only ever
 * sees the opaque [EncryptedBatch.ciphertext] and routing metadata. Outer
 * routing metadata is bound into the AEAD associated data, so changing any of
 * `envelope_version`, `scooter_id`, `phone_id`, `batch_id`,
 * `first_sequence`, `last_sequence` or `kind` on the way through the relay
 * makes decryption fail.
 *
 * Construction (as fixed by the security contract):
 *
 * ```
 * dh_e = X25519(b_e, phone_ik_pub)
 * dh_s = X25519(scooter_ik_priv, phone_ik_pub)
 * aad  = OLATLV1("ola-batch-v1", envelope_version, scooter_id, phone_id,
 *                batch_id, first_sequence, last_sequence, kind, B_e, nonce)
 * k_b  = BLAKE2b-256(key=dh_e,
 *                    message=OLATLV1("ola-batch-key-v1", dh_s, aad))
 * ciphertext = ChaCha20-Poly1305(k_b, nonce, plaintext, aad)
 * ```
 *
 * `b_e`/`B_e` is a fresh ephemeral X25519 keypair per batch; nonce is 12
 * random bytes per batch. Retries resend the exact same envelope bytes (the
 * node persists the sealed bytes with the pending batch) — never re-encrypt
 * different plaintext under the same key/nonce.
 *
 * Wire layout of [Envelope.toBytes] (this is what goes in `ciphertext`):
 *
 * ```
 * bytes  0..31  ephemeral public key B_e
 * bytes 32..43  nonce (12 bytes)
 * bytes 44..    ChaCha20-Poly1305 ciphertext with the 16-byte tag appended
 * ```
 *
 * Field tags in both OLATLV1 transcripts are fixed:
 *
 * | tag | AAD field                         | key transcript field |
 * |-----|-----------------------------------|----------------------|
 * | 1   | label `ola-batch-v1`              | label `ola-batch-key-v1` |
 * | 2   | envelope_version (u32)            | dh_s                 |
 * | 3   | scooter_id (16 bytes)             | aad                  |
 * | 4   | phone_id (16 bytes)               |                      |
 * | 5   | batch_id                          |                      |
 * | 6   | first_sequence (u64)              |                      |
 * | 7   | last_sequence (u64)               |                      |
 * | 8   | kind (u32, BatchKind number)      |                      |
 * | 9   | B_e (32 bytes)                    |                      |
 * | 10  | nonce (12 bytes)                  |                      |
 *
 * The static-static DH component means compromise of both identity private
 * keys later can expose recorded batches; ephemeral DH protects against
 * compromise of just one identity key (contract, "Batch envelope").
 */
object BatchEnvelope {
    /**
     * `EncryptedBatch.envelope_version` for this envelope. Deliberately not
     * [DevEnvelope.VERSION] (`0x0DE00001`, the plaintext development
     * container) and not a small sequential number that could collide with it.
     */
    const val VERSION: Int = 0x00000002

    const val EPHEMERAL_KEY_BYTES: Int = 32
    const val NONCE_BYTES: Int = 12
    const val HEADER_BYTES: Int = EPHEMERAL_KEY_BYTES + NONCE_BYTES

    private const val TAG_LABEL = 1
    private const val TAG_ENVELOPE_VERSION = 2
    private const val TAG_SCOOTER_ID = 3
    private const val TAG_PHONE_ID = 4
    private const val TAG_BATCH_ID = 5
    private const val TAG_FIRST_SEQUENCE = 6
    private const val TAG_LAST_SEQUENCE = 7
    private const val TAG_KIND = 8
    private const val TAG_EPHEMERAL_PUBLIC_KEY = 9
    private const val TAG_NONCE = 10

    private const val KEY_TAG_LABEL = 1
    private const val KEY_TAG_STATIC_SHARED = 2
    private const val KEY_TAG_AAD = 3

    /**
     * The authenticated routing metadata of one batch. These values must come
     * from (and on the phone, match) the outer `EncryptedBatch` fields.
     */
    class Header(
        val envelopeVersion: Int,
        val scooterId: ByteArray,
        val phoneId: ByteArray,
        val batchId: ByteArray,
        val firstSequence: Long,
        val lastSequence: Long,
        val kind: Int,
    ) {
        init {
            require(envelopeVersion == VERSION) { "unsupported batch envelope version $envelopeVersion" }
            require(scooterId.size == 16) { "scooter_id must be 16 bytes" }
            require(phoneId.size == 16) { "phone_id must be 16 bytes" }
            require(batchId.isNotEmpty()) { "batch_id must not be empty" }
            require(firstSequence >= 0) { "first_sequence must be non-negative" }
            require(lastSequence >= firstSequence) { "last_sequence must be >= first_sequence" }
            require(kind >= 0) { "kind must be non-negative" }
        }
    }

    /** A sealed batch envelope: [ephemeralPublicKey] || [nonce] || [ciphertext]. */
    class Envelope(
        val ephemeralPublicKey: ByteArray,
        val nonce: ByteArray,
        val ciphertext: ByteArray,
    ) {
        init {
            require(ephemeralPublicKey.size == EPHEMERAL_KEY_BYTES) {
                "ephemeral public key must be $EPHEMERAL_KEY_BYTES bytes"
            }
            require(nonce.size == NONCE_BYTES) { "nonce must be $NONCE_BYTES bytes" }
            require(ciphertext.size >= 16) { "ciphertext must include the 16-byte tag" }
        }

        fun toBytes(): ByteArray {
            val out = ByteArrayOutputStream(HEADER_BYTES + ciphertext.size)
            out.write(ephemeralPublicKey)
            out.write(nonce)
            out.write(ciphertext)
            return out.toByteArray()
        }

        companion object {
            /** Parses the wire layout; throws [RecordFormatException] when malformed. */
            fun parse(bytes: ByteArray): Envelope {
                if (bytes.size < HEADER_BYTES + 16) {
                    throw RecordFormatException("batch envelope is truncated")
                }
                val ephemeral = bytes.copyOfRange(0, EPHEMERAL_KEY_BYTES)
                val nonce = bytes.copyOfRange(EPHEMERAL_KEY_BYTES, HEADER_BYTES)
                val ciphertext = bytes.copyOfRange(HEADER_BYTES, bytes.size)
                return Envelope(ephemeral, nonce, ciphertext)
            }
        }
    }

    /**
     * Seals [plaintext] for the phone whose identity public key is
     * [phoneIdentityPublicKey] (scooter side).
     *
     * [ephemeralPrivateKey] and [nonce] are injectable for known-answer
     * fixtures only; production callers use the random defaults.
     */
    fun encrypt(
        crypto: SodiumCrypto,
        header: Header,
        scooterIdentityPrivateKey: ByteArray,
        phoneIdentityPublicKey: ByteArray,
        plaintext: ByteArray,
        ephemeralPrivateKey: ByteArray = crypto.randomBytes(EPHEMERAL_KEY_BYTES),
        nonce: ByteArray = crypto.randomBytes(NONCE_BYTES),
    ): Envelope {
        require(scooterIdentityPrivateKey.size == SodiumCrypto.X25519_KEY_BYTES) {
            "scooter identity private key must be 32 bytes"
        }
        require(phoneIdentityPublicKey.size == SodiumCrypto.X25519_KEY_BYTES) {
            "phone identity public key must be 32 bytes"
        }
        require(ephemeralPrivateKey.size == EPHEMERAL_KEY_BYTES) {
            "ephemeral private key must be 32 bytes"
        }
        val ephemeralPublicKey = crypto.x25519PublicKey(ephemeralPrivateKey)
        val dhE = crypto.x25519(ephemeralPrivateKey, phoneIdentityPublicKey)
        val dhS = crypto.x25519(scooterIdentityPrivateKey, phoneIdentityPublicKey)
        val aad = aad(header, ephemeralPublicKey, nonce)
        val key = batchKey(crypto, dhE, dhS, aad)
        val ciphertext = crypto.aeadEncrypt(key, nonce, plaintext, aad)
        return Envelope(ephemeralPublicKey, nonce, ciphertext)
    }

    /**
     * Opens a sealed batch (phone side). Throws [RecordFormatException] when
     * the envelope is malformed, [AEADBadTagException] when the tag does not
     * verify (wrong keys, altered routing metadata, or tampered ciphertext).
     */
    fun decrypt(
        crypto: SodiumCrypto,
        header: Header,
        phoneIdentityPrivateKey: ByteArray,
        scooterIdentityPublicKey: ByteArray,
        envelopeBytes: ByteArray,
    ): ByteArray {
        require(phoneIdentityPrivateKey.size == SodiumCrypto.X25519_KEY_BYTES) {
            "phone identity private key must be 32 bytes"
        }
        require(scooterIdentityPublicKey.size == SodiumCrypto.X25519_KEY_BYTES) {
            "scooter identity public key must be 32 bytes"
        }
        val envelope = Envelope.parse(envelopeBytes)
        val dhE = crypto.x25519(phoneIdentityPrivateKey, envelope.ephemeralPublicKey)
        val dhS = crypto.x25519(phoneIdentityPrivateKey, scooterIdentityPublicKey)
        val aad = aad(header, envelope.ephemeralPublicKey, envelope.nonce)
        val key = batchKey(crypto, dhE, dhS, aad)
        return crypto.aeadDecrypt(key, envelope.nonce, envelope.ciphertext, aad)
    }

    /** The authenticated associated data for [header], `B_e` and [nonce]. */
    fun aad(
        header: Header,
        ephemeralPublicKey: ByteArray,
        nonce: ByteArray,
    ): ByteArray {
        require(ephemeralPublicKey.size == EPHEMERAL_KEY_BYTES) {
            "ephemeral public key must be 32 bytes"
        }
        require(nonce.size == NONCE_BYTES) { "nonce must be 12 bytes" }
        return OlaTlv.encode(
            OlaTlv.text(TAG_LABEL, ProtocolLabels.BATCH),
            OlaTlv.uint32(TAG_ENVELOPE_VERSION, header.envelopeVersion.toLong()),
            OlaTlv.field(TAG_SCOOTER_ID, header.scooterId),
            OlaTlv.field(TAG_PHONE_ID, header.phoneId),
            OlaTlv.field(TAG_BATCH_ID, header.batchId),
            OlaTlv.uint(TAG_FIRST_SEQUENCE, header.firstSequence),
            OlaTlv.uint(TAG_LAST_SEQUENCE, header.lastSequence),
            OlaTlv.uint32(TAG_KIND, header.kind.toLong()),
            OlaTlv.field(TAG_EPHEMERAL_PUBLIC_KEY, ephemeralPublicKey),
            OlaTlv.field(TAG_NONCE, nonce),
        )
    }

    /** `k_b = BLAKE2b-256(key=dh_e, message=OLATLV1(BATCH_KEY, dh_s, aad))`. */
    fun batchKey(
        crypto: SodiumCrypto,
        ephemeralSharedSecret: ByteArray,
        staticSharedSecret: ByteArray,
        aad: ByteArray,
    ): ByteArray = crypto.deriveKey(
        ephemeralSharedSecret,
        OlaTlv.encode(
            OlaTlv.text(KEY_TAG_LABEL, ProtocolLabels.BATCH_KEY),
            OlaTlv.field(KEY_TAG_STATIC_SHARED, staticSharedSecret),
            OlaTlv.field(KEY_TAG_AAD, aad),
        ),
    )
}
