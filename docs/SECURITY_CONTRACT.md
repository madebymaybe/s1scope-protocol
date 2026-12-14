# Security contract (v1 proposal)

This document records the approved design direction and fixes the pairing-token
entropy and transcript-encoding ambiguities identified during review. It is a
protocol specification, not a claim that pairing, encryption, or sync is
implemented. Do not ship production crypto until an independent review and the
cross-platform test vectors below pass.

## Primitive suite and encoding

- Use libsodium's X25519 (`crypto_scalarmult`), BLAKE2b-256
  (`crypto_generichash`), and IETF ChaCha20-Poly1305
  (`crypto_aead_chacha20poly1305_ietf_*`). No custom primitive implementations.
- Private identity keys are random 32-byte X25519 scalars. Keep them in
  app-private storage encrypted by an Android Keystore AES-256-GCM wrapping
  key. Keystore-backed X25519 support is not assumed.
- All protocol transcripts use the `OLATLV1` encoding: fields are emitted in
  the order specified by each message; each field is `tag:u16be || length:u32be
  || value`. Integers are unsigned big-endian. No implicit string
  concatenation, JSON serialization, or protobuf serialization is used for
  cryptographic transcripts.
- Derive a 32-byte key as keyed BLAKE2b-256 with the 32-byte input keying
  material as the BLAKE2b key and the encoded, domain-separated transcript as
  its message. Reject an all-zero X25519 shared secret.
- AEAD nonces are 12 random bytes. Each new encrypted batch has a fresh
  ephemeral X25519 keypair and fresh nonce. Retries resend the exact same
  envelope; never re-encrypt a different plaintext with the same derived key
  and nonce.

## Device identities and QR

Each installation has a random 16-byte device ID and persistent X25519
identity keypair. The public key is 32 bytes. The phone gets a distinct identity
and phone ID. Pairing is companion-specific and does not alter Home Assistant's
existing pairing.

The QR is generated on demand and expires after 60 seconds. It contains:

```text
ola-companion://pair?v=1
  &host=<local-scooter-host>
  &port=<local-pairing-port>
  &relay=<https-origin>
  &relay_id=<base64url-16-byte-id>
  &relay_pub=<base64url-32-byte-X25519-public-key>
  &scooter_id=<base64url-16-byte-id>
  &scooter_pub=<base64url-32-byte-X25519-public-key>
  &token=<base64url-16-random-bytes>
  &expires=<unix-seconds>
```

All binary values are unpadded base64url. `token` is uniformly random 128-bit,
single-use, and is not transmitted over the LAN. The pairing request carries
`BLAKE2b-256(OLATLV1("ola-pair-token-v1", token, phone_id))`; this commitment
does not make a captured request useful for offline guessing. A six-digit
numeric code is not used for companion pairing.

## Local pairing handshake

Pairing is initiated by the phone on the scooter's local network. The QR
endpoint includes the local host and port in addition to the fields above.
Pairing traffic may use the existing local transport, but the token is never
sent in clear. Enforce a 60-second expiry, one successful use, and lock out
after five failed attempts for at least 60 seconds. Consume the token atomically
only after both peers confirm the handshake.

1. Phone generates ephemeral X25519 pair `(p_e, P_e)` and fresh 16-byte
   `phone_id`. It sends `PairStart(scooter_id, phone_id, phone_ik_pub, P_e,
   token_commit)`.
2. Scooter validates the current token commitment, expiry, and unused state;
   generates ephemeral `(s_e, S_e)`. Both sides form the exact same transcript
   `T` from protocol label/version, QR fields except the token, phone ID and
   identity public key, and both ephemeral public keys.
3. Both compute:

   ```text
   dh_e = X25519(p_e, S_e) = X25519(s_e, P_e)
   dh_s = X25519(phone_ik_priv, scooter_ik_pub)
        = X25519(scooter_ik_priv, phone_ik_pub)
   k_hs = BLAKE2b-256(key=dh_e,
                      message=OLATLV1("ola-pair-key-v1", dh_s, T, token))
   ```

4. Scooter sends `PairChallenge(S_e, nonce_s, tag_s)`, where `tag_s` is the
   ChaCha20-Poly1305 tag for empty plaintext, key `k_hs`, nonce `nonce_s`, and
   AAD `OLATLV1("ola-scooter-confirm-v1", T, S_e, P_e)`.
5. Phone verifies the QR scooter public key and tag, then returns
   `PairComplete(nonce_p, tag_p)`, with AAD
   `OLATLV1("ola-phone-confirm-v1", T, S_e, P_e)`.
6. Scooter verifies the tag, atomically consumes the token, registers
   `phone_id -> phone_ik_pub`, and returns `PairOk`. Failure at any step leaves
   no paired identity.

The 128-bit token prevents practical offline enumeration if a pairing exchange
is captured. QR possession is the authorization ceremony; protect the display
from remote cameras and regenerate/revoke the token if the QR is exposed.

## Relay identity and authentication

TLS 1.3 with hostname verification protects transport to the configured relay.
The QR pins the relay's 32-byte X25519 public key and 16-byte relay ID for
application-level authentication; TLS validation remains mandatory. For
self-hosted deployments, the endpoint must have a valid publicly trusted
certificate or the user must explicitly install/trust a private CA. No
certificate-validation bypass is permitted.

On each stream, relay and device perform challenge-response. Relay sends a
fresh 32-byte challenge and its relay ID. Device derives
`dh = X25519(device_ik_priv, relay_pub)` and
`k_auth = BLAKE2b-256(key=dh, message=OLATLV1("ola-relay-auth-v1",
role, device_id, relay_id, challenge))`; it returns an empty-plaintext
ChaCha20-Poly1305 tag using a fresh 12-byte nonce and transcript-bound AAD.
Relay verifies with its private key and the registered device public key. The
relay binds each device ID to the first successfully authenticated public key;
re-keying requires an authenticated old-key rotation or physical re-pair.
Scooter-authorized registration controls which phone IDs may fetch ciphertext.
This relay authentication is for routing only: it does not authenticate phone
acknowledgements to the scooter, authorize deletion, or assert loss.

## Batch envelope

The plaintext is a versioned protobuf payload of timestamped samples and
explicit gap records. Each sample has a monotonic per-scooter sequence number
and Unix timestamp in milliseconds. Unknown fields must be ignored, not
interpreted as commands. The telemetry schema contains no vehicle-control
operations.

For each scooter-to-phone batch, scooter generates ephemeral `(b_e, B_e)` and
12-byte random nonce. It computes:

```text
dh_e = X25519(b_e, phone_ik_pub)
dh_s = X25519(scooter_ik_priv, phone_ik_pub)
aad  = OLATLV1("ola-batch-v1", envelope_version, scooter_id, phone_id,
               batch_id, first_sequence, last_sequence, kind, B_e, nonce)
k_b  = BLAKE2b-256(key=dh_e,
                   message=OLATLV1("ola-batch-key-v1", dh_s, aad))
ciphertext = ChaCha20-Poly1305(k_b, nonce, plaintext, aad)
```

The outer relay-routing metadata must exactly match the authenticated inner
metadata. Phone verifies all fields and the AEAD tag before storing or
acknowledging. Stable `batch_id` and identical envelope bytes are used for
retries. Relay deduplication key is `(scooter_id, phone_id, batch_id)` so the
same batch ID on different phones cannot collide; phone record deduplication
key is `(scooter_id, sequence)`.

The static-static DH component means later compromise of both relevant identity
private keys can expose recorded batches. Ephemeral DH protects against
compromise of the scooter identity key alone; compromise of the phone identity
key alone still yields both dh_e and dh_s for batches addressed to that phone,
because B_e is public. A prekey/ratchet design may be considered later, but is
out of initial scope.

## Queue acknowledgement and data gaps

- Relay acknowledges `RelayStored` only after ciphertext and metadata are
  durably committed. This is a relay receipt, not a phone acknowledgement, and
  never authorizes deletion. At quota, it defers/rejects new batches; it does
  not evict unexpired entries.
- Phone acknowledges only after ciphertext authentication, decryption,
  deduplication, and local database commit have succeeded.
- Phone acknowledgement is a contiguous accepted-through sequence, where a
  scooter-authenticated gap record explicitly accounts for evicted sequence
  ranges. The relay forwards the acknowledgement opaquely; the scooter deletes
  accounted local records only after verifying the acknowledgement's
  end-to-end authenticator under the phone's identity key (construction
  pending security review). Relay receipt or forwarding alone never
  authorizes deletion.
- Scooter queue cap is 500 MB. On overflow it evicts oldest records and creates
  a gap record describing the lost range. Scooter-authenticated gap records
  themselves are retained and must be delivered before the phone advances
  across that range; relay-reported gaps are advisory and never advance it.
- Relay defaults: 72-hour ciphertext TTL, 128 MiB per scooter, configurable
  global storage cap. Expiry is observable only as an advisory delivery gap -
  the relay never asserts loss; the scooter retries from its durable copy
  until a verified phone acknowledgement or local eviction, and if the records
  are truly gone it must send a scooter-authenticated gap record.

## History backup

History export is separate from identity keys. Encrypt exports with
ChaCha20-Poly1305 using a key derived from a user-provided recovery secret via
libsodium Argon2id (`crypto_pwhash`, interactive-or-higher cost, random salt).
Store algorithm/version, salt, nonce, and ciphertext with the export. Never
upload the recovery secret or plaintext backup to the relay. A replacement
phone generates fresh identity keys, is paired again at the scooter, then
imports the backup.

## Conformance requirements

Before production sync is enabled, provide shared deterministic fixtures for
the Kotlin clients and relay covering:

- RFC 7748 X25519 and RFC 8439 ChaCha20-Poly1305 known-answer vectors.
- BLAKE2b-256 keyed derivation and the exact `OLATLV1` encoding.
- Complete pairing and batch examples with fixed IDs, keys, ephemerals,
  transcript bytes, derived keys, AAD, nonces, tags, and ciphertext.
- Negative cases: expired/reused token, malformed transcript, wrong peer key,
  invalid confirmation, altered routing metadata, wrong recipient, duplicate
  batch, quota/TTL expiry, and gap/ack handling.

No hand-entered expected ciphertext is acceptable: fixtures must be generated
by an independently checked implementation and verified by a second
implementation before they become normative.
