# Cryptographic construction proposal

**Status: proposal - requires independent security review.**

This document proposes concrete constructions for the cryptographic findings
raised in review against the companion sync protocol. It reconciles those
findings with [`SECURITY_CONTRACT.md`](SECURITY_CONTRACT.md),
[`CONTRACT_SPEC.md`](CONTRACT_SPEC.md), and
[ADR-0004](adr/0004-relay-trust-model.md). It is a design proposal for review,
not an approval and not an implementation.

Every construction below is marked **proposal - requires independent security
review**. Nothing here is normative until an independent reviewer accepts it and
cross-platform test vectors pass. This revision makes one minimal factual
correction in `SECURITY_CONTRACT.md` (the forward-secrecy paragraph) and does
not modify `sync.proto` or code; the protocol changes it implies are listed,
described only, in §9.

The findings reconciled here are the review items supplied as **B-1**, **H-2**,
**H-3**, **RE-2**, **PA-6**, **CR-1**, **CR-2**, and **CR-3**. Where a review
finding and `SECURITY_CONTRACT.md` disagree, this proposal states the
disagreement and recommends a resolution rather than silently choosing.

## 0. Summary of dispositions

| Finding | Topic | Section | Proposed disposition |
|---|---|---|---|
| B-1 | End-to-end authenticated phone ack | §2 | Keyed-BLAKE2b MAC under a static-static X25519 key derived from the phone and scooter identity keys; evidence is a contiguous per-batch segment list carrying `batch_id` and plaintext digest |
| H-3 | Contiguity proof for `through_sequence` | §2.4-§2.6 | Per-batch evidence segments, verified against the scooter's batch ledger; prefix at or below the scooter's stored cursor is skipped, suffix is verified |
| H-2 / RE-2 | Mutual relay authentication | §3 | Direction-separated relay and device confirmation tags over a single-use, expiring challenge plus device nonce; explicit relay confirmation message |
| PA-6 / CR-1 | Final pairing confirmation and direction separation | §4 | Separate scooter-to-phone and phone-to-scooter confirmation keys plus an authenticated `PairOk` |
| CR-2 | Nonce discipline for batch encryption | §5 | Random 96-bit nonce generated once with a single-use ephemeral key, plus a durable envelope equality assertion on retry; deterministic nonce presented as the alternative |
| CR-3 | Android Keystore policy | §6 | Non-exportable AES-256-GCM wrapping key, StrongBox when available, user-auth window, backup exclusion, fail-closed key loss, best-effort zeroization |

Not changed by this proposal: the routing-only relay trust model (ADR-0004), the
rule that only a scooter-authenticated gap may advance a watermark, and the
rule that relay receipt alone never authorizes deletion.

## 1. Common conventions

### 1.1 Notation

| Symbol | Meaning |
|---|---|
| `H(m)` | BLAKE2b-256, unkeyed, output 32 bytes |
| `MAC(k, m)` | BLAKE2b-256 keyed with 32-byte `k`, message `m` |
| `KDF(ikm, transcript)` | `MAC(ikm, transcript)` where `ikm` is 32 bytes; this is `SodiumCrypto.deriveKey` |
| `DH(sk, pk)` | X25519 scalar multiplication; reject an all-zero output |
| `AEAD_ENC(k, n, p, a)` | IETF ChaCha20-Poly1305, 12-byte `n`, returns ciphertext with the 16-byte tag appended |
| `AEAD_DEC(k, n, c, a)` | Verify and decrypt; failure is a tag failure, never a partial plaintext |
| `ct_eq(a, b)` | Constant-time equality for equal-length byte arrays |
| `OLATLV1(...)` | Canonical TLV encoding produced by `OlaTlv.encode` |
| `tag N` | The OLATLV1 field with numeric tag `N` |

All `uint32` values use `OlaTlv.uint32` (4 bytes), all `uint64` values use
`OlaTlv.uint` (8 bytes), and all `uint16` values use `OlaTlv.uint16` (2 bytes).
All integers are unsigned big-endian. Text is UTF-8. A field that is not listed
in a transcript is not authenticated by it.

### 1.2 Transcript rules

1. Tag 1 of every transcript is its domain-separation label. A label is never
   reused for a different purpose.
2. Fields appear in strictly ascending tag order, exactly as `OlaTlv.encode`
   enforces.
3. Fixed-width values are length-checked before use. Wrong-size IDs, keys,
   nonces, and tags are rejected, not truncated or zero-padded.
4. No implicit concatenation, JSON, or protobuf serialization is used for a
   cryptographic transcript. Nested structures are themselves OLATLV1 messages
   placed in a single field.
5. Every tag comparison is `ct_eq`. Every AEAD failure is fatal to that
   operation; no plaintext is used after a tag failure.
6. An X25519 result that is all zero is rejected. This includes a low-order peer
   public key.

### 1.3 Proposed label registry additions

These follow the existing `ProtocolLabels` pattern. Existing labels are kept
unchanged; the pairing confirmation labels move to `-v2` because their key
schedule changes.

```text
PAIR_S2P_KEY              = "ola-pair-s2p-key-v1"
PAIR_P2S_KEY              = "ola-pair-p2s-key-v1"
PAIR_OK_KEY               = "ola-pair-ok-key-v1"
PAIR_SCOOTER_CONFIRM      = "ola-scooter-confirm-v2"
PAIR_PHONE_CONFIRM        = "ola-phone-confirm-v2"
PAIR_OK                   = "ola-pair-ok-v1"
PAIR_ATTEMPT              = "ola-pair-attempt-v1"
RELAY_AUTH_DEVICE_KEY     = "ola-relay-auth-device-key-v1"
RELAY_AUTH_RELAY_KEY      = "ola-relay-auth-relay-key-v1"
RELAY_AUTH_DEVICE_TAG     = "ola-relay-auth-device-tag-v1"
RELAY_AUTH_RELAY_TAG      = "ola-relay-auth-relay-tag-v1"
ACK_ROOT                  = "ola-ack-root-v1"
ACK_EVIDENCE_KEY          = "ola-ack-evidence-key-v1"
ACK_PAYLOAD_DIGEST        = "ola-ack-payload-digest-v1"
ACK_KEY                   = "ola-ack-key-v1"
ACK_TRANSCRIPT            = "ola-ack-transcript-v1"
ACK_SEGMENTS              = "ola-ack-segments-v1"
ACK_SEGMENT               = "ola-ack-segment-v1"
ACK_MAC                   = "ola-ack-mac-v1"
ACK_TRANSCRIPT_HASH       = "ola-ack-transcript-hash-v1"
ACK_ACCEPTED              = "ola-ack-accepted-v1"
ACK_ACCEPTED_MAC          = "ola-ack-accepted-mac-v1"
BATCH_META                = "ola-batch-meta-v1"
BATCH_NONCE               = "ola-batch-nonce-v1"
BATCH_ENVELOPE            = "ola-batch-envelope-v1"
KEYSTORE_WRAP             = "ola-keystore-wrap-v1"
```

### 1.4 Proposed key classes

| Key | Owner | Type | Lifetime | Purpose |
|---|---|---|---|---|
| Scooter identity `scooter_ik` | Scooter | X25519 | Installation | Pairing, batch, ack, relay auth |
| Phone identity `phone_ik` | Phone | X25519 | Installation, re-created on re-pair | Pairing, batch, ack, relay auth |
| Relay identity `relay_ik` | Relay | X25519 | Deployment | Relay authentication |
| Pairing ephemerals `s_e`, `p_e` | Each side | X25519 | One pairing session | Pairing key agreement |
| Batch ephemeral `b_e` | Scooter | X25519 | Exactly one batch envelope | Batch key agreement |
| Pairing session key `k_hs` | Both | 32-byte symmetric | One pairing session | Pairing confirmation key root |
| Ack key `k_ack` | Both | 32-byte symmetric | Per `(scooter, phone, pairing)` | Phone ack authentication |
| Relay auth key `dh_auth` | Device and relay | X25519 shared secret | Per stream | Relay routing authentication |

Identity X25519 keys are reused across several DH operations. Each use is
domain-separated by a label and by the transcript into a distinct derived key.
Whether that reuse is acceptable, or whether per-purpose subkeys should be
derived from identity seeds, is an open question (§10, Q6).

---

## 2. B-1 and H-3: end-to-end authenticated phone acknowledgement

**Status: proposal - requires independent security review.**

### 2.1 Problem

ADR-0004 and `CONTRACT_SPEC` T1 require the phone's durable-storage
acknowledgement to be authenticated end-to-end to the scooter and verifiable
under the phone's identity key. The relay forwards it opaquely and must not be
able to synthesize it. `StoredAck` currently carries an `ack_authenticator`
placeholder with no construction.

H-3 adds a second requirement: `through_sequence` must be shown to cover
sequences the phone actually holds, or ranges covered by scooter-authenticated
gap records. Otherwise a buggy or malicious phone could advance the reclaim
watermark over a hole and cause the scooter to delete records the phone never
stored.

The honest limit, already fixed by `CONTRACT_SPEC` C10, is that the scooter
cannot verify durable storage. It can verify that the ack is consistent with
what it sent, that the phone knew the plaintext digest (it decrypted the batch at
some point), and that the range is contiguous. It cannot prove the phone fsynced
its database. This proposal does not claim otherwise.

### 2.2 Authenticator choice: MAC or signature

**Status: proposal - requires independent security review.**

| | Option A: keyed MAC under DH | Option B: Ed25519 signature |
|---|---|---|
| Key | `k_ack` from `DH(phone_ik, scooter_ik)` | Separate phone signing key |
| Verifier | Scooter only (shares the DH) | Anyone with the signing public key |
| Relay can verify? | No | Yes, if it knows the public key |
| New primitive | None; keyed BLAKE2b-256 already exposed | Ed25519, not currently exposed by `SodiumCrypto` |
| Identity model | Reuses X25519 identity | Adds a second key type and registration field |
| Size | 32 bytes | 64 bytes |
| Non-repudiation | No | Yes |
| Failure mode | Any holder of either identity private key can forge | Any holder of the signing private key can sign |

**Recommendation: Option A, keyed MAC.** ADR-0004's phrase that the phone must
"sign" acknowledgements is read as "produce an end-to-end authenticator": the
ADR explicitly leaves the construction open and does not mandate a signature
scheme. The only required verifier is the scooter, which already shares a
static-static DH with the phone. A signature
would add a second identity key, a registration path, and an Ed25519 primitive
for a property (public verifiability) that the protocol does not need and that
would also let the relay verify acks, which ADR-0004 deliberately avoids.
Non-repudiation is not a goal: the phone is the authority for its own storage
claim, and the scooter already trusts the pairing.

If a future audit requires acks to be verifiable outside the scooter, Option B
would require a separate Ed25519 key, not a conversion of the X25519 key.

### 2.3 Ack key derivation

**Status: proposal - requires independent security review.**

```text
dh_ack = DH(phone_ik_priv, scooter_ik_pub)     // phone
       = DH(scooter_ik_priv, phone_ik_pub)     // scooter

k_ack_root = KDF(dh_ack, OLATLV1(
    tag 1: text  "ola-ack-root-v1",
    tag 2: bytes scooter_id,
    tag 3: bytes phone_id,
    tag 4: bytes phone_ik_pub,
    tag 5: bytes scooter_ik_pub))

k_ack = KDF(k_ack_root, OLATLV1(
    tag 1: text  "ola-ack-key-v1",
    tag 2: bytes ack_transcript))

k_evidence = KDF(k_ack_root, OLATLV1(
    tag 1: text  "ola-ack-evidence-key-v1",
    tag 2: bytes scooter_id,
    tag 3: bytes phone_id))
```

`ack_transcript` is defined in §2.5. `k_ack_root` separates the ack use from the
pairing use of the same static-static DH. `k_ack` is unique per ack because the
transcript includes `through_sequence`, the segment hash, and `pairing_id`.
`k_evidence` keys the per-batch plaintext digest in §2.4 so that the relay,
which sees `ack_segments`, cannot confirm guessed plaintext offline.

### 2.4 Evidence: proving contiguity (H-3)

**Status: proposal - requires independent security review.**

The phone sends an ordered list of **segments**. Each segment is exactly one
authenticated batch the phone has processed, either:

- a telemetry batch it decrypted and durably committed, or
- a scooter-authenticated gap batch it decrypted, verified, and durably
  recorded.

Each segment carries the batch's `batch_id` and a keyed digest of the exact
plaintext bytes:

```text
payload_digest = MAC(k_evidence, OLATLV1(
    tag 1: text  "ola-ack-payload-digest-v1",
    tag 2: bytes batch_id,
    tag 3: bytes plaintext))
```

The scooter can recompute that digest from the plaintext it encrypted, and the
phone can compute it only after decrypting. The relay cannot confirm a guessed
plaintext because it does not hold `k_evidence`. This shows the phone knew the
plaintext digest at ack time (it had decrypted the batch at some point); it is
not proof of durable storage.

`ack_segments` is a canonical OLATLV1 message:

```text
ack_segments = OLATLV1(
    tag 1: text   "ola-ack-segments-v1",
    tag 2: bytes  scooter_id,
    tag 3: bytes  phone_id,
    tag 4: uint32 protocol_version,
    tag 5: bytes  pairing_id,
    tag 6: bytes  queue_epoch,
    tag 7: uint64 previous_through_sequence,
    tag 8: uint32 segment_count,
    tag 9..(8+segment_count): nested segment_i)

segment_i = OLATLV1(
    tag 1: text   "ola-ack-segment-v1",
    tag 2: uint32 batch_kind,          // 1 = telemetry, 2 = scooter gap
    tag 3: uint64 first_sequence,
    tag 4: uint64 last_sequence,
    tag 5: bytes  batch_id,
    tag 6: bytes  payload_digest)       // keyed, see above
```

Rules:

1. `segment_count` is at least 1 and at most 32. A phone with more batches
   sends further acks after the base advances or after a verified
   `AckAccepted` receipt; see the prefix rules below.
2. Segments are strictly ordered by `first_sequence` and are contiguous:
   `segment_1.first_sequence == previous_through_sequence + 1` and
   `segment_{i+1}.first_sequence == segment_i.last_sequence + 1`.
3. The last segment's `last_sequence == through_sequence`.
4. `first_sequence <= last_sequence`, and both are at least 1.
5. No segment overlaps another and no `batch_id` appears twice.
6. `payload_digest` is 32 bytes and equals the keyed digest above of the
   plaintext that the scooter sealed in that batch.
7. `payload_digest` is computed over the exact plaintext bytes passed to or
   returned by the AEAD. The phone stores those bytes verbatim and MUST NOT
   re-serialize a decoded payload before digesting it, or the digest will not
   match the scooter's.
8. `queue_epoch` is 16 bytes and equals the scooter's current queue lineage
   epoch (see "Queue epoch and rollback" below). An ack from another epoch is
   rejected, never merged.
9. The `scooter_id`, `phone_id`, `protocol_version`, `pairing_id`, and
   `queue_epoch` inside `ack_segments` MUST equal the values the scooter
   verifies against.

**Why this covers H-3.** The scooter holds a per-phone batch ledger: an ordered,
non-overlapping partition of the sequence space above its stored ack cursor,
where each entry is either a telemetry batch or a scooter-authenticated gap
batch, with its `batch_id`, range, kind, and plaintext digest. For every segment
in the part of the ack above the scooter's stored cursor, the scooter requires a
matching ledger entry. A hole cannot be skipped because the segments must be
contiguous and each one must match the ledger. A phone that claims a range it
never received must also produce the plaintext digest, which it cannot do
without decrypting the batch.

**Ledger invariants.** The scooter's ledger MUST be a single authoritative
partition: no two entries overlap; every sequence above the stored cursor is in
exactly one entry; an entry is retained until the cursor passes it. If source
records are evicted while a sealed batch is unacknowledged, the scooter keeps
the sealed batch or its metadata until the batch is acknowledged or replaced by
a scooter-authenticated gap. If a gap supersedes an outstanding telemetry batch
for the same range, the ledger marks both acceptable evidence for that range and
the scooter accepts either segment kind. This supersession rule is a proposal
detail and is an open question (§10, Q2).

**Queue epoch and rollback.** `queue_epoch` is a 16-byte random value generated
when the scooter's durable queue is initialized and regenerated on any reset or
factory reset. A restore brings back the epoch stored in the backup. If the
phone has since seen a different epoch, it detects the rollback. A restore to
the same epoch the phone currently holds is not detectable from `queue_epoch`
alone; the phone cannot distinguish it from normal operation. That residual risk
is open question Q11. The epoch is carried in every batch envelope (§5.2) and in
the ack transcript. The phone stores the current epoch per
`(scooter, pairing_id)` and a bounded set of previously seen epochs.

- A batch with the current epoch is processed normally.
- A batch with an unseen epoch freezes acking for the old epoch. The phone does
  not advance any cursor until the user re-pairs or explicitly confirms the new
  lineage; the new lineage starts from the `ack_base_sequence` in that batch.
- A batch with a previously seen but non-current epoch is a scooter rollback
  (for example a restored backup). The phone MUST refuse to ack, MUST NOT delete
  local data, and MUST surface re-pairing.
- The scooter rejects any ack whose `queue_epoch` is not its current value
  (`ack_queue_epoch_mismatch`).
- The phone retains per-epoch ack metadata and never merges cursors across
  epochs.

**Prefix handling and fallback.** The phone keeps `ack_base_verified`: the
greatest `ack_base_sequence` from an authenticated batch, plus any verified
`AckAccepted.through_sequence` (§2.9), or `0`. It uses
`previous_through_sequence = ack_base_verified` for its next ack. It MUST NOT
use an unconfirmed local cursor as `previous` in v1: the scooter-local
`ack_previous_ahead` code is not delivered to the phone (`CONTRACT_SPEC` §7.3),
so the phone cannot depend on learning about a rejection.

If the phone has more than 32 batches above the base, it can send only one chunk
until the base advances. The authenticated ack receipt in §2.9 is required
before deployment to unblock chunking. Without it, a stalled scooter can leave
the range above `base + 32` unacknowledged; the scooter then evicts the oldest
records at its 500 MB cap, which is permanent telemetry loss. The phone queues
the remaining evidence and waits for a newer batch carrying an updated base, or
for the receipt.

The scooter requires `previous_through_sequence <= stored_cursor`. If it is
greater, the scooter records `ack_previous_ahead` locally and does not advance;
it never sends an error to the phone in v1. On receipt:

- segments with `last_sequence <= stored_cursor` are already trusted and are
  skipped after well-formedness checks;
- the first segment above the stored cursor must start at `stored_cursor + 1`;
- the remaining segments are verified against the ledger;
- `previous_through_sequence > stored_cursor` is `ack_previous_ahead`.

**Named local codes.** `through_sequence == stored_cursor` is `ack_idempotent`:
ignore after well-formedness checks, never an error.
`through_sequence < stored_cursor` for the same `(pairing_id, queue_epoch)` is
`ack_regression`: ignore for `W`, record a metric, never advance. Both codes are
scooter-local and not relay-visible in v1. This resolves the C1 wording: a phone
MUST NOT send a lower ack, and the scooter treats one as a metric, not as valid
progress.

**Phone retention rule.** Until `ack_base_verified` (or a verified
`AckAccepted`) has passed a sequence, the phone MUST retain the segment metadata
(`batch_id`, range, kind, `payload_digest`) for that sequence even if it
compacts the payload. It also retains the pairing attempt record (§4.6) until
`PairOk` verifies or the attempt expires. Metadata is retained per
`queue_epoch` and never merged across epochs.

**Alternative considered: one O(1) hash chain.** A chain
`acc_i = H(OLATLV1(acc_{i-1}, leaf_i))` over the same leaves would make the ack
constant-size. It is rejected for v1 because it requires the scooter's ledger to
equal the phone's stored set exactly. Supersession by a gap, a phone that stored
a batch the scooter later replaced, or a partially delivered range all break
exact equality, and the ack becomes undiagnosable. The segment list is bounded
by 32 entries per ack and is simpler to review. A chain may be added later as a
checkpoint if ack size becomes a problem.

### 2.5 Ack transcript and authenticator

**Status: proposal - requires independent security review.**

```text
ack_segments_hash = H(ack_segments)

ack_transcript = OLATLV1(
    tag 1:  text   "ola-ack-transcript-v1",
    tag 2:  bytes  scooter_id,
    tag 3:  bytes  phone_id,
    tag 4:  uint32 protocol_version,
    tag 5:  bytes  pairing_id,
    tag 6:  bytes  queue_epoch,
    tag 7:  uint64 previous_through_sequence,
    tag 8:  uint64 through_sequence,
    tag 9:  uint32 segment_count,
    tag 10: bytes  ack_segments_hash,
    tag 11: bytes  phone_ik_pub,
    tag 12: bytes  scooter_ik_pub)

ack_transcript_hash = H(OLATLV1(
    tag 1: text "ola-ack-transcript-hash-v1",
    tag 2: bytes ack_transcript))

ack_authenticator = MAC(k_ack, OLATLV1(
    tag 1: text "ola-ack-mac-v1",
    tag 2: bytes ack_transcript_hash))
```

`pairing_id` is a 16-byte random value assigned by the scooter at a successful
pairing, returned in `PairOk` (§4), stored by both sides, and replaced on every
re-pair. It prevents an ack from a previous pairing from being replayed after a
re-pair or a scooter queue reset. `protocol_version` is the negotiated P from
`CONTRACT_SPEC` §2.1.

The authenticator is 32 bytes. The relay forwards `through_sequence`,
`ack_segments`, and `ack_authenticator` byte-identically; it parses none of them
except `through_sequence` for its delivery-ceiling sanity check (C4).

### 2.6 Scooter verification algorithm

**Status: proposal - requires independent security review.**

1. Look up the paired phone record for `(scooter_id, phone_id)`. If the phone is
   unknown or revoked, ignore with a metric (C8) and do not advance.
2. Require `protocol_version` equal to the negotiated P.
3. Require `pairing_id` equal to the stored pairing and `queue_epoch` equal to
   the current queue epoch.
4. Require `phone_ik_pub` and `scooter_ik_pub` equal to the stored values.
5. Decode `ack_segments` strictly. Reject non-canonical TLV, unknown tags,
   wrong sizes, duplicate or non-contiguous ranges, a count over 32, or
   `through_sequence` not equal to the last segment's `last_sequence`. Require
   the `scooter_id`, `phone_id`, `protocol_version`, `pairing_id`,
   `queue_epoch`, and `previous_through_sequence` inside `ack_segments` to equal
   the values the scooter is verifying against.
6. Apply the prefix/suffix rules of §2.4 against the ledger. The stored cursor
   is always a batch boundary; a segment that straddles it is a ledger
   inconsistency and is rejected.
7. Recompute `ack_segments_hash`, `ack_transcript`, `k_ack`, and the expected
   `ack_authenticator`. Compare with `ct_eq`.
8. Only after steps 1-7 succeed, atomically persist the new `A_phone` and the
   consumed ledger entries (or equivalent ack state) in one durable transaction.
   Recompute `W` as the minimum over all paired phones, then delete local records
   at or below `W`. The cursor and ledger MUST commit together so a crash cannot
   leave a cursor ahead of its evidence or evidence re-usable; a crash after the
   transaction but before deletion leaves records that a later idempotent ack can
   delete.
9. On a tag failure, record `ack_authentication_failed` and do not advance. On
   an evidence failure, record `ack_evidence_mismatch`. On an epoch mismatch,
   record `ack_queue_epoch_mismatch`. None is relay-visible in v1.

Cursor comparison: `through_sequence == stored_cursor` is `ack_idempotent`
(ignore after well-formedness checks). `through_sequence < stored_cursor` is
`ack_regression` (ignore for `W`, metric only). Neither advances the cursor, and
a phone MUST NOT send a lower ack.

### 2.7 Replay and ordering

**Status: proposal - requires independent security review.**

- `through_sequence` is monotonically non-decreasing per `(scooter, phone,
  pairing_id, queue_epoch)`. A replay of an older ack cannot advance the cursor.
- A replayed ack from a different `pairing_id` or `queue_epoch` fails the tag
  because both are in the transcript, so `k_ack` differs. If the phone's
  identity key also changed, `dh_ack` differs.
- The relay can suppress or reorder acks. That is an availability failure only;
  the scooter retries delivery and the phone re-acks.
- The relay can forward a valid ack to the wrong scooter. The scooter's ID is in
  the transcript and the stream identity is checked, so the tag fails at the
  wrong scooter.
- There is no ack nonce beyond `through_sequence` and `pairing_id`. Adding one
  would not add replay protection beyond monotonicity, but it is an open
  question if acks ever become non-monotonic (§10, Q1).

### 2.8 Relay forwarding

**Status: proposal - requires independent security review.**

The relay receives `StoredAck` from the phone and forwards it in `PhoneStored`
to the scooter. It MUST copy `through_sequence`, `ack_segments`, and
`ack_authenticator` byte-identically and MUST NOT synthesize, truncate, or
re-encode them. It MAY drop the message or apply the C4 delivery-ceiling check.
It MUST NOT interpret `ack_segments`; doing so would give it no authority, but
it would create a parsing surface for no benefit. The scooter treats a
`PhoneStored` with an empty authenticator as advisory only (C11).

`ack_segments` is relay-visible plaintext. It reveals per-batch sequence ranges,
batch kinds, random batch IDs, the queue epoch, the pairing ID, and keyed
payload digests. The keyed digest prevents offline content confirmation; the
ranges and timing are delivery metadata the relay already partially observes.
It carries no telemetry plaintext. This resolves the earlier Q9 confidentiality
question: the relay does see the segment list, and telemetry confidentiality
rests on the AEAD and the keyed digest, not on hiding the list.

### 2.9 Ack receipt (proposed `sync.proto` change)

**Status: proposal - requires independent security review.**

Because the phone cannot see `ack_previous_ahead` in v1, the authenticated
receipt is a MUST before deployment, not an optimization. The scooter MUST send
it after it durably commits `A_phone`. Sending the receipt does not block
deletion at or below `W`, which remains governed by §2.6. The relay routes it by
`phone_id`; it is not deletion authority and carries no telemetry.

If the receipt is not implemented, the phone is limited to one 32-segment chunk
per `ack_base_verified`. A stalled scooter can leave every batch above
`base + 32` unacknowledged, the 500 MB queue then evicts the oldest records, and
that telemetry is permanently lost. That eviction/loss path is why the receipt is
required for deployment.

```text
receipt_transcript = OLATLV1(
    tag 1: text   "ola-ack-accepted-v1",
    tag 2: bytes  scooter_id,
    tag 3: bytes  phone_id,
    tag 4: uint64 through_sequence,
    tag 5: bytes  ack_transcript_hash)

receipt_authenticator = MAC(k_ack, OLATLV1(
    tag 1: text "ola-ack-accepted-mac-v1",
    tag 2: bytes receipt_transcript))
```

The phone accepts a receipt only if `ack_transcript_hash` matches a pending ack
it sent and the MAC verifies; it then sets
`ack_base_verified = max(ack_base_verified, through_sequence)`. A forged receipt
cannot advance the base because the relay lacks `k_ack`; a suppressed receipt
only keeps the phone conservative. The receipt is a proposed proto change (§9);
until it exists, §2.4's conservative rule applies.

---

## 3. H-2 and RE-2: mutual relay authentication

**Status: proposal - requires independent security review.**

### 3.1 Problem

`SECURITY_CONTRACT.md` has the device derive `k_auth` and return a tag, which
the relay verifies. The device never verifies that the relay holds the private
key for the pinned relay public key; it only computes its own tag. A malicious
endpoint that does not know the relay private key can still receive the device's
tag and let the device believe the challenge succeeded. RE-2 asks for a
relay-to-device confirmation tag under a direction-separated key.

This is **routing authentication only**. It proves to the device that the peer
holds the relay's private key, and to the relay that the device holds its
identity key. It does not make the relay trusted for data authenticity, deletion,
or loss assertion (ADR-0004), and it does not authenticate phone acks.

### 3.2 Transcript and direction-separated keys

**Status: proposal - requires independent security review.**

`role_code` is `1` for the scooter and `2` for the phone.

```text
dh_auth = DH(device_ik_priv, relay_pub)        // device
        = DH(relay_ik_priv, device_ik_pub)     // relay

auth_transcript_d = OLATLV1(
    tag 1: text   "ola-relay-auth-v1",
    tag 2: uint16 role_code,
    tag 3: bytes  device_id,
    tag 4: bytes  relay_id,
    tag 5: bytes  device_ik_pub,
    tag 6: bytes  relay_pub,
    tag 7: bytes  challenge,               // 32 bytes
    tag 8: uint32 protocol_version,
    tag 9: bytes  device_nonce,            // 12 bytes
    tag 10: uint  issued_at_unix_ms,
    tag 11: uint  expires_at_unix_ms)

k_d2r = KDF(dh_auth, OLATLV1(
    tag 1: text "ola-relay-auth-device-key-v1",
    tag 2: bytes auth_transcript_d))

tag_d = MAC(k_d2r, OLATLV1(
    tag 1: text "ola-relay-auth-device-tag-v1",
    tag 2: bytes auth_transcript_d))

auth_transcript_r = OLATLV1(
    tag 1:  text   "ola-relay-auth-v1",
    tag 2:  uint16 role_code,
    tag 3:  bytes  device_id,
    tag 4:  bytes  relay_id,
    tag 5:  bytes  device_ik_pub,
    tag 6:  bytes  relay_pub,
    tag 7:  bytes  challenge,
    tag 8:  uint32 protocol_version,
    tag 9:  bytes  device_nonce,
    tag 10: uint   issued_at_unix_ms,
    tag 11: uint   expires_at_unix_ms,
    tag 12: bytes  relay_nonce)            // 12 bytes

k_r2d = KDF(dh_auth, OLATLV1(
    tag 1: text "ola-relay-auth-relay-key-v1",
    tag 2: bytes auth_transcript_r))

tag_r = MAC(k_r2d, OLATLV1(
    tag 1: text "ola-relay-auth-relay-tag-v1",
    tag 2: bytes auth_transcript_r))
```

The transcript labels are identical in both directions, but the derived keys and
the tag messages are direction-separated. A device tag can never verify as a
relay tag and vice versa.

### 3.3 Message flow

**Status: proposal - requires independent security review.**

```text
device -> relay : Hello(protocol_version, device_id, device_ik_pub)
relay  -> device: RelayChallenge(relay_id, challenge, issued_at, expires_at)
device -> relay : RelayAuthentication(device_nonce, tag_d)
relay  -> device: RelayAuthConfirm(relay_nonce, tag_r)
device          : verify tag_r with ct_eq before treating the stream as OPEN
```

Before verifying `tag_d`, the relay MUST enforce that the `device_id` in `Hello`
is bound to the `device_ik_pub` it uses: for a registered phone, that is the key
the scooter registered; for a scooter, the configured pinned key. TOFU is used
only when no key is configured, and the first-use pin is persisted and never
silently replaced. A
`Hello` that presents a different key for a known `device_id` is
`identity_mismatch` and is rejected before any tag is accepted. The relay
inserts the device nonce into its replay set only after `tag_d` verifies.

The relay verifies `tag_d` before sending `RelayAuthConfirm`. The device verifies
`tag_r` before sending any operational frame. The state machine becomes
`NEW -> HELLO_RECEIVED -> CHALLENGED -> DEVICE_AUTH_RECEIVED -> AUTHENTICATED
(OPEN)`, with the new relay-confirm step. If `tag_r` fails, the device terminates
with `auth_failed`.

The relay can recompute the expected `tag_d` for comparison because it knows
`dh_auth`; that is verification, not evidence that the relay is honest. Mutual
authentication means the device learns that the peer holds the relay key, not
that the relay is honest. A compromised relay is still a compromised relay.

### 3.4 Challenge lifecycle, single use, and nonce tracking

**Status: proposal - requires independent security review.**

- `challenge` is 32 bytes from a CSPRNG, generated once per stream.
- `issued_at_unix_ms` and `expires_at_unix_ms` are included in
  `RelayChallenge` and bound into both transcripts. The default lifetime is the
  auth deadline (30 s, tunable). A device rejects a challenge whose
  `expires_at` is more than 60 s in the past, whose `issued_at` is more than
  60 s in the future, whose lifetime `expires_at - issued_at` exceeds 5 minutes,
  or whose `expires_at` is more than 5 minutes in the future, using the device
  clock. The relay applies the same bounds and rejects a late authentication.
- The challenge is single-use. The relay invalidates it when the stream
  authenticates, fails, or closes, and keeps its hash in a bounded replay set
  (LRU, for example 4096 entries per relay or globally) for the auth window plus
  10 minutes. The device keeps the hashes of the last 32 `(relay_id, challenge)`
  pairs and rejects a duplicate within the same window. A rejected attempt
  burns the challenge; a retry needs a new stream and a new challenge. The
  device inserts a challenge into its seen set only after `tag_r` verifies; an
  unauthenticated challenge does not consume set capacity.
- `device_nonce` is 12 random bytes, fresh per authentication. The relay inserts
  `(device_id, device_nonce)` into a bounded replay set (LRU, for example 4096
  entries) only after `tag_d` verifies, and rejects a duplicate for 10 minutes.
  Inserting before verification would let an unauthenticated peer poison the set
  and deny the real device. Because `challenge` is also in the transcript, a
  replay of an old authentication under a new challenge fails anyway.
- `relay_nonce` is 12 random bytes, fresh per confirmation. It is bound into
  `auth_transcript_r`. A replayed relay confirmation fails because the device
  nonce and challenge differ.
- After five failed authentications for one device within ten minutes, the
  relay closes the stream with `auth_failed` and applies backoff. The device
  applies the same backoff on its side.

### 3.5 Scope statement

**Status: proposal - requires independent security review.**

A successful relay authentication means:

- the peer on the stream holds the private key for the pinned relay public key;
- the device holds the private key for the identity public key it sent in
  `Hello`;
- both sides agree on the stream's protocol version, role, IDs, challenge, and
  nonces.

It does **not** mean the relay is trusted, that the relay stored anything, that
a phone ack is authentic, that a deletion is authorized, or that a gap is
terminal. Those remain governed by §2 and by ADR-0004.

---

## 4. PA-6 and CR-1: pairing confirmation and direction separation

**Status: proposal - requires independent security review.**

### 4.1 Problem

The current pairing uses one session key `k_hs` for both the scooter's and the
phone's confirmation tags, distinguished only by the AAD label. A tag computed
for one direction can be a valid ciphertext under the same key for the other
direction if the AAD ever collides or is omitted. The phone also never receives
an authenticated final success: `PairResult(paired = true)` is plaintext from
the scooter.

### 4.2 Direction-separated keys

**Status: proposal - requires independent security review.**

`k_hs` is defined exactly as in `SECURITY_CONTRACT.md` §"Local pairing
handshake":

```text
k_s2p = KDF(k_hs, OLATLV1(tag 1: text "ola-pair-s2p-key-v1"))
k_p2s = KDF(k_hs, OLATLV1(tag 1: text "ola-pair-p2s-key-v1"))
k_ok  = KDF(k_hs, OLATLV1(tag 1: text "ola-pair-ok-key-v1"))
```

`k_hs` is unique per pairing session and already binds `T`, `dh_s`, and the
token, so the label alone separates the three derived keys. No key produces two
tags: `k_s2p` is used for the scooter challenge, `k_p2s` for the phone
confirmation, and `k_ok` for `PairOk`.

The QR carries `v=1` and there is no crypto-suite negotiation. The `-v2`
confirmation labels are therefore not deployable to a v1 peer: a mixed-version
pairing derives different AAD and fails the tag. Either bump the QR version (or
add a suite field) before using the `-v2` labels, or keep the original label
strings with the new key schedule; the label is domain separation, not a wire
version. Until that is decided, a build using `-v2` MUST refuse a QR whose `v`
is 1.

### 4.3 Scooter challenge

**Status: proposal - requires independent security review.**

```text
nonce_s = 12 random bytes

aad_s = OLATLV1(
    tag 1: text  "ola-scooter-confirm-v2",
    tag 2: bytes T,
    tag 3: bytes S_e,
    tag 4: bytes P_e,
    tag 5: bytes nonce_s)

tag_s = AEAD_ENC(k_s2p, nonce_s, empty, aad_s)     // 16-byte tag
```

`T` is the pairing transcript already defined in `ProtocolKdf.pairingTranscript`
(protocol label/version, QR fields except the token, phone ID and identity public
key, both ephemeral public keys, QR expiry). `S_e` is the scooter ephemeral
public key and `P_e` the phone ephemeral public key.

Retransmission of `PairChallenge` for the same pairing session MUST be
byte-identical: same `S_e`, `nonce_s`, and `tag_s`. A phone that receives a
different challenge for the same `T` MUST reject it rather than mix transcripts.

### 4.4 Phone confirmation

**Status: proposal - requires independent security review.**

```text
nonce_p = 12 random bytes

aad_p = OLATLV1(
    tag 1: text  "ola-phone-confirm-v2",
    tag 2: bytes T,
    tag 3: bytes S_e,
    tag 4: bytes P_e,
    tag 5: bytes nonce_s,
    tag 6: bytes tag_s)

tag_p = AEAD_ENC(k_p2s, nonce_p, empty, aad_p)
```

Binding `nonce_s` and `tag_s` prevents the phone's confirmation from being
detached from the scooter's proof and replayed into a different exchange.
`nonce_p` is the AEAD nonce and is implicitly authenticated by the tag; a wrong
nonce fails decryption.

### 4.5 Final scooter confirmation (`PairOk`)

**Status: proposal - requires independent security review.**

After verifying `tag_p` and atomically consuming the token, the scooter sends:

```text
nonce_ok = 12 random bytes
pairing_id = 16 random bytes            // persisted with the phone record

aad_ok = OLATLV1(
    tag 1: text  "ola-pair-ok-v1",
    tag 2: bytes T,
    tag 3: bytes S_e,
    tag 4: bytes P_e,
    tag 5: bytes nonce_s,
    tag 6: bytes tag_s,
    tag 7: bytes nonce_p,
    tag 8: bytes tag_p,
    tag 9: bytes pairing_id)

tag_ok = AEAD_ENC(k_ok, nonce_ok, empty, aad_ok)

PairOk(nonce = nonce_ok, confirmation_tag = tag_ok, pairing_id = pairing_id)
```

The phone verifies `tag_ok` before it stores the paired scooter or reports
success. A phone that does not receive `PairOk` MUST NOT treat the pairing as
complete, even if it sent `PairComplete`.

### 4.6 Token consumption and `PairOk` retransmission

**Status: proposal - requires independent security review.**

Ordering:

1. Verify `tag_p`.
2. Atomically consume the token and persist the phone record.
3. Send `PairOk`.

If the process crashes between 2 and 3, the phone never learns of a pairing that
exists at the scooter. Two options:

| | Option A: best effort | Option B: idempotent cached `PairOk` |
|---|---|---|
| Behavior on lost `PairOk` | Phone re-pairs; scooter must reset the token | Phone retries the identical `PairComplete`; scooter returns the cached `PairOk` |
| State | None | Durable scooter cache keyed by `pairing_attempt_id`, plus a durable phone journal entry; short TTL |
| Risk | Bad UX, operator involvement | Cache replay is harmless: `PairOk` confirms a pairing that did occur |
| Recommendation | Not preferred | **Recommended**, with a TTL equal to the QR/lease expiry |

Under Option B, define:

```text
pairing_attempt_id = H(OLATLV1(
    tag 1: text  "ola-pair-attempt-v1",
    tag 2: bytes T,
    tag 3: bytes S_e,
    tag 4: bytes P_e,
    tag 5: bytes nonce_s,
    tag 6: bytes tag_s,
    tag 7: bytes nonce_p,
    tag 8: bytes tag_p,
    tag 9: bytes phone_id))
```

The scooter caches the exact `PairOk` bytes keyed by `pairing_attempt_id`. A
retry is served only if the `PairComplete` bytes are identical and the cache has
not expired. A different `tag_p` is rejected as `already_used`. The cache entry
and the consumed token MUST be durable before the first `PairOk` is sent, or the
phone needs an independent pairing-status query. This atomicity is an open
question (§10, Q4).

Option B also requires the phone to persist
`(T, S_e, P_e, nonce_s, tag_s, nonce_p, tag_p, pairing_attempt_id)` durably
before sending `PairComplete`, together with the target `scooter_id` and QR
token ID, and to keep them until `PairOk` verifies or the attempt expires
(`pair_attempt_expired`). It needs `nonce_s`, `tag_s`, `S_e`, and `P_e` to verify
the cached `PairOk`. After computing `tag_p` it no longer needs the phone
ephemeral private key. If the phone cannot persist this
record, it MUST use Option A semantics: a lost `PairOk` means the pairing is not
usable and must be redone.

---

## 5. CR-2: nonce discipline for batch encryption

**Status: proposal - requires independent security review.**

### 5.1 Problem

`SECURITY_CONTRACT.md` currently specifies a 12-byte random nonce and a fresh
ephemeral X25519 keypair per batch. That is safe only if the ephemeral private
key is truly used once and the retry path resends the exact same envelope. A bug
that reuses an ephemeral key, regenerates an envelope, or re-encrypts different
plaintext under the same `(key, nonce)` is catastrophic for ChaCha20-Poly1305.

### 5.2 Envelope layout and batch metadata

**Status: proposal - requires independent security review.**

```text
batch_meta = OLATLV1(
    tag 1:  text   "ola-batch-meta-v1",
    tag 2:  uint32 envelope_version,
    tag 3:  bytes  scooter_id,
    tag 4:  bytes  phone_id,
    tag 5:  bytes  batch_id,
    tag 6:  uint64 first_sequence,
    tag 7:  uint64 last_sequence,
    tag 8:  uint32 batch_kind,
    tag 9:  bytes  ephemeral_public_key,      // B_e
    tag 10: uint64 ack_base_sequence,         // frozen at seal time
    tag 11: bytes  queue_epoch)

aad = OLATLV1(
    tag 1: text  "ola-batch-v1",
    tag 2: bytes batch_meta,
    tag 3: bytes nonce)

batch_meta_hash = H(batch_meta)

dh_e = DH(b_e, phone_ik_pub)
dh_s = DH(scooter_ik_priv, phone_ik_pub)

k_b = KDF(dh_e, OLATLV1(
    tag 1: text  "ola-batch-key-v1",
    tag 2: bytes dh_s,
    tag 3: bytes aad))

ciphertext_aead = AEAD_ENC(k_b, nonce, plaintext, aad)

envelope = OLATLV1(
    tag 1: text   "ola-batch-envelope-v1",
    tag 2: bytes  ephemeral_public_key,
    tag 3: bytes  nonce,
    tag 4: uint64 ack_base_sequence,
    tag 5: bytes  queue_epoch,
    tag 6: bytes  batch_meta_hash,
    tag 7: bytes  ciphertext_aead)

EncryptedBatch.ciphertext = envelope
```

The phone parses `envelope`, checks `tag 1` and sizes, takes
`ephemeral_public_key`, `nonce`, `ack_base_sequence`, `queue_epoch`, and
`batch_meta_hash` from it, and rebuilds `batch_meta` from the outer
`EncryptedBatch` metadata (`scooter_id`, `phone_id`, `batch_id`,
`first_sequence`, `last_sequence`, `kind`, `envelope_version`) plus those
envelope values. It computes `H(batch_meta)` and compares it to
`batch_meta_hash` with `ct_eq`. This is a real pre-decryption check: the carried
hash was produced by the scooter from its inner metadata, not rebuilt from the
outer fields. A mismatch is `batch_metadata_mismatch`. The phone then computes
`dh_e = DH(phone_ik_priv, B_e)` and
`dh_s = DH(phone_ik_priv, scooter_ik_pub)`, and reconstructs `k_b`. If the relay
altering an outer field also alters the envelope fields and the carried hash to
match, the AAD changes and the AEAD tag fails.

`ack_base_sequence` is captured once when the batch is sealed and stored with
the persisted envelope. Retries MUST use the stored value and MUST NOT
recompute it from the live cursor; a retry that would change it is
`integrity_failure` (§5.4). It gives the phone an authenticated checkpoint for
§2.4 without a new relay-routed message. The phone records the maximum base it
has verified. It MAY pipeline ack chunks only when it holds a verified
`AckAccepted` receipt (§2.9); otherwise it uses the conservative rule in §2.4.
It MUST retain segment metadata above the recorded base until a newer base
passes it.

### 5.3 Option A: deterministic nonce

**Status: proposal - requires independent security review.**

```text
nonce = first 12 bytes of H(OLATLV1(
    tag 1: text  "ola-batch-nonce-v1",
    tag 2: bytes batch_meta))
```

Properties:

- No RNG dependence; retries are byte-identical by construction.
- The nonce changes whenever any metadata field changes, including `batch_id`,
  `B_e`, and `ack_base_sequence`.
- If the same ephemeral key and the same `batch_meta` are ever used for different
  plaintext, the key and nonce are both identical, which is catastrophic. The
  only defense is a durable assertion that `batch_meta` and plaintext are
  immutable for a `batch_id`, plus absolute `batch_id` uniqueness.

### 5.4 Option B: random nonce plus persisted envelope equality (recommended)

**Status: proposal - requires independent security review.**

- `b_e` and `nonce` are generated once from a CSPRNG for a batch.
- A single durable sealer component owns `batch_id` allocation and envelope
  creation. `batch_id` comes from a durable monotonic allocator, or a 128-bit
  random value checked against a durable uniqueness registry, under a
  transaction or lock. No second writer may seal or rewrite an envelope for an
  existing `batch_id`.
- The sealed envelope, `batch_meta`, `batch_meta_hash`, `B_e`, `nonce`,
  `ack_base_sequence`, `queue_epoch`, and the plaintext digest are persisted
  durably before the first transmission.
- A retry loads the stored envelope and asserts, before sending:
  1. the stored `batch_meta` equals the metadata recomputed from the queue
     record and the stored envelope header, using the stored `ack_base` and
     `queue_epoch` rather than live values;
  2. the stored nonce is 12 bytes and equals the nonce in the envelope;
  3. if the plaintext is still in the queue, `H(plaintext_to_send)` equals the
     stored plaintext digest; after compaction, the stored digest is treated as
     immutable and is not recomputed;
  4. the stored envelope bytes are exactly the bytes previously persisted and
     have not been regenerated.
- If any assertion fails, the scooter MUST NOT re-encrypt under the same
  `batch_id`. It marks the batch `integrity_failure`, quarantines it, emits an
  operational alert, and requires operator action. It may create a
  scooter-authenticated gap for the range after deciding the batch is
  unrecoverable.
- The ephemeral private key `b_e` is zeroized after sealing and is never stored.
- A per-`(scooter, phone)` reuse set (bounded LRU of the last N envelopes) tracks
  `(B_e, nonce)` pairs. It rejects any repeated `B_e`, and any repeated nonce
  under a different `batch_id`. This is a defense against an RNG failure or an
  ephemeral-key reuse bug, not a substitute for the persisted assertion.

### 5.5 Trade-off

| Aspect | Option A: deterministic | Option B: random + persisted |
|---|---|---|
| RNG failure | Immune | Catastrophic only if a nonce repeats under the same key; the bounded LRU detects recent repeats |
| Retry bytes | Identical by construction | Identical if the persisted envelope is intact |
| Storage | Envelope and plaintext digest | Envelope, metadata, and plaintext digest |
| `batch_id` reuse with different plaintext | Same key and nonce: catastrophic | Nonce likely differs; the persisted assertion still catches it |
| Ephemeral-key reuse with same metadata | Same key and nonce: catastrophic | Same key, different nonce: still unsafe for other reasons, but not immediate nonce reuse |
| Complexity | Low | Medium |
| Auditability | Nonce is reproducible | Nonce must be read from the stored envelope |

**Recommendation: Option B**, with the `(B_e, nonce)` reuse set and the strict
rule that one ephemeral keypair seals exactly one envelope. Option A is acceptable only if a
durable `batch_id` allocator guarantees that a `(batch_id, batch_meta)` pair is
never reused for different plaintext, which is a stronger global invariant than
the protocol currently states. Fresh ephemeral keys already make a random
96-bit nonce collision irrelevant; the real risk is retry/reuse, which Option B
addresses directly.

### 5.6 Crash and reuse rules

**Status: proposal - requires independent security review.**

- Generate `(b_e, nonce)` once per batch, seal, persist, then send.
- Capture `ack_base_sequence` and `queue_epoch` once at seal time. A retry never
  refreshes them from live state.
- A crash before persistence discards the ephemeral key and regenerates both;
  the old envelope was never sent, so there is no `batch_id` conflict.
- A crash after persistence resends the stored bytes.
- Never regenerate an envelope for an existing `batch_id`.
- Never reuse `b_e` for a second envelope, even for the same recipient and
  metadata.
- If the persisted envelope is lost or corrupt, do not re-encrypt under the same
  `batch_id`; treat the range as potentially delivered, wait for an ack, or
  issue a scooter-authenticated gap after the retention decision. The phone's
  per-batch evidence (§2.4) accepts either the telemetry batch or the gap.

---

## 6. CR-3: Android Keystore policy

**Status: proposal - requires independent security review.**

This policy applies to the phone. The scooter head unit has different physical
security and no user-authentication factor; §6.8 covers the difference.

### 6.1 Key hierarchy

**Status: proposal - requires independent security review.**

```text
Android Keystore
  WK_SYNC   AES-256-GCM, no user auth, non-exportable, hardware-backed if available
  WK_ADMIN  AES-256-GCM, user-auth required, non-exportable, hardware-backed if available
        |                        |
        v                        v
  blob_sync                 blob_admin
  (purpose "sync")          (purpose "admin")
        \                       /
         \-> both wrap the same 32-byte IK_priv <-/
```

`IK_priv` is never stored in plaintext. It is stored twice, independently
wrapped: `blob_sync` for background decrypt and ack, and `blob_admin` for the
pairing, history export, revocation, and re-keying workflows. Both blobs contain
the same `IK_priv`, so `WK_SYNC` compromise yields the identity itself. The
`WK_ADMIN` gate on administrative workflows is an app-layer policy check, not a
cryptographic capability boundary: a `WK_SYNC` attacker who also obtains the QR
token can pair, and the scooter's authorization and the export recovery secret
still constrain revocation and export. Do not claim that `WK_SYNC` compromise
cannot administer. A true capability split would need a distinct admin subkey
registered with the scooter; that is not proposed here. The wrapped blob is:

```text
blob = version:u8 || iv:12 || ciphertext || tag:16

AAD = OLATLV1(
    tag 1: text   "ola-keystore-wrap-v1",
    tag 2: bytes  phone_id,
    tag 3: text   key_purpose,        // "sync" | "admin" | "pairing-record" | ...
    tag 4: uint32 blob_version)
```

The AAD binds the blob to the phone ID and purpose, so a blob cannot be swapped
between purposes or devices. The IV is generated by the Keystore provider for
each encryption (`Cipher.iv`) and stored with the blob; the app never supplies
an IV to a Keystore-backed cipher. Public keys and IDs are stored in plaintext;
only private material is wrapped.

### 6.2 Wrapping key parameters

**Status: proposal - requires independent security review.**

Common parameters for both keys:

- Provider: `AndroidKeyStore`.
- Aliases: versioned, `ola-identity-sync-v1` and `ola-identity-admin-v1`. A new
  alias is used for a key-policy change; old aliases are deleted only after
  migration.
- `PURPOSE_ENCRYPT | PURPOSE_DECRYPT`.
- `BLOCK_MODE_GCM`, `ENCRYPTION_PADDING_NONE`, key size 256.
- `setUnlockedDeviceRequired(true)` on API 28+.
- `setIsStrongBoxBacked(true)` when the device reports
  `FEATURE_STRONGBOX_KEYSTORE` and the API level supports it.
- Randomized encryption is required for GCM (the platform default). The IV is
  read from `Cipher.iv` after `init(ENCRYPT_MODE, key)`; the app MUST NOT pass an
  `IvParameterSpec` for a Keystore-backed key.

`WK_SYNC`:

- `setUserAuthenticationRequired(false)`.
- It protects routine decrypt and ack, including while the app is in the
  background. `setUnlockedDeviceRequired` still requires the device to be in
  the unlocked state.

`WK_ADMIN`:

- `setUserAuthenticationRequired(true)`.
- API 30+: `setUserAuthenticationParameters(60, AUTH_BIOMETRIC_STRONG or
  AUTH_DEVICE_CREDENTIAL)`.
- API 24-29: `setUserAuthenticationValidityDurationSeconds(60)`.
- `setInvalidatedByBiometricEnrollment(true)` where supported.
- It protects pairing, history export, revocation, and re-keying. A fresh
  authentication is preferred over the residual 60-second window for these
  operations.

The 60-second auth window is a proposal, not a protocol constant, and applies
only to `WK_ADMIN`. The trade-off is discussed in §6.4.

### 6.3 StrongBox and hardware backing

**Status: proposal - requires independent security review.**

Request StrongBox when available. If `StrongBoxUnavailableException` is thrown,
fall back to the TEE-backed Keystore and record the reason (device model, API
level, exception) in local diagnostics. Never fall back to a software-only
provider silently. At generation time, verify
`KeyInfo.isInsideSecureHardware` and record the result. A device with no
hardware-backed Keystore still uses the Android Keystore, but the app surfaces
that the identity is software-protected.

### 6.4 User authentication

**Status: proposal - requires independent security review.**

Requirements:

- Background decrypt and ack unwrap `blob_sync` with `WK_SYNC`; they do not
  require a recent user authentication while the device is unlocked.
- Pairing, re-pair, history export, revocation, and re-keying unwrap
  `blob_admin` with `WK_ADMIN` and require the user-auth window, preferably a
  fresh authentication.
- A background operation that would need `WK_ADMIN` MUST defer and retry after
  the next unlock. It MUST NOT prompt from a background service and MUST NOT
  bypass the key.
- The app keeps an unwrapped key only in memory for the shortest practical
  session and never writes a plaintext copy.

Data-loss consequence of a single auth-required key: if routine ack required a
recent unlock, a phone left locked would stop acknowledging. The scooter's queue
is bounded at 500 MB and evicts oldest records, so telemetry would be lost after
the queue fills; `W` would stay at the last verified ack and gaps would grow.
The split avoids that for routine sync while keeping administrative operations
gated.

Trade-off: `WK_SYNC` compromise grants telemetry decryption, ack forgery for
paired scooters, and `IK_priv` itself. It does not by itself supply the QR token,
scooter authorization, or the export recovery secret, but it is not
cryptographically barred from administrative workflows. `WK_ADMIN` compromise
requires device unlock plus user authentication. A per-use auth for `WK_ADMIN`
is strongest; a 60-second window is the proposed compromise. A true capability
split needs a distinct admin subkey registered with the scooter; that is not
proposed here.

### 6.5 Backup exclusion

**Status: proposal - requires independent security review.**

- Exclude the identity blob, pairing records, ack journal, relay credentials,
  and any file containing private material from Android Auto Backup and
  device-to-device transfer.
- API 31+: `android:dataExtractionRules` with `<exclude domain="file|sharedpref|
  database" path="..."/>` for both cloud backup and device transfer.
- API 23-30: `android:fullBackupContent` with the same exclusions.
- Do not rely on `android:allowBackup="false"` alone if other app data should
  still be backed up; use explicit rules. If nothing should be backed up,
  `allowBackup="false"` is acceptable and simpler.
- Keystore keys themselves are not backed up. A restored wrapped blob is
  undecryptable on a different device, which is a key-loss case (§6.6), not a
  recovery path.

### 6.6 Key loss and re-pair

**Status: proposal - requires independent security review.**

Triggers: `KeyPermanentlyInvalidatedException`, `UserNotAuthenticatedException`
after retry, `UnrecoverableKeyException`, a missing alias, an AEAD tag failure on
unwrap, or a blob version the app cannot read.

If only `WK_SYNC` is lost, routine sync stops but `blob_sync` can be re-created
after a `WK_ADMIN` authentication, without discarding the identity. If only
`WK_ADMIN` is lost, routine sync may continue with `blob_sync`, but pairing,
export, revocation, and re-keying are unavailable until re-pairing. If both are
lost, the identity is lost.

Behavior when no usable wrapping key remains (both lost, or the surviving key
cannot re-wrap):

1. Do not create a new wrapping key under the same alias and silently continue.
2. Zero the in-memory material and mark the identity `LOST` in durable state.
3. Delete the undecryptable blob after recording a non-sensitive diagnostic.
4. Require re-pairing at the scooter. Generate a new `phone_id` and a new
   identity keypair, or use the scooter-authorized re-register path if the
   scooter still holds the old public key. Do not reuse the old `phone_id` with
   a new key unless the scooter's registration explicitly replaces it.
5. The scooter keeps the old phone in its paired set, so the reclaim watermark
   stays at the old phone's cursor (possibly 0) until the user revokes it. The
   app should tell the user to revoke the lost phone at the scooter.
6. History is restored only from the user's encrypted export with its recovery
   secret, never from the lost identity key.

Fail closed: a corrupt or unreadable blob is treated as a lost identity, never
as an absent one that could be re-initialized and resurrected.

### 6.7 Zeroization

**Status: proposal - requires independent security review.**

- Use mutable `ByteArray` for secrets. Overwrite with zeros in `finally` after
  use (`java.util.Arrays.fill`).
- Never put a secret in a `String`, a `toString` result, a log line, an exception
  message, or a serialized state file.
- Avoid unnecessary copies. The current `SodiumCrypto` returns fresh arrays;
  callers should zero the inputs and outputs they own as soon as the derivation
  is complete.
- The JVM cannot guarantee zeroization: the garbage collector may copy objects,
  and there is no portable `mlock`. Document zeroization as best effort. Do not
  claim that a secret is unrecoverable from process memory.
- Do not enable heap dumps in release builds (`android:debuggable="false"`, no
  `dumpHprof`), and exclude secrets from crash reports.
- Keystore key material is non-exportable and is not zeroized by the app; it is
  deleted only when the alias is deleted.

### 6.8 Head unit differences

**Status: proposal - requires independent security review.**

The scooter head unit has no user-authentication factor and is physically
accessible. Its identity key SHOULD still be wrapped by a hardware-backed
Keystore key without `setUserAuthenticationRequired` (and without
`setUnlockedDeviceRequired` if the unit has no secure lock screen), because
requiring an unlock would break unattended sync. Physical access is the dominant threat and
is already the pairing ceremony's authorization model. Backup exclusion and
fail-closed key-loss behavior still apply; key loss requires re-pairing the
phone as well.

### 6.9 Policy test hooks

These are conformance tests, not cryptographic known-answer tests (§8.3).

- Wrap/unwrap round trip; AAD mismatch, wrong alias, truncated blob, and wrong
  version all fail closed.
- StrongBox requested and available; fallback recorded when unavailable.
- Auth-required unwrap fails before authentication, succeeds in the window, and
  fails after expiry.
- Biometric enrollment invalidation produces a lost identity, not a silent
  re-key.
- Backup rules exclude the expected paths (manifest and rules parsing test).
- Secrets never appear in logs, `toString`, or serialized state.
- Deleting the Keystore alias triggers the re-pair flow and does not reuse the
  old `phone_id` silently.

### 6.10 Cross-cutting implementation traps

**Status: proposal - requires independent security review.**

These are specification requirements, not code changes in this repository.

- **Constant-time comparison.** Every tag, authenticator, MAC, and carried hash
  comparison (`tag_s`, `tag_p`, `tag_ok`, `tag_d`, `tag_r`, `ack_authenticator`,
  `receipt_authenticator`, `batch_meta_hash`) MUST use
  `MessageDigest.isEqual` or an equivalent constant-time routine.
  `ByteArray.contentEquals`, `==`, and early-exit loops are forbidden for
  secret-dependent comparisons.
- **Strict TLV accessors.** Accessors MUST require the exact tag and the exact
  width: `u16` is 2 bytes, `u32` is 4 bytes, `u64` is 8 bytes. They MUST reject
  missing tags, duplicate tags, unknown tags, trailing bytes, and non-canonical
  length encodings. The existing `OlaTlv.uintOf` accepts 1..8 bytes and is not
  strict enough for protocol fields; a strict wrapper is required.
- **Recursive strict decoding.** Nested messages (`ack_segments`, each
  `segment_i`, `batch_meta`, `envelope`, pairing transcripts) MUST be decoded
  with `OlaTlv.decode` and bounded depth and size. Ad-hoc slicing of a byte
  array is forbidden.
- **Verify before side effects.** No cursor, replay set, token, or pairing
  record is changed before the relevant tag verifies.
- **Uniform failure.** A tag failure returns one error and does not reveal which
  field or byte failed.
- **Length before allocation.** Check declared lengths against the input size
  and protocol maximum before allocating.
- **No secrets in diagnostics.** No private key, shared secret, derived key,
  token, or plaintext digest preimage appears in logs, exceptions, or
  `toString`.

---

## 7. Forward secrecy and ratchet (open decision)

**Status: proposal - requires independent security review.**

`SECURITY_CONTRACT.md` notes that the batch key includes a static-static DH. The
correct exposure is asymmetric:

- **Phone identity key compromised alone:** the attacker has `phone_ik_priv`,
  sees `B_e` in every envelope, and knows `scooter_ik_pub`. It computes
  `dh_e = DH(phone_ik_priv, B_e)` and `dh_s = DH(phone_ik_priv, scooter_ik_pub)`,
  so it decrypts every batch addressed to that phone. The ephemeral does not
  help.
- **Scooter identity key compromised alone:** the attacker has
  `scooter_ik_priv` and can compute `dh_s`, but not `dh_e` without `b_e` or
  `phone_ik_priv`. The ephemeral protects this case.
- **Batch ephemeral `b_e` compromised alone:** the attacker can compute `dh_e`
  but not `dh_s`. Protected.
- **Both identity keys compromised:** all recorded batches are exposed.

| | Option A: keep static-static + ephemeral (v1) | Option B: prekey/ratchet |
|---|---|---|
| Phone identity key compromised alone | **Broken for every batch to that phone**: `dh_e` from public `B_e` and `dh_s` from the scooter public key | Past batches protected only if ratchet state was deleted; current and future batches at risk |
| Scooter identity key compromised alone | Protected by the ephemeral DH | Protected |
| Batch ephemeral key compromised alone | Protected (no `dh_s`) | Protected |
| Both identity keys compromised later | Recorded batches decrypted | Past messages protected if the ratchet state is deleted |
| Post-compromise security | None | Yes, after a ratchet step |
| Complexity | Low | High: prekey distribution, skipped-key handling, out-of-order batches, state backup |
| Availability | Simple retries | Ratchet state must survive crashes and multi-phone delivery |
| Fit with the current relay model | Good | Needs careful design so the relay stays opaque |

**Recommendation: Option A for v1 only with an explicit, bounded risk
acceptance; otherwise design Option B before long retention.** The relay retains
ciphertext for 72 hours by default, and the phone stores plaintext history. The
main long-term exposure is an adversary who archives ciphertext and later
obtains the phone identity key.

**Proposed v1 risk acceptance (decision input; requires human sign-off).**
The relay is untrusted and can copy ciphertext. A TTL bounds an honest relay's
storage, not an adversary's archive: anyone who records the ciphertext keeps the
phone-identity-compromise exposure indefinitely. Accept Option A only if all of
the following hold:

1. The relay's configured TTL is capped at 72 hours, and the threat model
   explicitly accepts that a compromised or curious relay, or any network
   observer, may archive ciphertext beyond it. Archival is not assumed away; if
   archival is in scope, the phone-key exposure is permanent for archived
   batches and Option A is not acceptable.
2. The phone identity key is hardware-protected and is rotated by re-pairing.
3. Phone compromise is already treated as equivalent to history compromise, so
   phone-key compromise adds no new confidentiality loss.
4. Scooter-key compromise alone remains an explicitly mitigated case.

Otherwise, a ratchet is required before any long-term ciphertext retention or
archival. A middle ground is periodic identity-key rotation and a shorter relay
TTL, which reduce the exposure window without a full ratchet. The confidentiality
lifetime requirement is an open question (§10, Q7).

---

## 8. Required test vectors

All expected outputs MUST be generated by an independently checked
implementation and verified by a second implementation before they become
normative. No expected ciphertext is hand-entered. Fixtures are stored as
versioned hex files with the exact input, the exact output, and the label of the
construction.

### 8.1 Existing vectors to keep

- X25519 RFC 7748 §5.2 vectors 1 and 2 (`X25519Rfc7748KatTest`).
- ChaCha20-Poly1305 RFC 8439 §2.8.2 (`ChaCha20Poly1305Rfc8439KatTest`).
- BLAKE2b RFC 7693 `"abc"` and the keyed vector already in
  `CryptoPrimitivesTest`.
- OLATLV1 golden encodings (`OlaTlvGoldenTest`), including tag-order and
  maximum-field rejections.

### 8.2 Common fixture inputs

Every value below is literal hex or an exact string. Derived values (public
keys, shared secrets, session keys, tags, digests, ciphertexts) are named
fixture outputs: they are generated by two independent implementations and
stored in the fixture file. No expected cryptographic value is hand-entered,
per `SECURITY_CONTRACT.md`.

```text
scooter_id        = 000102030405060708090a0b0c0d0e0f
phone_id          = 101112131415161718191a1b1c1d1e1f
relay_id          = 202122232425262728292a2b2c2d2e2f
pairing_id        = 303132333435363738393a3b3c3d3e3f
queue_epoch       = 505152535455565758595a5b5c5d5e5f
scooter_ik_priv   = 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
phone_ik_priv     = 606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f
relay_ik_priv     = 808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
b_e               = a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf
scooter_eph_priv  = c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf
phone_eph_priv    = e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff
nonce             = 12131415161718191a1b1c1d
token             = 22232425262728292a2b2c2d2e2f3031
challenge         = 32333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f5051
device_nonce      = 52535455565758595a5b5c5d
relay_nonce       = 62636465666768696a6b6c6d
nonce_s           = 72737475767778797a7b7c7d
nonce_p           = 82838485868788898a8b8c8d
nonce_ok          = 92939495969798999a9b9c9d
batch_id_1        = f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff
batch_id_2        = 0f0e0d0c0b0a09080706050403020100
batch_id_3        = 1f1e1d1c1b1a19181716151413121110
plaintext_1       = 0102030405060708
plaintext_2       = 1112131415161718
plaintext_3       = 2122232425262728
envelope_version  = 00000002
protocol_version  = 00000001
ack_base_initial  = 0000000000000000
qr_host_utf8      = 3139322e3136382e32392e3933
qr_port           = 223e
qr_relay_origin   = 68747470733a2f2f72656c61792e6578616d706c652e636f6d
qr_expires_u64    = 000000006b49d23c
issued_at_ms      = 000001a3185c5000
expires_at_ms     = 000001a3185cc530
role_scooter      = 0001
role_phone        = 0002
kind_telemetry    = 00000001
kind_gap          = 00000002
```

`qr_host_utf8` decodes to `192.168.29.93`, `qr_relay_origin` decodes to
`https://relay.example.com`, `qr_port` is 8766, and `qr_expires_u64` is
1800000060. Every public key is derived from its private key by X25519 base
multiplication and recorded as a fixture output. No value is left as "fixed" or
"..." in a fixture file.

### 8.3 New vector groups

**TV-1: label and KDF separation (per label).**
For each label `L` in §1.3, with key
`K = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` and
`M_L = OLATLV1(tag 1: text L, tag 2: bytes 000102030405060708090a0b0c0d0e0f)`,
assert `MAC(K, M_L) == fixture["TV-1.<L>.mac"]`, where `<L>` is the literal label
string (for example `TV-1.ola-ack-mac-v1.mac`). One fixture entry per label is
mandatory; a missing label fails the test. Also assert all per-label outputs are
distinct. The per-label vectors catch two labels that produce the same output;
they do not catch a label constant wired into the wrong construction. Add a
static check: every label constant in `ProtocolLabels` is referenced by exactly
one construction site, no construction uses a string literal in place of its
constant, and a constant referenced twice or not at all fails the build. The
expected MACs are deliberately not hand-written here: `SECURITY_CONTRACT.md`
forbids hand-entered expected ciphertext. The fixture generator emits one
full-hex value per label, and the test asserts each one.

**TV-2: pairing direction separation and `PairOk`.**
Use the common block, the QR fields above, and the four pairing keys
(`scooter_ik_priv`, `phone_ik_priv`, `scooter_eph_priv`, `phone_eph_priv`),
`token`, `pairing_id`, `nonce_s`, `nonce_p`, and `nonce_ok`.
Record: `scooter_ik_pub`, `phone_ik_pub`, `scooter_eph_pub`, `phone_eph_pub`,
`T`, `dh_e`, `dh_s`, `k_hs`, `k_s2p`, `k_p2s`, `k_ok`, `tag_s`, `tag_p`,
`pairing_attempt_id`, `tag_ok`, and the exact `PairOk` bytes.
Negative: `tag_s` under `k_p2s` fails; `tag_p` under `k_s2p` fails; `tag_s` from
session A in session B fails; `PairOk` from session A replayed in session B
fails because `T` differs; `tag_p` with `tag_s` removed from the AAD fails;
`PairOk` with a wrong `pairing_id` fails; token consumed only after `tag_p`
verifies; a retried identical `PairComplete` returns byte-identical `PairOk`; a
different `tag_p` returns `already_used` and no `PairOk`; a retransmitted
`PairChallenge` is byte-identical (a changed `nonce_s` for the same `T` is
rejected); a phone that crashed after computing `tag_p` but before persisting
`(nonce_p, tag_p, pairing_attempt_id)` cannot retry, and the scooter returns
`already_used` with no `PairOk`; a `nonce_s` of 11 or 13 bytes is rejected; a
duplicate tag or trailing bytes in `aad_s`/`aad_p`/`aad_ok` is rejected.

**TV-3: relay authentication, both roles.**
Use the common block. Run once with `role_code = role_scooter`,
`device_id = scooter_id`, `device_ik_priv = scooter_ik_priv`, and once with
`role_code = role_phone`, `device_id = phone_id`,
`device_ik_priv = phone_ik_priv`. The relay uses `relay_ik_priv` and
`relay_id`; the exchange uses `challenge`, `device_nonce`, `relay_nonce`,
`issued_at_ms`, `expires_at_ms`, and `protocol_version`.
Record: `relay_ik_pub`, `device_ik_pub`, `dh_auth`, `auth_transcript_d`,
`k_d2r`, `tag_d`, `auth_transcript_r`, `k_r2d`, `tag_r` for each role.
Negative: `tag_r` checked as `tag_d` fails; swapped role code fails; replayed
`(challenge, device_nonce)` is rejected; expired challenge is rejected; a
far-future challenge (`expires_at = now + 1 hour`) is rejected; reused
`device_nonce` is rejected; a bogus `tag_d` with a chosen `device_nonce` must
not insert that nonce into the replay set, and a later valid authentication with
the same nonce must succeed; wrong `relay_pub` fails; all-zero DH is rejected;
one-bit tag flip fails; `issued_at` encoded as `u32` instead of `u64` is
rejected.

**TV-4: phone ack.**
Use the common block, `pairing_id`, `queue_epoch`, both identity keys,
`protocol_version`, `ack_base_initial`, and three segments:

1. telemetry, `1..2`, `batch_id_1`, plaintext `plaintext_1`;
2. scooter gap, `3..5`, `batch_id_2`, plaintext `plaintext_2`;
3. telemetry, `6..8`, `batch_id_3`, plaintext `plaintext_3`.

`payload_digest_i` is a fixture output of
`MAC(k_evidence, OLATLV1("ola-ack-payload-digest-v1", batch_id_i, plaintext_i))`.
`through_sequence = 8`, `segment_count = 3`.
Record: `k_evidence`, `payload_digest_1..3`, exact `ack_segments` bytes,
`ack_segments_hash`, `ack_transcript`, `ack_transcript_hash`, `dh_ack`,
`k_ack_root`, `k_ack`, `ack_authenticator`.
Negative: `segment_count = 0`; a straddling segment (stored cursor inside a
segment); kind mismatch (telemetry segment for a gap ledger entry or vice
versa); a gap range not in the ledger; a `batch_id` never sent; a wrong
`payload_digest`; out-of-order segments; overlapping segments; a hole (first
segment starts at 2); `through_sequence` not equal to the last segment; a
`previous_through_sequence` above the scooter cursor; a wrong `pairing_id`, P,
`queue_epoch`, phone key, or scooter key; a one-bit tag flip; a replay of an old
ack leaves the cursor unchanged (`ack_idempotent`); a lower ack is
`ack_regression` and never advances; an old `pairing_id` ack is rejected; a
retry after `ack_base` changed resends the stored envelope with the old base and
is not re-sealed (an ack built with the new base fails the tag because the base
is in `ack_segments` and `ack_transcript`); 33 segments are rejected; a
duplicate `batch_id` is rejected; an ack beyond the relay delivery ceiling is
`invalid_ack`; an ack for a revoked phone is ignored; a `u64` encoded as 4 bytes,
a duplicate tag, trailing bytes, or a nested segment with bad magic is rejected;
a repeated `B_e` with the same AAD but different plaintext is `integrity_failure`
and is never re-encrypted.

**TV-5: batch envelope and nonce.**
Use the common block, `batch_id_1`, both identity keys, `b_e`, `nonce`,
`plaintext_1`, `envelope_version`, `first = 1`, `last = 8`,
`kind = telemetry`, `ack_base_initial`, and `queue_epoch`.
Record: `B_e`, `batch_meta`, `batch_meta_hash`, `aad`, `dh_e`, `dh_s`, `k_b`,
`ciphertext_aead`, exact `envelope` bytes, and the keyed `payload_digest`.
Negative: an outer/inner metadata mismatch is `batch_metadata_mismatch` before
decryption because the carried `batch_meta_hash` no longer matches the rebuilt
`batch_meta`; altering an outer field and the envelope fields but not the hash
is a mismatch; altering the hash to match those altered fields also changes the
AAD and fails the tag; a flipped `B_e`, nonce, or ciphertext fails the tag; a retry returns
identical envelope bytes; the same `batch_id` with different plaintext and a
persisted envelope triggers `integrity_failure` and is not re-encrypted; a
different `batch_id` yields a different key; a repeated `B_e` is rejected even
if the nonce differs; a repeated nonce under a different `batch_id` is rejected
by the LRU; all-zero DH is rejected; an unsupported `envelope_version` is
rejected without best-effort decryption; a `u32`-encoded `ack_base`, or a 15-
or 17-byte `queue_epoch`, is rejected.

**TV-6: gap and cursor interaction.**
A scooter gap batch advances the cursor only after decryption and durable
recording; a relay `DeliveryGap` never changes `A_phone`, `A_relay`, or `W`; a
gap wholly above `A_phone + 1` is held; a gap overlapping a telemetry batch is
rejected under the current G5 rule; a gap segment in the ack evidence must match
a gap ledger entry. A gap plaintext digest that does not match the scooter's
recorded digest is `ack_evidence_mismatch`.

**TV-7: multi-phone watermark.**
Two phones with different acks: `W = min(A_phone)`. Revoking one phone removes it
from the set. A relay assertion never changes `W`. A lost phone with cursor 0
holds `W` until revoked. An ack from a revoked phone is ignored with a metric and
does not change `W`.

**TV-8: queue epoch and rollback.**
A batch with the current `queue_epoch` is accepted. A batch with an unseen epoch
freezes acking; no cursor advances until the user re-pairs or confirms the new
lineage. A previously seen but non-current epoch (restored scooter backup) is
refused: no ack, no local deletion, re-pair surfaced. An ack carrying an old
epoch is `ack_queue_epoch_mismatch`. Phone metadata is retained per epoch and
never merged. A scooter that restores an old state cannot drive the phone
backwards or forwards without a new confirmation.

### 8.4 Cross-implementation rules

- The Kotlin protocol module, the phone implementation, and the relay
  implementation must produce identical bytes for TV-1 to TV-8 where they
  implement the operation.
- Fixtures include the full OLATLV1 input and output, not just a final tag.
- A fixture is normative only after two independent implementations agree.
- Every negative case asserts the exact error code, not just "fails".
- No fixture contains an ellipsis, "fixed", "TBD", or a placeholder. Derived
  values are present as named outputs with full hex.
- TV-1 has one entry per label in §1.3; a label without an entry is a test
  failure.

### 8.5 Fixture file format

```text
# name: TV-4-ack-contiguous
# construction: ola-ack-v1
# status: proposal
# input.scooter_id: 000102030405060708090a0b0c0d0e0f
# input.phone_id: 101112131415161718191a1b1c1d1e1f
# input.queue_epoch: 505152535455565758595a5b5c5d5e5f
# negative.ack-regression.error: ack_regression
```

Every `output` and `input` line carries a complete value: an even number of
lowercase hex digits, or an exact quoted UTF-8 string. The fixture generator
fills the values; a file containing an ellipsis, `TBD`, or a partial value is
invalid.

---

## 9. Ordered `sync.proto` changes (described, not applied)

These are additive within `ola.sync.v1`. No field number is changed, removed, or
reused. Comments must not imply that a construction is approved.

1. **`PairingFrame`**: add `PairOk ok = 5;`. Keep variants 1-4.
2. **New `message PairOk`**: `bytes nonce = 1; bytes confirmation_tag = 2;
   bytes pairing_id = 3;`. Comment: authenticated final scooter confirmation;
   `pairing_id` is scooter-assigned and bound into later acks.
3. **`PairChallenge`**: no wire change. Update the comment to name `nonce` as
   `nonce_s` and `confirmation_tag` as `tag_s` under the direction-separated
   scooter-to-phone key.
4. **`PairComplete`**: no wire change. Update the comment to say the tag is
   under the phone-to-scooter key and binds `tag_s`.
5. **`PairResult`**: no wire change. Comment that `paired = true` reports token
   consumption, while success is only final when the phone verifies `PairOk`.
6. **`RelayChallenge`**: add `uint64 issued_at_unix_ms = 3;`
   `uint64 expires_at_unix_ms = 4;`. Comment: single-use, bound into the relay
   auth transcript.
7. **`RelayAuthentication`**: no new field. `challenge_response_nonce = 1` is
   the 12-byte `device_nonce`; update its comment. Do not add a second nonce
   field.
8. **New `message RelayAuthConfirm`**: `bytes relay_nonce = 1;
   bytes confirmation_tag = 2;`. Comment: relay-to-device confirmation under the
   direction-separated relay key; routing authentication only.
9. **`ScooterCommand`**: add `RelayAuthConfirm relay_auth_confirm = 5;`.
10. **`PhoneDelivery`**: add `RelayAuthConfirm relay_auth_confirm = 4;`.
11. **`StoredAck`**: add `bytes ack_segments = 4;`. Update the
    `ack_authenticator` comment: 32-byte keyed-BLAKE2b-256 MAC under the ack key;
    `ack_segments` is canonical OLATLV1 and is bound by the authenticator.
12. **`PhoneStored`**: add `bytes ack_segments = 4;`. Comment: relay-visible
    plaintext forwarded byte-identically from `StoredAck`; the relay must not
    parse or re-encode it.
13. **New `message AckAccepted`**: `bytes phone_id = 1; uint64 through_sequence
    = 2; bytes receipt_authenticator = 3;`. Comment: authenticated ack receipt;
    routing only; not deletion authority.
14. **`ScooterFrame`**: add `AckAccepted ack_accepted = 6;`.
15. **`PhoneDelivery`**: add `AckAccepted ack_accepted = 5;`.
16. **`EncryptedBatch`**: no new field. Update the `ciphertext` comment: it is
    the `ola-batch-envelope-v1` OLATLV1 envelope carrying `B_e`, the 12-byte
    nonce, the seal-time `ack_base_sequence`, `queue_epoch`, `batch_meta_hash`,
    and the AEAD output; the relay must not parse it.
17. **`ScooterHello` / `PhoneHello`**: no change. The identity public key remains
    a 32-byte X25519 key.
18. **`RegisterPhone` / `RevokePhone` / `PhoneRegistrationResult`**: no change.
    `pairing_id` and `queue_epoch` are not top-level proto fields, but
    `ack_segments` is relay-visible plaintext and contains both (§2.8); the
    relay must not interpret them. `queue_epoch` in the batch envelope is
    inside ciphertext.

### 9.1 Required contract changes (not `sync.proto`)

These must be added to `CONTRACT_SPEC` §7 before the constructions are
implemented. Scooter-local codes are not delivered to the phone in v1; relay or
device codes may be delivered through trailer metadata where the stream
direction allows it.

| Code | Class | Emitted by | Visibility | Meaning |
|---|---|---|---|---|
| `ack_idempotent` | metric, not an error | Scooter | Local | `through_sequence == stored cursor`; ignored |
| `ack_regression` | Metric for that ack (not an error) | Scooter | Local | `through_sequence < stored cursor`; never advances |
| `ack_previous_ahead` | Terminal for that ack | Scooter | Local | `previous_through_sequence > stored cursor` |
| `ack_evidence_mismatch` | Terminal for that ack | Scooter | Local | Segment does not match the ledger |
| `ack_queue_epoch_mismatch` | Terminal for that ack | Scooter | Local | Ack epoch is not the current epoch |
| `ack_receipt_invalid` | Terminal for that receipt | Phone | Local | `AckAccepted` MAC or transcript mismatch |
| `auth_challenge_expired` | Terminal | Relay or device | Trailer/metadata where available | Challenge outside its time bounds |
| `auth_replay` | Terminal | Relay or device | Trailer/metadata where available | Reused challenge or device nonce |
| `pair_attempt_expired` | Terminal | Phone | Local | `PairOk` journal entry expired |
| `pair_ok_required` | Terminal | Phone | Local | No verified `PairOk`; pairing not complete |

`ack_authentication_failed` already exists. Add the labels in §1.3 to
`ProtocolLabels`, and extend `CONTRACT_SPEC` §3.5 and §10.

---

## 10. Open questions for a human security reviewer

1. **MAC vs signature for acks (B-1).** Is a DH-based MAC sufficient forever, or
   is there a future need for acks to be verifiable outside the scooter (audit,
   export, dispute)? If yes, a separate Ed25519 key is required; an X25519-to-
   Ed25519 conversion is not proposed.
2. **Ack evidence and supersession (H-3).** Is the per-batch segment list the
   right v1 choice, or is the O(1) chain acceptable once the ledger is proven to
   be exact? If a gap supersedes an outstanding telemetry batch, is accepting
   either segment kind sound, or should the scooter forbid the overlap?
3. **Ack receipt and phone retention.** Is `AckAccepted` (§2.9) the right proto
   addition, or should the receipt travel in-band on the existing stream? How
   long must the phone retain segment metadata after it compacts payloads, and
   what is the recovery path when that journal is lost?
4. **`PairOk` atomicity (PA-6).** Can the consumed token, the phone record, and
   the cached `PairOk` be committed in one durable transaction, or is a
   pairing-status query needed? What is the retry window?
5. **Relay challenge freshness (H-2/RE-2).** Is a wall-clock `issued_at`/
   `expires_at` acceptable given clock skew, or should the challenge be bound
   only to the stream and a device nonce? Is the relay confirmation mandatory
   before the device uploads any batch, or only before it accepts any relay
   command?
6. **Identity key reuse.** The same X25519 identity scalar is used for pairing,
   batch, ack, and relay DH under different labels. Is domain separation enough,
   or should the identity be stored as a seed from which purpose-specific
   X25519 keys are derived and registered? The latter needs a registration
   protocol for the extra public keys.
7. **Forward secrecy (ratchet).** What is the required confidentiality lifetime
   for recorded relay ciphertext? Is the static-static exposure an accepted v1
   risk, or is a prekey/ratchet design required before production? Does periodic
   identity rotation suffice?
8. **Keystore policy (CR-3).** Is the `WK_SYNC` / `WK_ADMIN` split sufficient, or
   should background sync use a separate scoped sync key rather than the
   identity key? Is a 60-second auth window right for `WK_ADMIN`? What is the
   acceptable behavior when StrongBox is unavailable? Is the head unit's
   no-auth policy acceptable given physical access?
9. **Relay visibility.** It is now explicit that `ack_segments` is relay-visible
   plaintext. Confirm that the leaked metadata (per-batch ranges, kinds, random
   batch IDs, queue epoch, pairing ID, keyed digests) is acceptable, and whether
   it should be minimized further.
10. **Multi-phone and loss.** Is there an automatic inactivity policy for a
    permanently absent phone, or only manual revocation (Q3 in
    `CONTRACT_SPEC`)? How is a lost phone's identity revoked without letting the
    relay assert it?
11. **Queue epoch and restore.** Does the "freeze and require confirmation on
    epoch change" rule give the right UX and safety? How is a new epoch
    confirmed: re-pair only, or an authenticated user action? What happens when
    the phone has seen an epoch that the restored scooter no longer has? A
    same-epoch restore is not detectable by `queue_epoch` alone; what independent
    signal (backup generation, cursor digest, operator confirmation) is
    required?
12. **Error classification.** Are the classes in §9.1 right? Should
    `ack_evidence_mismatch` or `ack_regression` ever be relay-visible? Should a
    repeated evidence failure terminate the phone's stream or only raise a
    metric?
13. **Fixture governance.** Who owns the normative vector set, where is it
    stored, and how is it versioned across the three repositories?
14. **Segment cap and throughput.** Is 32 segments per ack and one chunk per
    base workable, or should a segment be allowed to summarize a contiguous run
    (for example with a sub-chain root) before the receipt exists?
15. **Pairing key derivation and suite negotiation.** Is label-only derivation
    of `k_s2p`, `k_p2s`, and `k_ok` from `k_hs` sufficient, or should each
    derivation re-bind `T`, `S_e`, and `P_e`? The QR has no crypto-suite
    negotiation; how should the `-v2` labels be versioned against `v=1` QRs?

---

## 11. Changes made in this revision

All changes remain proposals requiring independent review.

- **Forward secrecy (§7):** corrected the exposure table. Phone identity key
  compromise alone now correctly shows that `dh_e` (from public `B_e`) and
  `dh_s` (from the scooter public key) are both recoverable, so it decrypts every
  batch to that phone; only scooter identity compromise is mitigated by the
  ephemeral. Added a proposed v1 risk acceptance with four conditions. Made the
  minimal matching correction in `SECURITY_CONTRACT.md`.
- **Ack checkpoint and fallback (§2.4, §2.6, §2.9):** the phone now anchors on
  `ack_base_verified` and never depends on `ack_previous_ahead` being delivered.
  Added the authenticated `AckAccepted` receipt as the proposed way to unblock
  chunking, plus `ack_idempotent` (equal) and `ack_regression` (lower) as named
  local codes.
- **Rollback semantics (§2.4, §2.5, §5.2):** added `queue_epoch` to the batch
  envelope and ack transcript. An unseen epoch freezes acking; a previously seen
  non-current epoch is treated as a scooter rollback and refused. Phone metadata
  is retained per epoch and never merged.
- **Envelope and B6 (§5.2):** the envelope now carries `batch_meta_hash`, so the
  pre-decryption check compares a scooter-produced hash instead of rebuilding
  it from the same outer fields. `ack_base_sequence` and `queue_epoch` are frozen
  at seal time. Added single-writer `batch_id` allocation, `(B_e, nonce)` reuse
  tracking, and qualified the plaintext-digest assertion after compaction.
- **Keyed evidence (§2.3, §2.4):** `payload_digest` is now
  `MAC(k_evidence, ...)`, so the relay cannot confirm guessed plaintext offline.
- **Keystore (§6.1, §6.2, §6.4, §6.6, §6.10):** split wrapping into `WK_SYNC`
  (background decrypt and ack, no user auth) and `WK_ADMIN` (pairing, export,
  revocation, re-keying, user auth). Mandated provider-generated GCM IVs and
  documented constant-time comparison, strict width-checked TLV accessors,
  recursive strict decoding, and the data-loss consequence of a single
  auth-required key.
- **Relay authentication (§3.3, §3.4):** replay-set insertion only after tag
  verification, bounded LRU sets, `device_id` to key binding before `tag_d`,
  and far-future challenge-expiry rejection.
- **Pairing (§4.3, §4.6):** byte-identical `PairChallenge` retransmission and
  phone-side persistence of the full pairing attempt record for Option B.
- **Registry (§1.3, §9.1):** added `PAIR_ATTEMPT`, `ACK_EVIDENCE_KEY`,
  `ACK_PAYLOAD_DIGEST`, `ACK_ACCEPTED`, and `ACK_ACCEPTED_MAC`, plus the required
  contract error codes.
- **Vectors (§8):** replaced placeholders with full-hex common inputs, made
  TV-1 assert one fixture entry per label, and added negatives for TLV
  width/canonicality, `PairOk` cross-session replay, `PairChallenge`
  retransmission, crash without a persisted `tag_p`, `segment_count = 0`,
  straddling segments, kind mismatch, stale-equal versus lower acks, old
  `pairing_id`, retry after an `ack_base` change, repeated `B_e` with different
  plaintext, far-future relay challenge expiry, and nonce insertion before
  verification.
- **Relay visibility (§2.8, §10 Q9):** stated explicitly that `ack_segments` is
  relay-visible plaintext and resolved the earlier confidentiality claim.

### Final revision (second review)

- **WK capability separation (§6.1, §6.4):** softened the claim. Both blobs hold
  the same `IK_priv`, so `WK_SYNC` compromise yields the identity. `WK_ADMIN`
  gates administrative workflows by app-layer policy, not by a cryptographic
  capability boundary. A true split would need a distinct admin subkey
  registered with the scooter.
- **Ack receipt (§2.4, §2.9):** `AckAccepted` is now a MUST before deployment,
  and the scooter MUST send it after durably committing `A_phone`. Documented
  the eviction/loss path if it is omitted.
- **Same-epoch restore (§2.4, §10 Q11):** removed the overclaim that a restore is
  always detectable. A same-epoch restore is indistinguishable from normal
  operation and remains an open residual risk.
- **Forward-secrecy risk acceptance (§7):** condition 1 now states that an
  untrusted relay or observer can archive ciphertext beyond any TTL, so the
  phone-key exposure is permanent for archived batches. Archival is explicitly
  accepted, or Option A is rejected.
- **TV-1 (§8.3):** kept the per-label vectors and added a static check that each
  label constant is referenced by exactly one construction site. Corrected the
  claim about what the KDF vectors alone catch.
- **Wording and consistency:** H-3 now states the C10 limit (the phone knew the
  plaintext digest, i.e. it decrypted at some point); §2.6 commits the cursor and
  ledger in one durable transaction; §9 item 18 now aligns with §2.8 on
  `ack_segments` visibility; `ack_regression` is a metric, not a terminal error;
  the relay prefers a configured/pinned scooter key with TOFU only as fallback;
  and the QR `v=1` versus `-v2` pairing-label negotiation gap is recorded.

## 12. Remaining open questions (short list)

The full list is §10. The items that most need a human decision are:

1. MAC versus signature for acks.
2. Forward-secrecy acceptance given that a relay can archive ciphertext.
3. Whether a true admin capability split (a distinct registered subkey) is
   required, or the softened policy statement is enough.
4. Pairing crypto-suite negotiation (`v=1` QR versus `-v2` labels).
5. An independent signal for same-epoch scooter restores.
