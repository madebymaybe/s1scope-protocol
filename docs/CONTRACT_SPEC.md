# Contract specification: framing, transport, and lifecycle semantics

**Status:** design specification for review.

This document is normative for the framing, transport, versioning, lifecycle,
acknowledgement, gap, error, quota, and schema-evolution semantics of the
scooter–relay–phone sync contract. It is derived from
`ScooterRelay`, `PhoneRelay`, and `LocalPairing` in
`scooter-service/app/src/main/proto/sync.proto` (package `ola.sync.v1`),
`docs/ARCHITECTURE.md`, `docs/SECURITY_CONTRACT.md`, and
`docs/adr/0001`–`0004`.

It does **not** write implementation code or approve the cryptographic proposal.
`SECURITY_CONTRACT.md` is a proposal that still requires independent review and
cross-platform test vectors; every cryptographic construction is marked
**pending security review** below and is not settled here. The placeholder
fields added to `sync.proto` are framing only and choose no construction. Where this document and `sync.proto` disagree on wire shape,
`sync.proto` wins; where they disagree on semantics, this document wins until
superseded.

Normative keywords **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and
**MAY** are used as defined in RFC 2119/8174. Defaults labelled *tunable* are
policy values, not protocol constants.

---

## 1. Layers and terminology

Three independent version axes exist. They are deliberately not conflated.

| Axis | Name | Carrier | Direction | Relay visibility | Authority |
|---|---|---|---|---|---|
| **P** | Protocol / framing | `ScooterHello.protocol_version`, `PhoneHello.protocol_version` (`uint32`) | Relay and both endpoints | Visible; negotiated | Relay and endpoints |
| **E** | Envelope | `EncryptedBatch.envelope_version` (`uint32`) | Scooter ↔ phone | Forwarded; relay MUST NOT interpret | Scooter and phone |
| **L** | Payload | First logical field of the decrypted plaintext | Scooter ↔ phone | Never visible | Scooter and phone |

Terms:

- **Device identity**: the `scooter_id` or `phone_id` (16 bytes per
  `SECURITY_CONTRACT.md`) plus its X25519 identity public key. The relay
  authenticates a device identity per stream.
- **Sequence space**: the per-scooter `uint64` record counter. Sequence `0` is
  reserved and means "nothing"; the first record is `1`.
- **Batch**: one `EncryptedBatch`. It covers the inclusive range
  `[first_sequence, last_sequence]` and is addressed to one phone.
- **Phone ack cursor** `A_phone[scooter, phone]`: the highest contiguous
  sequence the phone has durably stored, or that is covered by a
  scooter-authenticated gap record the phone has verified and durably recorded.
  It is produced and authenticated by the phone and is the only cursor that may
  authorize deletion. Initial value `0`.
- **Relay ack view** `A_relay[scooter, phone]`: the cursor value the relay last
  received and forwards. It is routing state only: untrusted, not evidence of
  authenticity, and never sufficient to delete records. Initial value `0`.
- **Highest accepted** `H[scooter]`: the greatest `last_sequence` the relay has
  durably accepted for a scooter.
- **Reclaim watermark** `W[scooter]`: the minimum of `A_phone` across every
  phone the scooter must serve, computed and held by the scooter. The scooter
  may delete local records at or below it. Only verified phone acks and
  scooter-authenticated gap records may advance it.

`LocalPairing` and its `PairingFrame` messages are a local-network ceremony;
their message semantics are cryptographic and are **pending security review**.
This document covers only `ScooterRelay` and `PhoneRelay`.

### 1.1 Relay trust boundary (routing-only)

Per ADR-0004 the relay is **untrusted** for data authenticity, deletion
authorization, and loss assertion. It **may** route messages, temporarily store
opaque ciphertext, deduplicate exact retries, and enforce TTL and quota. These
are normative consequences:

- **T1.** A phone's durable-storage acknowledgement MUST be authenticated
  end-to-end to the scooter and verifiable by the scooter under the phone's
  identity key. The relay forwards it opaquely and MUST NOT synthesize, alter,
  or substitute it. The exact construction is **pending security review** and
  is not chosen by this document or by `sync.proto`.
- **T2.** Only a scooter-authenticated gap record (a gap record decrypted from a
  `BATCH_KIND_GAP` batch) may advance a watermark across missing data.
  Relay-asserted `DeliveryGap` is advisory and display-only.
- **T3.** The scooter deletes local records only after verified phone
  acknowledgements (or a verified scooter-authenticated gap record). Relay
  receipt (`RelayStored`) and relay-forwarded cursors (`PhoneStored`) alone are
  never sufficient.
- **T4.** With multiple paired phones, `W` is the minimum across all paired
  phones. A phone leaves that set only through scooter-authorized revocation,
  never through a relay assertion.
- **T5.** The relay is trusted for availability only within TTL and quota. Loss
  caused by expiry or eviction MUST surface as a visible gap (advisory from the
  relay, terminal only from the scooter), never as silent loss.
- **T6.** Relay stream authentication (§3) proves device identity to the relay
  for routing. It is not the phone's end-to-end ack authenticity to the scooter
  (T1), and it confers no deletion or loss authority.

---

## 2. Versioning and negotiation

### 2.1 Protocol version (P)

- P is the **major protocol generation** and equals the major of the package
  name (`ola.sync.v1` → P = `1`). `0` is invalid.
- Additive, backward-compatible changes do **not** bump P. Breaking changes
  create a new package (`ola.sync.v2`) and a new generation.
- A sender MUST put its maximum supported P in `Hello.protocol_version` and
  MUST send exactly one `Hello`.
- A receiver's supported set MUST be a contiguous range `[MIN_P, MAX_P]`. Both
  sides compute `effective = min(peer_max, local_max)` and accept iff
  `effective >= local_min`. Both sides therefore compute the same effective
  value.
- No overlap → `protocol_version_unsupported` (terminal), then terminate.
- Downgrades never happen automatically; they require operator action.

### 2.2 Envelope version (E)

- E identifies the AEAD envelope layout and key schedule. `0` is invalid.
- Concrete values, the envelope layout, nonce construction, and key derivation
  are **pending security review**. This document fixes only the semantics.
- E is authenticated as part of the batch AAD and MUST equal the value inside
  the authenticated metadata (see B6).
- The relay MUST forward E unchanged and MUST NOT accept, reject, or route a
  batch based on its value. It may still enforce size limits.
- A phone that does not support E MUST reject the batch with
  `envelope_version_unsupported`, MUST NOT attempt best-effort decryption, and
  MUST NOT acknowledge it.
- A scooter MUST NOT send an E that its paired phone does not support. How the
  scooter learns the phone's supported set is an open question (Q2).
- Retries MUST reuse the same E and the same envelope bytes (B4).

### 2.3 Payload version (L)

- The plaintext is a versioned protobuf payload. L is packed as
  `major * 1000 + minor` in a `uint32`; `0` is invalid.
- Same major, `minor <= supported`: process known fields and ignore unknown
  fields.
- Same major, `minor > supported`: process best effort, but the phone MUST
  preserve unknown fields verbatim in durable storage before acknowledging, so
  a later app version can interpret them. If it cannot preserve them, it MUST
  reject with `payload_version_unsupported` instead of acknowledging.
- Different major: reject with `payload_version_unsupported` and do not
  acknowledge. No automatic downgrade.
- The scooter MUST NOT produce a major the phone does not support.
- The telemetry record schema itself is separate work (Q10).

### 2.4 Negotiation invariants

- Version fields are monotonically useful: a version number, once assigned,
  is never reused for different semantics.
- An unknown version is always rejected or ignored per the layer rules above;
  it is never guessed.
- P is negotiated on the stream; E and L are end-to-end and are not negotiated
  by the relay.
- Unknown future fields, enum values, and `oneof` variants MUST be ignored, not
  interpreted as commands (see §9).

---

## 3. Stream lifecycle and state machine

Every stream runs the same state sequence:

`NEW → HELLO_RECEIVED → CHALLENGED → AUTHENTICATED (OPEN) → TERMINATED`

### 3.1 Common rules

1. The first frame from the initiating device MUST be `Hello` (`ScooterHello`
   or `PhoneHello`). Anything else → `invalid_frame_order` (fatal).
2. Exactly one `Hello` per stream. A second one → `duplicate_hello` (fatal).
3. The relay MAY send a challenge only after `Hello`. It MUST send exactly one
   challenge per stream; a second challenge is a protocol error.
4. The device MUST send authentication only after the challenge, and exactly
   once.
5. No operational frame in either direction before authentication succeeds.
   Violation → `auth_required` (fatal).
6. Authentication failure → `auth_failed` (terminal), then terminate.
7. Challenge expiry or no authentication within the auth deadline (default
   30 s, tunable) → `auth_timeout` (retry).
8. `Hello` identity and key MUST match the identity proven by authentication;
   mismatch → `identity_mismatch`.
9. Frames with an unknown `oneof` variant MUST be ignored. They do not count as
   progress for timeout purposes.
10. There is no session resumption. Every stream re-runs `Hello` and
    authentication; cursors persist server-side keyed by IDs, not by stream.

### 3.2 Scooter stream (`ScooterRelay.Connect`)

| Step | Direction | Frame |
|---|---|---|
| 1 | Scooter → relay | `ScooterFrame.hello` (`ScooterHello`) |
| 2 | Relay → scooter | `ScooterCommand.challenge` (`RelayChallenge`) |
| 3 | Scooter → relay | `ScooterFrame.authentication` (`RelayAuthentication`) |
| 4 | OPEN | both directions |

In `OPEN`: scooter → relay `register_phone`, `revoke_phone`, `batch`,
`live_telemetry (§3.6)`; relay → scooter `relay_stored`, `phone_stored`,
`phone_registration`.

`RegisterPhone` and `RevokePhone` are scooter-authorized identity operations.
The relay binds `phone_id` to the supplied identity public key and records it as
authorized for that scooter. This is **routing authorization only**: it controls
which phone may fetch ciphertext. It does not make the relay authoritative for
ack authenticity, does not authorize deletion, and does not permit loss
assertion (§1.1). `PhoneRegistrationResult.registered` reports the outcome;
`error_code` uses the registry in §7.

`PhoneStored` is advisory unless it carries an `ack_authenticator` that the
scooter verifies (C11). The relay MUST forward that authenticator unchanged.

### 3.3 Phone stream (`PhoneRelay.Connect`)

| Step | Direction | Frame |
|---|---|---|
| 1 | Phone → relay | `PhoneFrame.hello` (`PhoneHello`) |
| 2 | Relay → phone | `PhoneDelivery.challenge` (`RelayChallenge`) |
| 3 | Phone → relay | `PhoneFrame.authentication` (`RelayAuthentication`) |
| 4 | OPEN | both directions |

In `OPEN`: phone → relay `stored_ack`; relay → phone `batch`, `gap`,
`live_telemetry (§3.6)`.

`StoredAck` carries the phone's end-to-end ack authenticator for the scooter.
The relay forwards it opaquely in `PhoneStored` and MUST NOT synthesize or
alter it. `DeliveryGap` is advisory only (§6).

The phone may receive batches only for scooters for which the scooter has
registered it. Otherwise → `phone_not_registered`. This is a routing check, not
an assertion of ack or deletion authority.

### 3.4 Concurrency and supersession

- At most one active authenticated stream per device identity. When a new
  stream authenticates for the same identity, the relay MUST terminate the
  previous stream with `superseded` and MUST serialize cursor updates so no
  update is lost.
- This rule prevents split-brain cursor advancement and duplicate delivery.
- Whether multiple concurrent streams per device should ever be allowed is Q14.

### 3.5 Cryptographic handshake

The challenge/response construction, transcript encoding, key derivation,
confirmation tags, and lockout policy are **pending security review**. The
state machine above fixes only ordering and framing. Relay stream
authentication is separate from end-to-end ack authentication (T1); nothing in
the relay handshake is accepted by the scooter as proof of a phone's durable
storage.

### 3.6 Live telemetry (ephemeral)

`LiveTelemetryFrame` (`ScooterFrame.live_telemetry = 6` →
`PhoneDelivery.live_telemetry = 4`) gives low-latency display while the
phone is away from the scooter, *in addition to* queued `EncryptedBatch`
sync, never instead of it. Routing: scooter → relay → currently connected
phones registered for that scooter (`phone_id` empty = all such phones;
non-empty = only that phone, which must be registered). If no addressed
phone is connected, the relay drops the frame.

- **Ephemeral / latest-wins.** The relay MUST NOT store, deduplicate, or
  quota-account live frames, and there is no acknowledgement. The phone
  does not insert them into history; it displays the freshest frame and
  discards stale ones by freshness (`sent_at_unix_ms`, checked on the
  phone), so a stale frame is harmless.
- **No sync semantics.** A live frame MUST NOT advance `A_phone`,
  `A_relay`, or `W`, authorize deletion, assert loss or completeness, or
  affect retention. `latest_sequence` is informational (the newest queued
  sequence at publication time) — NOT a watermark and never an ack.
- **Payload v1.** `payload` is opaque bytes to the relay: it MUST NOT
  parse, log, or store it. `payload_version = 1` is UTF-8 JSON identical
  in shape to the scooter's `GET /api/v1/state` response. This
  `payload_version` is distinct from the L payload axis (§2.3), which
  applies inside encrypted batch plaintext.
- **Compatibility.** Additive only: a new message and new `oneof` variants
  (`6` / `4`); no existing field number, name, or meaning changes. Peers
  that do not support it MUST ignore the unknown variants (§9.1 rule 5).
- **Pending security.** Payload is plaintext JSON v1 today. It will later
  be wrapped by the simple encryption as an opaque envelope (under a new
  `payload_version`) without changing this framing; the relay MUST remain
  opaque either way. Construction is **pending security review** (§10);
  `sync.proto` carries `TODO(security)`.

---

## 4. Batch and idempotency invariants

- **B1.** `first_sequence >= 1`, `last_sequence >= first_sequence`, and the
  range is inclusive.
- **B2.** Sequences are per-scooter, strictly increasing, never reused, and
  never renumbered, including across gaps and restarts.
- **B3.** `batch_id` is non-empty opaque bytes, unique per `(scooter_id,
  phone_id)` for a given content, and stable across every retry. A scooter MUST
  NOT reuse a `batch_id` for a different phone or different content. A 16-byte
  random value is recommended, but no length is assumed.
- **B4.** A retry resends the byte-identical `EncryptedBatch`, including
  `ciphertext`, `batch_id`, `first_sequence`, `last_sequence`, `kind`, and E.
  The scooter MUST NOT re-encrypt retried content with a new ephemeral key or
  nonce.
- **B5.** `scooter_id` MUST equal the authenticated scooter identity.
  `phone_id` MUST be a phone registered for that scooter.
- **B6.** The outer routing metadata (`scooter_id`, `phone_id`, `batch_id`,
  `first_sequence`, `last_sequence`, `kind`, E) MUST equal the metadata
  authenticated inside the envelope. The relay cannot check this (opaque), but
  MUST NOT rewrite any of these fields. The phone MUST verify it and reject
  with `batch_metadata_mismatch` before storing or acknowledging.
- **B7.** Relay deduplication key is `(scooter_id, phone_id, batch_id)`. A batch
  is addressed to one phone, so the same `batch_id` on a different phone is not
  an exact retry. An exact duplicate MUST be idempotent: the relay MUST NOT
  store a second copy and MUST reply `RelayStored` with the original
  `accepted_at_unix_ms`.
- **B8.** Same `(scooter_id, phone_id, batch_id)` with different bytes or
  metadata → `batch_conflict` (fatal). Never overwrite, never acknowledge.
- **B9.** Phone deduplication key is `(scooter_id, sequence)`. The phone MUST
  authenticate the AEAD tag before deduplicating, storing, or acknowledging.
- **B10.** Per `(scooter, phone)`, batches are delivered in strictly increasing
  `first_sequence` order and MUST NOT overlap, except exact duplicates.
  Regression or non-duplicate overlap → `batch_out_of_order` (terminal).
- **B11.** Relay acceptance is independent of ack cursors. Delivery is filtered
  by the relay's ack view (C5), which is untrusted routing state. A re-uploaded,
  already-acknowledged batch is accepted and then released promptly by
  retention.
- **B12.** `RelayStored` is emitted only after durable commit. It is a receipt
  for retransmission only, never deletion authority (T3). The phone acknowledges
  only after authentication, decryption, deduplication, and durable local commit
  (including unknown-field preservation, §2.3), and that acknowledgement is
  authenticated end-to-end to the scooter (T1).
- **B13.** A single ciphertext MUST NOT exceed 1 MiB by default (tunable) and
  MUST fit the gRPC message limit. Oversize → `batch_too_large`.
- **B14.** A batch is never empty. `BATCH_KIND_TELEMETRY` contains only samples;
  `BATCH_KIND_GAP` contains only gap records. Ranges of different kinds MUST
  NOT overlap.
- **B15.** `accepted_at_unix_ms` is informational. It is not an ordering key and
  is not trusted by the phone.

---

## 5. Acknowledgement cursors

### 5.1 Definitions

- `A_phone[scooter, phone]` (phone ack cursor): highest `S` such that every
  sequence in `[1, S]` is durably stored on the phone, or is covered by a
  scooter-authenticated gap record that the phone verified and durably recorded.
  It is a contiguous high-water mark, not a set. Initial value `0`. Only the
  phone advances it, and it is authenticated end-to-end to the scooter (T1).
- `A_relay[scooter, phone]` (relay ack view): the last cursor value the relay
  received from the phone and forwards. It is used only for routing and relay
  retention. It is untrusted and may be stale, lost, or forged; it is never
  evidence of authenticity and never authorizes deletion. Initial value `0`.
- `H[scooter]` (relay): greatest accepted `last_sequence`.
- `W[scooter]` (scooter): `min` of `A_phone` over every phone the scooter must
  serve, computed and held by the scooter from verified evidence only.

### 5.2 Per-phone versus per-scooter

- There is **no merged per-scooter ack cursor for delivery**. Each phone has its
  own cursor and its own delivery stream.
- The only per-scooter aggregation is the reclaim watermark
  `W = min(A_phone)` and the relay's retention release (C7). A record is
  reclaimable only when every phone that must receive it has acknowledged it.
- `RelayStored` is a per-batch receipt, not a cursor. It stops retransmission
  to the relay but does not permit local deletion.
- `PhoneStored` is the relay's forwarding of a phone cursor to the scooter. It
  is advisory unless its `ack_authenticator` verifies (C11).
- `W` is the minimum across **all paired phones**, not merely phones currently
  connected or registered at the relay. A permanently absent phone holds `W`
  back until the scooter revokes it (Q3).

### 5.3 Rules

- **C1.** `A_phone` is monotonically non-decreasing. A stale or equal ack is
  ignored idempotently, never an error. A phone MUST NOT send a lower ack.
  `A_relay` is monotonic only within relay state, which guarantees nothing
  about authenticity.
- **C2.** A phone MUST NOT advance `A_phone` across a hole unless it holds the
  actual data or a scooter-authenticated gap record for that range, durably
  recorded. A relay `DeliveryGap` is never justification.
- **C3.** The justification for every advance (data or scooter-authenticated gap
  record) MUST be durable before the cursor is durable, so a restart cannot
  leave a cursor ahead of its evidence.
- **C4.** The relay MAY validate an incoming `StoredAck` against its delivery
  ledger: `A_relay` MUST NOT advance past a sequence the relay never delivered
  to that phone (as data or as a `BATCH_KIND_GAP` batch). Violation →
  `invalid_ack` (terminal); do not update. This is a routing sanity check only.
  It neither proves nor confers ack authenticity, and the scooter MUST NOT rely
  on it. Delivery is necessary but not sufficient for an ack.
- **C5.** The relay MUST NOT deliver a batch to a phone when
  `last_sequence <= A_relay[scooter, phone]`. A partially overlapping batch is
  delivered; the phone deduplicates the stored prefix by sequence. A stale
  `A_relay` only causes redundant delivery, which the phone deduplicates.
- **C6.** `A_phone` and `A_relay` are per `(scooter, phone)` and MUST survive
  relay restarts and stream reconnects (durably persisted with the ciphertext
  metadata where applicable).
- **C7.** The relay MAY release ciphertext for a batch when, for every
  registered phone of that scooter, `last_sequence <= A_relay`, or when the TTL
  expires, whichever comes first. Revoked phones are removed from the set and
  their cursors discarded. This is the relay's own retention decision: it does
  not authorize scooter deletion, and expiry MUST surface as an advisory gap
  (§6), never as asserted loss.
- **C8.** The scooter deletes local record `S` only when `S <= W`, subject to
  its own retention policy. `W` advances only on verified phone acks and
  scooter-authenticated gap records. `PhoneStored` without a verified
  `ack_authenticator` MUST NOT change `W`. `PhoneStored` for an unknown or
  revoked `phone_id` is ignored with a metric, not an error (it can race a
  revocation).
- **C9.** A `StoredAck` for a scooter the phone is not registered for →
  `phone_not_registered` (terminal). This is a routing check; it says nothing
  about ack content.
- **C10.** The phone is the sole authority on what it stored. The scooter can
  verify that an ack came from the phone, but cannot independently verify the
  storage claim. The relay verifies neither authenticity nor storage; it can
  only enforce the delivery ceiling (C4).
- **C11.** A `PhoneStored` carrying an `ack_authenticator` is authoritative for
  `W` only after the scooter verifies it under the phone's identity key for that
  `(scooter_id, phone_id, through_sequence)`. An empty authenticator is treated
  as absent and is advisory-only; a non-empty but invalid authenticator →
  ignore for `W` and deletion, record `ack_authentication_failed`, and do not
  advance. The relay MUST forward the authenticator byte-identically.
- **C12.** `W` is the minimum of `A_phone` across all paired phones. A phone
  with no verified ack contributes `0` until it produces one or is revoked. The
  relay's registration set does not define `W`; the scooter's own paired-phone
  set does.
- **C13.** Only a scooter-authenticated gap record may move a phone's cursor
  across missing sequences (G4). A relay `DeliveryGap` MUST NOT move `A_phone`,
  `A_relay`, or `W`.

---

## 6. Gaps

`DeliveryGap` is relay → phone. Terminal loss is asserted by the scooter inside
the encrypted payload.

### 6.1 Authority

| Claim | Scooter | Relay | Phone |
|---|---|---|---|
| "This range is permanently lost" | **Yes** — authenticated `BATCH_KIND_GAP` | **No** — `DeliveryGap` is advisory only | **No** |
| "This range is currently unavailable" | Implied by not sending | **Yes** — advisory `DeliveryGap` | No |
| "I durably stored through X" | Verifies origin; cannot verify storage | Forwards only; **No** | **Yes** — authenticated `StoredAck` |
| "This ack came from the phone" | **Yes** — verifies the authenticator | **No** — opaque forwarding | Produces |
| "Batch durably received by relay" | Consumes | **Yes** — `RelayStored` (relay state only) | No |
| "Delete local records at or below X" | **Yes** — sole authority via `W` | **No** | No |

Rationale: only the scooter knows whether its source records are evicted or
merely not yet uploaded; the relay cannot distinguish temporary TTL expiry from
permanent loss, because the scooter may re-upload while it retains the source.
The relay also cannot authenticate a phone's ack or authorize deletion. An
unauthenticated relay gap therefore MUST NOT be treated as final, and a
relay-forwarded cursor MUST NOT be treated as an authenticated ack.

### 6.2 Relay-asserted gap reasons

`DeliveryGap.reason` is a string in v1. Normative values:

- `relay_ttl_expired` — ciphertext expired before delivery. This is **not**
  loss: the phone MUST NOT treat it as loss, and the scooter either re-uploads
  from its durable copy or, when it no longer has the records, sends a
  scooter-authenticated gap record.
- `relay_not_received` — no batch covering the range was ever accepted (for
  example, a scooter outage or a lost upload). Advisory: the range may still
  arrive.
- Any unrecognized value MUST be treated as advisory-unknown, equivalent to
  `relay_not_received` for display purposes.
- No relay reason asserts permanent loss. The relay MUST NOT encode a terminal
  gap in `reason`, and the phone MUST NOT interpret any `reason` as terminal.
- The relay MUST NOT use the `scooter_` or `phone_` prefix; those namespaces
  are reserved for scooter-asserted and phone-side concepts.

### 6.3 Scooter-asserted gap records

Inside a `BATCH_KIND_GAP` batch, gap records carry their own reason vocabulary:

- `scooter_queue_eviction` — the 500 MB queue evicted the oldest records.
- `scooter_retention_expired` — the retention window dropped the records.
- `scooter_operator_reset` — an operator or factory reset discarded them.

New reasons are additive. Unknown reasons MUST be treated as generic permanent
loss after authentication.

### 6.4 Rules

- **G1.** `first_missing_sequence >= 1` and
  `last_missing_sequence >= first_missing_sequence`.
- **G2.** A relay gap MUST be above `A_relay` and MUST NOT overlap ciphertext
  the relay still holds.
- **G3.** A relay gap is advisory and display-only. The phone MUST NOT persist
  it as a justification for a cursor advance, MUST NOT delete local data
  because of it, MUST NOT report the range as lost, and MUST NOT include it in
  any ack. It MAY display "pending". The scooter MUST NOT use it to advance
  `W`.
- **G4.** A scooter gap record may advance the cursor only after phone
  verification and durable recording. It is acceptable when
  `first_missing_sequence <= A_phone + 1`; it advances to
  `max(A_phone, last_missing_sequence)`. A gap wholly above `A_phone + 1` is
  held until the hole before it is filled. This is the only gap that may
  advance a watermark (T2).
- **G5.** A gap range MUST NOT overlap a telemetry batch range.
- **G6.** Gap records are small and MUST be retained by the scooter until
  delivered, even when the underlying records were evicted. They MUST NOT be
  evicted before delivery.
- **G7.** The phone never asserts gaps. It only acknowledges.
- **G8.** Every `DeliveryGap` is advisory regardless of `reason`, and no relay
  field is terminal. The phone MUST treat every relay gap as advisory.
- **G9.** TTL expiry is not loss. The relay MUST surface expiry as
  `relay_ttl_expired`; the scooter MUST either re-upload from its durable copy
  or, when the records are truly gone, send a scooter-authenticated gap record.
  The phone MUST NOT advance its cursor on expiry alone. Silent holes are
  forbidden.

---

## 7. Errors and rejection codes

### 7.1 Retry classes

- **`retry`** — transient; reconnect with backoff and replay idempotently
  (same `batch_id`, same bytes).
- **`terminal`** — retrying unchanged will not help; configuration, version,
  credentials, or registration must change.
- **`fatal`** — protocol violation or bug. Do not retry automatically; report
  and investigate.

### 7.2 Registry

Codes are stable `lower_snake_case` identifiers, global across services, never
renamed or reused. New codes are additive.

| Code | Class | Emitted by | gRPC status | Retry hint | Meaning |
|---|---|---|---|---|---|
| `protocol_version_unsupported` | terminal | relay / peer | `FAILED_PRECONDITION` | no | No common P |
| `envelope_version_unsupported` | terminal | phone | (phone-local) | no | Cannot open E |
| `payload_version_unsupported` | terminal | phone | (phone-local) | no | Cannot parse L major |
| `invalid_frame_order` | fatal | relay | `FAILED_PRECONDITION` | no | Frame before `Hello` or out of order |
| `duplicate_hello` | fatal | relay | `INVALID_ARGUMENT` | no | Second `Hello` |
| `auth_required` | fatal | relay | `FAILED_PRECONDITION` | no | Operational frame before auth |
| `auth_failed` | terminal | relay | `UNAUTHENTICATED` | after lockout | Challenge response invalid |
| `auth_timeout` | retry | relay | `DEADLINE_EXCEEDED` | maybe | Auth not completed in time |
| `identity_mismatch` | fatal | relay | `UNAUTHENTICATED` | no | Hello ID/key differs from authenticated identity |
| `unknown_device` | terminal | relay | `UNAUTHENTICATED` | no | Device not known |
| `phone_not_registered` | terminal | relay | `PERMISSION_DENIED` | no | Phone not authorized for this scooter |
| `phone_revoked` | terminal | relay | `PERMISSION_DENIED` | no | Phone was revoked |
| `invalid_ack` | terminal | relay | `INVALID_ARGUMENT` | no | Ack beyond delivered evidence (relay sanity check only) |
| `ack_authentication_failed` | terminal | scooter | (scooter-local) | no | Phone ack authenticator did not verify; cursor not advanced |
| `batch_conflict` | fatal | relay | `ABORTED` | no | Same `(scooter, phone, batch_id)`, different content |
| `batch_malformed` | terminal | relay | `INVALID_ARGUMENT` | no | Invalid range, empty ID, identity mismatch |
| `batch_out_of_order` | terminal | relay | `ABORTED` | no | Non-duplicate overlap or regression |
| `batch_too_large` | terminal | relay | `INVALID_ARGUMENT` | no | Exceeds size limit |
| `batch_metadata_mismatch` | terminal | phone | (phone-local) | no | Outer ≠ authenticated inner metadata |
| `batch_authentication_failed` | terminal | phone | (phone-local) | no | AEAD verification failed |
| `quota_exceeded` | retry | relay | `RESOURCE_EXHAUSTED` | yes | Per-scooter quota; keep source |
| `global_capacity_exceeded` | retry | relay | `RESOURCE_EXHAUSTED` | yes | Global cap |
| `rate_limited` | retry | relay | `RESOURCE_EXHAUSTED` | yes | Request rate |
| `temporarily_unavailable` | retry | relay | `UNAVAILABLE` | yes | Transient |
| `superseded` | retry | relay | `ABORTED` | backoff | Newer stream for same identity |
| `stream_reset` | retry | any | `UNAVAILABLE` / `CANCELLED` | yes | Transport drop |
| `internal_error` | retry (bounded) | relay | `INTERNAL` | yes | Unexpected |

Pairing codes use the `pair_` prefix and the same registry; their set and
semantics are **pending security review**.

### 7.3 Delivery in v1

- Where a message has an `error_code` field (`PhoneRegistrationResult`,
  `PairResult`), that field carries a registry code. `registered = false` with
  an empty code is invalid.
- Relay → device errors that have no field are delivered by terminating the
  stream with a non-OK gRPC status and trailing metadata
  `ola-error-code: <code>` and, when retryable, `retry-after-ms: <integer>`.
  Clients MUST branch on `ola-error-code`, never on the status message prose.
- Phone → relay errors have no trailer channel in v1 (gRPC clients cannot set
  trailing status). The phone MUST NOT acknowledge and MUST record the code
  locally; it cancels the stream. The relay MUST NOT advance the cursor, and
  the code is not reliably visible to it in v1. A first-class `Error` variant
  added to the relevant `oneof`s is the planned additive fix (Q8).
- A scooter-side ack-authentication failure (`ack_authentication_failed`) is
  recorded locally and the cursor is not advanced. In v1 the scooter cannot
  return it to the relay on the same stream; it is an operational metric, not a
  relay-visible error.
- An error MUST NOT be reported as a normal command/delivery without a code.

### 7.4 Stability

A code's meaning never changes. Deprecation is by adding a replacement and
documenting the mapping; old codes remain reserved forever.

---

## 8. Quota, rate limiting, and backoff

- **Quota dimensions:** per-scooter stored bytes (default 128 MiB), global
  stored bytes (operator cap), and request rate. TTL default is 72 hours.
- **No eviction under pressure.** At quota the relay MUST reject or defer new
  batches with `quota_exceeded` (or `global_capacity_exceeded`) and MUST NOT
  evict unexpired ciphertext. The scooter retains its source records and
  retries.
- **Signalling.** Retryable rejections SHOULD carry `retry-after-ms` in
  trailing metadata. The relay distinguishes quota from rate limiting by code,
  not by status.
- **Backoff.** Clients use exponential backoff with full jitter:
  `delay = random(0, min(cap, base * 2^attempt))`, default base 1 s, cap 5 min
  (tunable). Honor `retry-after-ms` as a lower bound. Reset after a successful
  operation or a stable authenticated stream. Minimum retry delay is 1 s; tight
  loops are forbidden.
- **What may be retried.** Only `retry` codes, and only with the same
  `batch_id` and byte-identical envelope. Reconnecting always re-runs `Hello`
  and authentication.
- **No retry without change** for `terminal` and `fatal` codes.
- **Fairness at the global cap** (per-scooter fair share vs. first-come) is Q4.
- **Quota accounting** (whether metadata counts, exact overhead) is Q6.
- **TTL expiry** releases ciphertext; the scooter may re-upload; the phone sees
  an advisory gap (§6.2). Expiry is never terminal loss: the phone MUST NOT
  advance its cursor, and when the scooter no longer has the records it MUST
  send a scooter-authenticated gap record. TTL loss is therefore visible as an
  advisory gap plus, when real, a scooter-asserted gap, never as a silent hole.
- Rate-limit tiers and values are Q13.

---

## 9. Protobuf compatibility and deprecation

`sync.proto` is the source of truth. The repository currently has no `buf`
configuration and no CI workflows; these gates are to be added.

### 9.1 Rules

1. Never change a field number, field type, or enum number. Never reuse a
   removed number or name.
2. On removal, `reserved` both the number and the name (fields) or the number
   (enum values).
3. New fields are additive only: next free number, documented semantics, and a
   safe proto3 default. Unsafe defaults (for example, E or L equal to `0`)
   MUST be rejected explicitly.
4. Enums keep `*_UNSPECIFIED = 0`. New values use new numbers and are appended.
   Clients MUST map unknown values to `*_UNSPECIFIED` behavior.
5. Adding a `oneof` variant is wire-compatible but semantically breaking for
   exhaustive consumers. Clients MUST ignore unknown variants; this requires a
   conformance test.
6. Renames do not change the binary wire format but break generated source,
   JSON (`json_name`), and SDKs. Treat a rename as breaking for SDK consumers;
   keep `json_name` stable if JSON is ever exposed.
7. Service and method changes: adding is compatible; removing or renaming
   requires a new major package.
8. A field's meaning MUST NOT change even if its wire shape is unchanged.
   Semantics belong in comments next to the field.
9. Unknown fields and enum values MUST be ignored and MUST NOT be interpreted
   as commands. Unknown fields in payloads MUST be preserved when stored
   (§2.3).
10. Breaking changes go to `ola.sync.v2` in a new file. `v1` stays served
    throughout deprecation.
11. Authentication placeholder fields are additive and default to empty. An
    empty authenticator MUST be treated as absent, never as valid. Their
    construction (algorithm, key derivation, nonce/anti-replay, tag) is
    **pending security review** and MUST NOT be inferred from a field name.

### 9.2 Deprecation lifecycle

- Mark with `[deprecated = true]` on the field, enum value, or rpc, plus a
  comment naming the replacement and the removal version.
- Emit usage metrics for the deprecated path and announce it in the changelog.
- Runway: pre-1.0 (no external consumers, per ADR-0003) at least one release
  plus a changelog entry; post-1.0 at least six months for self-hosted or
  partner consumers, and never removal within a major version. Removal happens
  only in the next major package.
- Never change behavior silently; every change gets a changelog entry.

### 9.3 CI checks

1. `buf lint` with a project style guide (package version suffix, enum zero
   value, field naming).
2. `buf breaking` against the last released tag (or `main` before the first
   release), using `WIRE` rules for changes within `v1`. `FILE`-level breaks
   are allowed only for a new major directory.
3. Explicit reserved-number check: every removed number is reserved and no
   reserved number is used.
4. Enum zero-value check.
5. Descriptor-set drift: publish the generated `FileDescriptorSet` as an
   artifact and diff it semantically on every change.
6. Generated-code drift: regenerate Java/Kotlin lite plus gRPC stubs (the
   `scooter-service` app module already uses the Gradle protobuf plugin) and
   fail if the checked-in or published output differs.
7. Conformance tests in the `protocol` test module for unknown-field,
   unknown-enum, and unknown-`oneof` tolerance, plus the framing fixtures in
   `SECURITY_CONTRACT.md` once available.
8. Gate every change to `sync.proto` on the above and on a required review
   (cryptographic changes also need the security review).

Tool versions must be pinned. `buf` is recommended; `protolock` is an
acceptable alternative.

---

## 10. Pending security review

The following are explicitly **not** settled by this document and must not be
implemented as normative until `SECURITY_CONTRACT.md` passes independent
review and cross-platform test vectors:

- Pairing message contents, QR fields, token commitment, and confirmation
  tags.
- Relay challenge/response transcript, `k_auth` derivation, AEAD parameters,
  and lockout policy.
- Batch envelope layout, ephemeral/static DH key schedule, `k_b` derivation,
  nonce construction, and AAD exact encoding.
- Live-telemetry payload wrapping: the simple encryption that will replace
  plaintext JSON v1 (§3.6); framing is fixed here, construction is not.
- Concrete E values and their layouts.
- How the scooter learns the phone's supported E set.
- The phone ack authenticator: exactly what it binds, its key schedule,
  anti-replay handling, and tag construction.
- Gap record authentication and post-decryption validation before a watermark
  advances.
- The relay authorization model: exactly what a relay may route, drop, or
  reject without acquiring authenticity or deletion authority.
- Key rotation, re-keying, and revocation of identity keys.
- Conformance fixtures and expected ciphertext.

This document fixes ordering, framing, versioning semantics, and lifecycle
rules only. It does not approve any cryptographic construction.

---

## 11. Decisions

- **D1.** Three independent version axes: P (framing), E (envelope), L
  (payload). Only P is relay-visible and negotiated.
- **D2.** P is the major protocol generation, matching the package suffix;
  additive changes do not bump it.
- **D3.** E is end-to-end, authenticated, and opaque to the relay; an
  unsupported E is rejected by the phone without acknowledgement.
- **D4.** L lives inside the plaintext; same-major newer-minor is tolerated
  with unknown-field preservation; a major mismatch is rejected.
- **D5.** Exactly one `Hello` first; no operational frame before
  authentication; no session resumption.
- **D6.** At most one active stream per device identity; a new authenticated
  stream supersedes the old one.
- **D7.** The per-scooter sequence space starts at 1 (0 reserved), is strictly
  increasing, and is never reused; gaps are explicit.
- **D8.** Batch envelopes are immutable across retries. Relay dedup key is
  `(scooter_id, phone_id, batch_id)`; phone dedup key is `(scooter_id,
  sequence)`. Conflicts are rejected; exact duplicates are acknowledged
  idempotently.
- **D9.** Outer routing metadata must equal the authenticated inner metadata;
  the phone verifies it.
- **D10.** The phone ack cursor is per `(scooter, phone)`, contiguous, and
  authenticated end-to-end to the scooter. There is no merged per-scooter
  delivery cursor; the reclaim watermark is the minimum across all paired
  phones and advances only on verified acks or scooter-authenticated gaps.
- **D11.** The relay retains ciphertext until every registered phone acks (as
  seen in the relay's untrusted view) or the TTL expires, and never evicts
  unexpired ciphertext under quota pressure. Relay retention never authorizes
  scooter deletion.
- **D12.** Only the scooter may assert terminal gaps. Relay gaps are advisory
  and never advance any cursor or watermark. The phone never asserts gaps.
- **D13.** Error codes are stable `lower_snake_case` with three retry classes,
  delivered via fields or `ola-error-code`/`retry-after-ms` metadata, never via
  prose.
- **D14.** Quota rejections are retryable with a retry hint; clients use
  exponential backoff with full jitter and byte-identical retries.
- **D15.** Protobuf changes are additive within `v1`; breaking changes create
  `ola.sync.v2`; removed numbers are reserved; `buf` lint, `buf breaking
  --against` (`WIRE`), and descriptor/codegen drift are CI gates.
- **D16.** Deprecation requires annotation, a documented replacement, usage
  telemetry, a runway, and removal only in the next major.
- **D17.** The relay is routing-only: untrusted for ack authenticity, deletion
  authorization, and loss assertion; permitted to route, store opaque
  ciphertext, deduplicate exact retries, and enforce TTL/quota (ADR-0004).
- **D18.** `W` is the minimum across all paired phones; only scooter-authorized
  revocation removes a phone from that set, never a relay assertion.

---

## 12. Open questions

- **Q1.** All cryptographic handshake, envelope, and pairing details
  (security review).
- **Q2.** How the scooter learns which E values the paired phone supports.
- **Q3.** Reclaim policy for a permanently absent phone: automatic inactivity
  after N days, or manual revocation only?
- **Q4.** Fairness algorithm at the global capacity cap.
- **Q5.** Maximum batch size, and whether it is negotiated or fixed.
- **Q6.** Quota accounting: does metadata count, and with what overhead?
- **Q7.** Concrete timeouts: auth deadline, keepalive, idle stream lifetime.
- **Q8.** Long-term error channel: a generic `Error` `oneof` variant versus
  trailing metadata only.
- **Q9.** Migrating `DeliveryGap.reason` from `string` to an enum in a future
  compatible version.
- **Q10.** Telemetry record schema, sampling cadence, and ride detection.
- **Q11.** Persistence and restore of cursors and the delivery ledger across
  relay backup/restore.
- **Q12.** Phone recovery when the scooter is permanently gone and a hole can
  never be filled.
- **Q13.** Rate-limit tiers and values.
- **Q14.** Whether multiple concurrent streams per device should ever be
  allowed.
- **Q15.** The relay authorization model: exactly what a relay is permitted to
  route, drop, or reject without acquiring authenticity or deletion authority.
