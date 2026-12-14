# ADR-0004: Relay trust model

## Status
Accepted

## Context

The companion relay sits between the scooter head unit and the phone. It is
third-party infrastructure, yet several parts of the sync design (delivery
acknowledgements, gap reporting, record deletion) could implicitly treat it as
authoritative. That would let a relay compromise corrupt data authenticity,
delete data it should not, or hide loss. This ADR fixes the trust boundary so
that later implementation and security review work from a single assumption.

## Decision

The relay is **untrusted** for:

- data authenticity,
- deletion authorization,
- loss assertion.

It **may** route messages, temporarily store opaque ciphertext, deduplicate
exact retries, and enforce TTL/quota.

The user has accepted this as a **routing-only** trust model.

Consequences that constrain the design:

1. **End-to-end authenticated acknowledgement.** The phone's durable-storage
   acknowledgement must be authenticated end-to-end to the scooter, verifiable
   by the scooter under the phone's identity key. The relay forwards it
   opaquely and may not synthesize it. The exact cryptographic construction is
   pending security review; this ADR does not choose algorithms.
2. **Watermark advances only on scooter-authenticated gaps.** Only
   scooter-authenticated gap records (a decrypted `BATCH_KIND_GAP`) may advance
   an acknowledgement watermark. Relay-reported `DeliveryGap` is advisory and
   display-only.
3. **Deletion requires verified phone acks.** The scooter deletes local records
   only after verified phone acknowledgements. Relay receipt alone is never
   sufficient. With multiple paired phones, the reclaim watermark is the
   minimum across all paired phones.
4. **Availability, not integrity, is trusted.** The relay is still trusted for
   availability within TTL/quota. Loss caused by expiry must surface as a
   visible gap, never silent loss.

**Threat model note:** the relay operator can observe connection metadata
(IP addresses, timing, volume, routing IDs) but not plaintext.

## Consequences

Positive:

- Compromise or misbehavior of the relay cannot forge acknowledgements,
  authorize deletion, or suppress gaps undetected.
- The relay stays simple: it moves opaque ciphertext without needing to
  understand it.
- The trust boundary is explicit, so crypto and protocol work has a clear
  target to satisfy.

Negative:

- The scooter must hold and verify phone identity keys, and the phone must sign
  acknowledgements; this adds key management and verification work.
- Multi-phone reclaim needs the minimum across paired phones, which is more
  complex than a single watermark.
- Expiry-based loss is visible (a gap), which may be noisier than silently
  dropping data.
- The relay can still deny service or drop data; this model only guarantees
  that such failure is detectable, not prevented.

## Unresolved follow-ups

- Acknowledgement authenticator cryptography (pending security review; no
  algorithms chosen here).
- Gap record schema and how a scooter-authenticated gap is validated after
  decryption.
- Relay authorization model (what a relay is permitted to route or drop).
- Test vectors for the acknowledgement and gap records.
