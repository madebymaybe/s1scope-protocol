# ADR-0002: One head-unit service with independent telemetry pipelines

## Status
Accepted

## Context

Home Assistant telemetry and companion synchronization share the scooter-side
`wifican` client, CAN decoding, and telemetry state. They have different
pairing, credential, network, and enablement requirements.

## Decision

Use one Android head-unit service runtime. It owns the shared `wifican` client,
CAN decoding, and telemetry state, and provides two independently
configurable and enableable pipelines:

1. The Home Assistant pipeline preserves the existing local LAN API, mDNS, and
   six-digit-code/API-key pairing behavior.
2. The companion pipeline has its own physical-access pairing and
   end-to-end-encrypted remote sync. It is disabled until explicitly configured.

The pipelines do not share credentials. The service initiates outbound TLS
gRPC for companion sync. The optional relay handles opaque ciphertext only:
there are no relay accounts or plaintext ride history, and long-term local ride
history belongs on the phone.

This decision records the direction, not a finalized cryptographic protocol.
Existing architecture/security documents describe a libsodium X25519 and
ChaCha20-Poly1305 direction and queue/TTL/quota targets; their detailed
handshake, record schema, and authentication semantics remain unresolved here
and require review before implementation is treated as normative.

## Consequences

Shared collection and decoding avoid maintaining two scooter-side applications.
Independent pipeline configuration limits credential and operational coupling,
but requires clear lifecycle and failure isolation. Companion functionality
must not become an implicit prerequisite for Home Assistant operation.

## Unresolved follow-ups

- Specify and review pairing/key-confirmation, identity authentication, and
  relay authorization semantics.
- Define the telemetry record schema and validate queue, retention, TTL, and
  quota targets against measured data and device constraints.
- Define configuration, health reporting, and failure isolation for each
  pipeline.
