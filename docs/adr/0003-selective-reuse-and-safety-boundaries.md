# ADR-0003: Selective reuse and safety/security boundaries

## Status
Accepted

## Context

The existing service and Home Assistant behavior provide working functionality
and validated CAN decoding/database components. The code may need restructuring
to support the agreed service and pipeline boundaries. There is no installed
user base, so a broader rewrite is not ruled out if technical assessment
justifies it.

The existing local API server binds to `0.0.0.0` and serves plaintext. This is
a known security concern, but changing its bind behavior without assessing
Home Assistant connectivity could break the integration.

## Decision

Prefer refactoring/restructuring with selective reuse over an indiscriminate
greenfield rewrite. Preserve validated CAN decoder/database components and
working Home Assistant behavior where feasible. A broader rewrite remains an
option if assessment supports it; this ADR does not mandate preservation at
any cost.

Maintain these invariants:

- Telemetry is strictly read-only: no CAN writes or vehicle commands, including
  lock/unlock.
- The Home Assistant API remains local/LAN; port `8765` must not be exposed to
  the internet.
- Companion sync is initiated by the head-unit service over outbound TLS gRPC.
- The relay stores/routes opaque ciphertext only, with no accounts or plaintext
  ride history. Long-term ride history belongs on the phone.
- Home Assistant and companion pairing credentials remain separate.

Treat the existing `0.0.0.0` plaintext API binding as a security risk requiring
review. Do not infer or introduce a breaking loopback-only binding change from
this ADR; any mitigation must preserve or deliberately migrate Home Assistant
connectivity.

## Consequences

Selective reuse reduces unnecessary replacement of validated behavior while
allowing structural changes. It requires technical assessment of reused
components and explicit compatibility testing. Keeping the current API
connectivity while reviewing its exposure means the plaintext/bind risk is not
resolved by this decision.

## Unresolved follow-ups

- Assess decoder/database quality, module boundaries, and rewrite versus
  incremental refactor costs.
- Review API binding, transport protection, and LAN threat model without
  silently breaking the Home Assistant integration.
- Verify read-only behavior and internet exposure boundaries in implementation
  and deployment configuration.
