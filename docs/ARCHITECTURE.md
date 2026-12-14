# Architecture

**Status: agreed design; implementation is not complete.** The phone app and
relay do not exist yet. `scooter-service/app/src/main/proto/sync.proto` is an
initial transport contract, not a working sync implementation.

## Intended data flow

```text
scooter wifican service
        |
        v
scooter-side Android service
  - collect read-only telemetry
  - append timestamped, sequenced records to a durable local queue
  - encrypt batches for paired phone(s)
        |
        | outbound gRPC over TLS; retry and resume after outages
        v
optional self-hosted relay
  - route and temporarily queue opaque ciphertext
  - no accounts and no plaintext telemetry
        |
        v
Android phone app
  - pair through physical-access QR flow
  - download, verify, decrypt, and de-duplicate records
  - store ride history locally and acknowledge durable storage
```

The scooter retains local queue entries until the phone confirms durable local
storage, subject to the scooter's bounded queue policy. Relay receipt is a
separate acknowledgement used to stop retransmitting a stored batch. The relay
retains ciphertext until phone acknowledgement or expiry. If it expires first,
the scooter can upload again while it still has the source records.

## Pairing, keys, and recovery

There are no user accounts. Companion pairing requires physical access and uses
a short-lived, single-use QR with a companion-specific pairing code. It may
identify the configured relay endpoint, including a self-hosted endpoint, but
must not contain a permanent private key or long-lived shared secret. Pairing
uses the local network; it must not expose the local API to the internet.

The selected cryptographic direction is libsodium with X25519 key agreement
and ChaCha20-Poly1305 authenticated encryption, using library APIs rather than
custom primitives. The detailed protocol proposal is recorded in
[`SECURITY_CONTRACT.md`](SECURITY_CONTRACT.md); it must receive independent
review and pass cross-platform test vectors before production encryption code
is enabled. Phone private keys should be protected by Android Keystore. The
relay must not be able to decrypt telemetry.

History backups are user-managed encrypted exports, separate from device
identity keys. A replacement phone creates fresh keys, is paired again at the
scooter, and may restore a user-held encrypted history backup. Do not restore
or clone the old phone's identity key.

End-to-end encryption protects telemetry contents, not all metadata. A relay
operator may still observe connection addresses, timing, traffic volume, and
opaque routing identifiers.

## Offline buffer and retention

The scooter should use a durable queue capped at 500 MB and retain data for up
to seven days when possible. Each record needs a timestamp and monotonically
increasing sequence number. Uploads should be batched, retried with backoff,
and kept locally until phone-storage acknowledgement. At the 500 MB limit,
evict the oldest records first and report their sequence range as a visible gap.

The seven-day target depends on sample rate and record size. Measure the
serialized record format and compact representation; do not repeatedly store
the full state response. The relay's initial configurable defaults are a
72-hour ciphertext TTL and 128 MiB per-scooter quota, plus an operator-configured
global cap. At quota, reject/defer new batches rather than evicting unexpired
batches; the scooter retries while retaining its source records. Long-term ride
history belongs on the phone, not the relay.

## Network boundary and transport

The scooter service initiates outbound gRPC over TLS connections over available
LTE/Wi-Fi. Do not port-forward the local HTTP API or expose port `8765` to the
internet. The local `/api/v1/state` API remains read-only and is the starting
point for the telemetry schema, not a cloud endpoint.

The scooter service already uses the local `wifican` service at
`127.0.0.1:50005`. The existing Home Assistant integration and local API
should continue to work independently of optional cloud sync.

The initial relay deployment target is a self-hostable Docker image with SQLite
metadata and ciphertext stored as files. Configuration includes TLS
certificates, data directory, TTL, per-scooter quota, and global storage cap.
The relay should expose aggregate operational metrics only and must not log
plaintext telemetry or pairing secrets. Reverse-proxy compatibility and
production storage/backup behavior still need implementation and testing.

## Remaining design work

- Exact key-confirmation and identity-authentication handshake, canonical
  ciphertext envelope, nonce construction, key rotation, and test vectors.
- Record schema, sampling cadence, ride start/stop detection, and compactness.
- Durable queue implementation and recovery after power loss or disk pressure.
- Relay authentication/authorization, persistence semantics, quotas, and expiry.
- Multiple phones, pairing revocation, and encrypted history export/restore.
- Validation through LTE/Wi-Fi handoffs on the scooter head unit.
