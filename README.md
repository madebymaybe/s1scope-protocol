# S1Scope Protocol

[![CI](https://github.com/madebymaybe/s1scope-protocol/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/madebymaybe/s1scope-protocol/actions/workflows/ci.yml)

Shared Kotlin/JVM record-format and protocol code for the S1Scope project,
together with the design documents that define the scooter-to-phone contract.

This is one of three repositories split out of the earlier combined checkout:

| Repository | Contents |
|------------|----------|
| [s1scope-node](https://github.com/madebymaybe/s1scope-node) | S1Scope Node Android head-unit service |
| [s1scope-mobile](https://github.com/madebymaybe/s1scope-mobile) | S1Scope Mobile Android phone app and optional S1Scope Relay |
| **s1scope-protocol** (this one) | Shared record/protocol code and design documents |
| [ola-ha](https://github.com/madebymaybe/ola-ha) | S1Scope for Home Assistant integration (legacy repo name) |

## Layout

- `src/main/kotlin/com/olaha/protocol/` - TLV encoding, record schema, pairing,
  dev envelope, and libsodium-backed crypto primitives. The TLV helpers are
  strict (canonical, unique, strictly ascending tags; exact-length accessors) and
  the crypto helpers include a constant-time equality for tags, authenticators,
  MACs, and carried hashes.
- `src/test/kotlin/com/olaha/protocol/` - unit tests, including RFC test
  vectors (BLAKE2b RFC 7693, ChaCha20-Poly1305 RFC 8439, X25519 RFC 7748).
- `docs/` - shared design documents (below).

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) - proposed data flow, security
  boundaries, and open design decisions.
- [`docs/CONTRACT_SPEC.md`](docs/CONTRACT_SPEC.md) - normative framing,
  transport, versioning, lifecycle, acknowledgement, gap, error, quota, and
  schema-evolution semantics.
- [`docs/SECURITY_CONTRACT.md`](docs/SECURITY_CONTRACT.md) - v1 cryptographic
  proposal (pairing, encryption, key handling); pending independent review.
- [`docs/CRYPTO_CONSTRUCTION.md`](docs/CRYPTO_CONSTRUCTION.md) - concrete
  cryptographic construction proposal reconciling the review findings (B-1,
  H-2, H-3, RE-2, PA-6, CR-1, CR-2, CR-3) with the contract documents; a
  proposal only, pending independent security review.
- [`docs/adr/`](docs/adr/) - architecture decision records:
  - [0001](docs/adr/0001-repository-boundaries.md) - separate repositories by
    product boundary
  - [0002](docs/adr/0002-single-service-independent-pipelines.md) - one
    head-unit service, independent telemetry pipelines
  - [0003](docs/adr/0003-selective-reuse-and-safety-boundaries.md) - selective
    reuse and safety/security boundaries
  - [0004](docs/adr/0004-relay-trust-model.md) - relay trust model

## Build and test

This project uses Kotlin 2.2.10, JDK 25 (`jvmTarget` 11), and libsodium via
`lazysodium-java`. There is no Gradle wrapper in this repository; use an
installed Gradle 9.6+, or the wrapper from a sibling checkout:

```bash
gradle test                           # installed Gradle 9.6+
../s1scope-node/gradlew -p . test      # gradlew.bat on Windows
```

The node and mobile repositories consume this project as a Gradle composite
build (`includeBuild`), substituting `com.olaha:OlaCompanionProtocol`. Check it
out as their sibling directory for those builds to resolve.

## Continuous integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every push to
`main` and every pull request: JDK 25 (Temurin), Gradle 9.6 through
`gradle/actions/setup-gradle`, then `gradle test`. Test reports are uploaded as
an artifact when the job fails. The workflow needs no repository secrets.

GitHub Actions cannot be run locally; reproduce the job with the local commands
above.

## Provenance and license

This code and documentation are the project's own work, apart from `LICENSE`
and `NOTICE`, which were carried over from the combined checkout (originally
from [`madebymaybe/ola-ha`](https://github.com/madebymaybe/ola-ha), GPL-3.0).

The Gradle group and Kotlin package are still `com.olaha.*` while the
repositories are named `s1scope-*`. That naming drift is documented in the node
repository's
[`docs/PROVENANCE.md`](https://github.com/madebymaybe/s1scope-node/blob/main/docs/PROVENANCE.md)
and has not been decided either way.

This project is GPL-3.0. Keep `LICENSE` and `NOTICE` with redistributed source
and binaries. It is an independent community interoperability project, not
affiliated with, endorsed by, or supported by Ola Electric.
