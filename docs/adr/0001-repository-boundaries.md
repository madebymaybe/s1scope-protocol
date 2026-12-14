# ADR-0001: Separate repositories by product boundary

## Status
Accepted

## Context

The Home Assistant integration, scooter head-unit service, and Android
companion app/optional relay have distinct responsibilities and release
boundaries. They currently appear together in this checkout; no repository
creation or migration is part of this decision.

## Decision

The desired independent repositories are:

- `madebymaybe/ola-ha`: Home Assistant integration only.
- `s1scope-node`: Android head-unit service.
- `s1scope-mobile`: Android companion app and optional relay.

These are agreed names and boundaries, not repositories created by this ADR.

## Consequences

Independent ownership and release cycles become possible, at the cost of
explicitly managing cross-repository contracts and coordinating changes where
needed. This ADR does not prescribe migration mechanics or create/split any
repository.

## Unresolved follow-ups

- Determine migration sequencing and the contracts shared across repositories.
- Assess how the optional relay is packaged and released with the mobile product.
