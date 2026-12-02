# Implementation Report

## Implemented and tested
- Three required checks: digest-integrity, source-quote, relation-consistency.
- JCS canonicalization (E.1, E.9).
- Domain-separated digests and framing (E.2, E.6).
- Extension closure and checker identity (E.3).
- Verification record identity (E.4, E.10).
- CLI verify with JSON output, --trust-policy, --format, --now.
- 17 Phase 2b cases run; reports in reports/.

## Implemented but not directly tested
- Trust policy freshness.
- Policy required checks/dimensions union.

## Not implemented (outside Phase 2b)
- inspect, explain, signatures, Tier B, resource limits, archives.

## Blocked by ambiguity
- None blocking; ambiguities recorded in AMBIGUITY_REGISTER.md.

## Not evaluated
- None.
