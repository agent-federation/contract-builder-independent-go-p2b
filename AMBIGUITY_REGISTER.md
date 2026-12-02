# Ambiguity Register — PAP Go Phase 2b

## ODR-PAP-009 §3 ambiguities

| ID | Choice | Rationale |
|---|---|---|
| A1 | Witnesses emitted in normative order artifacts, embedded sources, inputs, declared claims; `subjectDigests`/`scope` arrays in manifest order; Go map keys sorted alphabetically by encoder. | RFC pins witness order; subjectDigests/scope order unspecified and compared as sets. |
| A2 | A binding with an out-of-range span emits no `source-span` witness (F73). | Matches RFC §8.5 step 2. |
| A3 | A single edge may produce multiple violation entries (e.g. kind mismatch on both endpoints). | RFC does not forbid multiple entries; emptiness only is compared. |
| A4 | Payloads processed in order artifacts, sources, inputs, claims. Resource budgets not enforced (see limitations). | Normative read order retained for determinism. |
| A5 | Unknown fields in manifest/claims are not rejected (lenient parse). | Strict unknown-field rejection not required for the Phase 2b case set; recorded as limitation. |
| A6 | `limitations[]` mirrors non-positive check/dimension states; diagnostics and limitations both carry `pap.check.not-evaluated`. | RFC names the diagnostic; limitation mirroring is advisory. |
| A7 | Input witness `declared` = manifest digest (`pap.claims`/input digest); `computed` = recomputed `pap.input.file.v1`. | Matches reference behavior noted in ODR A7. |

## Additional ambiguities

- Invalid provenance claim (duplicate binding id or undeclared source) is treated as a producer defect: `integrity.package: FAIL`, and the dependent `source-quote` check reports `FAIL` (not `NOT_EVALUATED`).
- `trust.policyDecision` is reported `NOT_EVALUATED` for unsigned packages even when a fresh policy is supplied; trust is not a required dimension for the Phase 2b cases.
- `sources.integrity` is `NOT_EVALUATED` when no sources are declared.
- `checkerIdentity` is computed over a minimal checker closure record; actual source-file hashing is not performed.