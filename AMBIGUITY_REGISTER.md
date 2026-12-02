# Ambiguity Register

## ODR-PAP-009 A1–A7

- A1 (witness/subjectDigests/scope order): witnesses emitted in required order (artifacts, embedded sources, inputs, claims); subjectDigests and scope serialized via JCS key order; arrays in manifest order. No reordering of witnesses.
- A2 (source-span for invalid range): no source-span emitted for a binding whose range fails bounds (per RFC §8.5 step 2).
- A3 (relation violation granularity): one edge may produce multiple violation entries (kind mismatch on both endpoints); violations sorted by (code, subject, detail).
- A4 (payload read order / limits): no resource-limit cases in Phase 2b; limits not enforced beyond basic safety.
- A5 (unknown members in check record): strict parsing of manifest/claims; unknown members rejected at parse layer.
- A6 (limitations vs diagnostics): `pap.check.not-evaluated` emitted in diagnostics of check record? We record reason in limitations and diagnostics where applicable; for absent claim, check outcome NOT_EVALUATED and limitation added at report level.
- A7 (input witness digest): declared manifest digest as `declared`, `pap.input.file.v1` recomputation as `computed` (per ODR A7).

## Additional ambiguities found

- Checker closure file set: chose all non-test `.go` files under module root; dependencies empty (stdlib only). Test files excluded from closure so test edits do not alter implementation identity.
- Checker id/version: `pap.verifier.go` / `0.1.0`.
- Diagnostic severity for unavailable source: warning.
- Claim structural validity detection limited to duplicate binding ids/tuples and basic parsing; full schema validation not implemented (limitation).
