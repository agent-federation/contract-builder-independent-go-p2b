# Checker Identity

`pap-go-p2b-006` — repair branch (independent baseline + audit-guided repairs).

- verifier.id: `pap.verifier.go`
- verifier.version: `0.1.0`
- implementationDigest: `sha256:029d237e2c2302c786b7977ed3572d3cd500006ce4eeec2a22669abdba9cd593`
- checkerIdentity: `sha256:f8500895cf2c80c7fe3d6f2f0d437370a561617141bff755cda087aa0e0c6741`

Command that emits them:
```
impl/ -> go build -o pap ./cmd/pap && ./pap --print-identity
```

Appendix E.3: PASS — both constants reproduced exactly
(`implementationDigest = sha256:73f738b7…`, `checkerIdentity = sha256:15a0b014…`),
asserted in `impl/internal/closure/closure_test.go` and `cargo`-equivalent go test.

Recomputed after the F73 repair because `impl/internal/verify/checks.go` is inside the checker
closure. Previous value on `pap-go-p2b-004/005`: `sha256:a1ec6bf1…`.

The reports under `reports/` are regenerated with this binary, so every `report.json` carries
`verifier.implementationDigest = sha256:029d237e2c2302c78…`.
