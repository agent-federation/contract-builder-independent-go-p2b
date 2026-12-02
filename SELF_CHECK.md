# Two-way closure self-check

Repair branch `pap-go-p2b-006`. Re-run against the current binary; the previous version of this file
carried the pre-repair digest `sha256:a1ec6bf1…`.

Closure covers every non-test `.go` file under `impl/`, embedded via `go:embed all:*.go all:cmd
all:internal` and walked by `impl/internal/identity/identity.go` (skips `_test.go`).

Included file (inside checker closure): `impl/internal/lf/lf.go`
- beforeDigest: `sha256:029d237e2c2302c786b7977ed3572d3cd500006ce4eeec2a22669abdba9cd593`
- afterDigest:  `sha256:f72789a821366a43c1010de7524e6ceeb656ea8af9dc14cadb9816ad144c460c`
- changed: `true`
- command: append one comment line to `impl/internal/lf/lf.go`, `go build -o pap ./cmd/pap`, run
  `./pap --print-identity`

Excluded file (outside checker closure): `README.md`
- beforeDigest: `sha256:029d237e2c2302c786b7977ed3572d3cd500006ce4eeec2a22669abdba9cd593`
- afterDigest:  `sha256:029d237e2c2302c786b7977ed3572d3cd500006ce4eeec2a22669abdba9cd593`
- changed: `false`
- command: append a line to `README.md`, rebuild, `./pap --print-identity`

Both directions hold: an included file changes the digest, an excluded one does not. A constant
placeholder cannot pass this.

Note: `.go` test files are also outside the closure by construction, verified by appending a line to
`impl/internal/verify/verify_test.go` and observing no digest change.

## Appendix E.3

Reproduced exactly, asserted in `impl/internal/closure/closure_test.go`:

- `implementationDigest = sha256:73f738b733b177c04597b0e6ab9c4d267059ea1556e6f943d543c252c5ef15c0`
- `checkerIdentity      = sha256:15a0b0149dc95f7b9711e7b28fc4189ed8539b03ffd2c96e967205316d75963f`
