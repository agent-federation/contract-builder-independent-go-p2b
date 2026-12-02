# SELF_CHECK

Two-way closure self-check (RFC §5.8 / §7.3).

Included file (inside checker closure):
- path: `impl/internal/verify/verify.go`
- beforeDigest: `sha256:3a47cfcf1c4b676c71e361433add0ef41889e33839e6540b96cef6ffea47985a`
- afterDigest: `sha256:841f2ee17dc614497c67ed78dce63be7a5466187e8aef39f78714a24181cd083`
- changed: true
- command: `printf '\n// self-check touch\n' >> impl/internal/verify/verify.go && cd impl && go build -o /workspace/contract-builder-independent-go-p2b/pap-verifier ./cmd/pap && cd .. && ./pap-verifier --print-identity`

Excluded file (outside checker closure):
- path: `README.md`
- beforeDigest: `sha256:3a47cfcf1c4b676c71e361433add0ef41889e33839e6540b96cef6ffea47985a`
- afterDigest: `sha256:3a47cfcf1c4b676c71e361433add0ef41889e33839e6540b96cef6ffea47985a`
- changed: false
- command: `printf '\nself-check excluded touch\n' >> README.md && cd impl && go build -o /workspace/contract-builder-independent-go-p2b/pap-verifier ./cmd/pap && cd .. && ./pap-verifier --print-identity`

Both changes were reverted after recording.
