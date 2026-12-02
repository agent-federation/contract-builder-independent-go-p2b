# SELF_CHECK

Two-way closure self-check (RFC §5.8 / §7.3).

Included file (inside checker closure):
- path: `impl/internal/verify/verify.go`
- beforeDigest: `sha256:a1ec6bf103be29a554dd99882ec7e9c69b6a0bdcbc4e24b2c3748ad4761294c1`
- afterDigest: `sha256:55a972ad77d7eb4afef577116f53ca75a1da974dc6f1c087aba49c03e987a44e`
- changed: true
- command: `printf '\n// self-check touch\n' >> impl/internal/verify/verify.go && cd impl && go build -o /workspace/contract-builder-independent-go-p2b/pap-verifier ./cmd/pap && cd .. && ./pap-verifier --print-identity`

Excluded file (outside checker closure):
- path: `README.md`
- beforeDigest: `sha256:a1ec6bf103be29a554dd99882ec7e9c69b6a0bdcbc4e24b2c3748ad4761294c1`
- afterDigest: `sha256:a1ec6bf103be29a554dd99882ec7e9c69b6a0bdcbc4e24b2c3748ad4761294c1`
- changed: false
- command: `printf '\nself-check excluded touch\n' >> README.md && cd impl && go build -o /workspace/contract-builder-independent-go-p2b/pap-verifier ./cmd/pap && cd .. && ./pap-verifier --print-identity`

Both changes were reverted after recording.
