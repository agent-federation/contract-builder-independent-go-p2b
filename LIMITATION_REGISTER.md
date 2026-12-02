# Limitation Register — PAP Go Phase 2b

- Tier B features not implemented: signature verification, DSSE, PAE, Ed25519, signer identity, trust authorization beyond policy parsing.
- `inspect` and `explain` commands not implemented.
- Archive/ZIP/TAR/OCI transport not implemented.
- Resource limits (§4.3.4) are not enforced; no `pap.package.limit-exceeded` path.
- Undeclared-file scan not implemented; scan assumed complete (`coverage.full` scan condition true).
- Strict schema validation and unknown-field rejection not implemented.
- Human review evidence not evaluated.
- Checker implementationDigest is a synthetic closure digest, not a hash of verifier source files.
- No network access is performed; package content is never executed.