# Limitation Register

- Trust policy handling is minimal: freshness window comparison only; no signature evaluation (mode disabled in cases).
- No `inspect` or `explain` commands.
- No resource-limit enforcement (Phase 2d).
- No Tier B signature verification.
- Claim schema validation is shallow: JSON parse + cross-field invariants for duplicates only; full Appendix D schema validation not implemented.
- JCS integer-only; floats rejected.
- No network access.
