## Summary
Briefly describe what this PR changes and why.

## Specification & Interop Notes
- **Spec section(s) implemented/updated:** (see [docs/SPEC_INDEX.md](docs/SPEC_INDEX.md), e.g., `Zigbee PRO 05-3474-23 §...`, `BDB 13-0402 §...`, `Z-Stack 3.x.0 MT ...`, or N/A)
- **COTS device(s) / host(s) tested:** (e.g., Zigbee2MQTT, ZHA, IKEA/Aqara/Hue devices, or unit/e2e tests only)

## Checklist
- [ ] **Clean-room & HAL-shim boundary:** Zero proprietary vendor SDK code, headers, or binary blobs introduced (`crates/*` stays 100% clean-room; platform SDK glue stays strictly in `firmware/` shims; see [docs/LEGAL_AND_COMPLIANCE.md](docs/LEGAL_AND_COMPLIANCE.md)).
- [ ] **DCO 1.1 & Dual-License:** All commits are signed off (`git commit -s` / `Signed-off-by:`) and submitted under the Apache-2.0 §5 dual-license clause (`MIT OR Apache-2.0`).
- [ ] **Spec-first:** Implementation follows the public spec; any intentional COTS/host accommodation is marked with an explicit `// EDGE-CASE:` comment and rationale.
- [ ] **Safety:** `#![forbid(unsafe_code)]` preserved in protocol crates (any FFI `unsafe` has a `// SAFETY:` comment).
- [ ] **Tests:** Added/updated unit or integration tests covering both the spec path and edge cases.
- [ ] **CI checks pass locally:**
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo clippy -p zigbee-ncp --features std --all-targets -- -D warnings`
  - `cargo test --workspace`
  - `cargo check --no-default-features` (and `thumbv8m.main-none-eabihf` cross-check)
  - `python3 scripts/check_licenses.py`
