# Contributing to `zigbee-host`

Thank you for your interest in contributing to `zigbee-host`! This project aims to be a rock-solid, clean-room, `#![no_std]` Zigbee 3.0 coordinator and ZNP NCP stack in Rust.

---

## Core Engineering Rules

### 1. Clean-Room Policy (Zero Vendor SDK Code or Blobs)

`zigbee-host` is a **100% clean-room implementation** derived solely from public specifications:
- IEEE 802.15.4-2015
- Zigbee PRO (`05-3474-23`), Zigbee Base Device Behavior (`13-0402`), & Zigbee Green Power (`14-0563`)
- Zigbee Cluster Library (ZCL)
- Public OpenThread Spinel & Z-Stack Monitor & Test (MT) wire-protocol documentation

**Do NOT** copy, translate, or include code, tables, headers, or binary blobs from proprietary vendor SDKs (e.g., TI Z-Stack, Silicon Labs EmberZNet/Gecko SDK, Espressif closed-source Zigbee SDK, or decompiled firmware).

### 2. Spec-First + Explicit `// EDGE-CASE:` Rule

When fixing a bug or adding interoperability for a real-world COTS device (IKEA, Aqara, Hue, Sonoff, Tuya, etc.):

1. **Implement the specification first.** Cite the exact spec document and section (e.g., `Zigbee PRO 05-3474-23 §4.6.3.2` or `BDB 13-0402 §10.2.5`) in code comments and tests.
2. **Never silently deviate from the spec.** If real-world COTS hardware or a host stack (Zigbee2MQTT / ZHA) requires a deliberate accommodation or defensive fallback, mark it explicitly with an inline `// EDGE-CASE:` comment explaining:
   - What the spec says,
   - Which device/host exhibits the quirk, and
   - Why the accommodation is safe (especially with respect to security invariants).
3. **Add a regression test** covering both the spec-compliant path and the edge case.

### 3. `#![no_std]` and `#![forbid(unsafe_code)]`

- `zigbee-host` and `zigbee-znp` **must** compile with `#![no_std]` and `#![forbid(unsafe_code)]`.
- `ieee802154-core` **must** compile with `#![no_std]` and `#![cfg_attr(not(feature = "esp32s3-hw-aes"), forbid(unsafe_code))]`: default/software-AES builds forbid `unsafe` entirely, while the optional `esp32s3-hw-aes` feature confines `unsafe` strictly to the three `extern "C"` ESP32-S3 hardware AES-128 hooks (with `#![cfg_attr(feature = "esp32s3-hw-aes", deny(unsafe_op_in_unsafe_fn))]` and mandatory `// SAFETY:` comments).
- `zigbee-ncp` confines all `unsafe` strictly to the optional `ffi` module (`#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]`). Every `unsafe` block must carry a `// SAFETY:` comment.
- Do not introduce `std`-only dependencies into library crates without gating them behind a `std` feature flag.

---

## Local Development & Verification

Before opening a pull request, run the exact checks enforced by CI:

```bash
# 1. Formatting
cargo fmt --all -- --check

# 2. Clippy (workspace + std binary)
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p zigbee-ncp --features std --all-targets -- -D warnings

# 3. Full test suite (matches CI; avoids linking external esp32s3_hw_aes128_* symbols in downstream crates)
cargo test --workspace
cargo test -p ieee802154-core --lib --features std,small-crc,esp32s3-hw-aes
cargo test -p zigbee-host --all-features
cargo test -p zigbee-znp --all-features
cargo test -p zigbee-ncp --all-features

# 4. no_std verification (host + ARMv8-M cross-check)
cargo check --no-default-features -p ieee802154-core
cargo check --no-default-features -p zigbee-host
cargo check --no-default-features -p zigbee-znp
cargo check --no-default-features -p zigbee-ncp

rustup target add thumbv8m.main-none-eabihf
cargo check --target thumbv8m.main-none-eabihf --no-default-features \
  -p ieee802154-core -p zigbee-host -p zigbee-znp -p zigbee-ncp

# 5. Host release binary
cargo build --release -p zigbee-ncp --features std --bin zigbee-ncp-host

# 6. Dual-client ZHA (zigpy-znp) + Z2M E2E suite (T1–T26, no hardware required)
cargo build -p zigbee-ncp --features std --bin zigbee-ncp-host
pip install -r tests/zigpy_znp_compat/requirements.txt
pytest -v tests/zigpy_znp_compat/
```

### Test Coverage Summary

The workspace ships with **2,641 Rust tests** (`0` warnings under `RUSTFLAGS="-D warnings"`, `cargo fmt --check` clean) plus a **26-test zero-hardware dual-client Python E2E suite** (`tests/zigpy_znp_compat/`, `T1–T26`, run in CI via the `zigpy-znp-e2e` job):

| Suite | Coverage |
| :--- | :--- |
| **Rust Workspace (`2,641` tests)** | `ieee802154-core` (MAC, AES-128-CCM\*, CRC-16, Spinel/HDLC-Lite), `zigbee-host` (NWK routing/MTORR/Link Status, APS/ZCL, outbound APS frag TX, CCM\* security, ZDO, Green Power, Touchlink, SED indirect TX, `CoordinatorSnapshot` v2 persistence, Two-Gear BTT `StormShaper`, clause-by-clause spec & adversarial regression suites), `zigbee-znp` (MT framing/FCS, Z-Stack 3.30 startup, `SYS_PING` capabilities, AF/ZDO/NV/BDB/GP/Inter-PAN wire compliance), and `zigbee-ncp` (ZNP ↔ Spinel E2E, `zigpy-znp` ZHA + Z2M dual-client wire compatibility, backup restore/export, Spinel ED scan, `zigbee-ncp-host` `std` daemon tests) |
| **`tests/zigpy_znp_compat` (`26` E2E tests, `T1–T26`)** | Zero-hardware `zigpy-znp` (ZHA) & `zigbee-herdsman` (Z2M) dual-client E2E: probe/boot, `auto_form` + restart, `open-coordinator-backup` v1 JSON restore, live Z2M → ZHA `reuse_settings` NVRAM migration, multi-manufacturer (Aqara/IKEA/Hue) interview, permit-join/ZDO, and behavioral/wire regressions (`zigpy-znp-e2e` CI job) |

---

## Pull Request Process

1. Fork the repository and create a focused branch (`feat/...`, `fix/...`, `spec/...`).
2. Keep commits clean and atomic with descriptive messages.
3. Fill out the [Pull Request Template](.github/PULL_REQUEST_TEMPLATE.md), including spec citations and verification output.
4. For security-sensitive changes (cryptography, frame counters, key exchange, FFI memory safety), see [SECURITY.md](SECURITY.md) for required invariants.

---

## Licensing

By contributing to `zigbee-host`, you agree that your contributions will be dual-licensed under **MIT OR Apache-2.0**, matching the workspace license.
