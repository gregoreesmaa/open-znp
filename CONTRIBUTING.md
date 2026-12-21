# Contributing to `zigbee-host`

Welcome, and thank you for helping improve `zigbee-host`! Whether you are fixing a real-world device quirk, implementing another corner of the Zigbee 3.0 spec, trimming embedded footprint, or sharpening docs, we are glad you are here.

If you are new to the codebase, start with [ARCHITECTURE.md](ARCHITECTURE.md) for a quick map of how the crates fit together. Everything in the test suite runs locally with **no radio hardware required**.

---

## Core Engineering Rules

### 1. Clean-Room Policy (Zero Vendor SDK Code or Blobs)

`zigbee-host` is a **100% clean-room implementation** built strictly from public specifications:
- IEEE 802.15.4-2015
- Zigbee PRO (`05-3474-23`), Zigbee Base Device Behavior (`13-0402`), & Zigbee Green Power (`14-0563`)
- Zigbee Cluster Library (ZCL)
- Public OpenThread Spinel & Z-Stack Monitor & Test (MT) wire-protocol documentation

**Do NOT** copy, translate, or include code, tables, headers, or binary blobs from proprietary vendor SDKs (such as TI Z-Stack, Silicon Labs EmberZNet/Gecko SDK, Espressif's closed-source Zigbee SDK, or decompiled firmware).

### 2. Spec-First + Explicit `// EDGE-CASE:` Rule

When fixing a bug or adding interoperability for a real-world COTS device (IKEA, Aqara, Hue, Sonoff, Tuya, etc.):

1. **Follow the spec first.** Cite the exact spec document and section (e.g., `Zigbee PRO 05-3474-23 §4.6.3.2` or `BDB 13-0402 §10.2.5`) in code comments and tests.
2. **Make every workaround visible.** Never silently deviate from the spec. If real-world hardware or a host stack (Zigbee2MQTT / ZHA) needs a deliberate fallback, tag it with an inline `// EDGE-CASE:` comment explaining:
   - What the spec says,
   - Which device or host triggers the quirk, and
   - Why the accommodation is safe (especially for security invariants).
3. **Lock it in with a regression test** covering both the spec-compliant path and the edge case.

### 3. `#![no_std]` and `#![forbid(unsafe_code)]`

Because the same crates run on bare-metal microcontrollers and Linux hosts, keep embedded safety guarantees intact:

- `zigbee-host` and `zigbee-znp` **must** compile with `#![no_std]` and `#![forbid(unsafe_code)]`.
- `ieee802154-core` **must** compile with `#![no_std]` and `#![cfg_attr(not(feature = "esp32s3-hw-aes"), forbid(unsafe_code))]`: default/software-AES builds forbid `unsafe` entirely, while the optional `esp32s3-hw-aes` feature confines `unsafe` strictly to the three `extern "C"` ESP32-S3 hardware AES-128 hooks (with `#![cfg_attr(feature = "esp32s3-hw-aes", deny(unsafe_op_in_unsafe_fn))]` and mandatory `// SAFETY:` comments).
- `zigbee-ncp` confines all `unsafe` strictly to the optional `ffi` module (`#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]`). Every `unsafe` block must carry a `// SAFETY:` comment.
- Do not add `std`-only dependencies to library crates unless they are gated behind a `std` feature flag.

---

## Local Development & Verification

You do not need a ZBT-2 or Zigbee radio to develop or verify changes. Before opening a pull request, run the exact checks enforced by CI:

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

## Pull Request Workflow

1. **Branch from `main`** with a focused name (`feat/...`, `fix/...`, `spec/...`, or `docs/...`).
2. **Keep commits small and self-contained** with clear commit messages explaining *why* the change is needed.
3. **Run the verification checks above** so formatting, clippy, `no_std`, unit tests, and E2E tests all pass before review.
4. **Open your PR** using the [Pull Request Template](.github/PULL_REQUEST_TEMPLATE.md), including relevant spec citations and verification output.
5. **Touching security-sensitive code?** For changes involving cryptography, frame counters, key exchange, or FFI memory safety, review [Cryptographic & Protocol Invariants in SECURITY.md](SECURITY.md#cryptographic--protocol-invariants) for the required invariants.

---

## Licensing

By contributing to `zigbee-host`, you agree that your contributions will be dual-licensed under **MIT OR Apache-2.0**, matching the workspace license.
