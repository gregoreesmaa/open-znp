# Contributing to `open-znp`

Welcome, and thank you for helping improve `open-znp`! Whether you are fixing a real-world device quirk, implementing another corner of the Zigbee 3.0 spec, trimming embedded footprint, or sharpening docs, we are glad you are here.

If you are new to the codebase, start with [ARCHITECTURE.md](ARCHITECTURE.md) for a quick map of how the crates fit together. Everything in the test suite runs locally with **no radio hardware required**.

---

## Core Engineering Rules

### 1. Clean-Room Policy (Zero Vendor SDK Code or Blobs)

`open-znp` is a **100% clean-room implementation** built strictly from public specifications:
- IEEE 802.15.4-2015
- Zigbee PRO (`05-3474-23`), Zigbee Base Device Behavior (`13-0402`), & Zigbee Green Power (`14-0563`)
- Zigbee Cluster Library (ZCL)
- Public OpenThread Spinel & Z-Stack Monitor & Test (MT) wire-protocol documentation

**Do NOT** copy, translate, or include code, tables, headers, or binary blobs from proprietary vendor SDKs (such as TI Z-Stack, Silicon Labs EmberZNet/Gecko SDK, Espressif's closed-source Zigbee SDK, or decompiled firmware).

**Clean-Room vs. `firmware/` HAL-Shim Boundary:** All protocol crates in `crates/*` (`ieee802154-core`, `zigbee-host`, `zigbee-znp`, `zigbee-ncp`) are 100% clean-room implementations derived strictly from the public specifications listed in [docs/SPEC_INDEX.md](docs/SPEC_INDEX.md). The `firmware/` directory contains thin board/HAL glue shims that interface with platform SDKs (ESP-IDF or Silicon Labs Simplicity SDK) at build/link time without vendoring proprietary SDK code into this repository. See [docs/LEGAL_AND_COMPLIANCE.md](docs/LEGAL_AND_COMPLIANCE.md) for commercial adoption and MSLA boundaries.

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
- `ieee802154-core` **must** compile with `#![no_std]` and `#![cfg_attr(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")), forbid(unsafe_code))]`: default/software-AES builds forbid `unsafe` entirely, while the optional `aes-hw-esp32s3` and `aes-hw-ffi` features confine `unsafe` strictly to the `extern "C"` hardware AES-128 hooks (with `#![cfg_attr(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi"), deny(unsafe_op_in_unsafe_fn))]` and mandatory `// SAFETY:` comments).
- `zigbee-ncp` confines all `unsafe` strictly to the optional `ffi` module (`#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]`). Every `unsafe` block must carry a `// SAFETY:` comment.
- Do not add `std`-only dependencies to library crates unless they are gated behind a `std` feature flag.

---

## Local Development & Verification

You do not need a ZBT-2 or Zigbee radio to develop or verify changes. Before opening a pull request, run the exact checks enforced by CI:

```bash
# 1. Formatting
cargo fmt --all -- --check

# 2. License gate
python3 scripts/check_licenses.py

# 3. Clippy (workspace + std binary + minimal no_std/ffi)
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p zigbee-ncp --features std --all-targets -- -D warnings
cargo clippy -p zigbee-ncp --no-default-features --lib -- -D warnings
cargo clippy -p zigbee-ncp --no-default-features --features ffi --lib -- -D warnings

# 4. Full Rust test suite (matches CI, including 20-vendor interop & 100-device chaos mesh)
cargo test --workspace
cargo test -p ieee802154-core --features std,crc-small-table
cargo test -p ieee802154-core --lib --features std,crc-small-table,aes-hw-esp32s3
cargo test -p ieee802154-core --lib --features std,crc-small-table,aes-hw-ffi
cargo test -p zigbee-host --features std,crc-small-table,zcl-attr-parse,multipan-shaper,green-power,touchlink,radio-spinel,radio-direct,tables-256
cargo test -p zigbee-znp --all-features
cargo test -p zigbee-ncp --features std,ffi,nv-ffi-fallback,nv-ram-cache,crc-small-table,multipan-shaper,green-power,touchlink,radio-spinel,radio-direct,tables-256
cargo test --manifest-path firmware/efr32-zigbee-ncp-shim/Cargo.toml

# 5. no_std, ARMv8-M, and hardware profile cross-checks
cargo check --no-default-features -p ieee802154-core -p zigbee-host -p zigbee-znp -p zigbee-ncp
rustup target add thumbv8m.main-none-eabihf
cargo check --target thumbv8m.main-none-eabihf --no-default-features \
  -p ieee802154-core -p zigbee-host -p zigbee-znp -p zigbee-ncp
cargo check --target thumbv8m.main-none-eabihf -p zigbee-ncp --no-default-features --features profile-zbt1-mg21
cargo check --target thumbv8m.main-none-eabihf -p zigbee-ncp --no-default-features --features profile-zbt2-mg24

# 6. Wireshark (tshark) 28-frame independent cross-dissector (requires tshark)
python3 scripts/verify_pcap_tshark.py

# 7. ZBT-1 C firmware simulator (1,740 tests; add -fsanitize=address,undefined for ASan/UBSan) & flasher tests
gcc -std=c99 -O2 -Wall -Wextra -Werror \
  -DEFR32_GSDK_PRESENT -DSL_CATALOG_IOSTREAM_USART_PRESENT \
  -Ifirmware/efr32-zigbee-ncp/tests -Ifirmware/efr32-zigbee-ncp/tests/mock_inc \
  -Ifirmware/efr32-zigbee-ncp/src -Icrates/zigbee-ncp/include \
  firmware/efr32-zigbee-ncp/tests/sim_zbt1.c \
  firmware/efr32-zigbee-ncp/src/main.c \
  firmware/efr32-zigbee-ncp/src/rail_driver.c \
  firmware/efr32-zigbee-ncp/src/nvm3_store.c \
  firmware/efr32-zigbee-ncp/src/radioaes_hw.c \
  -o /tmp/sim_zbt1 && /tmp/sim_zbt1
python3 -m unittest discover -s tests -p "test_efr32_flash.py" -v

# 8. Host release binary & dual-client ZHA (zigpy-znp) + Z2M E2E suite
cargo build --release -p zigbee-ncp --features std --bin zigbee-ncp-host
cargo build -p zigbee-ncp --features std --bin zigbee-ncp-host
pip install -r tests/zigpy_znp_compat/requirements.txt
pytest -v tests/zigpy_znp_compat/
```

### Test Coverage Summary

The workspace ships with an extensive Rust unit/integration test suite (`0` warnings under `RUSTFLAGS="-D warnings"`, `cargo fmt --check` clean), a Wireshark cross-dissector gate, a host C firmware simulator, and a zero-hardware dual-client Python E2E suite:

| Suite | Coverage |
| :--- | :--- |
| **Rust Workspace (`cargo test --workspace`)** | `ieee802154-core` (MAC, AES-128-CCM\*, CRC-16, Spinel/HDLC-Lite), `zigbee-host` (NWK routing/MTORR/Link Status, APS/ZCL, outbound APS frag TX, CCM\* security, ZDO, Green Power, Touchlink, SED indirect TX, `CoordinatorSnapshot` v2 persistence, Two-Gear BTT `StormShaper`, 20-vendor interop `vendor_20_ecosystems.rs`, 100-device 4-phase `chaos_mesh_100dev.rs`, clause-by-clause spec & adversarial regression suites), `zigbee-znp` (MT framing/FCS, Z-Stack 3.30 startup, AF/ZDO/NV/BDB/GP/Inter-PAN wire compliance), and `zigbee-ncp` (ZNP <-> Spinel & Direct-RAIL E2E, `zigpy-znp` ZHA + Z2M dual-client wire compatibility, backup restore/export, ED scan, `zigbee-ncp-host` `std` daemon tests) |
| **Wireshark Cross-Dissector (`scripts/verify_pcap_tshark.py`)** | Independent `tshark` dissection of 28 generated over-the-wire frames across IEEE 802.15.4, Zigbee NWK/APS/ZDP/ZCL, Green Power, and Touchlink (`wireshark-dissector` CI job) |
| **EFR32 C Simulator & Flasher (`sim_zbt1.c`, `test_efr32_flash.py`)** | 1,740 host-compiled C tests (ASan/UBSan clean) exercising ZBT-1/ZBT-2 RAIL driver, `RAIL_EVENT_RX_FIFO_OVERFLOW` recovery, NVM3 persistence, `WDOG0`, and hardware AES, plus `scripts/efr32_flash.py` unit tests (`efr32-sim-and-flasher` CI job) |
| **Dual-Client Python E2E (`tests/zigpy_znp_compat/`)** | Zero-hardware `zigpy-znp` (ZHA) & `zigbee-herdsman` (Z2M) dual-client E2E: probe/boot, `auto_form` + restart, `open-coordinator-backup` v1 JSON restore, live Z2M -> ZHA `reuse_settings` NVRAM migration, multi-manufacturer (Aqara/IKEA/Hue) interview, permit-join/ZDO, and wire/behavioral regressions (`zigpy-znp-e2e` CI job) |

---

## Pull Request Workflow

1. **Branch from `main`** with a focused name (`feat/...`, `fix/...`, `spec/...`, or `docs/...`).
2. **Keep commits small, self-contained, and DCO-signed** (`git commit -s`) with clear commit messages explaining *why* the change is needed.
3. **Run the verification checks above** (including `python3 scripts/check_licenses.py`) so formatting, clippy, `no_std`, license checks, unit tests, and E2E tests all pass before review.
4. **Open your PR** using the [Pull Request Template](.github/PULL_REQUEST_TEMPLATE.md), including relevant spec citations from [docs/SPEC_INDEX.md](docs/SPEC_INDEX.md) and verification output.
5. **Touching security-sensitive code?** For changes involving cryptography, frame counters, key exchange, or FFI memory safety, review [Cryptographic & Protocol Invariants in SECURITY.md](SECURITY.md#cryptographic--protocol-invariants) for the required invariants.

---

## Developer Certificate of Origin (DCO 1.1) & Licensing

All commits submitted to `open-znp` must include a **Developer Certificate of Origin (DCO 1.1)** `Signed-off-by` line (enforced in CI on pull requests):

```bash
git commit -s -m "your commit message"
```

By adding `Signed-off-by: Your Name <you@example.com>`, you certify that you have the right to submit the contribution under the [DCO 1.1](https://developercertificate.org/) terms.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual-licensed as MIT OR Apache-2.0, without any additional terms or conditions.

For commercial compliance, regulatory requirements, and third-party license boundaries, see [docs/LEGAL_AND_COMPLIANCE.md](docs/LEGAL_AND_COMPLIANCE.md) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
