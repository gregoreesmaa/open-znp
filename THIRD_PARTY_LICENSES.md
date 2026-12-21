# Third-Party Licenses & Attributions

This document clarifies the licensing boundary between **open-znp's own source code** and **prebuilt firmware binaries** distributed via GitHub Releases, and lists third-party crates, SDK components, and build tooling used by this project.

---

## 1. open-znp Source Code (Dual-Licensed MIT OR Apache-2.0)

All original Rust crates (`crates/ieee802154-core`, `crates/zigbee-host`, `crates/zigbee-znp`, `crates/zigbee-ncp`), firmware shims (`firmware/*`), test suites (`tests/*`), examples (`examples/*`), and documentation in this repository are dual-licensed under either:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.

---

## 2. Rust Crate Dependencies

Direct workspace dependencies are limited to permissive open-source crates:

| Crate | Purpose | License |
| :--- | :--- | :--- |
| `aes` | `#![no_std]` AES-128 block cipher (RustCrypto) | `MIT OR Apache-2.0` |
| `zeroize` | Secure memory clearing for keys and secrets | `MIT OR Apache-2.0` |
| `subtle` | Constant-time cryptographic comparisons | `BSD-3-Clause` |
| `ctrlc` | Graceful SIGINT/SIGTERM handling (optional `std` host binary only) | `MIT OR Apache-2.0` |

Transitive dependencies in `Cargo.lock` are likewise permissively licensed (`MIT`, `MIT OR Apache-2.0`, `Apache-2.0`, or `BSD-3-Clause`).

> **CI Test Harness Note:** `tests/zigpy_znp_compat/requirements.txt` installs `zigpy` and `zigpy-znp` (`GPL-3.0`) strictly as an out-of-process CI black-box test harness over TCP/serial; it is never linked into, imported by, or redistributed with any `open-znp` crate, library, or firmware artifact.

---

## 3. Prebuilt EFR32 Firmware Images (`zbt1_mg21.gbl`, `zbt2_mg24.gbl`)

Prebuilt `.gbl` images for Silicon Labs EFR32 radio SoCs (`EFR32MG21A020F512IM32` on ZBT-1 and `EFR32MG24A420F1536IM40` on ZBT-2) are statically linked against the **Silicon Labs Simplicity SDK** (`simplicity_sdk_2026.6.1`), including:

- `rail_lib` (Silicon Labs RAIL 2.x IEEE 802.15.4 radio library)
- `sli_protocol_crypto` (EFR32 hardware RADIOAES / PSA crypto wrappers)
- `nvm3_default` (Silicon Labs NVM3 wear-leveled flash storage)
- `emlib` (Silicon Labs EFR32 peripheral driver library)

Licensing terms and restrictions for prebuilt `.gbl` images:

- **License:** **Silicon Labs Master Software License Agreement (MSLA)** (proprietary / binary-only redistribution; no sublicensing permitted).
- **Hardware Restriction:** Under the Silicon Labs MSLA, Silicon Labs Simplicity SDK and RAIL object code included in `zbt1_mg21.gbl` and `zbt2_mg24.gbl` is **licensed solely for execution on genuine Silicon Labs EFR32 hardware**.
- **Important Boundary:** The `MIT OR Apache-2.0` license in this repository applies **only** to `open-znp`'s own source code and Rust static libraries (`libzigbee_ncp.a`). It does **not** re-license or sublicense `rail_lib`, `sli_protocol_crypto`, `nvm3_default`, `emlib`, or any other Silicon Labs Simplicity SDK code contained in `.gbl` release images.
- **Silicon Labs MSLA text:** <https://www.silabs.com/about-us/legal/master-software-license-agreement>

---

## 4. Build Tooling & Upstream Attributions

`open-znp` is an **unofficial, uncertified open-source project** and is **not affiliated with, endorsed by, or supported by the Connectivity Standards Alliance (CSA), Thread Group, Nabu Casa, Inc., Texas Instruments, Silicon Labs, or Espressif Systems**.

Build and packaging workflows rely on the following open-source tools:

| Tool / Project | Upstream Repository | License |
| :--- | :--- | :--- |
| `NabuCasa/silabs-firmware-builder` | <https://github.com/NabuCasa/silabs-firmware-builder> | `Apache-2.0` |
| `pygbl` | <https://github.com/NabuCasa/pygbl> | `Apache-2.0` |
| `espressif/idf-rust` (container image) | <https://github.com/esp-rs/esp-idf-template> | `MIT OR Apache-2.0` |
