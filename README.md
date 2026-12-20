# zigbee-host

[![CI](https://github.com/gregoreesmaa/zigbee-host/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/zigbee-host/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/gregoreesmaa/zigbee-host)](https://github.com/gregoreesmaa/zigbee-host/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](Cargo.toml)
[![no_std](https://img.shields.io/badge/no__std-compatible-brightgreen.svg)](#workspace-crates)
[![forbid(unsafe_code)](https://img.shields.io/badge/unsafe-forbid%20in%20core-success.svg)](#workspace-crates)

**One clean-room `#![no_std]` Rust Zigbee 3.0 coordinator stack — run it as a host daemon or flash it straight to silicon.**

`zigbee-host` speaks **OpenThread Multi-IID Spinel (`IID 1`)** on the radio side and exposes a stock **Z-Stack 3.30 ZNP** interface on the controller side, giving both **Home Assistant ZHA (`zigpy-znp`, `radio_type: znp`)** and **Zigbee2MQTT (`adapter: zstack`)** first-class dual-client support over the same wire protocol.

> **Which repo do I need?**
> - **End-user wanting ready-to-flash ZBT-2 MultiPAN firmware** (EFR32MG24 + ESP32-S3 images) → [`gregoreesmaa/open-multipan`](https://github.com/gregoreesmaa/open-multipan).
> - **Developer or tinkerer** wanting the `#![no_std]` Rust Zigbee 3.0 crates, host daemon (`zigbee-ncp-host`), or C/ESP-IDF static library (`libzigbee_ncp.a`) → you are in the right place.

## Feature Matrix

| Area | Highlights |
| :--- | :--- |
| **Zigbee 3.0 Stack** | • IEEE 802.15.4-2015 MAC, Zigbee PRO, BDB, ZCL r8, Green Power, Inter-PAN / Touchlink<br>• Outbound APS fragmentation TX, Spinel ED scan, NWK key rotation, onboard `StormShaper` MultiPAN airtime governor |
| **Dual-Client ZNP** | • Stock **Home Assistant ZHA (`zigpy-znp`)** and **Zigbee2MQTT (`adapter: zstack`)** over Z-Stack 3.30 ZNP<br>• `open-coordinator-backup` v1 JSON restore/export & zero-re-pair Z2M ↔ ZHA migration (`reuse_settings`) |
| **Embedded & Speed** | • `#![no_std]` + `alloc` core, `small-crc` tables, optional ESP32-S3 HW AES-128-CCM\* (`esp32s3-hw-aes`), ZNP TX batching<br>• Verified live on ZBT-2 MultiPAN (76-device Thread + Zigbee fleet) and backed by **2,641 Rust + 26 E2E tests** |
| **NV & Security** | • `CoordinatorSnapshot` v2 CRC32-verified TLV (source routes & direct routers persisted, 30-min inbound frame-counter flash wear leveling)<br>• Fail-closed monotonic NWK/APS frame counters, `zeroize` key hygiene, and explicit COTS quirk isolation |

## Workspace Crates

| Crate | `no_std` | Unsafe Policy | Role |
| :--- | :---: | :--- | :--- |
| [`crates/ieee802154-core`](crates/ieee802154-core) | Yes | `#![cfg_attr(not(feature = "esp32s3-hw-aes"), forbid(unsafe_code))]` | 802.15.4-2015 MAC, AES-128-CCM\*, CRC-16, Spinel / HDLC-Lite |
| [`crates/zigbee-host`](crates/zigbee-host) | Yes (`+alloc`) | `#![forbid(unsafe_code)]` | Zigbee PRO, BDB, Green Power, ZCL r8, ZDO, NV, `StormShaper` |
| [`crates/zigbee-znp`](crates/zigbee-znp) | Yes (`+alloc`) | `#![forbid(unsafe_code)]` | Z-Stack 3.30 MT / ZNP wire server & `NvStore` trait |
| [`crates/zigbee-ncp`](crates/zigbee-ncp) | Yes (`+alloc`) | `#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]` (`deny` with `ffi`) | `ZigbeeNcp` glue, C FFI ([`zigbee_ncp_ffi.h`](crates/zigbee-ncp/include/zigbee_ncp_ffi.h)), `zigbee-ncp-host` |

For ESP-IDF static library builds (`libzigbee_ncp.a`), see [`firmware/esp32s3-zigbee-ncp-shim`](firmware/esp32s3-zigbee-ncp-shim).

## Rust Quickstart

Pin the git dependency to `v0.2.4` in `Cargo.toml` (omit `"ffi"` for `#![forbid(unsafe_code)]`):

```toml
[dependencies]
zigbee-ncp = { git = "https://github.com/gregoreesmaa/zigbee-host", tag = "v0.2.4", default-features = false, features = ["small-crc"] }
zigbee-znp = { git = "https://github.com/gregoreesmaa/zigbee-host", tag = "v0.2.4" }
```

Drive `ZigbeeNcp` from any `#![no_std]` or `std` loop (full runnable example in [`crates/zigbee-ncp/examples/minimal_ncp.rs`](crates/zigbee-ncp/examples/minimal_ncp.rs)):

```rust
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::InMemoryNvStore;

let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), 0x0012_4b00_0000_0001, None /* pass Some([u8; 32]) CSPRNG seed in prod */);
ncp.feed_znp_bytes(&[0xFE, 0x00, 0x21, 0x01, 0x20], 0); // SYS_PING
ncp.tick(1_000_000);

let znp_responses = ncp.drain_znp_tx();
let spinel_frames = ncp.drain_spinel_tx();
```

Looking to run the **Linux/macOS host daemon (`zigbee-ncp-host`)**, flash **ZBT-2 ESP32-S3 onboard NCP**, or link the **C/ESP-IDF static library (`libzigbee_ncp.a`)**? See [`docs/EMBEDDING_AND_RUNBOOKS.md`](docs/EMBEDDING_AND_RUNBOOKS.md).

## Docs & Runbooks Index

| Document | Purpose |
| :--- | :--- |
| [Embedding & Runbooks](docs/EMBEDDING_AND_RUNBOOKS.md) | Prebuilt ESP32-S3 `libzigbee_ncp.a`, `zigbee-ncp-host` daemon, ZBT-2 flashing, C FFI example |
| [Example Configs](examples/README.md) | Ready-to-paste ZHA, Zigbee2MQTT, and hardened `systemd` configs |
| [Architecture Guide](ARCHITECTURE.md) | System topology, spec-to-module map, `StormShaper` timings, C FFI contract, footprint |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | ZHA/Z2M, Spinel, flashing, and MultiPAN RF diagnostics |
| [Spec Reference Index](specs/INDEX.md) | CSA / IEEE / TI / OpenThread spec clauses mapped to workspace modules |
| [Contributing](CONTRIBUTING.md) | Clean-room rules, `// EDGE-CASE:` policy, CI checks & `2,641` Rust + `T1–T26` E2E tests |
| [Security Policy](SECURITY.md) | Vulnerability reporting, frame-counter & TCLK seed invariants |
| [Changelog](CHANGELOG.md) | Release history |
| [`open-multipan`](https://github.com/gregoreesmaa/open-multipan) | Companion ZBT-2 MultiPAN firmware (EFR32MG24 + ESP32-S3) |

## License

Dual-licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
