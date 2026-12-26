# <img src="assets/logo.svg" alt="open-znp icon" width="28" height="28"> open-znp

[![CI](https://github.com/gregoreesmaa/open-znp/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/open-znp/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/gregoreesmaa/open-znp)](https://github.com/gregoreesmaa/open-znp/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)

Clean-room **`MIT OR Apache-2.0`** Zigbee 3.0-compatible Network Co-Processor (`v1.0.1`) written in `#![no_std]` + `#![forbid(unsafe_code)]`-by-default Rust across its protocol crates (`ieee802154-core`, `zigbee-host`, `zigbee-znp`, `zigbee-ncp`; relaxing to `deny(unsafe_code)` only under optional `ffi` in `zigbee-ncp` and `aes-hw-*` in `ieee802154-core`, see [ARCHITECTURE.md](ARCHITECTURE.md)) with zero vendor blobs. Implements drop-in **TI Z-Stack ZNP (`SWRA198`)** for Home Assistant ZHA and Zigbee2MQTT (`open-coordinator-backup` v1 zero-re-pair migration), dual radio transports (**Direct-RAIL `radio-direct`** and **OpenThread Spinel `radio-spinel` `IID 1`**), and a C-FFI static library (`libzigbee_ncp.a`).

> [!NOTE]
> **Just want ready-to-flash ZBT-2 Thread+Zigbee firmware?** Use [gregoreesmaa/open-multipan](https://github.com/gregoreesmaa/open-multipan) or the browser [Web Flasher](https://gregoreesmaa.github.io/open-multipan/).
> Stay here for the `v1.0.1` Rust crates, standalone EFR32 `.gbl` images, `zigbee-ncp-host` daemon, or `libzigbee_ncp.a` C-FFI.

---

## Real-World 3-Round Benchmarks (`v1.0.0`)

**Mode 1 (`open-znp` on EFR32MG24 Direct-RAIL) beats stock Silicon Labs EmberZNet `7.5.1.0` by 19-31% across all 4 workloads at 100% reliability (108/108) and starts 2.7x faster.**

*All latencies in ms: mean (p50 / p95); 3 rounds x 36 ops = 108/108 per stack.*

| Stack | Startup | Reliability | W1 Unicast A | W2 Unicast B | W3 Dimmer | W4 Groupcast |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline: EmberZNet `7.5.1.0` (`bellows`)** | 9,521 ms | 108/108 | 53.0 (51.0 / 62.7) | 52.7 (51.4 / 60.5) | 51.2 (49.0 / 63.1) | 60.7 (57.8 / 74.9) |
| **Mode 1: `open-znp` MG24 (`radio-direct`)** | **3,586 ms** | **108/108** | **38.1** (37.0 / 44.9) | **36.8** (36.0 / 43.6) | **35.4** (32.5 / 52.1) | **48.9** (38.2 / 89.6) |
| **Mode 2: `open-znp` ESP32-S3 (Zigbee-only)** | 4,303 ms | 108/108 | 75.1 (58.6 / 150.0) | 130.3 (49.9 / 87.8) | 63.7 (44.7 / 121.0) | 76.9 (68.4 / 121.8) |
| **Mode 3: `open-znp` Host Pi 5 (OT RCP `2.7.2.0`)** | 844 ms | 108/108 | 88.8 (69.7 / 158.7) | 48.2 (47.5 / 56.9) | 73.9 (58.9 / 145.5) | 87.3 (61.2 / 159.9) |
| **Mode 4: `open-multipan` (ESP32-S3 + 17 Thread)** | **610 ms** | 108/108 | 77.1 (60.1 / 149.0) | 46.0 (34.5 / 109.2) | 78.3 (56.8 / 151.1) | 92.3 (83.2 / 138.9) |

*Connect ZBT-2 on Raspberry Pi 5, live 36-device Ch 15 mesh: **W1/W2** 1-hop unicast On/Off + readback to Routers A/B (36 ops each); **W3** 8-step `MoveToLevel` dimmer burst at 120 ms (24 ops); **W4** 2-member groupcast + readback (12 ops).*

> [!IMPORTANT]
> **Mode 4 methodology:** Every stack hit 108/108 (100.0%) on `v1.0.0` release builds. Mode 4 (`open-multipan`) waited **20 s after OTBR promoted to `router`** (letting Thread MLE / Matter IPv6 settle) and ran with `--no-restore` using warm NVS from Mode 2, so its `610 ms` startup reflects warm-NVS boot rather than a cold NVRAM restore.

---

## How `open-znp` Compares

| Stack | License | Runs On | Thread+Zigbee | 36-Device Bench | Maturity & Best For |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **`open-znp v1.0.1`** | **MIT / Apache-2.0** (zero core blobs) | EFR32, ESP32-S3, Linux/macOS | **Yes (shared radio)** | **38.1 / 36.8 / 35.4 / 48.9 ms** (Mode 1) | Early-stage, uncertified; auditable Rust/C hubs, ZBT-2 MultiPAN, customizers |
| **Silicon Labs EmberZNet `7.5.1.0`** | Proprietary blobs | EFR32 radio chip | No | 53.0 / 52.7 / 51.2 / 60.7 ms | Mature, CSA-certified; set-and-forget EFR32 sticks & >128-dev ZBT-1 |
| **TI Z-Stack 3.x** | Proprietary blobs | TI CC2652/CC1352 | No | Reference ZNP target | Mature, CSA-certified; dedicated TI Zigbee-only sticks |
| **Silicon Labs `zigbeed` (retired)** | Proprietary blobs | Linux host + EFR32 | Yes (HA add-on retired) | Not benchmarked | Retired in HA; legacy single-chip MultiPAN |
| **Espressif ESP-Zigbee-SDK** | Apache wrappers + closed blobs | ESP32-C6 / H2 | No (single-protocol) | Not benchmarked | Certified core, maturing host; custom ESP32-C6/H2 firmware |

*All stacks above support Home Assistant ZHA and Zigbee2MQTT except Espressif ESP-Zigbee-SDK.*

> [!WARNING]
> **When to use EmberZNet or TI Z-Stack instead:** Lower benchmark latency does not replace CSA certification or 10+ years of vendor device-quirk coverage. Choose EmberZNet or TI Z-Stack for set-and-forget Zigbee-only sticks or >128 devices on ZBT-1 (`EFR32MG21` 64 KiB SRAM).

---

## Deployment Modes & Hardware Budgets

Full feature matrices and linker budgets live in [Device Profiles & Feature Guide](docs/DEVICE_PROFILES.md):

| Mode | Target & Cargo Profile | Radio Path | Scale & Flash/RAM Budget | Key Tradeoff |
| :--- | :--- | :--- | :--- | :--- |
| **Mode 1: Radio MCU** | `EFR32MG21` (`profile-zbt1-mg21`) / `EFR32MG24` (`profile-zbt2-mg24`) | `radio-direct` (Direct-RAIL) | ZBT-1: `128` devs, `<=456 KiB` Flash / `64 KiB` SRAM (`7 KiB` stack, `1,588 B` free); ZBT-2: `256` devs, `<=1400 KiB` / `256 KiB` | Zigbee-only (no concurrent Thread); ZBT-1 capped at `128` devs |
| **Mode 2: Secondary MCU** | `ESP32-S3` on ZBT-2 (`profile-zbt2-esp32s3`) | `radio-spinel` (UART to MG24) | `256` devs, `8 MB` Flash / `512 KB` SRAM, dual-OTA rollback | Adds Spinel UART hop vs Mode 1; Zigbee-only unless paired with Mode 4 |
| **Mode 3: Host Daemon** | Linux/macOS `zigbee-ncp-host` (`profile-host`) | `radio-spinel` over USB to stock OT RCP | `256` devs, host RAM/CPU | Requires host daemon; Zigbee-only on single-IID OT RCP; 1-in-flight Spinel TX |
| **Mode 4: `open-multipan`** | ZBT-2 `ESP32-S3` + live Thread on MG24 (`profile-zbt2-esp32s3`) | Shared MG24 (`if00` Thread + `if02` Zigbee, `multipan-shaper`) | `256` devs, `8 MB` Flash / `512 KB` SRAM, dual-OTA rollback | Shared 2.4 GHz channel; radio time-sharing jitter on unicast p95 |

> [!TIP]
> **Channel-agnostic operation & zero-re-pair migration:** `open-znp` supports IEEE 802.15.4 channels **`11..=26`** with zero hard-coded channel assumptions – including **Channel 25** alignment for Apple/Google-managed Thread networks and the FCC **Channel 26 `<= 0 dBm`** TX power-before-channel guard. Both Home Assistant ZHA and Zigbee2MQTT support zero-re-pair **`open-coordinator-backup` v1** migration across single-stick and dual-stick setups. See `open-multipan`'s [Channel Alignment Guide](https://github.com/gregoreesmaa/open-multipan/blob/main/docs/CHANNEL_ALIGNMENT.md) and [Exiting to Dual Sticks](https://github.com/gregoreesmaa/open-multipan/blob/main/docs/EXIT_TO_DUAL_STICKS.md).

---

## Verification & Hardware Coverage

| Area / Target | Status | Concrete Evidence & Coverage |
| :--- | :--- | :--- |
| **ZBT-2 Modes 1-4** (`EFR32MG24`, `ESP32-S3`, Host Pi 5, `open-multipan`) | **Hardware-Verified** | Live 36-device home mesh on Connect ZBT-2 (ZHA `zigpy-znp`, 108/108 across all 4 workloads; IKEA, Aqara, Philips, Shelly). |
| **ZBT-1 Mode 1** (`EFR32MG21`) | **Simulated / Seeking Physical Tester** | Link-time Flash/RAM gates (`build_gbl.sh --board zbt1-mg21`) and `1,740` `sim_zbt1.c` tests (NVM3, Direct-RAIL, RADIOAES, `tables-128` stress). Not yet tested on physical ZBT-1 hardware. |
| **Spec, Wire & Provenance CI** | **Spec & CI-Tested** | NIST FIPS-197, RFC 3610, IEEE 802.15.4 Annex C, CSA BDB/MMO-128 vectors; **28-frame Wireshark `tshark` CI**; `zigpy-znp` T1-T26 dual-client E2E; SLSA release provenance. |
| **Chaos Mesh & Device Quirks** | **Spec & CI-Tested** | **100-device 6,000-tick chaos sim**, **20-vendor quirk suite**, plus unit/E2E coverage for Tuya, Green Power, and Touchlink. Not yet tested on live Tuya, ZGP, Touchlink, or 100+ device hardware. |

Hit a real-world device quirk or want to test ZBT-1? File a [Device Quirk / PCAP Report](.github/ISSUE_TEMPLATE/device_quirk_pcap.yml) with a sanitized `.pcapng` (throwaway test network key only).

---

## Quickstart: CLI, Feature Flags & Embedding

**Composable `zigbee-ncp` features** (bundled into `profile-*` presets):
- **Scale:** `tables-128` (64 KiB SRAM MCUs) / `tables-256` (256 KiB+ MCUs and hosts)
- **Radio:** `radio-direct` (single-chip EFR32 RAIL) / `radio-spinel` + `multipan-shaper` (Spinel `IID 1` & Thread airtime shaping)
- **Accel & NV:** `aes-hw-ffi` (EFR32 RADIOAES) / `aes-hw-esp32s3`, `nv-ram-cache`, `crc-small-table`
- **Optional protocols:** `green-power` (ZGP), `touchlink` (ZLL)
- **Quirks:** `vendor-quirks` (every workaround tagged `// VENDOR-QUIRK(...)`, opt-out cleanly -> [docs/VENDOR_QUIRKS.md](docs/VENDOR_QUIRKS.md))

```bash
cargo test --workspace                                                                                   # Full workspace test suite
cargo run --release -p zigbee-ncp --no-default-features --features profile-host --bin zigbee-ncp-host -- --preset zbt2-ot-rcp --spinel /dev/ttyACM0  # Mode 3 host daemon
./firmware/efr32-zigbee-ncp/build_gbl.sh --board zbt1-mg21                                               # Mode 1 ZBT-1 .gbl (inside silabs-firmware-builder)
./firmware/efr32-zigbee-ncp/build_gbl.sh --board zbt2-mg24                                               # Mode 1 ZBT-2 .gbl (inside silabs-firmware-builder)
cargo check -p zigbee-ncp --no-default-features --features radio-spinel,tables-256                       # Strict spec-only build (no vendor-quirks)
```

Full CLI flags, `systemd` units, ZHA/Zigbee2MQTT configs, and flashing runbooks: [Embedding & Runbooks](docs/EMBEDDING_AND_RUNBOOKS.md) and [Example Configs](examples/README.md).

**Minimal sans-IO Rust embed** ([`minimal_ncp.rs`](crates/zigbee-ncp/examples/minimal_ncp.rs)):

```rust
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::InMemoryNvStore;

let mut ncp = ZigbeeNcp::new(
    InMemoryNvStore::new(),
    0x0012_4b00_0000_0001,
    None, // pass Some([u8; 32]) CSPRNG seed in production
);
ncp.feed_znp_bytes(&[0xFE, 0x00, 0x21, 0x01, 0x20], 0); // SYS_PING from ZHA / Z2M
ncp.tick(1_000_000); // advance monotonic clock by 1 s (us)
let znp_tx = ncp.drain_znp_tx();       // serial bytes back to ZHA / Z2M
let radio_tx = ncp.drain_spinel_tx();  // Spinel frames to radio chip
```

**C-FFI embedding:** Link `libzigbee_ncp.a` against [`zigbee_ncp_ffi.h`](crates/zigbee-ncp/include/zigbee_ncp_ffi.h); see [Embedding & Runbooks](docs/EMBEDDING_AND_RUNBOOKS.md).

---

## Documentation

- [CHANGELOG.md](CHANGELOG.md) - `v1.0.1` release notes, protocol milestones, and upgrade history
- [docs/DEVICE_PROFILES.md](docs/DEVICE_PROFILES.md) - Cargo profiles, feature matrix, and ZBT-1 / ZBT-2 memory budgets
- [docs/VENDOR_QUIRKS.md](docs/VENDOR_QUIRKS.md) - `// VENDOR-QUIRK(...)` convention, `Q1`-`Q9` catalog, and spec-only builds
- [docs/EMBEDDING_AND_RUNBOOKS.md](docs/EMBEDDING_AND_RUNBOOKS.md) - `zigbee-ncp-host` setup, ESP32-S3 flashing, and C-FFI guide
- [examples/README.md](examples/README.md) - Ready-to-use ZHA, Zigbee2MQTT, and `systemd` configs
- [ARCHITECTURE.md](ARCHITECTURE.md) - Protocol layers, MultiPAN radio sharing, memory footprint, and C API
- [docs/SPEC_INDEX.md](docs/SPEC_INDEX.md) - Public IEEE 802.15.4 / Zigbee / ZNP / Spinel specs and clean-room boundary
- [docs/LEGAL_AND_COMPLIANCE.md](docs/LEGAL_AND_COMPLIANCE.md) - CSA/Thread certification, FCC/CE/RED RF rules, MSLA, and EU CRA/PLD
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) - Diagnosing ZHA, Zigbee2MQTT, flashing, and radio issues

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT) at your option. Contributions require a DCO 1.1 `Signed-off-by` (`git commit -s`); see [CONTRIBUTING.md](CONTRIBUTING.md). Third-party notices and the Silicon Labs MSLA boundary for prebuilt `.gbl` images are documented in [NOTICE](NOTICE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

## Disclaimer

`open-znp` is an independent, **uncertified** implementation provided "as is" without warranty and is not affiliated with or endorsed by CSA, Thread Group, Nabu Casa, Texas Instruments, Silicon Labs, or Espressif (trademarks are used for nominative compatibility only). No license is granted to third-party patents or SEPs covering Zigbee or IEEE 802.15.4. Flashing custom radio firmware voids original FCC/CE/regional RF certifications; users are solely responsible for local 2.4 GHz compliance (see [docs/LEGAL_AND_COMPLIANCE.md](docs/LEGAL_AND_COMPLIANCE.md)).
