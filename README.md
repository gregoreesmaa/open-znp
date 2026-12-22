# <img src="assets/logo.svg" alt="open-znp icon" width="28" height="28"> open-znp

[![CI](https://github.com/gregoreesmaa/open-znp/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/open-znp/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/gregoreesmaa/open-znp)](https://github.com/gregoreesmaa/open-znp/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)

**An open-source, uncertified Zigbee 3.0-compatible Network Processor (ZNP) written from scratch in Rust (`v1.0.0`).**

`open-znp` provides the `#![no_std]` Rust crates (`ieee802154-core`, `zigbee-host`, `zigbee-znp`, `zigbee-ncp`), the `zigbee-ncp-host` daemon, and standalone EFR32 `.gbl` firmware images for **Home Assistant Connect ZBT-1 / ZBT-2**. Turn a supported radio chip or a Linux/macOS computer into a drop-in Zigbee 3.0 hub for **Home Assistant ZHA** and **Zigbee2MQTT** with zero closed-source vendor blobs in the Rust core, full backup/restore migration without re-pairing, and optional concurrent Thread/Matter radio sharing.

> [!NOTE]
> **Just want ready-to-flash ZBT-2 MultiPAN firmware?**
> Grab prebuilt images from [gregoreesmaa/open-multipan](https://github.com/gregoreesmaa/open-multipan) or flash directly in your browser with the [Web Flasher](https://gregoreesmaa.github.io/open-multipan/).
> Stay here if you want the `v1.0.0` Rust crates, standalone EFR32 `.gbl` builds, the Linux/macOS `zigbee-ncp-host` daemon, or the C FFI library (`libzigbee_ncp.a`).

---

## Real-World 3-Round Benchmarks (`v1.0.0`)

> [!TIP]
> **Headline result:** **Mode 1 (`open-znp` on EFR32MG24 Direct-RAIL) beats stock Silicon Labs EmberZNet `7.5.1.0` by 19-31% lower mean latency across all 4 workloads** (**38.1 / 36.8 / 35.4 / 48.9 ms** vs `53.0 / 52.7 / 51.2 / 60.7 ms`), starts **2.6x faster** (`3,586 ms` vs `9,521 ms`), and achieves **108/108 (100.0%)** reliability across all 3 rounds.

Measured on a **Home Assistant Connect ZBT-2 (`EFR32MG24` + `ESP32-S3`)** attached to a **Raspberry Pi 5**, driving a live **36-device Zigbee home mesh** (Channel 15). Every stack ran **3 rounds x 36 operations = 108 operations** across four workloads:
- **W1 (Router A):** 1-hop unicast On/Off + `ReadAttributes(OnOff)` to Router A (36 ops)
- **W2 (Router B):** 1-hop unicast On/Off + `ReadAttributes(OnOff)` to Router B (36 ops)
- **W3 (Dimmer burst):** 8-step dimmer `MoveToLevel` at 120 ms spacing to Router A (24 ops)
- **W4 (Groupcast):** Groupcast On/Off (2-member group) + Router A readback (12 ops)

All numbers below are un-cherry-picked 3-round aggregates (`mean (p50 / p95)`):

| Stack / Mode | Startup | Reliability | W1 Router A mean (p50 / p95) | W2 Router B mean (p50 / p95) | W3 Dimmer burst mean (p50 / p95) | W4 Groupcast mean (p50 / p95) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline: Stock Silicon Labs EmberZNet `7.5.1.0` (`bellows`)** | 9,521 ms | 108/108 (100.0%) | 53.0 ms (51.0 / 62.7) | 52.7 ms (51.4 / 60.5) | 51.2 ms (49.0 / 63.1) | 60.7 ms (57.8 / 74.9) |
| **Mode 1: `open-znp v1.0.0` on MG24 (Direct-RAIL)** | **3,586 ms (2.6x faster)** | **108/108 (100.0%)** | **38.1 ms (-28%)** (37.0 / 44.9) | **36.8 ms (-30%)** (36.0 / 43.6) | **35.4 ms (-31%)** (32.5 / 52.1) | **48.9 ms (-19%)** (38.2 / 89.6) |
| **Mode 2: `open-znp v1.0.0` on ESP32-S3 (Zigbee-only)** | 4,303 ms | 108/108 (100.0%) | 75.1 ms (58.6 / 150.0) | 130.3 ms (49.9 / 87.8) | 63.7 ms (44.7 / 121.0) | 76.9 ms (68.4 / 121.8) |
| **Mode 3: `open-znp v1.0.0` on Host Pi 5 (Stock OT RCP `2.7.2.0`)** | 844 ms | 108/108 (100.0%) | 88.8 ms (69.7 / 158.7) | 48.2 ms (47.5 / 56.9) | 73.9 ms (58.9 / 145.5) | 87.3 ms (61.2 / 159.9) |
| **Mode 4: `open-multipan` (ESP32-S3 + Live Thread router, 17 neighbors)** | **610 ms** (warm NVS) | 108/108 (100.0%) | 77.1 ms (60.1 / 149.0) | 46.0 ms (34.5 / 109.2) | 78.3 ms (56.8 / 151.1) | 92.3 ms (83.2 / 138.9) |

> [!IMPORTANT]
> **Benchmark methodology & Mode 4 disclaimer:** All 5 stacks achieved **108/108 (100.0%)** across all 3 rounds on `v1.0.0` release builds. For **Mode 4 (`open-multipan`)**, the benchmark waited **20 s after OTBR promoted to `router`** (so initial Thread MLE / Matter IPv6 sync settled) and ran with `--no-restore` using warm NVS and routes directly after Mode 2; its 610 ms startup reflects that warm-NVS path rather than a cold NVRAM restore.

---

## How `open-znp` Compares

| Stack | License | Runs On | ZHA & Z2M | Thread + Zigbee | Live 36-Device Benchmark | Maturity | Best For |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| **`open-znp v1.0.0`** | **MIT / Apache-2.0 (zero blobs in core)** | MCU (`EFR32` / `ESP32-S3`) or Linux/macOS host | **Yes (ZNP)** | **Yes (shared radio)** | **38.1 / 36.8 / 35.4 / 48.9 ms** (Mode 1, 108/108) | Early-stage, uncertified | Open-source Rust/C hubs, ZBT-2 MultiPAN, hackable/auditable Zigbee |
| **Silicon Labs EmberZNet `7.5.1.0`** | Proprietary vendor blobs | Radio chip only | Yes (EZSP) | No (Zigbee-only) | 53.0 / 52.7 / 51.2 / 60.7 ms (108/108) | Mature, CSA-certified | Set-and-forget Silicon Labs sticks & 130+ device ZBT-1 meshes |
| **TI Z-Stack 3.x** | Proprietary vendor blobs | Radio chip only | Yes (ZNP) | No (Zigbee-only) | Reference ZNP wire target | Mature, CSA-certified | Dedicated TI CC2652/CC1352 Zigbee-only sticks |
| **Silicon Labs `zigbeed`** | Proprietary vendor blobs | Linux host + radio chip | Yes (EZSP) | Yes (HA add-on retired) | Not benchmarked | Mature stack, retired in HA | Legacy single-chip MultiPAN |
| **Espressif ESP-Zigbee-SDK** | Apache wrappers + closed blobs | ESP32-C6/H2 chip only | Community / maturing | No (single-protocol) | Not benchmarked | Certified core, newer host | Custom ESP32-C6/H2 firmware |

> [!WARNING]
> **When to use Silicon Labs EmberZNet or TI Z-Stack instead:**
> Beating EmberZNet on latency in our 36-device benchmark does **not** make `open-znp` as battle-tested as EmberZNet or TI Z-Stack. Those vendor stacks are CSA-certified with 10+ years of real-world device-quirk coverage, dedicated Zigbee-only sticks never share radio airtime with Thread, and native EmberZNet scales past 128 devices on ZBT-1 (`EFR32MG21` 64 KiB SRAM).

**Quick decision guide:**
- **Set-and-forget dedicated Zigbee stick (or 130+ devices on ZBT-1)** -> Silicon Labs EmberZNet or TI Z-Stack 3.x.
- **Inspectable, blob-free Rust/C Zigbee stack (single-chip or host-side) or Thread + Zigbee on one antenna** -> `open-znp` (or ready-to-flash [Open-MultiPAN](https://github.com/gregoreesmaa/open-multipan) on ZBT-2).
- **Migrating off the retired Silicon Labs `zigbeed` MultiPAN add-on** -> two dedicated sticks (safest) or `open-multipan` on ZBT-2.
- **Custom ESP32-C6/H2 Zigbee firmware** -> Espressif ESP-Zigbee-SDK.

---

## Deployment Modes

`open-znp` scales from 64 KiB SRAM single-chip dongles to dual-chip MultiPAN adapters and full Linux/macOS hosts via four deployment modes (see [Device Profiles & Feature Guide](docs/DEVICE_PROFILES.md) for full memory budgets):

| Mode | Where `open-znp` Runs | Cargo Profile | Radio Path | Key Specs & Pros | Tradeoffs / Cons |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Mode 1: On the radio chip** | `EFR32MG24` (`zbt2-mg24`) or `EFR32MG21` (`zbt1-mg21`) | `profile-zbt2-mg24` / `profile-zbt1-mg21` | `radio-direct` (Direct-RAIL, single chip) | Lowest latency (beats EmberZNet by 19-31% on all 4 workloads), single-chip simplicity, ZBT-2 (`256` devices) and ZBT-1 (`128` devices, `7 KiB` stack, `1,588 B` free SRAM, official SkyConnect `product_id` UUID) | Zigbee-only (no concurrent Thread); ZBT-1 capped at `128` devices due to 64 KiB SRAM |
| **Mode 2: On the secondary MCU** | `ESP32-S3` on Connect ZBT-2 (Zigbee-only) | `profile-zbt2-esp32s3` | `radio-spinel` (Spinel UART to MG24) | 8 MB Flash / 512 KB SRAM (`tables-256`, dual-OTA rollback, `aes-hw-esp32s3`, `nv-ram-cache`), zero host daemon | Adds a Spinel UART hop vs Mode 1; Zigbee-only unless paired with Mode 4 |
| **Mode 3: On the host** | `zigbee-ncp-host` on Linux / Raspberry Pi / macOS | `profile-host` | `radio-spinel` over USB to stock OpenThread RCP (`SL-OPENTHREAD/2.7.2.0` or any OT RCP stick) | Zero custom radio firmware required, unlimited host RAM/CPU, fast startup (`844 ms`), `100%` reliability, supports `--flow-control hardware` | Requires running a host daemon (`zigbee-ncp-host`); Zigbee-only on stock single-IID OT RCP; serialized 1-in-flight Spinel TX |
| **Mode 4: `open-multipan`** | `ESP32-S3` on Connect ZBT-2 + live Thread/Matter on MG24 | `profile-zbt2-esp32s3` | Shared MG24 radio (`if00` Thread + `if02` Zigbee, `multipan-shaper`) | One antenna for both Thread/Matter and Zigbee, zero host daemon, dual USB CDC ports, fastest warm startup (`610 ms`) | Thread and Zigbee share one 2.4 GHz channel; radio time-sharing jitter on unicast p95 with 17 live Thread neighbors |

---

## Verification & Hardware Coverage Matrix

`open-znp` is an independent, uncertified implementation. This matrix separates what is verified on live physical hardware from what is covered by specification vectors, Wireshark dissectors, and CI simulators:

| Area / Target | Status | Concrete Evidence & Coverage |
| :--- | :--- | :--- |
| **ZBT-2 Modes 1, 2, 3, 4 (`EFR32MG24`, `ESP32-S3`, Host Pi 5, `open-multipan`)** | **Hardware-Verified** | Live 36-device home mesh on Home Assistant Connect ZBT-2 (ZHA `zigpy-znp`, 108/108 = 100.0% across all 4 workloads in 3-round `v1.0.0` benchmarks; IKEA, Aqara, Philips, and Shelly routers/end devices). |
| **ZBT-1 Mode 1 (`EFR32MG21`, 64 KiB SRAM)** | **Simulated / Seeking First Hardware Tester** | Link-time Flash/RAM gates (`build_gbl.sh --board zbt1-mg21`), `128` devices, `7 KiB` stack, `1,588 B` free SRAM, official SkyConnect `product_id` UUID, 3-strike crash-loop guard, and **`1,740` `sim_zbt1.c` tests** (NVM3, Direct-RAIL, RADIOAES, `tables-128` high-water stress). Not yet verified on physical ZBT-1 hardware. |
| **IEEE 802.15.4, Zigbee PRO, BDB, Crypto & Wire Dissection** | **Spec & CI-Tested** | Official NIST FIPS-197, RFC 3610, IEEE 802.15.4 Annex C, and CSA BDB / MMO-128 test vectors; **28-frame Wireshark `tshark` CI** frame dissection; `zigpy-znp` T1-T26 dual-client ZHA/Z2M E2E suite. |
| **100-Device Mesh, Vendor Quirks, Green Power (ZGP) & Touchlink** | **Spec & CI-Tested** | **100-device chaos-mesh sim**, **20-vendor quirk suite**, plus unit/integration/`zigpy-znp` E2E coverage for Tuya quirks, ZGP, and Touchlink. Not yet verified on live physical Tuya, ZGP, Touchlink, or 100+ device hardware meshes. |

Found a device quirk on real hardware or ready to test ZBT-1? Please open a [Device Quirk / PCAP Report](.github/ISSUE_TEMPLATE/device_quirk_pcap.yml) with a sanitized `.pcapng` capture (using a throwaway test network key only).

---

## Quickstart: Rust, Cargo Profiles & CLI

### 1. Embed in Rust (`v1.0.0`)

Add the `v1.0.0` crates to your `Cargo.toml`:

```toml
[dependencies]
zigbee-ncp = { git = "https://github.com/gregoreesmaa/open-znp", tag = "v1.0.0" }
zigbee-znp = { git = "https://github.com/gregoreesmaa/open-znp", tag = "v1.0.0" }
```

Drive the hub from any Rust loop (see the full runnable example in [`minimal_ncp.rs`](crates/zigbee-ncp/examples/minimal_ncp.rs)):

```rust
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::InMemoryNvStore;

let mut ncp = ZigbeeNcp::new(
    InMemoryNvStore::new(),
    0x0012_4b00_0000_0001,
    None, // pass Some([u8; 32]) random seed in prod
);
ncp.feed_znp_bytes(&[0xFE, 0x00, 0x21, 0x01, 0x20], 0); // ping from ZHA/Zigbee2MQTT
ncp.tick(1_000_000); // advance clock by 1s (in us)

let znp_responses = ncp.drain_znp_tx(); // ZHA/Zigbee2MQTT serial bytes
let radio_frames = ncp.drain_spinel_tx(); // packets for the radio chip
```

### 2. Cargo Profiles, Feature Flags & CLI Commands

Preset profiles on `crates/zigbee-ncp/Cargo.toml` combine systematic composable features (`tables-128` / `tables-256`, `radio-direct` / `radio-spinel`, `aes-hw-ffi` / `aes-hw-esp32s3`, `crc-small-table`, `nv-ram-cache` / `nv-ffi-fallback`, `multipan-shaper`, `vendor-quirks`):

Every vendor-specific device workaround is labeled `// VENDOR-QUIRK(...)` in source and gated behind `vendor-quirks`, so it can be audited or omitted cleanly via `--no-default-features` (see [Vendor Quirks & Spec-Only Builds](docs/VENDOR_QUIRKS.md)).

```bash
# Run full workspace tests & lints
git clone https://github.com/gregoreesmaa/open-znp.git && cd open-znp
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Build host daemon (Mode 3) with the host profile
cargo build --release -p zigbee-ncp --no-default-features --features profile-host --bin zigbee-ncp-host

# Run zigbee-ncp-host against a hardware-flow-control OpenThread RCP (e.g., ZBT-1)
./target/release/zigbee-ncp-host --spinel /dev/ttyUSB0 --baud 460800 --flow-control hardware --spinel-wire-iid 0

# Build standalone EFR32 .gbl images (Mode 1, inside silabs-firmware-builder)
./firmware/efr32-zigbee-ncp/build_gbl.sh --board zbt1-mg21   # profile-zbt1-mg21
./firmware/efr32-zigbee-ncp/build_gbl.sh --board zbt2-mg24   # profile-zbt2-mg24
```

See [Device Profiles & Feature Guide](docs/DEVICE_PROFILES.md) for the complete `profile-zbt1-mg21`, `profile-zbt2-mg24`, `profile-zbt2-esp32s3`, and `profile-host` feature matrix.

---

## Documentation & Release Notes

- **[Changelog (`v1.0.0`)](CHANGELOG.md)** - Release notes, protocol milestones, and upgrade history
- **[Device Profiles & Feature Guide](docs/DEVICE_PROFILES.md)** - Cargo profiles, composable feature flags, and ZBT-1 / ZBT-2 memory budgets
- **[Vendor Quirks & Spec-Only Builds](docs/VENDOR_QUIRKS.md)** - Uniform `// VENDOR-QUIRK(...)` convention, 9 quirk families (`Q1`-`Q9`), and `--no-default-features` spec-only builds
- **[Embedding & Runbooks](docs/EMBEDDING_AND_RUNBOOKS.md)** - Running `zigbee-ncp-host` on Linux/macOS, flashing ZBT-2 ESP32-S3 firmware, and C FFI integration
- **[Example Configs](examples/README.md)** - Copy-paste configs for Home Assistant ZHA, Zigbee2MQTT, and `systemd`
- **[Architecture Guide](ARCHITECTURE.md)** - Deep dive into protocols, radio sharing, memory footprint, and C API details
- **[Specification Reference Index](docs/SPEC_INDEX.md)** - Public Zigbee, IEEE 802.15.4, Z-Stack MT, Spinel, and crypto specs (plus clean-room vs. `firmware/` HAL-shim boundary)
- **[Legal & Commercial Compliance Guide](docs/LEGAL_AND_COMPLIANCE.md)** - CSA/Thread certification, FCC/CE/RED RF rules, Silicon Labs MSLA boundary, and EU CRA/PLD roadmap
- **[Troubleshooting](docs/TROUBLESHOOTING.md)** - Fixing ZHA, Zigbee2MQTT, flashing, and radio issues
- **[Device Quirk / PCAP Issue Template](.github/ISSUE_TEMPLATE/device_quirk_pcap.yml)** - Report real-world device quirks with sanitized `.pcapng` captures

## License

Dual-licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual-licensed as MIT OR Apache-2.0, without any additional terms or conditions. All contributions require a DCO 1.1 `Signed-off-by` (`git commit -s`); see [CONTRIBUTING.md](CONTRIBUTING.md). See [NOTICE](NOTICE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for third-party crate licenses and the Silicon Labs MSLA boundary for prebuilt `.gbl` firmware images.

## Disclaimer, Regulatory & Trademarks

- **Unofficial & uncertified:** `open-znp` is an independent, community-developed, **uncertified** implementation provided "as is" without warranty of any kind. It has not undergone Connectivity Standards Alliance (CSA) certification.
- **No affiliation:** This project is not affiliated with, endorsed by, or supported by the Connectivity Standards Alliance (CSA), Thread Group, Nabu Casa, Inc., Texas Instruments, Silicon Labs, or Espressif Systems. All product names, logos, and trademarks (including *Zigbee*, *Thread*, *Home Assistant*, *Z-Stack*, *EmberZNet*, *RAIL*, *EFR32*, and *ESP32*) are the property of their respective owners and are used for nominative compatibility identification only.
- **Third-party patents:** No license is granted or implied to any third-party Standard Essential Patents (SEPs) or other third-party patent claims that may cover Zigbee, IEEE 802.15.4, or related wireless specifications.
- **RF regulatory compliance:** Flashing custom radio firmware voids the hardware's original FCC, CE, or other regional RF certifications. End users are solely responsible for ensuring operation complies with all applicable local 2.4 GHz transmit power, channel, and spectrum regulations.
