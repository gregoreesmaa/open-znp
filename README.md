# <img src="assets/logo.svg" alt="open-znp icon" width="28" height="28"> open-znp

[![CI](https://github.com/gregoreesmaa/open-znp/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/open-znp/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/gregoreesmaa/open-znp)](https://github.com/gregoreesmaa/open-znp/releases/latest)

**An open-source, uncertified Zigbee 3.0-compatible Network Processor (ZNP) written from scratch in Rust.**

`open-znp` is the project and repository providing the `#![no_std]` Rust crates (`ieee802154-core`, `zigbee-host`, `zigbee-znp`, `zigbee-ncp`), the `zigbee-ncp-host` daemon, and standalone EFR32 `.gbl` firmware images for **Home Assistant Connect ZBT-1 / ZBT-2**. Turn a supported radio chip or a Linux/macOS computer into a drop-in Zigbee hub for **Home Assistant ZHA** and **Zigbee2MQTT** -- with zero closed-source vendor blobs in the Rust core.

> **Just want ready-to-flash ZBT-2 firmware?**
> Grab the prebuilt firmware images from [gregoreesmaa/open-multipan](https://github.com/gregoreesmaa/open-multipan) or flash directly in your browser with the [Web Flasher](https://gregoreesmaa.github.io/open-multipan/).
> Stay here if you want the Rust libraries, the Linux/macOS hub app, or the C library for your own embedded firmware.

## What It Does

- **Zigbee 3.0-compatible hub:** Runs lights, plugs, sensors, and groups – and shares the radio cleanly with Thread.
- **Drop-in for ZHA & Zigbee2MQTT:** Supports backup/restore and lets you migrate between Home Assistant ZHA and Zigbee2MQTT without re-pairing devices.
- **Bare-metal or Linux/macOS:** Runs on microcontrollers without an OS (`no_std`) or as a Linux/macOS app.
- **Safe across reboots:** Safely saves paired devices, network keys, and routes across restarts.

## Deployment Modes

`open-znp` supports four deployment modes depending on where you want the Zigbee stack to run and whether you share the radio with Thread:

| Mode | Where `open-znp` Runs | Radio Path | Pros | Cons |
| :--- | :--- | :--- | :--- | :--- |
| **Mode 1: On the radio chip** | `EFR32MG24` / `EFR32MG21` (`zbt2_mg24`, `zbt1_mg21`) | Direct-RAIL (single chip) | Lowest on-chip BOM, 100% single-chip reliability, no Spinel serial hop, supports ZBT-1 (512 KB Flash / 64 KB SRAM) and ZBT-2 MG24 | Tight RAM on ZBT-1 (64 KB, 128-device cap), Zigbee-only (no concurrent Thread) |
| **Mode 2: On the secondary MCU** | `ESP32-S3` on Connect ZBT-2 (Zigbee-only) | Spinel UART to MG24 | 8 MB Flash / 512 KB SRAM (full tables, dual-OTA rollback), zero host daemon | Adds a Spinel UART hop vs Mode 1, Zigbee-only unless paired with Mode 4 |
| **Mode 3: On the host** | `zigbee-ncp-host` on Linux / Raspberry Pi / macOS | Spinel over USB to stock OpenThread RCP (`SL-OPENTHREAD/2.7.2.0` or any OT RCP stick) | Zero custom radio firmware required (uses stock OT RCP), unlimited host RAM/CPU, fastest warm-mesh latency (21-35 ms in Round 3) and fast startup (0.84 s) | Requires running a host daemon (`zigbee-ncp-host`), Zigbee-only on stock single-IID OT RCP, serialized 1-in-flight Spinel TX |
| **Mode 4: `open-multipan`** | `ESP32-S3` on Connect ZBT-2 + live Thread/Matter on MG24 | Shared MG24 radio (`if00` Thread + `if02` Zigbee) | One antenna for both Thread/Matter and Zigbee, zero host daemon, dual USB CDC ports, fastest warm startup (0.64 s) | Requires channel alignment (Thread and Zigbee share one 2.4 GHz channel), slight latency overhead from radio time-sharing (~69 ms median unicast/dimmer with 15-16 live Thread neighbors) |

## Real-World Benchmarks

Measured on a **Home Assistant Connect ZBT-2 (`EFR32MG24` + `ESP32-S3`)** attached to a **Raspberry Pi 5**, driving a live **36-device Zigbee home mesh** (Channel 15, PAN `0x6C69`). Each stack ran **3 rounds x 36 operations = 108 operations** across four workloads:
- **W1:** 1-hop unicast On/Off + `ReadAttributes(OnOff)` to `0x1AFC` (36 ops)
- **W2:** 1-hop unicast On/Off + `ReadAttributes(OnOff)` to `0x025E` (36 ops)
- **W3:** 8-step dimmer `MoveToLevel` at 120 ms spacing to `0x1AFC` (24 ops)
- **W4:** Groupcast On/Off to group `0x0001` (2 members) + `0x1AFC` readback (12 ops)

All numbers below are un-cherry-picked 3-round aggregates:

| Stack / Mode | Startup | Success | W1 Unicast mean (p50) | W2 Unicast mean (p50) | W3 Dimmer mean (p50) | W4 Groupcast mean (p50) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline: Stock Silicon Labs EmberZNet `7.5.1.0` (`bellows`)** | 9,521 ms | 108/108 (100%) | 53.0 ms (51.0) | 52.7 ms (51.4) | 51.2 ms (49.0) | 60.7 ms (57.8) |
| **Mode 1: `open-znp` on MG24 (Direct-RAIL)** | 4,783 ms | 108/108 (100%) | 110.2 ms (62.3) | 106.7 ms (61.2) | 60.2 ms (56.3) | 64.1 ms (59.9) |
| **Mode 2: `open-znp` on ESP32-S3 (Zigbee-only)** | 3,254 ms | 107/108 (99.1%) | 160.3 ms (107.5) | 115.8 ms (82.9) | 98.7 ms (89.1) | 108.5 ms (142.3) |
| **Mode 3: `open-znp` on Host Pi 5 (Stock OT RCP `2.7.2.0`)** | 839 ms | 107/108 (99.1%) | 101.5 ms (92.4) | 75.4 ms (87.5) | 166.2 ms (90.3) | 53.5 ms (38.1) |
| **Mode 4: `open-multipan` (ESP32-S3 + 15-16 live Thread neighbors)** | 641 ms | 107/108 (99.1%) | 204.1 ms (69.5) | 99.7 ms (89.0) | 81.3 ms (69.1) | 146.5 ms (123.5) |

*Notes:* Stock Silicon Labs EmberZNet remains the lowest-latency single-protocol baseline (~51 ms mean, 100% across all rounds). The single 5 s timeout in Modes 2, 3, and 4 (107/108 = 99.1%) occurred during Round 1 cold route warm-up or post-groupcast broadcast traffic; Rounds 2-3 settled to 100% across every mode, with Mode 1 reaching 60-67 ms mean and Mode 3 reaching 21-35 ms mean in Round 3.

## How It Compares

| Stack | License | Runs On | ZHA & Z2M | Thread + Zigbee | Maturity | Best For |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| **open-znp** | MIT / Apache-2.0, zero blobs | MCU or host (+ radio) | Yes | Yes (shared radio) | Early-stage, uncertified | Open-source Rust/C hubs & MultiPAN |
| **Silicon Labs EmberZNet** | Proprietary vendor blobs | Radio chip only | Yes | No (Zigbee-only) | Battle-tested, certified | Set-and-forget Silicon Labs sticks |
| **TI Z-Stack 3.x** | Proprietary vendor blobs | Radio chip only | Yes | No (Zigbee-only) | Battle-tested, certified | Rock-solid TI Zigbee-only sticks |
| **Silicon Labs `zigbeed`** | Proprietary vendor blobs | Linux host + radio chip | Yes (EZSP) | Yes (HA add-on retired) | Mature stack, retired in HA | Legacy single-chip MultiPAN |
| **Espressif ESP-Zigbee-SDK** | Apache wrappers + closed blobs | ESP32-C6/H2 chip only | Community / maturing | No (single-protocol) | Certified core, newer host | Custom ESP32-C6/H2 firmware |

To be blunt: `open-znp` is **not** faster or more battle-tested than EmberZNet or TI Z-Stack -- those stacks are CSA-certified with 10+ years of real-world device quirks, and dedicated sticks never share radio airtime with Thread.

**When to choose which:**
- **Set-and-forget dedicated Zigbee stick** → Silicon Labs EmberZNet or TI Z-Stack 3.x.
- **Inspectable, blob-free Rust/C Zigbee stack (MCU or host-side) or Thread + Zigbee on one antenna** → `open-znp` (or ready-to-flash [Open-MultiPAN](https://github.com/gregoreesmaa/open-multipan) on ZBT-2).
- **Migrating off the retired Silicon Labs `zigbeed` MultiPAN add-on** → two dedicated sticks (safest) or `open-multipan` on ZBT-2.
- **Custom ESP32-C6/H2 Zigbee firmware** → Espressif ESP-Zigbee-SDK.

## Rust Quickstart

Add the `v0.2.5` crates to your `Cargo.toml`:

```toml
[dependencies]
zigbee-ncp = { git = "https://github.com/gregoreesmaa/open-znp", tag = "v0.2.5" }
zigbee-znp = { git = "https://github.com/gregoreesmaa/open-znp", tag = "v0.2.5" }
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
ncp.tick(1_000_000); // advance clock by 1s (in µs)

let znp_responses = ncp.drain_znp_tx(); // ZHA/Zigbee2MQTT serial bytes
let radio_frames = ncp.drain_spinel_tx(); // packets for the radio chip
```

## More Docs

- **[Embedding & Runbooks](docs/EMBEDDING_AND_RUNBOOKS.md)** – Running the Linux/macOS app, flashing ZBT-2 ESP32-S3 firmware, and C integration
- **[Example Configs](examples/README.md)** – Copy-paste configs for ZHA, Zigbee2MQTT, and `systemd`
- **[Architecture Guide](ARCHITECTURE.md)** – Deep dive into protocols, radio sharing, memory footprint, and C API details
- **[Specification Reference Index](docs/SPEC_INDEX.md)** – Public Zigbee, IEEE 802.15.4, Z-Stack MT, Spinel, and crypto specs (plus clean-room vs. `firmware/` HAL-shim boundary)
- **[Legal & Commercial Compliance Guide](docs/LEGAL_AND_COMPLIANCE.md)** – CSA/Thread certification, FCC/CE/RED RF rules, Silicon Labs MSLA boundary, and EU CRA/PLD roadmap
- **[Troubleshooting](docs/TROUBLESHOOTING.md)** – Fixing ZHA, Zigbee2MQTT, flashing, and radio issues

## License

Dual-licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual-licensed as MIT OR Apache-2.0, without any additional terms or conditions. All contributions require a DCO 1.1 `Signed-off-by` (`git commit -s`); see [CONTRIBUTING.md](CONTRIBUTING.md). See [NOTICE](NOTICE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for third-party crate licenses and the Silicon Labs MSLA boundary for prebuilt `.gbl` firmware images.

## Disclaimer, Regulatory & Trademarks

- **Unofficial & uncertified:** `open-znp` is an independent, community-developed, **uncertified** implementation provided "as is" without warranty of any kind. It has not undergone Connectivity Standards Alliance (CSA) certification.
- **No affiliation:** This project is not affiliated with, endorsed by, or supported by the Connectivity Standards Alliance (CSA), Thread Group, Nabu Casa, Inc., Texas Instruments, Silicon Labs, or Espressif Systems. All product names, logos, and trademarks (including *Zigbee*, *Thread*, *Home Assistant*, *Z-Stack*, *EmberZNet*, *RAIL*, *EFR32*, and *ESP32*) are the property of their respective owners and are used for nominative compatibility identification only.
- **Third-party patents:** No license is granted or implied to any third-party Standard Essential Patents (SEPs) or other third-party patent claims that may cover Zigbee, IEEE 802.15.4, or related wireless specifications.
- **RF regulatory compliance:** Flashing custom radio firmware voids the hardware's original FCC, CE, or other regional RF certifications. End users are solely responsible for ensuring operation complies with all applicable local 2.4 GHz transmit power, channel, and spectrum regulations.
