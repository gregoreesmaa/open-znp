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
