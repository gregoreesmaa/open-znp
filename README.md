# zigbee-host

[![CI](https://github.com/gregoreesmaa/zigbee-host/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/zigbee-host/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/gregoreesmaa/zigbee-host)](https://github.com/gregoreesmaa/zigbee-host/releases/latest)

**An open-source Zigbee 3.0 coordinator written from scratch in Rust.**

Turn a supported radio chip (like the **Home Assistant Connect ZBT-2**) or a Linux/macOS computer into a drop-in Zigbee hub for **Home Assistant ZHA** and **Zigbee2MQTT** — with zero closed-source vendor blobs.

> **Just want ready-to-flash ZBT-2 firmware?**
> Grab the prebuilt firmware images from [`gregoreesmaa/open-multipan`](https://github.com/gregoreesmaa/open-multipan).
> Stay here if you want the Rust libraries, the Linux/macOS hub app, or the C library for your own embedded firmware.

## What It Does

- **Full Zigbee 3.0 hub:** Runs lights, plugs, sensors, and groups — and shares the radio cleanly with Thread.
- **Drop-in for ZHA & Zigbee2MQTT:** Supports backup/restore and lets you migrate between Home Assistant ZHA and Zigbee2MQTT without re-pairing devices.
- **Bare-metal or Linux/macOS:** Runs on microcontrollers without an OS (`no_std`) or as a Linux/macOS app, tested against real ZHA and Zigbee2MQTT.
- **Safe across reboots:** Safely saves paired devices, network keys, and routes across restarts.

## Rust Quickstart

Add the `v0.2.4` crates to your `Cargo.toml`:

```toml
[dependencies]
zigbee-ncp = { git = "https://github.com/gregoreesmaa/zigbee-host", tag = "v0.2.4" }
zigbee-znp = { git = "https://github.com/gregoreesmaa/zigbee-host", tag = "v0.2.4" }
```

Drive the hub from any Rust loop (see the full runnable example in [`minimal_ncp.rs`](crates/zigbee-ncp/examples/minimal_ncp.rs)):

```rust
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::InMemoryNvStore;

let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), 0x0012_4b00_0000_0001, None /* pass Some([u8; 32]) random seed in prod */);
ncp.feed_znp_bytes(&[0xFE, 0x00, 0x21, 0x01, 0x20], 0); // ping from ZHA/Zigbee2MQTT
ncp.tick(1_000_000); // advance clock by 1s (in µs)

let znp_responses = ncp.drain_znp_tx(); // ZHA/Zigbee2MQTT serial bytes
let radio_frames = ncp.drain_spinel_tx(); // packets for the radio chip
```

Want to run the **Linux/macOS app**, build **ESP32-S3 firmware**, or link the **C library**? Follow [`docs/EMBEDDING_AND_RUNBOOKS.md`](docs/EMBEDDING_AND_RUNBOOKS.md).

## More Docs

- **[Embedding & Runbooks](docs/EMBEDDING_AND_RUNBOOKS.md)** — Running the Linux/macOS app, flashing ZBT-2 ESP32-S3 firmware, and C integration
- **[Example Configs](examples/README.md)** — Copy-paste configs for ZHA, Zigbee2MQTT, and `systemd`
- **[Architecture Guide](ARCHITECTURE.md)** — Deep dive into protocols, radio sharing, memory footprint, and C API details
- **[Troubleshooting](docs/TROUBLESHOOTING.md)** — Fixing ZHA, Zigbee2MQTT, flashing, and radio issues

## License

Dual-licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
