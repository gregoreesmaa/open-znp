# zigbee-host

[![CI](https://github.com/gregoreesmaa/zigbee-host/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/zigbee-host/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/gregoreesmaa/zigbee-host)](https://github.com/gregoreesmaa/zigbee-host/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](Cargo.toml)
[![no_std](https://img.shields.io/badge/no__std-compatible-brightgreen.svg)](#workspace-crates)
[![forbid(unsafe_code)](https://img.shields.io/badge/unsafe-forbid%20in%20core-success.svg)](#workspace-crates)

**One clean-room `#![no_std]` Rust Zigbee 3.0 coordinator stack — run it on a host or flash it straight to silicon.**

`zigbee-host` speaks **OpenThread Multi-IID Spinel (`IID 1`)** on the radio side and exposes a clean-room **Z-Stack 3.30 ZNP** interface on the controller side, with verified **dual-client compatibility** for both **stock Home Assistant ZHA (`zigpy-znp`, `radio_type: znp`)** and **stock Zigbee2MQTT (`adapter: zstack`)** over the same wire protocol.

> **Which repo do I need?**
> - **End-user wanting prebuilt ZBT-2 MultiPAN firmware** (ready-to-flash EFR32MG24 + ESP32-S3 images) → go to [`gregoreesmaa/open-multipan`](https://github.com/gregoreesmaa/open-multipan).
> - **Developer or tinkerer** wanting the pure-Rust `#![no_std]` Zigbee 3.0 coordinator stack, Linux/macOS/Windows host daemon (`zigbee-ncp-host`), Rust crates, or C/ESP-IDF static library (`libzigbee_ncp.a`) → you are in the right place (`gregoreesmaa/zigbee-host`).

## Feature Matrix

| Area | Capabilities |
| :--- | :--- |
| **Zigbee 3.0 Stack & Clusters** | IEEE 802.15.4-2015 MAC, Zigbee PRO (`05-3474-23`), BDB (`13-0402`), ZCL r8 (On/Off, Level, Color, Groups), Zigbee Green Power (`14-0563`, EP 242 GP Proxy Basic), Inter-PAN / Touchlink, outbound APS fragmentation TX (`apscWindowSize=1`, up to 230 B), real Spinel Energy Detection (ED) scan (`Mgmt_NWK_Update_req`), NWK key rotation, APS-encrypted `Remove-Device` |
| **Controller Compatibility** | **Home Assistant ZHA** (`zigpy-znp`, `radio_type: znp`) and **Zigbee2MQTT** (`adapter: zstack`) as equal first-class peers over stock Z-Stack 3.30 ZNP; `open-coordinator-backup` v1 JSON restore & symmetric export; zero-re-pair Z2M ↔ ZHA migration (`reuse_settings`) |
| **Embedded Footprint & Acceleration** | `#![no_std]` + `alloc` core, `small-crc` flash-saving tables, optional ESP32-S3 hardware AES-128-CCM\* one-shot acceleration (`esp32s3-hw-aes`), contiguous ZNP TX batching (`zigbee_ncp_set_znp_tx_batching`), zero host daemons when linked into silicon |
| **Persistence & Security** | `CoordinatorSnapshot` v2 CRC32-verified TLV schema (v1 backward-compatible), primary source-route & direct-router persistence across reboots, 30-min RX FC coalescing for NOR flash wear leveling, fail-closed monotonic NWK/APS frame counters & TCLK seed hygiene (`zeroize`) |

---

## Why `zigbee-host` Exists

Until now, running Zigbee 3.0 — especially on a **MultiPAN** radio sharing 802.15.4 airtime with Thread — forced an ugly trade-off:

- **Closed-source vendor NCP blobs** (EmberZNet, TI Z-Stack): battle-tested, but opaque, non-auditable, locked to specific silicon, and awkward to tune for MultiPAN airtime sharing or bursty smart-home scenes.
- **Host-side JS stacks**: open and hackable, but tied to a single controller ecosystem, heavy on runtime overhead, and fragile when a 20-bulb Siri/scene stampede hits a busy mesh.

`zigbee-host` takes a third path: **one auditable, `#![no_std]` Rust Zigbee 3.0 stack that compiles for both targets**:

1. **Host-side daemon (`zigbee-ncp-host`)** — run on a Raspberry Pi, Linux, macOS, or Windows host, bridging a Spinel `IID 1` serial/TCP radio to a ZNP TCP socket (`:6638`) with atomic file-backed NV persistence.
2. **Embedded silicon (`libzigbee_ncp.a`)** — link the exact same Rust crates directly into the Nabu Casa ZBT-2's **ESP32-S3** bridge firmware ([`open-multipan`](https://github.com/gregoreesmaa/open-multipan)), talking Spinel `IID 1` straight to the EFR32MG24 MultiPAN radio over the internal link.

Because the controller interface is standard **Z-Stack 3.x.0 ZNP**, you keep **stock Zigbee2MQTT** or **stock ZHA** — zero forks, zero custom adapter plugins, full access to every community device converter.

---

## Architecture

```mermaid
flowchart TD
    Z2M["Stock Zigbee2MQTT (adapter: zstack)"]
    ZHA["Stock Home Assistant ZHA (zigpy-znp)"]

    subgraph HOST["Path A: Host Daemon (Linux / macOS / Windows)"]
        DAEMON["zigbee-ncp-host (TCP :6638 + atomic FileNvStore)"]
    end

    subgraph EMBED["Path B: Embedded Silicon (ZBT-2 ESP32-S3)"]
        SHIM["esp32s3-zigbee-ncp-shim (libzigbee_ncp.a + C FFI)"]
    end

    subgraph CORE["Shared #![no_std] Rust Core"]
        NCP["zigbee-ncp (ZigbeeNcp)"]
        ZNP["zigbee-znp (Z-Stack 3.x.0 MT / ZNP)"]
        ZHOST["zigbee-host (Zigbee PRO + BDB + StormShaper)"]
        MAC["ieee802154-core (802.15.4 MAC, AES-CCM*, Spinel/HDLC)"]
        NCP --> ZNP
        NCP --> ZHOST
        ZHOST --> MAC
    end

    RCP["EFR32MG24 MultiPAN RCP (OpenThread Spinel)"]
    THREAD["Thread / OTBR (Spinel IID 0)"]

    Z2M -->|"ZNP over TCP"| DAEMON
    ZHA -->|"ZNP over TCP"| DAEMON
    Z2M -->|"ZNP over USB CDC"| SHIM
    ZHA -->|"ZNP over USB CDC"| SHIM

    DAEMON --> NCP
    SHIM --> NCP

    MAC -->|"Spinel IID 1 (Zigbee)"| RCP
    THREAD -->|"Spinel IID 0 (Thread)"| RCP
```

---

## Spec-First + `// EDGE-CASE:` Philosophy

Protocol stacks rot when vendor workarounds get silently tangled into core state machines. `zigbee-host` enforces a strict boundary and implements the full Zigbee 3.0 coordinator stack cleanly from the specifications:

- **IEEE 802.15.4-2015** — MAC framing, association, beacons, indirect TX, AES-128-CCM\*, CRC-16, and OpenThread Multi-IID Spinel / HDLC-Lite
- **Zigbee PRO (`05-3474`)** — NWK framing, source routing, MTORR, neighbor tables, 15 s Link Status, APS framing/dedup/tunneling, NWK/APS AES-128-CCM\* security, and ZDO discovery/commissioning
- **Base Device Behavior (`13-0402 §10`)** — Trust Center Link Keys, BDB Install Codes, and **Inter-PAN / Touchlink** commissioning with per-frame `PROP_STREAM_RAW` channel metadata (`[channel, 4, 0]` / `[channel]`) for opportunistic off-channel scans
- **Zigbee Green Power (`14-0563`)** — Stub NWK framing (`AppId::SrcId` & `AppId::Ieee`), AES-128-CCM\* `MIC-32` / `ENC-MIC-32` security, and persisted `GpReplayTable` + `gp_keys` (verified live on EP 242 GP Proxy Basic `0x0021`)
- **Zigbee Cluster Library (`ZCL r8`)** — attribute read/report codecs and core clusters (On/Off, Level Control, Color Control, Groups, Green Power, Touchlink)
- **TI Z-Stack 3.30 ZNP** — Monitor & Test (MT) wire protocol server (`zigbee-znp`, advertising `SYS_PING` `MT_CAP_APP_CNF = 0x0400`) with verified dual-client compatibility for both **Zigbee2MQTT (`adapter: zstack`)** and **Home Assistant ZHA (`zigpy-znp`, `radio_type: znp`)**, including `OSALNVWriteExt` 16-bit LE lengths, `AF.DataRequestExt` `PROFILE_ZDO` + local `0x0000` ZDO via `ZDO.MsgCbIncoming`, TI `EX_TCLK_TABLE` layout, `UTIL.AssocGetWithAddress`, and full `coordinator_backup.json` restore & symmetric export (`NV_NIB`, `EX_ADDRMGR`, `EX_DEVICE_LIST` direct SED restore, `EX_TCLK_TABLE`, `NV_APS_LINK_KEY_TABLE`, `EX_APS_KEY_DATA_TABLE`)

1. **Modules mirror the specifications.** Every protocol subsystem maps directly to its official specification (`specs/INDEX.md`):
   - **Zigbee PRO (`05-3474-23`)** — `zigbee_host::host::zigbee_pro_05_3474` (`annex_d_mac`, `ch2_aps` + `zdp_zdo`, `ch3_nwk` + `broadcast`/`child_aging`/`leave_tx`/`rejoin`/`routing`, `ch4_security`), plus wire codecs in `mac`, `nwk_layer`, `aps`, `security`, `zdo`
   - **Base Device Behavior (`13-0402-13`)** — `zigbee_host::host::bdb_13_0402` (`sec8_touchlink`, `sec10_tclk`)
   - **Green Power (`14-0563-19`)** — `zigbee_host::green_power`, `zigbee_host::host::zgp_14_0563`, and `zigbee_ncp::zstack_mt_swra198::mt_gp`
   - **Zigbee Cluster Library (`07-5123-08` r8)** — `zigbee_host::aps_zcl` and `zigbee_host::host::zcl_07_5123`
   - **Spinel MultiPAN RCP** — `ieee802154_core::spinel` and `zigbee_host::host::spinel_rcp`
   - **Onboard `StormShaper`** — `zigbee_host::storm_shaper` (`btt_governor`, `groupcast_coalescer`, `unicast_queue`, `types`)
   - **Z-Stack 3.x.0 ZNP & NCP Glue** — `zigbee_znp::server` (`mt_sys`, `mt_af_gp`, `mt_zdo`, `mt_util_appcnf_sapi`, `nv_engine`) and `zigbee_ncp::ncp` (`host_events`, `network_form`, `persistence`, `spinel_af_bridge`, `znp_ingress`) + `zigbee_ncp::zstack_mt_swra198` (`mt_af`, `mt_gp`, `mt_zdo`)
   - **NV Persistence** — `zigbee_host::persist` and `zigbee_host::host::persist_snapshot`

2. **Real-world quirks live behind `// EDGE-CASE:` markers.** Commercial devices regularly bend the spec. Instead of silently mutating spec logic, every real-world accommodation is isolated in an explicitly annotated `// EDGE-CASE:` block explaining *why* COTS hardware deviates — for example:
   - Accepting unsecured NWK Rejoin Requests to initiate TCLK-authenticated Trust Center Rejoin (`allow_rejoins_with_well_known_key` defaults to `false`)
   - Fallback source-route seeding from `mac.src_short` on routed incoming frames
   - Filtering RFDs, evicting stale routers after 3 missed Link Status cycles, and capping Link Status payloads to Top-20 sorted by short address
   - Capping dead sleepy-child indirect TX queues at `MAX_INDIRECT_TX_PER_DEVICE` (16)

3. **Onboard `StormShaper` & MultiPAN airtime discipline.** Built directly into `zigbee-host` so both **Home Assistant ZHA** and **Zigbee2MQTT** benefit with zero host plugins (proven in live ZBT-2 MultiPAN production on both ZHA and Z2M).

<details>
<summary><strong>Deep dive: StormShaper BTT governor, MultiPAN defaults &amp; 76-device live RF telemetry</strong></summary>

- **Two-Gear 9 s BTT sliding-window governor** — caps coordinator multi-hop broadcasts at `<= 7` per 9 s Broadcast Transaction Table window (leaving `>= 2` of 9 minimum router BTT slots free for mesh RREQs): 50 ms spacing for 1-hop `Link Status`, 250 ms for priority `Off`/`On`, 550 ms Gear 1 / 1.2 s Gear 2 for interactive `Level`/`Color` drags (with 400 ms finger-lift settle borrow on Slot 7), and `< 5` active BTT / 550 ms spacing for general broadcasts — eliminating multi-second group dimming lag.
- **Absolute-only semantic Groupcast coalescing** — collapses 100 ms multi-bulb `On`/`Off` stampedes and full-group absolute `Level`/`Color` commands into single APS Groupcasts while preserving relative commands (`Step`/`Move`/`Toggle`), with optional staggered unicast verification sweeps.
- **State-aware deduplication** (30 s TTL) & **paced APS unicast queue** — skips redundant `On`/`Off` commands, enforces 20 ms inter-frame unicast spacing, tracks APS ACKs, and bounds retries (max 3 retries, 1,500 ms timeout).
- **MultiPAN-native defaults, direct SED hardening & rapid route recovery** — `MAX_END_DEVICE_CHILDREN = 0` (`end_device_capacity = false` in beacons) steers new sleepy children onto mains routers while restored direct SEDs (`EX_DEVICE_LIST`) still receive indirect TX (with `EndDeviceTimeoutReq` / `Rejoin` / `Device_annce` router & non-sleepy protection and transition-only `addr_table_dirty` persistence); cold-boot (`+2 s`) and rate-limited failover `MTORR` rebuild source routes automatically (with primary source routes & direct routers persisted in `CoordinatorSnapshot` v2), and ZCL `disable_default_response = true` cuts routine airtime by ~40%.
- **Verified single-PHY MultiPAN scale (live ZBT-2 production — both Z2M & ZHA):** On a shared-channel MultiPAN radio, **shared 250 kbps RF airtime, packet rate & broadcast chatter** — not raw node count or firmware table capacity (`zigbee-host` `MAX_DEVICES = 256`, `MAX_NEIGHBORS = 256`, `MAX_SOURCE_ROUTE_DESTS = 256`; MG24 `SourceMatchTable<256>` direct sleepy children) — is the true bottleneck. Running onboard ESP32-S3 `zigbee-ncp` alongside OTBR on shared Ch 15 at `6 dBm` (verified live under both Zigbee2MQTT and zero-re-pair migrated Home Assistant ZHA), a **76-device aggregate fleet** (**42 Thread + 34–35 Zigbee**) operates cleanly at **`0.16%` CCA fail**, **`99.92%` Thread unicast MAC ACK**, **`0` Zigbee `APS_NO_ACK` (`0xB7`)**, and **`0` RCP resets** even under `~15 MAC pkt/s` Thread traffic (~75% broadcast chatter from offline-node retries + 2 chatty power plugs). On a clean channel free of Wi-Fi Ch 1/6/11 overlap, expect roughly **~150–200 aggregate devices** (estimated ceiling for typical low-chatter smart-home fleets; not yet stress-tested beyond the 76-device live fleet) when steady-state traffic stays well-behaved (`< 10–15 pkt/s` combined, `< 5%` CCA fail); split onto dual orthogonal radios if sustained CCA failures reach `>= 5%` or dense high-rate telemetry degrades latency.

</details>

---

## Workspace Crates

| Crate | `no_std` | Unsafe Policy | Role |
| :--- | :---: | :---: | :--- |
| [`crates/ieee802154-core`](crates/ieee802154-core) | Yes | `#![cfg_attr(not(feature = "esp32s3-hw-aes"), forbid(unsafe_code))]` (unsafe FFI externs only when `esp32s3-hw-aes` is enabled) | IEEE 802.15.4-2015 MAC framing, AES-128-CCM\*, CRC-16, and OpenThread Multi-IID Spinel / HDLC-Lite codec |
| [`crates/zigbee-host`](crates/zigbee-host) | Yes (`+alloc`) | `#![forbid(unsafe_code)]` | Zigbee PRO (`05-3474`), BDB (`13-0402` + Inter-PAN/Touchlink), Green Power (`14-0563`), ZCL r8, NWK/APS security, ZDO, NV persistence, and `StormShaper` |
| [`crates/zigbee-znp`](crates/zigbee-znp) | Yes (`+alloc`) | `#![forbid(unsafe_code)]` | `#![no_std]` Z-Stack 3.x.0 Monitor & Test (MT) / ZNP serial wire protocol server and `NvStore` trait (with `zeroize` for key hygiene) |
| [`crates/zigbee-ncp`](crates/zigbee-ncp) | Yes (`+alloc`) | `#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]` / `deny(unsafe_code)` with `ffi` (`unsafe` isolated to `ffi`) | Wires `ZnpServer` to `ZigbeeHost`, exports C FFI ([`zigbee_ncp_ffi.h`](crates/zigbee-ncp/include/zigbee_ncp_ffi.h)), and builds `zigbee-ncp-host` (`std` feature) |
| [`firmware/esp32s3-zigbee-ncp-shim`](firmware/esp32s3-zigbee-ncp-shim) | Yes (`staticlib`) | Allocator/panic shim only | Standalone ESP-IDF `libzigbee_ncp.a` shim forwarding Rust allocations to `malloc`/`memalign`/`free`/`realloc` and panics to `abort()` |

---

## Consuming `zigbee-host`

### As a Rust Dependency (Cargo)

The crates are currently consumed as **git dependencies** (not yet published to crates.io). Pin to the `v0.2.4` release tag in your `Cargo.toml` (omit `"ffi"` for pure-Rust consumers so `zigbee-ncp` compiles under `#![forbid(unsafe_code)]`):

```toml
[dependencies]
zigbee-ncp = { git = "https://github.com/gregoreesmaa/zigbee-host", tag = "v0.2.4", default-features = false, features = ["small-crc"] }
# Or depend on the lower-level crates directly:
zigbee-host = { git = "https://github.com/gregoreesmaa/zigbee-host", tag = "v0.2.4", default-features = false }
```

#### Rust Library Quickstart

Drive `ZigbeeNcp` directly from any `#![no_std]` or `std` event loop (see the runnable example in [`crates/zigbee-ncp/examples/minimal_ncp.rs`](crates/zigbee-ncp/examples/minimal_ncp.rs)):

```rust
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::InMemoryNvStore;

let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), 0x0012_4b00_0000_0001, None);

// Feed incoming ZNP serial bytes (e.g., SYS_PING) and advance timers (microseconds):
ncp.feed_znp_bytes(&[0xFE, 0x00, 0x21, 0x01, 0x20], 0);
ncp.tick(1_000_000);

// Drain outbound ZNP MT responses and Spinel IID 1 radio frames:
let znp_responses = ncp.drain_znp_tx();
let spinel_frames = ncp.drain_spinel_tx();
```

### As a Prebuilt C / ESP-IDF Static Library (ESP32-S3)

Download the prebuilt `zigbee-ncp-esp32s3-v0.2.4.tar.gz` archive (and verify with `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/gregoreesmaa/zigbee-host/releases/tag/v0.2.4). The archive contains:

- `libzigbee_ncp.a` — `xtensa-esp32s3-none-elf` static library (`opt-level = "z"`, LTO, `small-crc`, `esp32s3-hw-aes`, fail-closed NV)
- `include/zigbee_ncp_ffi.h` — C ABI header
- `VERSION` — release tag and exact git commit SHA

Link `libzigbee_ncp.a` into your ESP-IDF component (or pass `-DZIGBEE_NCP_LIB=/path/to/libzigbee_ncp.a` in `open-multipan`) and `#include "zigbee_ncp_ffi.h"`:

```cmake
# Component CMakeLists.txt
add_prebuilt_library(zigbee_ncp "${CMAKE_CURRENT_SOURCE_DIR}/prebuilt/libzigbee_ncp.a"
    PRIV_REQUIRES esp_hw_support mbedtls)
target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(${COMPONENT_LIB} PRIVATE zigbee_ncp)
```

> **Required external C symbols for `esp32s3-hw-aes`:** In addition to standard libc `malloc`, `memalign`, `free`, `realloc`, and `abort`, the prebuilt ESP32-S3 `libzigbee_ncp.a` enables `ieee802154-core/esp32s3-hw-aes` for hardware AES-128-CCM\* one-shot acceleration, so your firmware must provide three C linker symbols (exact prototypes and null-pointer contracts are documented in [`zigbee_ncp_ffi.h`](crates/zigbee-ncp/include/zigbee_ncp_ffi.h); see the reference ESP-IDF implementation in [`open-multipan/firmware/zbt2-stock-multipan/esp32s3/main/zigbee_ncp_task.c`](https://github.com/gregoreesmaa/open-multipan/blob/main/firmware/zbt2-stock-multipan/esp32s3/main/zigbee_ncp_task.c)):
> - `esp32s3_hw_aes128_ecb_encrypt`
> - `esp32s3_hw_aes128_ecb_encrypt_blocks`
> - `esp32s3_hw_aes128_ccm_star_crypt`
>
> **Building a pure-Rust software-AES `libzigbee_ncp.a` (non-ESP32-S3 targets):** Omit `esp32s3-hw-aes` (for example, remove `"esp32s3-hw-aes"` from `ieee802154-core` features in `firmware/esp32s3-zigbee-ncp-shim/Cargo.toml` or depend on `zigbee-ncp` with `default-features = false, features = ["ffi", "small-crc"]`). No external AES symbols are required and `ieee802154-core` compiles under `#![forbid(unsafe_code)]`.

---

## Deployment Runbooks

Choose either **Runbook A (On-Host Daemon)** for any Linux/macOS/Windows host with a Spinel RCP, or **Runbook B (In-Firmware Onboard NCP)** to run the exact same Rust stack inside the ZBT-2's ESP32-S3 with zero host daemon.

### Ready-to-Paste Example Configs

- [`examples/z2m-on-host.yaml`](examples/z2m-on-host.yaml) — Zigbee2MQTT `configuration.yaml` snippet for `zigbee-ncp-host` over TCP (`:6638`)
- [`examples/z2m-in-firmware-zbt2.yaml`](examples/z2m-in-firmware-zbt2.yaml) — Zigbee2MQTT `configuration.yaml` snippet for direct ZBT-2 onboard NCP on `if02`
- [`examples/zigbee-ncp-host.service`](examples/zigbee-ncp-host.service) — Hardened `systemd` service unit (`Restart=always`, `UMask=0077`, filesystem confinement)
- [`examples/zha-setup.md`](examples/zha-setup.md) — Home Assistant ZHA (`zigpy-znp`) setup guide for both on-host TCP and in-firmware USB

---

### Runbook A: On-Host Daemon (`zigbee-ncp-host`)

> **Platform support:** **Linux and macOS** are primary for direct serial Spinel devices (serial baud configuration invokes `stty`, and CSPRNG TCLK seed generation reads `/dev/urandom`). On **Windows**, run `zigbee-ncp-host` with a TCP Spinel transport (`--spinel tcp://<host>:<port>`) — serial baud configuration (`--baud`) and `/dev/urandom` are Unix-only. **Security note (Windows):** when creating a fresh NV store without `/dev/urandom`, `zigbee-ncp-host` falls back to a non-cryptographic LCG TCLK seed (seeded from `SystemTime` + PID) and is **not suitable for production** unless using a pre-seeded NV file (see [SECURITY.md](SECURITY.md)).

#### 1. Build `zigbee-ncp-host`

Native release build (requires Rust `1.88+`):

```bash
cargo build --release -p zigbee-ncp --features std --bin zigbee-ncp-host
# Output: target/release/zigbee-ncp-host
```

Static Linux ARM64 cross-compile (e.g. Raspberry Pi 4/5 / Home Assistant OS — requires a musl cross-linker such as [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild) or [`cross`](https://github.com/cross-rs/cross) when building from x86_64/macOS):

```bash
rustup target add aarch64-unknown-linux-musl
cargo zigbuild --release --target aarch64-unknown-linux-musl -p zigbee-ncp --features std --bin zigbee-ncp-host
# (Or on an ARM64 Linux host / configured musl linker: `cargo build --release --target aarch64-unknown-linux-musl ...`)
# Output: target/aarch64-unknown-linux-musl/release/zigbee-ncp-host
```

#### 2. Run Against an OpenThread / MultiPAN Spinel RCP

- **ZBT-2 Dual-CDC (`if02`)**: the ESP32-S3 bridge transparently stamps/strips Spinel `IID 1`, so pass `--spinel-wire-iid 0`:

```bash
./target/release/zigbee-ncp-host \
  --spinel /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02 \
  --baud 460800 \
  --spinel-wire-iid 0 \
  --listen 127.0.0.1:6638 \
  --nv-file /var/lib/zigbee-ncp/zigbee_ncp_nv.bin \
  --ieee 0x00124b0000000001
```

- **Raw MultiPAN Spinel RCP** (direct UART or `tcp://<host>:<port>` carrying multiplexed IIDs on the wire): keep the default `--spinel-wire-iid 1`:

```bash
./target/release/zigbee-ncp-host \
  --spinel /dev/ttyACM1 \
  --baud 460800 \
  --spinel-wire-iid 1 \
  --listen 127.0.0.1:6638 \
  --nv-file /var/lib/zigbee-ncp/zigbee_ncp_nv.bin \
  --ieee 0x00124b0000000001
```

All `zigbee-ncp-host` CLI flags and defaults (verified against [`zigbee_ncp_host.rs`](crates/zigbee-ncp/src/bin/zigbee_ncp_host.rs)):

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--spinel <target>` | *(required)* | Spinel serial device path or `tcp://host:port` |
| `--baud <rate>` | `460800` | Serial baud rate (Unix `stty`; ignored for `tcp://` and Windows) |
| `--spinel-wire-iid <0..3>` | `1` | Spinel wire IID on transport (`0..=3`; use `0` for ZBT-2 Dual-CDC `if02`, `1` for raw MultiPAN RCP) |
| `--listen <addr>` | `0.0.0.0:6638` | ZNP TCP listen address (**security tip:** pass `--listen 127.0.0.1:6638` whenever HA/Z2M runs on the same host, as TCP ZNP is unauthenticated) |
| `--ieee <hex>` | `0x00124b0000000001` | Coordinator 64-bit IEEE extended address in hex |
| `--nv-file <path>` | `/config/zigbee2mqtt/zigbee_ncp_nv.bin` | Atomic CRC32-verified NV persistence file (`0600` permissions) |
| `--init-nwk-fc <u32>` | `1` | Minimum initial outgoing NWK frame counter (raise when migrating an existing network) |
| `--init-aps-fc <u32>` | `1` | Minimum initial outgoing APS frame counter |
| `--verbose` | `false` | Log all ZNP TX/RX frames and disable Spinel RX error rate-limiting |
| `-h, --help` | — | Show CLI help message and exit |
| `-V, --version` | — | Show version and exit |

#### 3. Install as a Hardened `systemd` Service

Use the ready-to-paste unit in [`examples/zigbee-ncp-host.service`](examples/zigbee-ncp-host.service) (`Restart=always`, `UMask=0077`, `ProtectSystem=strict`, `StateDirectory=zigbee-ncp`, dedicated `zigbee-ncp` user in `dialout`):

```bash
sudo install -m 0755 target/release/zigbee-ncp-host /usr/local/bin/zigbee-ncp-host
sudo useradd --system --no-create-home --groups dialout --shell /usr/sbin/nologin zigbee-ncp
sudo cp examples/zigbee-ncp-host.service /etc/systemd/system/zigbee-ncp-host.service
# Edit /etc/systemd/system/zigbee-ncp-host.service and replace <SERIAL> (and --ieee if needed):
sudo $EDITOR /etc/systemd/system/zigbee-ncp-host.service
sudo systemctl daemon-reload
sudo systemctl enable --now zigbee-ncp-host.service
```

#### 4. Connect Stock Zigbee2MQTT or ZHA

- **Zigbee2MQTT** — copy [`examples/z2m-on-host.yaml`](examples/z2m-on-host.yaml) into your `configuration.yaml`:
  ```yaml
  serial:
    port: tcp://127.0.0.1:6638
    adapter: zstack
  ```
- **Home Assistant ZHA** — follow [`examples/zha-setup.md`](examples/zha-setup.md) (select **ZNP**, serial device `socket://127.0.0.1:6638`).

---

### Runbook B: In-Firmware Onboard NCP (ZBT-2 ESP32-S3)

Run `zigbee-host` directly inside the Nabu Casa ZBT-2's **ESP32-S3** so USB `if00` serves Thread (OTBR) and USB `if02` exposes **Z-Stack 3.x.0 ZNP** natively over USB — **zero host daemon required**.

#### 1. Cross-Compile `libzigbee_ncp.a` for Xtensa ESP32-S3

Requires the Espressif Rust toolchain (`espup install`, MSRV `1.88` `+esp` toolchain). Note that `firmware/esp32s3-zigbee-ncp-shim` is excluded from the root Cargo workspace and maintains its own `Cargo.lock`:

```bash
source "$HOME/export-esp.sh"
cd firmware/esp32s3-zigbee-ncp-shim
cargo +esp build --release --target xtensa-esp32s3-none-elf -Z build-std=core,alloc
# Output: target/xtensa-esp32s3-none-elf/release/libzigbee_ncp.a
```

#### 2. Link Into ESP-IDF (`open-multipan`)

In the companion [`open-multipan`](https://github.com/gregoreesmaa/open-multipan) ESP32-S3 project (`firmware/zbt2-stock-multipan/esp32s3`, ESP-IDF >= 5.2), copy `libzigbee_ncp.a` into `prebuilt/libzigbee_ncp.a` (or pass `-DZIGBEE_NCP_LIB=/path/to/libzigbee_ncp.a`) and build with the onboard NCP overlay (`CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP=y` + `partitions_ncp.csv`):

```bash
cp /path/to/zigbee-host/firmware/esp32s3-zigbee-ncp-shim/target/xtensa-esp32s3-none-elf/release/libzigbee_ncp.a \
   prebuilt/libzigbee_ncp.a

idf.py -B build-ncp \
  -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.ncp.defaults" \
  build
```

`partitions_ncp.csv` defines a **dual-OTA-ready 8 MB partition layout**: a dedicated **128 KB `nvs` partition at `0x9000`** for Z-Stack NV items (network key, device table, frame counters, TCLK seed, GP keys/replay state), `otadata` at **`0x29000`**, `ota_0` at **`0x30000`**, and `ota_1` at **`0x230000`**. Inbound-only RX frame counter updates (`rx_fc_dirty`) coalesce on a **30-minute flush cadence** (~30× NOR flash wear reduction) while outbound FC jumps and key/table mutations persist immediately.

#### 3. Flash the ZBT-2 ESP32-S3 via `esptool`

Enter ESP32-S3 ROM USB Download Bootloader by opening ZBT-2 `if00` sequentially at `150` → `300` → `1200` baud (within 5 s) to reach the `cmd> ` prompt and sending `be`.

- **Fresh flash (merged image at `0x0` — first install or partition table change):**
  ```bash
  esptool --chip esp32s3 merge-bin -o zbt2-ncp-merged.bin \
    --flash-mode dio --flash-freq 80m --flash-size 8MB \
    0x0     build-ncp/bootloader/bootloader.bin \
    0x8000  build-ncp/partition_table/partition-table.bin \
    0x29000 build-ncp/ota_data_initial.bin \
    0x30000 build-ncp/zbt2_multipan_bridge.bin

  esptool --chip esp32s3 --port <PORT> --after watchdog-reset write-flash \
    --flash-mode dio --flash-freq 80m --flash-size 8MB \
    0x0 zbt2-ncp-merged.bin
  ```
- **NVS-preserving firmware upgrade (`otadata` + `ota_0` — keeps paired Zigbee network & keys in `0x9000` intact):**
  ```bash
  esptool --chip esp32s3 --port <PORT> --after watchdog-reset write-flash \
    --flash-mode dio --flash-freq 80m --flash-size 8MB \
    0x29000 zbt2_multipan_bridge_ncp_ota_data_initial.bin \
    0x30000 build-ncp/zbt2_multipan_bridge.bin
  ```
  *(When flashing from a local `idf.py` build instead of a release archive, use `build-ncp/ota_data_initial.bin` at `0x29000`.)*

#### 4. Connect Stock Zigbee2MQTT or ZHA Directly Over USB

- **Zigbee2MQTT** — copy [`examples/z2m-in-firmware-zbt2.yaml`](examples/z2m-in-firmware-zbt2.yaml) into your `configuration.yaml`:
  ```yaml
  serial:
    port: /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02
    adapter: zstack
    baudrate: 460800
    rtscts: false
  ```
- **Home Assistant ZHA** — follow [`examples/zha-setup.md`](examples/zha-setup.md) (select **ZNP**, `-if02` device, `460800` baud, flow control `None`).

---

### Embedded C FFI (`libzigbee_ncp.a`)

For custom embedded targets, include [`crates/zigbee-ncp/include/zigbee_ncp_ffi.h`](crates/zigbee-ncp/include/zigbee_ncp_ffi.h) and drive the NCP from your serial/Spinel event loop:

```c
#include "zigbee_ncp_ffi.h"

zigbee_ncp_nv_vtable_t nv = {
    .ctx = my_nvs_ctx,
    .get = my_nv_get,
    .set = my_nv_set,
    .del = my_nv_del,
    .len = my_nv_len,
};

ZigbeeNcpHandle *ncp = zigbee_ncp_create(
    coordinator_ieee,
    tclk_seed_32,          /* REQUIRED in production: 32-byte hardware CSPRNG seed (never NULL in production!) */
    nv,                    /* NULL vtable requires `ffi-nv-fallback`; fails closed otherwise */
    on_znp_tx, znp_ctx,
    on_spinel_tx, rcp_ctx
);
if (!ncp) {
    return;
}

/* Optional: enable OpenThread StreamRaw TX metadata framing on outbound Spinel frames: */
zigbee_ncp_set_ot_stream_raw_meta(ncp, true);

/* Optional: coalesce multiple ZNP MT replies from one call into a single znp_tx_cb slice: */
zigbee_ncp_set_znp_tx_batching(ncp, true);

/* Feed incoming bytes/frames and advance periodic timers (microseconds): */
zigbee_ncp_feed_znp_bytes(ncp, rx_buf, rx_len, now_us);
zigbee_ncp_feed_spinel_frame(ncp, spinel_frame, frame_len, now_us);
zigbee_ncp_tick(ncp, now_us);

/* On USB/serial host disconnect (keeps network & radio state intact): */
zigbee_ncp_on_host_disconnect(ncp);

/* Shutdown: */
zigbee_ncp_destroy(ncp);
```

> **Security warning (`tclk_seed_32`):** Always supply a 32-byte hardware-CSPRNG seed (for example, from `esp_fill_random()`). Passing `NULL` falls back to a deterministic/weak seed and **must never be used in production** — doing so makes derived Trust Center Link Keys predictable.
>
> **Note on NV fallback:** Passing a zero-initialized `zigbee_ncp_nv_vtable_t` falls back to an in-memory NV store **only** when `zigbee-ncp` is compiled with the `ffi-nv-fallback` feature. In `esp32s3-zigbee-ncp-shim`, `ffi-nv-fallback` is disabled so a NULL vtable fails closed (`zigbee_ncp_create` returns `NULL`).

---

## Testing & Verification

The workspace ships with **2,641 Rust tests** (`0` warnings under `RUSTFLAGS="-D warnings"`, `cargo fmt --check` clean) plus a **26-test zero-hardware dual-client Python E2E suite** (`tests/zigpy_znp_compat/`, `T1–T26`, run in CI via the `zigpy-znp-e2e` job) driving real `zigpy-znp` (ZHA) and `zigbee-herdsman` (Z2M) wire flows against `zigbee-ncp-host` and `MockSpinelRcpServer`:

```bash
# Run the full Rust test suite (matches CI; avoids linking external esp32s3_hw_aes128_* symbols in downstream crates)
cargo test --workspace
cargo test -p ieee802154-core --lib --features std,small-crc,esp32s3-hw-aes
cargo test -p zigbee-host --all-features
cargo test -p zigbee-znp --all-features
cargo test -p zigbee-ncp --all-features

# Run the T1–T26 dual-client ZHA (zigpy-znp) + Z2M E2E suite (no hardware required)
cargo build -p zigbee-ncp --features std --bin zigbee-ncp-host
pip install -r tests/zigpy_znp_compat/requirements.txt
pytest -v tests/zigpy_znp_compat/

# Verify pure no_std compilation (host + bare-metal ARMv8-M target)
cargo check --workspace --no-default-features
rustup target add thumbv8m.main-none-eabihf
cargo check --target thumbv8m.main-none-eabihf --no-default-features \
  -p ieee802154-core -p zigbee-host -p zigbee-znp -p zigbee-ncp

# Lint with clippy & check formatting
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

| Suite | Coverage |
| :--- | :--- |
| **Rust Workspace (`2,641` tests)** | `ieee802154-core` (MAC, AES-128-CCM\*, CRC-16, Spinel/HDLC-Lite), `zigbee-host` (NWK routing/MTORR/Link Status, APS/ZCL, outbound APS frag TX, CCM\* security, ZDO, Green Power, Touchlink, SED indirect TX, `CoordinatorSnapshot` v2 persistence, Two-Gear BTT `StormShaper`, clause-by-clause spec & adversarial regression suites), `zigbee-znp` (MT framing/FCS, Z-Stack 3.30 startup, `SYS_PING` capabilities, AF/ZDO/NV/BDB/GP/Inter-PAN wire compliance), and `zigbee-ncp` (ZNP ↔ Spinel E2E, `zigpy-znp` ZHA + Z2M dual-client wire compatibility, backup restore/export, Spinel ED scan, `zigbee-ncp-host` `std` daemon tests) |
| **`tests/zigpy_znp_compat` (`26` E2E tests, `T1–T26`)** | Zero-hardware `zigpy-znp` (ZHA) & `zigbee-herdsman` (Z2M) dual-client E2E: probe/boot, `auto_form` + restart, `open-coordinator-backup` v1 JSON restore, live Z2M → ZHA `reuse_settings` NVRAM migration, multi-manufacturer (Aqara/IKEA/Hue) interview, permit-join/ZDO, and behavioral/wire regressions (`zigpy-znp-e2e` CI job) |

---

## Documentation & Related Projects

- [Architecture Guide](ARCHITECTURE.md) — deep dive into layering, MultiPAN Spinel `IID 1`, security, and persistence
- [Troubleshooting Guide](docs/TROUBLESHOOTING.md) — common ZHA/Z2M, Spinel, flashing, and RF diagnostics
- [Specification Reference Index](specs/INDEX.md) — public CSA/IEEE/TI/OpenThread document IDs and sections mapped to workspace modules
- [Changelog](CHANGELOG.md) — release history
- [Contributing Guide](CONTRIBUTING.md) — development workflow, spec-first conventions, and `// EDGE-CASE:` policy
- [Security Policy](SECURITY.md) — vulnerability reporting and cryptographic design notes
- [`open-multipan`](https://github.com/gregoreesmaa/open-multipan) — companion MultiPAN firmware for the Nabu Casa ZBT-2 (EFR32MG24 + ESP32-S3)

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
