# Architecture

## How it fits together

At its core, `open-znp` is the translator that lets **Home Assistant ZHA** and **Zigbee2MQTT** talk to a raw 802.15.4 radio chip without needing closed-source Zigbee dongle firmware. When you flip a light switch or pair a sensor, your smart-home software sends standard Z-Stack serial commands into `open-znp`, which handles Zigbee routing, encryption, and airtime pacing before handing clean radio frames to the shared Thread/Zigbee radio. Because the whole stack is written in portable `#![no_std]` Rust, the exact same translation engine runs either as a small Linux host daemon or directly onboard a MultiPAN adapter's ESP32-S3 chip.

---

`open-znp` is a clean-room, `#![no_std]` + `alloc` Zigbee 3.0 coordinator and Network Co-Processor (NCP) stack written in Rust. It bridges standard **Z-Stack 3.30 ZNP (Monitor & Test)** serial hosts -- with verified dual-client compatibility for both **Zigbee2MQTT (`adapter: zstack`)** and **Home Assistant ZHA (`zigpy-znp`, `radio_type: znp`)** -- to an **OpenThread Multi-IID Spinel (`IID 1`)** 802.15.4 radio co-processor (RCP), enabling concurrent Thread (`IID 0`) and Zigbee (`IID 1`) operation on a single radio. The exact same `zigbee-ncp` crate builds both deployment targets: a Linux/host daemon (`zigbee-ncp-host`) and an onboard ESP32-S3 static library (`libzigbee_ncp.a`) linked into `open-multipan`.

All protocol crates enforce `#![forbid(unsafe_code)]` by default (`ieee802154-core` uses `#![cfg_attr(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")), forbid(unsafe_code))]`, permitting `unsafe` only for its optional hardware AES FFI hooks with `#![deny(unsafe_op_in_unsafe_fn)]`; `zigbee-ncp` uses `#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]` and `#![cfg_attr(feature = "ffi", deny(unsafe_code))]`, restricting `unsafe` strictly to `zigbee-ncp::ffi`); the only other `unsafe` lives in the embedded allocator shims (`firmware/esp32s3-zigbee-ncp-shim`, `firmware/efr32-zigbee-ncp-shim`).

---

## System Topology

```mermaid
flowchart TD
    Host["ZNP Host (Zigbee2MQTT / ZHA)"]
    ZnpServer["zigbee-znp::ZnpServer (MT Serial Codec & NV Store)"]
    Ncp["zigbee-ncp::ZigbeeNcp (Glue, State Sync & FFI)"]
    ZbHost["zigbee-host::ZigbeeHost (NWK / APS / ZDO / Trust Center)"]
    Shaper["zigbee-host::StormShaper (Two-Gear 9s BTT Governor & Coalescer)"]
    Core["ieee802154-core (MAC, AES-128-CCM*, Spinel IID 1)"]
    Radio["MultiPAN 802.15.4 RCP (Spinel IID 1 / MG24)"]
    Thread["OpenThread Border Router (Spinel IID 0)"]

    Host <-->|"ZNP MT Frames (UART / USB-CDC)"| ZnpServer
    ZnpServer <-->|"ZnpAction / MT Indications"| Ncp
    Ncp <-->|"AF / ZDO / Commissioning API"| ZbHost
    ZbHost <-->|"Paced Unicast / Groupcast / Broadcast"| Shaper
    Shaper <-->|"PSDU & CCM* Frames"| Core
    Core <-->|"Spinel IID 1 (StreamRaw)"| Radio
    Thread <-->|"Spinel IID 0 (Concurrent Thread)"| Radio
```

---

## Command & Radio Dataflow

The sequence below traces a typical host-initiated ZCL command (e.g., turning off a group of lights from Zigbee2MQTT or ZHA) down to the 802.15.4 radio and back through APS acknowledgement:

```mermaid
sequenceDiagram
    participant App as Z2M / ZHA
    participant ZNP as ZnpServer
    participant NCP as ZigbeeNcp
    participant Host as ZigbeeHost
    participant Shaper as StormShaper
    participant RCP as Spinel IID 1 Radio

    App->>ZNP: AF_DATA_REQUEST (SREQ)
    ZNP-->>App: AF_DATA_REQUEST (SRSP: Success)
    ZNP->>NCP: ZnpAction::SendAfData
    NCP->>Host: Queue AF / ZCL payload
    Host->>Shaper: Enqueue (Two-Gear 9s BTT governor / semantic coalescing / dedup)
    Note over Shaper: Coalesces absolute On/Off/Level/Color bursts<br/>into APS Groupcast or paces unicasts
    Shaper->>Host: ScheduledTx (tick)
    Host->>RCP: Spinel IID 1 PropValueSet(StreamRaw) [MAC + NWK CCM* + APS + ZCL]
    RCP-->>Host: Spinel IID 1 PropValueIs(StreamRaw) [APS ACK]
    Host->>NCP: HostEvent::ApsAck
    NCP->>ZNP: build_af_data_confirm(Success)
    ZNP-->>App: AF_DATA_CONFIRM (AREQ)
```

---

## Repository Layout

```text
crates/     # Core #![no_std] Rust workspace crates (ieee802154-core, zigbee-host, zigbee-znp, zigbee-ncp)
firmware/   # Embedded staticlib shims & firmware shells (esp32s3-zigbee-ncp-shim, efr32-zigbee-ncp-shim, efr32-zigbee-ncp)
docs/       # Runbooks, troubleshooting guide, and specification reference index
examples/   # Ready-to-use ZHA, Zigbee2MQTT, and systemd configs
tests/      # Python zigpy-znp dual-client ZHA/Z2M end-to-end compatibility suite
```

## Workspace Crate Layout

| Crate / Package | `#![no_std]` | `unsafe` Policy | Responsibility |
| :--- | :---: | :---: | :--- |
| `crates/ieee802154-core` | Yes (no `alloc`) | `#![forbid(unsafe_code)]` (`aes-hw-esp32s3` / `aes-hw-ffi` FFI opt-in) | IEEE 802.15.4-2015 MAC framing, AES-128-CCM\*, CRC-16/CCITT, Spinel & HDLC-Lite codec |
| `crates/zigbee-host` | Yes (`+ alloc`) | `#![forbid(unsafe_code)]` | Zigbee PRO NWK/APS/ZCL/ZDO stack, Trust Center security, persistence snapshots, MultiPAN `StormShaper` |
| `crates/zigbee-znp` | Yes (`+ alloc`) | `#![forbid(unsafe_code)]` | Z-Stack 3.x.0 Monitor & Test (MT) framing, SREQ/SRSP/AREQ state machine, OSAL & extended NV store |
| `crates/zigbee-ncp` | Yes (`+ alloc`) | `#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]` / `deny(unsafe_code)` (`ffi` only) | Wires `ZnpServer` to `ZigbeeHost`, exposes C ABI (`zigbee_ncp_ffi.h`) and optional `zigbee-ncp-host` `std` binary |
| `firmware/esp32s3-zigbee-ncp-shim` | Yes (`+ alloc`) | Allocator & panic glue | Produces `libzigbee_ncp.a` staticlib for ESP-IDF on ESP32-S3 (`CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP`) |
| `firmware/efr32-zigbee-ncp-shim` | Yes (`+ alloc`) | Static `.bss` allocator & panic glue | Produces `libzigbee_ncp.a` staticlib for Silicon Labs EFR32MG21 (`zbt1`) and EFR32MG24 (`mg24`) |
| `firmware/efr32-zigbee-ncp` | C99 (Simplicity SDK) | Board HAL / RAIL / NVM3 | Standalone direct-RAIL EFR32 `.gbl` firmware shell, anti-bricking recovery, and host C simulator (`tests/sim_zbt1.c`) |

---

## Specification-to-Module Mapping

All protocol behavior is implemented directly from public specifications (see [`docs/SPEC_INDEX.md`](docs/SPEC_INDEX.md)): **IEEE 802.15.4-2015**, **Zigbee PRO (`05-3474-23`, r22/r23)**, **Zigbee Base Device Behavior (`13-0402`, BDB)**, and **Zigbee Green Power (`14-0563`)**.

| Specification Section | Protocol Feature | Module & Key Types |
| :--- | :--- | :--- |
| **IEEE 802.15.4-2015 §7.2–7.5** | MAC Data, Beacon, Association Req/Rsp, Data Request, FCF & addressing | `ieee802154_core::frame`, `zigbee_host::mac`, `zigbee_host::host::zigbee_pro_05_3474::annex_d_mac` |
| **IEEE 802.15.4-2015 Annex B** | AES-128-CCM\* authenticated encryption (`EncMic32` / `Mic32`) | `ieee802154_core::aes_ccm` |
| **OpenThread Spinel Draft** | Multi-IID framing (`IID 0` Thread, `IID 1` Zigbee), `StreamRaw`, `MAC_SRC_MATCH`, HDLC-Lite | `ieee802154_core::spinel`, `zigbee_host::host::spinel_rcp` |
| **Zigbee PRO `05-3474-23` §2.2** | APS Data/Command/ACK headers, duplicate table (`ApsDupTable`), Tunnel Data | `zigbee_host::aps_zcl` (`zigbee_host::aps`), `zigbee_host::host::zigbee_pro_05_3474::ch2_aps` |
| **Zigbee PRO `05-3474-23` §2.4** | ZDO discovery & management (`DeviceAnnce`, `NodeDesc`, `PowerDesc`, `ActiveEp`, `SimpleDesc`, `MatchDesc`, `MgmtLqi`, `MgmtRtg`, `MgmtPermitJoining`, `NwkAddr`/`IeeeAddr`) | `zigbee_host::aps_zcl` (`zigbee_host::zdo`), `zigbee_host::host::zigbee_pro_05_3474::ch2_aps::zdp_zdo` |
| **Zigbee PRO `05-3474-23` §3.3–3.6** | NWK framing, beacons (`end_device_capacity = false` for MultiPAN), Link Status (15 s), cold-boot (`+2 s`) & rate-limited failover MTORR, Route Record & Source Routing (`SourceRouteCache`), Route Req/Rep, Leave, Rejoin, End Device Timeout, direct SED indirect TX & child-table hardening (`EndDeviceTimeoutReq` / `Rejoin` / `Device_annce` router & non-sleepy protection) | `zigbee_host::nwk` (`zigbee_host::nwk_layer`), `zigbee_host::host::zigbee_pro_05_3474::ch3_nwk` (`broadcast`, `child_aging`, `leave_tx`, `rejoin`, `routing`) |
| **Zigbee PRO `05-3474-23` §4.3–4.7** | NWK & APS CCM\* security, Auxiliary Security Header, 13-byte nonce, monotonic frame counters, `Transport-Key`, `Update-Device`, `Request-Key`, `Verify-Key`, `Confirm-Key` | `zigbee_host::nwk`, `zigbee_host::aps_zcl` (`zigbee_host::security`), `zigbee_host::host::zigbee_pro_05_3474::ch4_security` (`update_device`) |
| **Zigbee BDB `13-0402` §8 & §10** | Global Trust Center Link Key (`ZigBeeAlliance09`), Install Code CRC-16 + MMO-128 key derivation, Key-Transport / Key-Load / Key-Verify HMAC-MMO hashes, per-device TCLK exchange, Inter-PAN / Touchlink commissioning with per-frame `PROP_STREAM_RAW` channel metadata (`[channel, 4, 0]` / `[channel]`) for opportunistic off-channel scans | `zigbee_host::host::bdb_13_0402` (`sec8_touchlink`, `sec10_tclk`), `zigbee_host::aps_zcl` (`zigbee_host::security`, `zigbee_host::aps`), `zigbee_ncp::ncp` |
| **Zigbee Green Power `14-0563`** | Stub NWK framing (`AppId::SrcId` & `AppId::Ieee`), AES-128-CCM\* `MIC-32` / `ENC-MIC-32` security, persisted `GpReplayTable` + `gp_keys`, EP 242 GP Proxy Basic (`0x0021`) | `zigbee_host::green_power`, `zigbee_host::host::zgp_14_0563`, `zigbee_ncp::zstack_mt_swra198::mt_gp` |
| **Zigbee Cluster Library (`07-5123` r8)** | General & HA clusters (`OnOff`, `LevelControl`, `Groups`, `ReadAttributes`, `ReportAttributes`, `ConfigureReporting`) with `disable_default_response = true` | `zigbee_host::aps_zcl`, `zigbee_host::host::zcl_07_5123` |
| **MultiPAN Coexistence** | `MAX_END_DEVICE_CHILDREN = 0` (with direct SED indirect TX for backup-restored children), Two-Gear 9 s BTT sliding-window broadcast governor (`<= 7` multi-hop / 9 s), absolute-only semantic Groupcast coalescing (`On`/`Off`/`Level`/`Color`), state-aware dedup, paced APS unicast retries | `zigbee_host::storm_shaper` (`btt_governor`, `groupcast_coalescer`, `unicast_queue`, `types`), `zigbee_host::host` |
| **Z-Stack 3.30 MT / ZNP Wire (`SWRA198`)** | Dual-client Z2M (`adapter: zstack`) & ZHA (`zigpy-znp`, `radio_type: znp`) server: `SYS` (`SYS_PING` `MT_CAP_APP_CNF = 0x0400`, `OSALNVWriteExt` 16-bit LE len, 9 virtual OSAL NV defaults, `TCLK_SEED`/`LOGICAL_TYPE` mirroring, `EXTADDR` reset reconciliation, `SYS.SetTxPower`), `AF` (`AF.DataRequestExt` `PROFILE_ZDO` + local `0x0000` ZDO via `ZDO.MsgCbIncoming`, ZDO `AF.DataConfirm` suppression, `AF.IncomingMsgExt` 3-byte trailer), `ZDO` (`ZDO.MsgCbIncoming` `security_use`), `SAPI`, `UTIL` (`UTIL.AssocGetWithAddress` 29-byte `ctrl`), `APP_CNF`, `GP`, `AF_INTER_PAN_CTL`; full `coordinator_backup.json` restore & symmetric export (`NV_NIB`, `EX_ADDRMGR` `Security` bit, `EX_DEVICE_LIST`, TI `EX_TCLK_TABLE` layout, `NV_APS_LINK_KEY_TABLE` `authOpt=0x01`, `EX_APS_KEY_DATA_TABLE`, `PANID=0xFFFF` wildcard resolution) | `zigbee_znp::{frame, commands, nv, server::{mt_sys, mt_af_gp, mt_zdo, mt_util_appcnf_sapi, nv_engine}}`, `zigbee_ncp::{ncp::{host_events, network_form, persistence, spinel_af_bridge, znp_ingress}, zstack_mt_swra198::{mt_af, mt_gp, mt_zdo}}` |
| **Coordinator Persistence (`CoordinatorSnapshot` v2)** | Versioned binary TLV snapshot (`SNAPSHOT_MAGIC = "ZBHS"`, `SNAPSHOT_VERSION = 2`) with mandatory trailing IEEE 802.3 `TAG_CRC32` (`0xFE`) integrity verification (backward-compatible v1 decoding); persists network/key/device/GP state plus primary source routes & direct routers (`TAG_SOURCE_ROUTE`, up to `MAX_SNAPSHOT_SOURCE_ROUTES = 256`, tracked via `snapshot_had_routes` and rebased on `tick`) across `SoftReset` and reboots | `zigbee_host::persist`, `zigbee_host::host::persist_snapshot`, `zigbee_ncp::ncp::persistence` |

---

## Onboard `StormShaper` & MultiPAN Airtime Discipline

`zigbee_host::storm_shaper` (`btt_governor`, `groupcast_coalescer`, `unicast_queue`, `types`) shapes outbound coordinator traffic directly inside the stack so both **Home Assistant ZHA** and **Zigbee2MQTT** get smooth MultiPAN airtime sharing with zero host plugins:

- **Two-Gear 9 s BTT sliding-window governor** – caps coordinator multi-hop broadcasts at `<= 7` per 9 s Broadcast Transaction Table window (leaving `>= 2` of 9 minimum router BTT slots free for mesh RREQs):
  - **50 ms** spacing for 1-hop `Link Status`
  - **250 ms** spacing for priority `Off`/`On`
  - **550 ms** (Gear 1) / **1.2 s** (Gear 2) spacing for interactive `Level`/`Color` drags, with a **400 ms** finger-lift settle borrow on Slot 7
  - **`< 5` active BTT / 550 ms** spacing for general broadcasts
- **Absolute-only semantic Groupcast coalescing** – collapses **100 ms** multi-bulb `On`/`Off` stampedes and full-group absolute `Level`/`Color` commands into single APS Groupcasts while preserving relative commands (`Step`/`Move`/`Toggle`), with optional staggered unicast verification sweeps.
- **State-aware deduplication & paced APS unicast queue** – skips redundant `On`/`Off` commands within a **30 s** dedup TTL, enforces **20 ms** inter-frame unicast spacing, tracks APS ACKs, and bounds retries to **max 3 retries** with a **1,500 ms** timeout.
- **MultiPAN-native defaults** – `MAX_END_DEVICE_CHILDREN = 0` (`end_device_capacity = false` in beacons) steers new sleepy children onto mains routers while restored direct SEDs (`EX_DEVICE_LIST`) still receive indirect TX (capped at `MAX_INDIRECT_TX_PER_DEVICE = 16` per dead sleepy child); cold-boot (`+2 s`) and rate-limited failover `MTORR` rebuild source routes automatically, and ZCL `disable_default_response = true` cuts routine airtime by ~40%.

### MultiPAN Channel Consensus & `PhyChan` Sync (`radio-spinel`)

Under `#[cfg(feature = "radio-spinel")]`, `ZigbeeNcp` tracks the radio's actual operating channel and reconciles mismatches with `open-multipan`'s two-party Thread+Zigbee channel consensus without fighting transient overrides:

- **Mismatch detection (`PropValueIs(PhyChan)`):** When the RCP reports a valid IEEE 802.15.4 channel (`11..=26`), `spinel_af_bridge` updates `observed_phy_channel` (exposed via `ZigbeeNcp::observed_phy_channel()`). The desired channel resolves to `server.interpan_channel()` first, falling back to `host.config().channel` – so active Inter-PAN / Touchlink overrides take precedence over the home network channel.
- **Periodic re-assertion (`tick` & `next_wakeup_us`):** If `observed_phy_channel` differs from desired (e.g., while Thread consensus is still completing), `ZigbeeNcp` arms a retry timer at `PHY_CHANNEL_SYNC_RETRY_INTERVAL_US = 2_000_000` (2 s). On each due `tick()`, it re-asserts the desired channel up to `PHY_CHANNEL_SYNC_MAX_ATTEMPTS = 30` times (60 s total window), resetting the timer and counter via `reset_phy_channel_sync()` as soon as `PropValueIs(PhyChan)` confirms a match (or on Inter-PAN Set/Clr/TTL expiry, pending channel switch application, network formation, or RCP reset).
- **FCC Ch 26 TX power ordering:** Both direct switches and mismatch retries route through `emit_channel_switch_with_ch26_power(prev_ch, target_ch)`, which emits `PhyTxPower(effective <= 0 dBm)` *before* `PhyChan(26)` when entering Channel 26, and emits `PhyChan(target_ch)` *before* restoring the requested `PhyTxPower` (falling back to `DEFAULT_TX_POWER_DBM`) when leaving Channel 26.

---

## Clean-Room C FFI Contract (`zigbee_ncp_ffi.h`)

The C ABI in [`crates/zigbee-ncp/include/zigbee_ncp_ffi.h`](crates/zigbee-ncp/include/zigbee_ncp_ffi.h) is intentionally minimal, callback-driven, and single-threaded (no background threads or OS primitives required). The host firmware drives the NCP via 6 core lifecycle/IO functions (plus 2 optional framing/batching toggles):

| Function | Role |
| :--- | :--- |
| `zigbee_ncp_create(ieee, tclk_seed_32, nv, znp_tx_cb, znp_tx_ctx, spinel_tx_cb, spinel_tx_ctx)` | Allocates an opaque `ZigbeeNcpHandle` with coordinator IEEE address, optional 32-byte CSPRNG seed, NV storage vtable (`get`/`set`/`del`/`len`), and outbound ZNP / Spinel TX callbacks. |
| `zigbee_ncp_destroy(handle)` | Zeroizes key material on drop and frees the `ZigbeeNcpHandle` (NULL-safe). |
| `zigbee_ncp_feed_znp_bytes(handle, data, len, now_us)` | Feeds raw UART/USB-CDC bytes from Z2M/ZHA into the MT decoder and dispatches resulting ZNP responses and Spinel `IID 1` frames via callbacks. |
| `zigbee_ncp_feed_spinel_frame(handle, frame, len, now_us)` | Feeds one decoded Spinel `IID 1` frame from the MultiPAN RCP and emits ZNP indications / radio replies. |
| `zigbee_ncp_tick(handle, now_us)` | Advances periodic timers (permit-join expiry, 15 s Link Status, `StormShaper` pacing/retries, indirect TX persistence). |
| `zigbee_ncp_on_host_disconnect(handle)` | Resets the ZNP MT decoder and drops unsent ZNP TX frames on USB/serial disconnect **without** tearing down the formed Zigbee network or Spinel radio state. |
| `zigbee_ncp_set_ot_stream_raw_meta(handle, enabled)` | Optional toggle for OpenThread `StreamRaw` TX metadata framing (`u16 LE psdu_len \|\| psdu \|\| StreamRawTxMeta`) on outbound Spinel `IID 1` frames. |
| `zigbee_ncp_set_znp_tx_batching(handle, enabled)` | Optional toggle for contiguous ZNP TX batching in `znp_tx_cb`: `false` (default) invokes `znp_tx_cb` once per queued ZNP MT frame; `true` delivers all ZNP MT frames queued during a single `zigbee_ncp_*` call as one contiguous byte slice. |

### External C Linker Symbols (`aes-hw-esp32s3`)

When linking a prebuilt `libzigbee_ncp.a` compiled with `ieee802154-core/aes-hw-esp32s3` enabled (the default in `firmware/esp32s3-zigbee-ncp-shim`), the host firmware must provide three ESP32-S3 hardware AES-128 C symbols (full contract in [`zigbee_ncp_ffi.h`](crates/zigbee-ncp/include/zigbee_ncp_ffi.h)):

- `esp32s3_hw_aes128_ecb_encrypt(key, input, output)` – single-block AES-128-ECB encryption.
- `esp32s3_hw_aes128_ecb_encrypt_blocks(key, in_blocks, out_blocks, num_blocks)` – multi-block AES-128-ECB encryption.
- `esp32s3_hw_aes128_ccm_star_crypt(key, nonce, aad, aad_len, buf, buf_len, mic_len, encrypt, mic_out)` – one-shot RFC 3610 / IEEE 802.15.4 AES-128-CCM\* (`L = 2`, `mic_len` in `{0, 4, 8, 16}`) under a single hardware AES lock acquisition (Rust performs constant-time MIC verification and zeroizes `buf` on failure).

Builds without `aes-hw-esp32s3` use pure-Rust software AES-128, keep `#![forbid(unsafe_code)]` on `ieee802154-core`, and require none of these external symbols.

---

## ESP32-S3 Memory & Flash Footprint

When compiled for embedded targets via `firmware/esp32s3-zigbee-ncp-shim` (`libzigbee_ncp.a`) with the shim release profile (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "debuginfo"`, with `opt-level = 3` for `aes` and `ieee802154-core`):

- **Allocator & Runtime:** Zero Rust `std` dependency; `EspIdfAllocator` forwards `alloc`/`dealloc`/`realloc` (and over-aligned allocations) directly to ESP-IDF's thread-safe FreeRTOS `malloc`/`free`/`realloc`/`memalign`, and panics map directly to ESP-IDF `abort()`.
- **FreeRTOS Task Stack Budget:** Allocate `>= 8–12 KB` of stack for the FreeRTOS task calling `zigbee_ncp_create`, `zigbee_ncp_feed_*`, and `zigbee_ncp_tick` (`ZigbeeNcp::new_boxed` keeps large coordinator tables on the heap, while frame parsing, crypto scratch buffers, and NVS callbacks use task stack).
- **Flash Footprint:** ~150–220 KB `.text`/`.rodata` in `libzigbee_ncp.a` (size-optimized with LTO, single-table AES, optional `crc-small-table` feature on `ieee802154-core`).
- **RAM Footprint & Table Bounds:** ~24–48 KB steady-state heap for a typical 30–60 device Zigbee 3.0 network (scaling cleanly into **~150–200** aggregate Thread + Zigbee MultiPAN deployments; firmware tables are sized to `MAX_DEVICES = 256`, `MAX_NEIGHBORS = 256`, and `MAX_SOURCE_ROUTE_DESTS = 256` alongside the APS duplicate table, `StormShaper` queues, and NV cache, while MG24 `SourceMatchTable<256>` holds 256 direct sleepy children), leaving ample headroom on ESP32-S3 SRAM alongside the USB/UART bridge and Spinel muxer.
- **Single-PHY MultiPAN Airtime Envelope:** On a shared-channel MultiPAN radio, **shared 250 kbps RF airtime, packet rate & broadcast chatter** (not raw node count or 256-entry firmware table capacity) governs practical capacity – quiet sleepy sensors and bulbs add negligible airtime compared to chatty power-metering plugs or offline-node broadcast storms. Live Connect ZBT-2 production telemetry (OTBR + onboard `zigbee-ncp` on Ch 15 at `6 dBm`, verified in production with both **Home Assistant ZHA (`zigpy-znp`, `radio_type: znp`)** and **Zigbee2MQTT (`adapter: zstack`)** over the same Z-Stack 3.30 ZNP NV layout) demonstrates **76+ aggregate devices** (42 Thread + 34–35 Zigbee) at **`0.16%` CCA fail**, **`99.92%` Thread unicast MAC ACK**, **`0` Zigbee `APS_NO_ACK` (`0xB7`)**, and **`0` RCP resets** even under `~15 MAC pkt/s` Thread traffic (~75% broadcast from offline-node retries + 2 chatty power plugs), supporting **~150–200 aggregate devices** on a clean channel (`~200` estimated ceiling for typical smart-home fleets) when steady-state traffic stays `< 10–15 pkt/s` combined and `< 5%` CCA fail (`0.16%` CCA fail at 76 live devices leaves substantial headroom). Single-PHY half-duplex RX deafness during local TX, autonomous router CSMA-CA contention, and Wi-Fi Ch 1/6/11 overlap remain physical bounds – split onto dual orthogonal radios when sustained CCA failures reach `>= 5%` or heavy broadcast storms / dense high-rate telemetry persist.
- **NOR Flash Wear Reduction:** Inbound-only RX frame counter updates (`rx_fc_dirty`) flush on a 30-minute cadence (`RX_FC_SNAPSHOT_FLUSH_INTERVAL_US = 1_800_000_000` µs, ~30× NOR flash wear reduction vs. 1-minute writes), and `addr_table_dirty` triggers persistence only on actual table transitions; outbound frame-counter jumps, key mutations, and GP key updates still persist immediately.
- **No Interrupt-Context Allocation:** All FFI calls run from the host bridge task loop; callbacks receive borrowed slices valid for the duration of the call, avoiding extra copies.
