# Changelog

All notable changes to `zigbee-host` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Verified dual-client Z-Stack 3.30 ZNP compatibility (`4bbedda`):** Both **Zigbee2MQTT (`adapter: zstack`)** and **Home Assistant ZHA (`zigpy-znp`, `radio_type: znp`)** are now verified end-to-end over the same ZNP wire protocol.
- **Zero-hardware dual-client E2E test suite (`tests/zigpy_znp_compat/`, `T1–T7`) & `zigpy-znp-e2e` CI job:** Exercises real `zigpy` + `zigpy-znp` (ZHA) and `zigbee-herdsman` (Z2M) wire clients over TCP against `zigbee-ncp-host` and `MockSpinelRcpServer` (covering probe/reset, `auto_form` + restart persistence, `open-coordinator-backup` v1 JSON restore, live Z2M → ZHA `reuse_settings` NVRAM migration, multi-manufacturer Aqara/IKEA/Hue device interview, permit-join/ZDO, and Z2M wire regressions), alongside 13 Rust `zigpy_znp_compat` tests in `crates/zigbee-ncp/tests/zigpy_znp_compat.rs`.

### Fixed
- **14 P0/P1 ZHA (`zigpy-znp`) & dual-client ZNP compatibility fixes (`4bbedda`):**
  - `OSALNVWriteExt` 16-bit LE length parsing and 9 virtual OSAL NV item defaults.
  - `TCLK_SEED` / `LOGICAL_TYPE` NV mirroring and `EXTADDR` reset reconciliation.
  - TI `EX_TCLK_TABLE` wire layout, `NV_APS_LINK_KEY_TABLE` `authOpt=0x01`, and `EX_ADDRMGR` `Security` bit.
  - `AF.DataRequestExt` `PROFILE_ZDO` routing with local `0x0000` ZDO responses delivered via `ZDO.MsgCbIncoming` (with `security_use` populated) and ZDO `AF.DataConfirm` suppression.
  - `AF.IncomingMsgExt` 3-byte trailer, `SYS.SetTxPower` `0x00` status reply, `PANID=0xFFFF` wildcard resolution, and `UTIL.AssocGetWithAddress` 29-byte `ctrl` payload.

## [0.1.1] - 2026-12-13

Five rounds of spec-verified performance, RAM, and binary-size optimizations across all four workspace crates (all 5/5 independent specification auditors clean across every round).

### Changed
- **Zero runtime `BTreeMap`s in `zigbee-host` & `zigbee-ncp`:** Eliminated 14+ runtime `BTreeMap`s in favor of compact flat arrays, SOA tables, and bitmask-indexed fixed-capacity structures, cutting heap fragmentation, allocation traffic, and code size.
- **SWAR HDLC-Lite codec (`ieee802154-core`):** 32-bit and 64-bit SWAR fast paths for HDLC byte-stuffing/unstuffing and frame scanning.
- **SOA bitmask tables:** Compact Structure-of-Arrays + bitmask occupancy tables for `ApsDupTable`, Green Power replay/key tables (`green_power.rs`), and device/routing state, plus `u8` export indices.
- **Lazy `aps_frag_slots`:** Deferred allocation of APS fragmentation reassembly buffers until first fragmented frame arrival.
- **Zero-copy `MtFrameDecoder` & `FrameQueue` (`zigbee-znp`):** Eliminated intermediate frame copies on ZNP ingress/egress, plus ZNP NV read-miss and network-form fast paths.
- **Niche packing (`zigbee-ncp`):** Packed enum/option layouts and reduced per-slot memory footprint across NCP state tables.

## [0.1.0] - 2026-12-13

Initial public release of the clean-room `#![no_std]` Rust Zigbee 3.0 coordinator and Z-Stack 3.x.0 ZNP Network Co-Processor (NCP) stack for OpenThread Multi-IID Spinel (`IID 1`).

### Added
- **Four `#![no_std]` workspace crates** (`ieee802154-core`, `zigbee-host`, `zigbee-znp`, `zigbee-ncp`) with `#![forbid(unsafe_code)]` across all protocol logic (`unsafe` confined strictly to `zigbee-ncp::ffi` and the ESP32-S3 allocator shim).
- **Full Zigbee 3.0 Coordinator Protocol Stack** organized along official specifications (`specs/INDEX.md`):
  - **IEEE 802.15.4-2015** MAC framing, beacons, association, indirect TX, constant-time AES-128-CCM\* (`aes` + `subtle` + `zeroize`), CRC-16 (`small-crc` option), and OpenThread Multi-IID Spinel / HDLC-Lite (`IID 1`).
  - **Zigbee PRO (`05-3474-23`)** NWK framing, source routing, cold-boot (`+2 s`) & rate-limited failover MTORR, 15 s Link Status, neighbor tables, End Device Child Aging, APS framing/dedup/fragmentation/tunneling, ZDP/ZDO discovery & management, and NWK/APS CCM\* security.
  - **Base Device Behavior (`13-0402-13`)** per-device Trust Center Link Key exchange (`Request-Key` -> `Transport-Key` -> `Verify-Key` -> `Confirm-Key`), BDB Install Codes (CRC-16 + AES-MMO-128), and Inter-PAN / Touchlink commissioning with per-frame `PROP_STREAM_RAW` channel metadata.
  - **Zigbee Green Power (`14-0563-19`)** Stub NWK (`AppId::SrcId` & `AppId::Ieee`), CCM\* `MIC-32`/`ENC-MIC-32` security, persisted `GpReplayTable` + `gp_keys`, and EP 242 GP Proxy Basic (`0x0021`).
  - **Zigbee Cluster Library (`07-5123-08` r8)** attribute read/report codecs and core lighting/group clusters with `disable_default_response = true`.
- **Onboard MultiPAN `StormShaper`:**
  - Two-Gear 9 s BTT sliding-window broadcast governor (`<= 7` multi-hop broadcasts / 9 s).
  - Absolute-only semantic Groupcast coalescing (100 ms window for `On`/`Off`/`Level`/`Color` while preserving relative `Step`/`Move`/`Toggle`).
  - State-aware deduplication and paced APS unicast queue with bounded retries and `PendingAfConfirm` (`0xB7 APS_NO_ACK`).
  - Direct SED `EX_DEVICE_LIST` restore & hardening while keeping `MAX_END_DEVICE_CHILDREN = 0` for new joins.
- **Z-Stack 3.x.0 ZNP (`SWRA198`) Compatibility:**
  - Works out of the box with stock **Zigbee2MQTT (`adapter: zstack`)** and **Home Assistant ZHA (`zigpy-znp`)**, including full `coordinator_backup.json` restore and symmetric export.
- **Security & Persistence Hardening (R10–R37):**
  - Fail-closed `NV_ITEM_HOST_FC` frame-counter persistence (step=512, TX hard-block at unpersisted delta 960 < +1024 restore jump).
  - Fail-closed `tclk_seed` persistence and fail-closed NULL NV vtable when `ffi-nv-fallback` is disabled.
  - `VERIFIED_KEY` NWK-only `Verify-Key` compliance and broadcast `Verify-Key` rejection.
  - 30-minute coalesced `rx_fc_dirty` flush cadence for ~30x embedded NOR flash wear reduction.
- **Dual Deployment Targets:**
  - Host daemon (`zigbee-ncp-host`) with atomic CRC32-verified file-backed NV store and systemd unit.
  - Prebuilt ESP32-S3 static library (`firmware/esp32s3-zigbee-ncp-shim` -> `libzigbee_ncp.a` + `zigbee_ncp_ffi.h`) for onboard ZBT-2 MultiPAN firmware (`open-multipan`).
