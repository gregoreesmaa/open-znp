# Changelog

All notable changes to `zigbee-host` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **CI, Clippy & feature-matrix fixes (`1b042b2`):** Resolved Rust 1.100 Clippy lints, fixed the `esp32s3-hw-aes` link error in host test builds, and fixed `--no-default-features` test compilation.

## [0.2.4] - 2026-12-20

### Fixed
- **Source-route persistence & routing/NCP hardening (`84e9ec4`):**
  - Rebase restored source routes on `tick` and validate restored route entries consistently.
  - Handle empty-relay direct routes in asymmetric first-hop demotion, discovery, and NWK ingress.
  - Track `snapshot_had_routes` in `ZigbeeNcp` so clearing all routes persists cleanly.
  - Hardened `CoordinatorSnapshot` encoding/decoding and added Round 1–2 regression tests across `zigbee-host` and `mt_af`.

## [0.2.3] - 2026-12-20

### Added
- **Primary source-route & direct-router persistence (`c59ceeb`):** Persist primary source routes and direct routers in `CoordinatorSnapshot` (v2 TLV schema with trailing `TAG_CRC32` integrity verification and backward-compatible v1 decoding) across soft resets and reboots.

## [0.2.2] - 2026-12-20

### Fixed
- **Rounds 1–4 adversarial protocol hardening (`035931d`):**
  - Strict APS-encrypted ACK matching (cluster, `src_ep`, `dst_ep`), eviction, indirect TX expiry ordering, and purge/snapshot hygiene.
  - Zero-alloc Link Status fast path, multi-chunk backpressure/error cleanup, and MTORR/routing fixes.
  - `Update-Device`, `Device_annce`, NWK Leave, and MAC Disassociation state and TCLK handling.
  - `StormShaper` coalescer zero-window backpressure anti-busyspin and Spinel ED scan `PROP_NOT_FOUND` abort.
  - Removed redundant ZNP ingress wrapper, documented permissive SWRA198 ZDO payload handling, and added comprehensive Round 1–4 regression tests across `zigbee-host`, `storm_shaper`, and `zigbee-ncp`.

## [0.2.1] - 2026-12-20

### Fixed
- **Release Docker CI (`8255202`):** Isolated `CARGO_TARGET_DIR` inside Docker release builds and fixed workspace permissions.

## [0.2.0] - 2026-12-20

### Added
- **Verified dual-client Z-Stack 3.30 ZNP compatibility (`4bbedda`, `acdbb31`):** Both **Home Assistant ZHA (`zigpy-znp`, `radio_type: znp`)** and **Zigbee2MQTT (`adapter: zstack`)** are verified end-to-end over the same ZNP wire protocol.
- **Zero-hardware dual-client E2E suite (`tests/zigpy_znp_compat/`, `T1–T26`) & `zigpy-znp-e2e` CI job:** Exercises real `zigpy` + `zigpy-znp` (ZHA) and `zigbee-herdsman` (Z2M) wire clients over TCP against `zigbee-ncp-host` and `MockSpinelRcpServer`, covering probe/reset, `auto_form` + restart persistence, `open-coordinator-backup` v1 JSON restore, live Z2M → ZHA `reuse_settings` NVRAM migration, multi-manufacturer Aqara/IKEA/Hue interview, permit-join/ZDO, and behavioral/wire regressions, alongside Rust `zigpy_znp_compat`, `spec_behavioral_regression`, `spec_aps_frag_tx`, and `parser_fuzz_regression` suites.
- **ESP32-S3 HW AES-128-CCM\* one-shot acceleration & ZNP TX batching FFI (`18254d2`, `1ab9c24`):** Added `esp32s3-hw-aes` hardware AES-128-CCM\* one-shot hook in `ieee802154-core` / `esp32s3-zigbee-ncp-shim` and ZNP TX batching FFI.
- **Outbound APS fragmentation TX (`2658cf2`):** Implemented Zigbee PRO `05-3474-23` §2.2.8.4.5 outbound APS fragmentation (`apscWindowSize=1` stop-and-wait, up to 230 B) supporting 7-hop OTA and 200 B ZCL multi-attribute payloads with retry/abort, mid-session route-shrinkage safety, and sleepy-child indirect TX retry deferral.
- **Real Spinel Energy Detection (ED) scan (`2658cf2`):** Wired `Mgmt_NWK_Update_req` (`scanDuration 0..=5`) to Spinel `MacScanMask`/`MacScanPeriod`/`MacScanState=2` + `EnergyScanResult` → `ZDO_MSG_CB_INCOMING`, with automatic `PropValueGet(RadioCaps)` on `FormNetwork` and RCP reset recovery.
- **NWK key rotation, APS-encrypted `Remove-Device`, and remaining Z-Stack MT commands (`1ab9c24`, `2658cf2`).**

### Fixed
- **ZHA (`zigpy-znp`) & dual-client ZNP compatibility (`4bbedda`, `f62529a`, `acdbb31`):**
  - `OSALNVWriteExt` 16-bit LE length parsing, 9 virtual OSAL NV item defaults, `TCLK_SEED`/`LOGICAL_TYPE` NV mirroring, and `EXTADDR` reset reconciliation.
  - TI `EX_TCLK_TABLE` wire layout, `NV_APS_LINK_KEY_TABLE` `authOpt=0x01`, and `EX_ADDRMGR` `Security` bit.
  - `AF.DataRequestExt` `PROFILE_ZDO` routing (without misclassifying `AddrMode.Group` `dst_ep=0` as ZDO), local `0x0000` ZDO delivery via `ZDO.MsgCbIncoming` (`security_use` populated), and ZDO `AF.DataConfirm` suppression.
  - `AF.IncomingMsgExt` 3-byte trailer, `SYS.SetTxPower` `0x00` status reply, `PANID=0xFFFF` wildcard resolution, and `UTIL.AssocGetWithAddress` 29-byte `ctrl` payload.
- **Audit & specification hardening (`6033803`, `8041d94`, `18254d2`, `1ab9c24`, `2658cf2` — `ZH-01`..`ZH-15`, `W4`–`W7`):**
  - Multi-frame Link Status for >20 routers (`ZH-01`), 60 ms FFD `Transport-Key` delay & retry (`ZH-03`), APS frag 6-slot RX/TX cap & TTL isolation (`ZH-06`, `W4-06`, `W4-07`), and APS-encrypted ACK matching (`on_aps_enc_ack`).
  - `ExtRouteCheck` broadcast/asymmetric/dead/healthy routing, NWK status `0x00..=0x0D` target-address & failover handling (`W6-04`), Spinel init `MacSrcMatch` table clears (`W5-09`), and `StormShaper` group barrier & coalescer fixes (`W5-05..07`, `ZH-12`).
  - ESP32-S3 HW AES-CCM\* length & null-empty pointer validation (`ZH-08`), NV write I/O error mapping (`W4-09`), and fail-closed FFI NV vtable without `ffi-nv-fallback` (`W7-04`).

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
