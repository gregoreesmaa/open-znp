# Changelog

All notable changes to `open-znp` (formerly `zigbee-host`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2026-12-22

Patch release upgrading `aes` to `0.9.4` (`cipher 0.5`), adding an optional `vendor-quirks` feature flag with full feature-matrix test gating, and tightening the README.

### Added
- **Optional `vendor-quirks` feature flag:** Labeled all vendor interoperability workarounds across `zigbee-host` and `zigbee-ncp` (documented in `docs/VENDOR_QUIRKS.md`) and made them opt-out via the default-enabled `vendor-quirks` Cargo feature.

### Changed
- **Crypto dependency upgrade:** Migrated `ieee802154-core` from `aes 0.8.4` (`cipher 0.4`) to `aes 0.9.4` (`cipher 0.5`) and synchronized the workspace and ESP32-S3 / EFR32 firmware shim lockfiles.
- **Documentation:** Tightened `README.md` for integrators, embedded developers, and power users.

### Fixed
- **Feature-matrix test gating:** Gated `vendor-quirks`-dependent tests (`tuya_missing_aps_ack_does_not_hol_block_healthy_peers` and `ikea_rodret_burst_12_groupcasts_in_2s_and_0x0000_bcast_all_delivered`) in `crates/zigbee-host/tests/vendor_quirks_and_scale.rs` behind `#[cfg(feature = "vendor-quirks")]` so `--no-default-features --features tables-128,radio-direct` builds and passes cleanly without warnings.

## [1.0.0] - 2026-12-22

First stable release of `open-znp`: a 100% clean-room `#![no_std]` Rust Zigbee 3.0 coordinator and Z-Stack 3.x.0 ZNP Network Co-Processor spanning four hardware deployment modes, verified end-to-end on real Home Assistant Connect ZBT-2 hardware (with ZBT-1 build and simulator support; physical ZBT-1 hardware test pending).

### Added
- **Four Deployment Modes:**
  - **Mode 1 (Direct-RAIL Standalone EFR32):** Native Cortex-M33 GBL firmware for Home Assistant Connect ZBT-1 (`EFR32MG21`) and ZBT-2 (`EFR32MG24`) running `open-znp` directly over Silicon Labs RAIL + NVM3 + hardware AES (`aes-hw-ffi`), with zero external host daemon.
  - **Mode 2 (ZBT-2 ESP32-S3 Zigbee-Only):** Onboard ESP32-S3 `zigbee-ncp` over Spinel to the MG24 radio using hardware AES-128-CCM\* (`aes-hw-esp32s3`).
  - **Mode 3 (Host Daemon over Stock OT RCP):** `zigbee-ncp-host` on Raspberry Pi, Linux, and macOS speaking Spinel over USB/UART (`--flow-control hardware` supported) to a stock OpenThread RCP.
  - **Mode 4 (`open-multipan` Simultaneous Thread + Zigbee):** Single-antenna concurrent Thread + Zigbee on Connect ZBT-2 using Multi-IID Spinel (`IID 1`) and the Two-Gear BTT `StormShaper`.
- **20-Vendor Interoperability & Normal-Behavior Invariance:**
  - Codified replay coverage across 20 Zigbee ecosystems (`crates/zigbee-host/tests/vendor_20_ecosystems.rs`): Xiaomi/Aqara, Tuya, IKEA, Philips Hue, EnOcean PTM 215Z / ZGP (`14-0563`), Touchlink (`11-0037`), Konke/Centralite/SmartThings/Heiman, Sengled, Danfoss/Eurotronic TRVs, Osram/LEDVANCE, Bosch/Schneider, Legrand/Netatmo, ubisys, Develco/Frient, ThirdReality/Sonoff, and Innr/Orvibo/Moes.
  - 100-device 4-phase chaos-mesh simulator (`crates/zigbee-host/tests/chaos_mesh_100dev.rs`) validating join, routing churn, power-loss recovery, and sustained multi-hop traffic under load.
  - 28-frame Wireshark (`tshark`) independent cross-dissector CI gate (`scripts/verify_pcap_tshark.py`) verifying over-the-wire IEEE 802.15.4, Zigbee NWK/APS/ZDP/ZCL, Green Power, and Touchlink frame compliance.
- **ZBT-1 (`EFR32MG21`) Hardening & Tooling:**
  - Fits 128 devices in 64 KiB SRAM with a 7 KiB stack and 1,588 B free headroom, carrying the official SkyConnect `product_id` UUID.
  - Added `RAIL_EVENT_RX_FIFO_OVERFLOW` recovery and MG21 `WDOG0` ULFRCO synchronization.
  - Added host C firmware simulator (`firmware/efr32-zigbee-ncp/tests/sim_zbt1.c`) with 1,740 tests verified under ASan/UBSan, plus `scripts/efr32_flash.py` with `--allow-cross-flashing` and 2.0 s post-flash boot verification.

### Changed
- **Performance & 100% Hardware Reliability:**
  - Verified 432/432 (100.0%) across all 4 deployment modes on real Connect ZBT-2 hardware.
  - Mode 1 (`--profile release-mg24`) outperforms stock Silicon Labs EmberZNet 7.5.1.0 across all 4 benchmark workloads by 19-31% (`35.4-48.9 ms` vs `51.2-60.7 ms`) with 2.7x faster startup.
- **Systematic Feature & CLI Naming:**
  - Standardized Cargo features to `category-name` conventions across workspace crates: hardware profiles (`profile-zbt1-mg21`, `profile-zbt2-mg24`, `profile-zbt2-esp32s3`, `profile-host`), table sizing (`tables-128`, `tables-256`), radio transports (`radio-direct`, `radio-spinel`), hardware crypto (`aes-hw-ffi`, `aes-hw-esp32s3`), CRC (`crc-small-table`), NV storage (`nv-ffi-fallback`, `nv-ram-cache`, `nv-compact`, `nv-full`), and `multipan-shaper`.
  - Standardized CLI flags across build/flash/host tooling: `--board zbt1-mg21` / `--board zbt2-mg24` and `--flow-control hardware`.

### Security
- **Multi-Round Blind Adversarial Review Closures:**
  - Closed zero-key direct-rejoin replay downgrade vulnerability.
  - Closed passive-replay forced-leave Denial-of-Service (DoS) vector.
  - Enforced IEEE 802.15.4 Channel 26 FCC `<= 0 dBm` TX power-before-channel ordering across all deployment targets.
  - Completed secret zeroization (`zeroize`) and `Debug` redaction across all key material, link keys, install codes, and cryptographic buffers.

## [0.2.5] - 2026-12-21

Hardens NV persistence, Trust Center security defaults, ZNP wire isolation, and network key rotation across reboots.

### Fixed
- **NV corruption & frame-counter persistence:** Corrupted/truncated `NV_ITEM_HOST_SNAPSHOT` and FC records now fail closed across `tick()` without resetting outgoing frame counters to `1`; mirror write failures now back off cleanly without NVS flash hammering or `+1024` FC runaway.
- **Network key rotation across reboot:** Added `NV_ITEM_ALT_KEY_IS_STAGED` under `NV_SYS_ID_INTERNAL` (`0xFE`) so rebooting between `ZDO_EXT_UPDATE_NWK_KEY` and `ZDO_EXT_SWITCH_NWK_KEY` succeeds cleanly; NV key persistence now completes before mutating host RAM or enqueuing OTA key frames.
- **ZNP security & wire isolation:** `ZnpServer` now defaults `tc_require_key_exchange = true` (disabling unencrypted well-known-key rejoins by default); `SYS_NV_*` rejects `NV_SYS_ID_INTERNAL` (`0xFE`) on the wire; `zigbee-ncp-host` defaults to `127.0.0.1:6638`.
- **Dependencies & CI:** Updated `zeroize 1.9`, `ctrlc 3.5`, `libc 0.2.192`, and `cryptography >= 46.0.7`; pinned all CI actions by commit SHA and `espressif/idf-rust` by OCI digest with SLSA build provenance.
- **Build, Clippy, and feature-matrix fixes:** Resolved Rust 1.100 Clippy lints, fixed the `aes-hw-esp32s3` link error in host test builds, and fixed `--no-default-features` test compilation.

## [0.2.4] - 2026-12-20

Tightens source-route persistence and routing edge cases so saved routes survive reboots cleanly without stale entries or direct-hop regressions.

### Fixed
- **Source-route persistence and routing hardening:**
  - Rebase restored source routes on `tick` and validate restored route entries consistently.
  - Handle empty-relay (direct) routes cleanly across asymmetric first-hop demotion, route discovery, and NWK ingress.
  - Track `snapshot_had_routes` in `ZigbeeNcp` so clearing all routes persists across restarts.
  - Hardened `CoordinatorSnapshot` encoding/decoding and expanded regression coverage across `zigbee-host` and `mt_af`.

## [0.2.3] - 2026-12-20

Persists primary source routes and direct routers across soft resets and reboots so the mesh recovers immediately without waiting for route rediscovery.

### Added
- **Primary source-route and direct-router persistence:** Saved primary source routes and direct routers in `CoordinatorSnapshot` using a v2 TLV schema with trailing `TAG_CRC32` integrity verification and backward-compatible v1 decoding.

## [0.2.2] - 2026-12-20

Hardens APS encryption/ACK matching, routing, leave/rejoin handling, and storm-shaping edge cases uncovered during multi-round protocol audits.

### Fixed
- **Protocol and routing hardening:**
  - Tightened APS-encrypted ACK matching (cluster, `src_ep`, `dst_ep`), table eviction, indirect TX expiry ordering, and purge/snapshot hygiene.
  - Added a zero-allocation Link Status fast path, improved multi-chunk backpressure/error cleanup, and fixed MTORR/routing edge cases.
  - Hardened `Update-Device`, `Device_annce`, NWK Leave, and MAC Disassociation state and TCLK handling.
  - Prevented `StormShaper` coalescer busy-spinning under zero-window backpressure and aborted Spinel ED scans cleanly on `PROP_NOT_FOUND`.
  - Removed a redundant ZNP ingress wrapper, documented permissive SWRA198 ZDO payload handling, and added regression tests across `zigbee-host`, `storm_shaper`, and `zigbee-ncp`.

## [0.2.1] - 2026-12-20

Fixes Docker release builds by isolating Cargo's target directory and correcting workspace permissions.

### Fixed
- **Release Docker CI:** Isolated `CARGO_TARGET_DIR` inside Docker release builds and fixed workspace permissions.

## [0.2.0] - 2026-12-20

Adds end-to-end verified Home Assistant ZHA compatibility alongside Zigbee2MQTT, plus ESP32-S3 hardware AES acceleration, outbound APS fragmentation, real energy scans, and broad protocol hardening.

### Added
- **Verified dual-client Z-Stack 3.30 ZNP compatibility:** Both **Home Assistant ZHA (`zigpy-znp`, `radio_type: znp`)** and **Zigbee2MQTT (`adapter: zstack`)** are verified end-to-end over the same ZNP wire protocol.
- **Zero-hardware dual-client E2E test suite and CI job:** Added `tests/zigpy_znp_compat/` (`zigpy-znp-e2e` CI job) exercising real `zigpy` + `zigpy-znp` (ZHA) and `zigbee-herdsman` (Z2M) wire clients over TCP against `zigbee-ncp-host` and `MockSpinelRcpServer`–covering probe/reset, `auto_form` + restart persistence, `open-coordinator-backup` v1 JSON restore, live Z2M-to-ZHA `reuse_settings` NVRAM migration, multi-manufacturer Aqara/IKEA/Hue interviews, permit-join/ZDO, and wire/behavioral regressions, alongside Rust `zigpy_znp_compat`, `spec_behavioral_regression`, `spec_aps_frag_tx`, and `parser_fuzz_regression` suites.
- **ESP32-S3 hardware AES-128-CCM\* and ZNP TX batching:** Added the `aes-hw-esp32s3` one-shot hardware AES-128-CCM\* hook in `ieee802154-core` / `esp32s3-zigbee-ncp-shim` and ZNP TX batching FFI.
- **Outbound APS fragmentation TX:** Implemented Zigbee PRO `05-3474-23` §2.2.8.4.5 outbound APS fragmentation (`apscWindowSize=1` stop-and-wait, up to 230 B) supporting 7-hop OTA and 200 B ZCL multi-attribute payloads, with retry/abort, mid-session route-shrinkage safety, and sleepy-child indirect TX retry deferral.
- **Real Spinel Energy Detection (ED) scan:** Wired `Mgmt_NWK_Update_req` (`scanDuration 0..=5`) to Spinel `MacScanMask`/`MacScanPeriod`/`MacScanState=2` + `EnergyScanResult` -> `ZDO_MSG_CB_INCOMING`, with automatic `PropValueGet(RadioCaps)` on `FormNetwork` and RCP reset recovery.
- **NWK key rotation, APS-encrypted `Remove-Device`, and remaining Z-Stack MT commands.**

### Fixed
- **ZHA (`zigpy-znp`) and dual-client ZNP compatibility:**
  - `OSALNVWriteExt` 16-bit LE length parsing, 9 virtual OSAL NV item defaults, `TCLK_SEED`/`LOGICAL_TYPE` NV mirroring, and `EXTADDR` reset reconciliation.
  - TI `EX_TCLK_TABLE` wire layout, `NV_APS_LINK_KEY_TABLE` `authOpt=0x01`, and `EX_ADDRMGR` `Security` bit.
  - `AF.DataRequestExt` `PROFILE_ZDO` routing (without misclassifying `AddrMode.Group` `dst_ep=0` as ZDO), local `0x0000` ZDO delivery via `ZDO.MsgCbIncoming` (`security_use` populated), and ZDO `AF.DataConfirm` suppression.
  - `AF.IncomingMsgExt` 3-byte trailer, `SYS.SetTxPower` `0x00` status reply, `PANID=0xFFFF` wildcard resolution, and `UTIL.AssocGetWithAddress` 29-byte `ctrl` payload.
- **Audit and specification hardening:**
  - Multi-frame Link Status for >20 routers, 60 ms FFD `Transport-Key` delay and retry, APS fragmentation 6-slot RX/TX cap with TTL isolation, and APS-encrypted ACK matching (`on_aps_enc_ack`).
  - `ExtRouteCheck` broadcast/asymmetric/dead/healthy routing, NWK status `0x00..=0x0D` target-address and failover handling, Spinel init `MacSrcMatch` table clears, and `StormShaper` group barrier and coalescer fixes.
  - ESP32-S3 hardware AES-CCM\* length and null-empty pointer validation, NV write I/O error mapping, and fail-closed FFI NV vtable when `nv-ffi-fallback` is disabled.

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
- **Full Zigbee 3.0 Coordinator Protocol Stack** organized along official specifications (`docs/SPEC_INDEX.md`):
  - **IEEE 802.15.4-2015** MAC framing, beacons, association, indirect TX, constant-time AES-128-CCM\* (`aes` + `subtle` + `zeroize`), CRC-16 (`crc-small-table` option), and OpenThread Multi-IID Spinel / HDLC-Lite (`IID 1`).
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
  - Fail-closed `tclk_seed` persistence and fail-closed NULL NV vtable when `nv-ffi-fallback` is disabled.
  - `VERIFIED_KEY` NWK-only `Verify-Key` compliance and broadcast `Verify-Key` rejection.
  - 30-minute coalesced `rx_fc_dirty` flush cadence for ~30x embedded NOR flash wear reduction.
- **Dual Deployment Targets:**
  - Host daemon (`zigbee-ncp-host`) with atomic CRC32-verified file-backed NV store and systemd unit.
  - Prebuilt ESP32-S3 static library (`firmware/esp32s3-zigbee-ncp-shim` -> `libzigbee_ncp.a` + `zigbee_ncp_ffi.h`) for onboard ZBT-2 MultiPAN firmware (`open-multipan`).
