# Vendor Quirks & Spec-Only Builds

Real-world Zigbee devices ship with firmware bugs that deviate from the Zigbee PRO (05-3474), BDB (13-0402), ZCL (07-5123), and Green Power (14-0563) specifications. `open-znp` keeps every vendor workaround explicitly labeled in source and behind a single opt-out Cargo feature flag so integrators and auditors can inspect or compile out all non-spec behavior in seconds.

## Source Label Convention

Every vendor-specific workaround in `crates/` is annotated with a uniform comment tag:

```rust
// VENDOR-QUIRK(<ecosystem>): <concise explanation of the non-spec device behavior>
```

Inspect every quirk site across the entire workspace in one command:

```bash
rg "VENDOR-QUIRK" crates/
# or with git:
git grep -n "VENDOR-QUIRK" crates/
```

## Optional `vendor-quirks` Cargo Feature

All 9 vendor-quirk families are gated behind the `vendor-quirks` Cargo feature flag on `zigbee-host` and `zigbee-ncp`:

- **Enabled by default:** Included in `default` features of `zigbee-host` and `zigbee-ncp`, and in all 4 preset hardware profiles (`profile-zbt1-mg21`, `profile-zbt2-mg24`, `profile-zbt2-esp32s3`, `profile-host`).
- **Strict spec-only build (zero vendor quirks):** Pass `--no-default-features` and list only the protocol/transport features you need without `vendor-quirks`:

```bash
# Strict spec-only zigbee-host build & unit test suite (zero vendor quirks)
cargo build -p zigbee-host --no-default-features --features "zcl-attr-parse,multipan-shaper,green-power,touchlink,radio-spinel,tables-256"
cargo test -p zigbee-host --no-default-features --features "zcl-attr-parse,multipan-shaper,green-power,touchlink,radio-spinel,tables-256" --lib

# Strict spec-only zigbee-ncp host daemon build (zero vendor quirks)
cargo build --release -p zigbee-ncp --no-default-features --features "std,radio-spinel,multipan-shaper,green-power,touchlink,tables-256" --bin zigbee-ncp-host
```

## Vendor Quirk Catalog (`Q1`-`Q9`)

| ID | Label | Behavior Covered | Primary Source Sites |
| :--- | :--- | :--- | :--- |
| **Q1** | `VENDOR-QUIRK(xiaomi-aqara-ha12)` | Battery-swap low-FC streak recovery: detects consecutive low NWK frame counters after `>= 60 s` silence and issues rate-limited `Leave(rejoin=1)` so coin-cell sensors that reset their counter on battery change rejoin cleanly. | `crates/zigbee-host/src/host/mod.rs`, `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch3_nwk/mod.rs` |
| **Q2** | `VENDOR-QUIRK(ha12-konke-centralite-smartthings-heiman)` | Legacy HA 1.2 TC Rejoin APS FC reset & read-only `Node_Desc_req(fc=0)`: resets APS FC on Trust Center rejoin for non-TCLK HA 1.2 devices, consumes `pending_rejoin_sleepy`, and permits read-only `Node_Desc_req` with `fc=0`. | `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch3_nwk/child_aging.rs`, `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch3_nwk/mod.rs`, `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch4_security/update_device.rs` |
| **Q3** | `VENDOR-QUIRK(xiaomi-aqara-tuya)` | Malformed/proprietary ZCL (`0xFF01` / Tuya `TooShort`) fallback to raw `ZclFrame`: when strict ZCL attribute parsing fails on proprietary packed payloads, falls back to forwarding the raw `ZclFrame` payload to the ZNP host instead of dropping it. | `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch2_aps/mod.rs` |
| **Q4** | `VENDOR-QUIRK(ikea-rodret-styrbar)` | Trusted-source 16-entry BTT burst window & MAC `0xFFFF`/NWK `0x0000` broadcast handling: expands per-trusted-sender BTT window to 16 entries (reclaiming untrusted slots), accepts MAC-broadcast (`0xFFFF`) frames addressed to `0x0000`, and excludes them from passive unicast route learning. | `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch3_nwk/broadcast.rs`, `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch3_nwk/mod.rs` |
| **Q5** | `VENDOR-QUIRK(tuya)` | Per-destination `in_flight` HoL-blocking cap (`MAX_IN_FLIGHT_PER_DEST`): limits concurrent ACK-tracked unicasts to a single destination so a non-ACKing or chatty Tuya device cannot exhaust shared TX slots and head-of-line-block the rest of the mesh. | `crates/zigbee-host/src/storm_shaper/mod.rs`, `crates/zigbee-host/src/storm_shaper/tx_pacer.rs` |
| **Q6** | `VENDOR-QUIRK(osram-ledvance)` | `NWK Network Status` off-route filtering & 2 s storm damping: ignores off-route `NWK Network Status` reports and applies a per-target 2 s failover cooldown to stop buggy router firmware from thrashing source routes. | `crates/zigbee-host/src/host/mod.rs`, `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch3_nwk/routing.rs` |
| **Q7** | `VENDOR-QUIRK(sengled)` | Mains-powered non-routing `EndDevice` admission & aged-out router-seeding guard: preserves tracked direct awake `EndDevice` status, re-admits known awake end devices, and prevents aged-out direct children from being passively promoted into router entries. | `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch2_aps/zdp_zdo/discovery.rs`, `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch3_nwk/child_aging.rs`, `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch3_nwk/mod.rs` |
| **Q8** | `VENDOR-QUIRK(enocean-zgp-foh)` | EnOcean PTM 215Z / Friends of Hue `SecLevel=0` `0xE0`/`0xE3` re-commissioning: allows unsecured GP Commissioning (`0xE0`) and Decommissioning (`0xE3`) frames during active commissioning windows so energy-harvesting switches can re-commission cleanly. | `crates/zigbee-ncp/src/zstack_mt_swra198/mt_gp.rs` |
| **Q9** | `VENDOR-QUIRK(innr-orvibo-moes)` | Stubborn `recently_left_ieees` re-bind suppression & active `Leave(rejoin=0)` re-TX: tracks devices that left with `rejoin=0`, suppresses passive re-binding and app traffic until a verified join/rejoin/TCLK clears the entry, and actively re-transmits `Leave(rejoin=0)` to stubborn peers. | `crates/zigbee-host/src/host/mod.rs`, `crates/zigbee-host/src/host/bdb_13_0402/sec10_tclk.rs`, `crates/zigbee-host/src/host/zigbee_pro_05_3474/annex_d_mac/mod.rs`, `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch3_nwk/leave_tx.rs`, `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch3_nwk/mod.rs`, `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch3_nwk/rejoin.rs`, `crates/zigbee-host/src/host/zigbee_pro_05_3474/ch4_security/update_device.rs`, `crates/zigbee-ncp/src/zstack_mt_swra198/mt_zdo.rs` |

## Always-On Core Spec & Security Invariants

Disabling `vendor-quirks` **never** disables core Zigbee specification mechanisms, RF regulatory limits, or security/DoS defenses. The following invariants remain unconditionally active in all builds:

- **`APS_FRAG_TX_MARKER` `src_ieee` guard:** Prevents spoofed or cross-device APS fragmentation state confusion.
- **ZDO list-count clamping:** Clamps incoming ZDO response list counts to frame bounds to prevent allocation or parsing amplification.
- **FCC Ch 26 `0 dBm` cap:** Enforces the IEEE 802.15.4 / FCC Channel 26 transmit power ceiling.
- **`APS_FRAG_MAX_BLOCKS = 8`:** Bounds APS fragmented reassembly memory per transaction.
- **`indirect_tx_persistence_us`:** Enforces standard IEEE 802.15.4 indirect-TX queue persistence for sleepy end devices.
- **Bosch install-code APS TX:** Standard Zigbee 3.0 BDB install-code derived link-key APS transport.
- **Legrand `Match_Desc_req` ZDO callback:** Standard ZDP `Match_Desc_req` forwarding to registered ZDO callbacks.
- **`0x0D` address conflict:** Standard Zigbee PRO NWK Network Status `0x0D` (PAN/short-address conflict) handling.
- **Rejoin / rate limiters:** Anti-flooding rate limits on join/rejoin and security-processing paths.
- **GP `KeyType=3` + 32-slot key/replay coherence:** Standard Zigbee Green Power `KeyType=3` (NWK-derived key) handling and synchronized 32-slot key/replay-counter coherence.
