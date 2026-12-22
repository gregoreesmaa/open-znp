// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic 100-Device Heterogeneous Chaos-Mesh Simulator (QUIRK-9).
//!
//! Exercises `ZigbeeHost` across 6,000 ticks @ 100 ms (600 s simulated) with a 100-device
//! heterogeneous roster (`0x1001..=0x1064`) spanning 10 vendor/protocol cohorts, live NWK
//! key rotation (`seq 0 -> 1`), live channel migration (`Ch 15 -> Ch 25`), peak combined
//! chaos storms, `SrcMatchMirror` FPB invariant tracking, and snapshot non-monotonic-growth
//! checks. Compiles and passes under both `tables-256` and `tables-128`.

#![cfg(all(feature = "radio-spinel", feature = "multipan-shaper"))]
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{decode_spinel_frame, Iid, SpinelCmd, SpinelProp};
use zigbee_host::aps_zcl::{
    build_aps_ack, build_zcl_report_attributes, derive_key_verify_hash, ApsExtendedHeader,
    ApsFrameType, ApsHeader, AttributeReport, UpdateDeviceCommand, UpdateDeviceStatus,
    VerifyKeyCommand, ZclValue, CLUSTER_ON_OFF, PROFILE_HA, PROFILE_ZDO,
    REQUEST_KEY_TYPE_TC_LINK_KEY, ZCL_ATTR_ON_OFF, ZDO_DEVICE_ANNCE,
};
use zigbee_host::host::{
    HostError, HostEvent, ZigbeeHost, ZigbeeHostConfig, MAC_CMD_DATA_REQUEST, MAX_DEVICES,
};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_link_status_cmd, build_network_status_cmd,
    decrypt_nwk_frame, encrypt_nwk_frame, EndDeviceTimeoutReqCmd, LinkStatusEntry,
    NetworkStatusCmd, NwkAuxSecHeader, NwkError, NwkFrameControl, NwkFrameType, NwkHeader,
    MAX_NEIGHBORS, MAX_SOURCE_ROUTE_DESTS, NWK_BROADCAST_ALL, NWK_BROADCAST_ROUTERS,
    NWK_BROADCAST_RX_ON_IDLE, NWK_STATUS_ADDRESS_CONFLICT, NWK_STATUS_LINK_FAILURE,
    NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE, NWK_STATUS_NO_ROUTE_AVAILABLE,
    NWK_STATUS_SOURCE_ROUTE_FAILURE,
};
use zigbee_host::persist::encode_snapshot;

const CHAOS_SEED: u64 = 0xC4A0_5100_2026_1222;
const TICK_US: u64 = 100_000; // 100 ms per tick
const TOTAL_TICKS: u64 = 6_000; // 600 s simulated
const PHASE2_TICK: u64 = 1_500; // 150 s: live NWK key rotation (seq 0 -> 1)
const PHASE2_CLEAR_PREV_TICK: u64 = 1_700; // 170 s: end 20 s rotation grace window
const PHASE3_TICK: u64 = 3_000; // 300 s: live channel switch (Ch 15 -> Ch 25)
const PHASE4_TICK: u64 = 4_500; // 450 s: peak combined chaos storm
const DRAIN_START_TICK: u64 = 5_850; // 585 s..600 s: drain all in-flight traffic

const TEST_PAN_ID: u16 = 0x1A62;
const CHANNEL_INITIAL: u8 = 15;
const CHANNEL_TARGET: u8 = 25;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const NWK_KEY_0: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const NWK_KEY_1: [u8; 16] = [
    0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90,
];
const CLUSTER_TUYA_EF00: u16 = 0xEF00;
const GROUP_IKEA_LIGHTS: u16 = 0x1001;

// 100-Device Roster Ranges (`0x1001..=0x1064`):
//  0..20  : 0x1001..=0x1014  20 Healthy Z3.0 Routers (Oracle + verified TCLK)
// 20..35  : 0x1015..=0x1023  15 Healthy Direct SEDs (Oracle + SrcMatchMirror)
// 35..45  : 0x1024..=0x102D  10 Legacy HA 1.2 Devices (ZigBeeAlliance09)
// 45..55  : 0x102E..=0x1037  10 Strict Z3.0 BDB Install-Code Devices (verified TCLK -> 30 total)
// 55..65  : 0x1038..=0x1041  10 Non-ACKing Tuya Routers (blackhole + 0xEF00)
// 65..75  : 0x1042..=0x104B  10 Bursty IKEA Groupcasters
// 75..83  : 0x104C..=0x1053   8 Fragmented ubisys/Hue Peers
// 83..90  : 0x1054..=0x105A   7 Battery-Swap FC-Reset Devices
// 90..95  : 0x105B..=0x105F   5 Short-Addr Collision Pairs
// 95..100 : 0x1060..=0x1064   5 Osram Route-Error Stormers
const ROSTER_LEN: usize = 100;
const BASE_SHORT: u16 = 0x1001;

/// Deterministic zero-dependency SplitMix64 PRNG.
#[derive(Clone, Debug)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cohort {
    HealthyRouter,
    HealthyDirectSed,
    LegacyHa12,
    StrictBdbInstallCode,
    TuyaBlackhole,
    IkeaGroupcaster,
    FragmentedPeer,
    BatterySwapFcReset,
    ShortAddrCollision,
    OsramRouteStormer,
}

impl Cohort {
    fn from_index(idx: usize) -> Self {
        match idx {
            0..=19 => Self::HealthyRouter,
            20..=34 => Self::HealthyDirectSed,
            35..=44 => Self::LegacyHa12,
            45..=54 => Self::StrictBdbInstallCode,
            55..=64 => Self::TuyaBlackhole,
            65..=74 => Self::IkeaGroupcaster,
            75..=82 => Self::FragmentedPeer,
            83..=89 => Self::BatterySwapFcReset,
            90..=94 => Self::ShortAddrCollision,
            95..=99 => Self::OsramRouteStormer,
            _ => unreachable!("roster index out of range"),
        }
    }

    fn is_oracle(self) -> bool {
        matches!(self, Self::HealthyRouter | Self::HealthyDirectSed)
    }
}

#[derive(Clone, Debug)]
struct SimDevice {
    idx: usize,
    short: u16,
    ieee: u64,
    cohort: Cohort,
    channel: u8,
    key_seq: u8,
    nwk_fc: u32,
    nwk_seq: u8,
    mac_seq: u8,
    aps_cnt: u8,
    zcl_seq: u8,
    fc_reset_done_phases: u8,
    colliding_ieee: Option<u64>,
    colliding_fc: u32,
    colliding_seq: u8,
}

impl SimDevice {
    fn new(idx: usize) -> Self {
        let short = BASE_SHORT + idx as u16;
        let ieee = 0x0015_8D00_1000_0000u64 + u64::from(short);
        let cohort = Cohort::from_index(idx);
        let colliding_ieee = if cohort == Cohort::ShortAddrCollision {
            Some(0x0015_8D00_2000_0000u64 + u64::from(short))
        } else {
            None
        };
        Self {
            idx,
            short,
            ieee,
            cohort,
            channel: CHANNEL_INITIAL,
            key_seq: 0,
            nwk_fc: 1,
            nwk_seq: (idx as u8).wrapping_add(1),
            mac_seq: (idx as u8).wrapping_add(1),
            aps_cnt: 1,
            zcl_seq: 1,
            fc_reset_done_phases: 0,
            colliding_ieee,
            colliding_fc: 1,
            colliding_seq: 1,
        }
    }

    fn active_key(&self) -> &'static [u8; 16] {
        if self.key_seq == 0 {
            &NWK_KEY_0
        } else {
            &NWK_KEY_1
        }
    }

    fn next_fc(&mut self) -> u32 {
        let fc = self.nwk_fc;
        self.nwk_fc = self.nwk_fc.wrapping_add(1);
        fc
    }

    fn next_nwk_seq(&mut self) -> u8 {
        let s = self.nwk_seq;
        self.nwk_seq = self.nwk_seq.wrapping_add(1);
        s
    }

    fn next_mac_seq(&mut self) -> u8 {
        let s = self.mac_seq;
        self.mac_seq = self.mac_seq.wrapping_add(1);
        s
    }

    fn next_aps_cnt(&mut self) -> u8 {
        let c = self.aps_cnt;
        self.aps_cnt = self.aps_cnt.wrapping_add(1);
        c
    }

    fn next_zcl_seq(&mut self) -> u8 {
        let s = self.zcl_seq;
        self.zcl_seq = self.zcl_seq.wrapping_add(1);
        s
    }
}

/// Shadow oracle intercepting every `MacSrcMatch{Short,Ext}Entries` Spinel frame
/// emitted by `ZigbeeHost` and asserting exact equality with `indirect_tx_src_match_addrs()`.
#[derive(Clone, Debug, Default)]
struct SrcMatchMirror {
    short_entries: BTreeSet<u16>,
    ext_entries: BTreeSet<u64>,
    short_inserts: usize,
    short_removes: usize,
    ext_inserts: usize,
    ext_removes: usize,
}

impl SrcMatchMirror {
    fn observe_frame(&mut self, raw_spinel: &[u8]) {
        let Ok(sp) = decode_spinel_frame(raw_spinel) else {
            return;
        };
        if sp.header.iid != Iid::Zigbee {
            return;
        }
        match sp.prop {
            Some(SpinelProp::MacSrcMatchShortEntries) => match sp.cmd {
                SpinelCmd::PropValueInsert => {
                    assert_eq!(
                        sp.payload.len(),
                        2,
                        "MacSrcMatchShortEntries INSERT must be 2 bytes LE"
                    );
                    let addr = u16::from_le_bytes([sp.payload[0], sp.payload[1]]);
                    self.short_entries.insert(addr);
                    self.short_inserts += 1;
                }
                SpinelCmd::PropValueRemove => {
                    assert_eq!(
                        sp.payload.len(),
                        2,
                        "MacSrcMatchShortEntries REMOVE must be 2 bytes LE"
                    );
                    let addr = u16::from_le_bytes([sp.payload[0], sp.payload[1]]);
                    self.short_entries.remove(&addr);
                    self.short_removes += 1;
                }
                SpinelCmd::PropValueSet if sp.payload.is_empty() => {
                    self.short_entries.clear();
                }
                _ => {}
            },
            Some(SpinelProp::MacSrcMatchExtEntries) => match sp.cmd {
                SpinelCmd::PropValueInsert => {
                    assert_eq!(
                        sp.payload.len(),
                        8,
                        "MacSrcMatchExtEntries INSERT must be 8 bytes BE"
                    );
                    let ieee = u64::from_be_bytes(sp.payload.try_into().unwrap());
                    self.ext_entries.insert(ieee);
                    self.ext_inserts += 1;
                }
                SpinelCmd::PropValueRemove => {
                    assert_eq!(
                        sp.payload.len(),
                        8,
                        "MacSrcMatchExtEntries REMOVE must be 8 bytes BE"
                    );
                    let ieee = u64::from_be_bytes(sp.payload.try_into().unwrap());
                    self.ext_entries.remove(&ieee);
                    self.ext_removes += 1;
                }
                SpinelCmd::PropValueSet if sp.payload.is_empty() => {
                    self.ext_entries.clear();
                }
                _ => {}
            },
            _ => {}
        }
    }

    fn observe_batch(&mut self, frames: &[Vec<u8>]) {
        for f in frames {
            self.observe_frame(f);
        }
    }

    fn assert_matches_host(&self, host: &ZigbeeHost, context: &str) {
        let (host_shorts, host_exts) = host.indirect_tx_src_match_addrs();
        let expected_shorts: BTreeSet<u16> = host_shorts.into_iter().collect();
        let expected_exts: BTreeSet<u64> = host_exts.into_iter().collect();
        assert_eq!(
            self.short_entries, expected_shorts,
            "SrcMatchMirror short entries diverged from host ({context})"
        );
        assert_eq!(
            self.ext_entries, expected_exts,
            "SrcMatchMirror ext entries diverged from host ({context})"
        );
    }
}

#[derive(Clone, Debug, Default)]
struct ChaosMetrics {
    oracle_sent_by_phase: [usize; 4],
    oracle_delivered_by_phase: [usize; 4],
    sed_polls: usize,
    tuya_blackholed_tx: usize,
    tuya_ef00_rx: usize,
    ikea_groupcasts: usize,
    frag_reassembled: usize,
    fc_replay_rejections: usize,
    fc_recoveries: usize,
    collision_events: usize,
    osram_route_errors: usize,
    grace_old_key_rx_ok: usize,
    post_grace_old_key_rejected: usize,
    wrong_channel_dropped: usize,
    max_neighbors_seen: usize,
    max_source_routes_seen: usize,
    max_in_flight_seen: usize,
    snapshot_sizes_phase4: Vec<usize>,
}

fn build_mac_data_psdu(seq_num: u8, dst_addr: Addr, src_addr: Addr, payload: &[u8]) -> Vec<u8> {
    let dst_addr_mode = match dst_addr {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let src_addr_mode = match src_addr {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: matches!(dst_addr, Addr::Short(a) if a != 0xFFFF),
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode,
            },
            seq_num: Some(seq_num),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr,
            src_pan_id: None,
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload,
        },
        &mut psdu,
    )
    .expect("build MAC data frame");
    psdu[..len].to_vec()
}

fn build_mac_data_req_psdu(seq_num: u8, src_short: u16) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(seq_num),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_DATA_REQUEST],
        },
        &mut psdu,
    )
    .expect("build MAC Data Request");
    psdu[..len].to_vec()
}

#[allow(clippy::too_many_arguments)]
fn build_nwk_psdu_with_key(
    src_short: u16,
    src_ieee: u64,
    nwk_dst: u16,
    mac_dst: Addr,
    is_command: bool,
    nwk_fc: u32,
    nwk_seq: u8,
    mac_seq: u8,
    key: &[u8; 16],
    key_seq: u8,
    nwk_payload: &[u8],
) -> Vec<u8> {
    let mut fc = if is_command {
        NwkFrameControl::command_secured()
    } else {
        NwkFrameControl::data_secured()
    };
    fc.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fc,
        dst_addr: nwk_dst,
        src_addr: src_short,
        radius: 10,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, key_seq);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, nwk_payload, key).expect("NWK encrypt");
    build_mac_data_psdu(mac_seq, mac_dst, Addr::Short(src_short), &enc_nwk)
}

fn phase_for_tick(tick: u64) -> usize {
    if tick < PHASE2_TICK {
        0
    } else if tick < PHASE3_TICK {
        1
    } else if tick < PHASE4_TICK {
        2
    } else {
        3
    }
}

fn derive_unique_tclk(idx: usize) -> [u8; 16] {
    let mut key = [0u8; 16];
    let mut rng = SplitMix64::new(0x7C1C_0000_0000_0000u64 ^ (idx as u64).wrapping_mul(0x9E37));
    let lo = rng.next_u64().to_le_bytes();
    let hi = rng.next_u64().to_le_bytes();
    key[..8].copy_from_slice(&lo);
    key[8..].copy_from_slice(&hi);
    key
}

fn drain_spinel_and_dispatch(
    host: &mut ZigbeeHost,
    devices: &mut [SimDevice],
    src_match: &mut SrcMatchMirror,
    pending_oracle: &mut BTreeMap<(u16, u8), usize>,
    metrics: &mut ChaosMetrics,
    now_us: u64,
) {
    let mut raw_psdus: Vec<Vec<u8>> = Vec::new();
    host.tick_with_burst_cap(now_us, 128, |frame| {
        src_match.observe_frame(frame);
        if frame.len() > 3 && frame[1] == 0x03 && frame[2] == 113 {
            raw_psdus.push(frame[3..].to_vec());
        }
    });

    let coord_channel = host.config().channel;

    for psdu in raw_psdus {
        let Ok(mac) = parse_frame(&psdu) else {
            continue;
        };
        let dst_short = match mac.prefix.dst_addr {
            Addr::Short(s) => s,
            _ => continue,
        };
        if dst_short < BASE_SHORT || dst_short >= BASE_SHORT + ROSTER_LEN as u16 {
            continue;
        }
        let dev_idx = usize::from(dst_short - BASE_SHORT);
        let dev = &mut devices[dev_idx];

        // Virtual radio channel filter: drop if coordinator & device are on different channels.
        if dev.channel != coord_channel {
            metrics.wrong_channel_dropped += 1;
            continue;
        }

        // Tuya blackhole routers never ACK and trigger MAC No-ACK feedback.
        if dev.cohort == Cohort::TuyaBlackhole {
            metrics.tuya_blackholed_tx += 1;
            host.handle_mac_no_ack_for_dst(dst_short, now_us);
            continue;
        }

        // Decrypt NWK frame using the simulated device's active network key.
        let Ok(dec) = decrypt_nwk_frame(mac.payload, dev.active_key(), Some(COORD_IEEE)) else {
            continue;
        };
        if dec.header.frame_ctrl.frame_type != NwkFrameType::Data {
            continue;
        }
        let Ok((aps, _aps_len)) = ApsHeader::parse(&dec.payload) else {
            continue;
        };
        if aps.frame_type != ApsFrameType::Data {
            continue;
        }

        // Record oracle delivery when a healthy oracle peer decrypts its probe.
        if dev.cohort.is_oracle() {
            if let Some(sent_phase) = pending_oracle.remove(&(dst_short, aps.aps_counter)) {
                metrics.oracle_delivered_by_phase[sent_phase] += 1;
            }
        }

        // Send APS ACK back to coordinator if requested.
        if aps.ack_request {
            let ack_bytes = build_aps_ack(&aps);
            let fc = dev.next_fc();
            let nwk_seq = dev.next_nwk_seq();
            let mac_seq = dev.next_mac_seq();
            let ack_psdu = build_nwk_psdu_with_key(
                dev.short,
                dev.ieee,
                COORD_SHORT,
                Addr::Short(COORD_SHORT),
                false,
                fc,
                nwk_seq,
                mac_seq,
                dev.active_key(),
                dev.key_seq,
                &ack_bytes,
            );
            let _ = host.handle_mac_psdu_rx_with_meta(&ack_psdu, Some(225), now_us);
        }
    }
}

fn send_oracle_probe(
    host: &mut ZigbeeHost,
    dev: &SimDevice,
    phase: usize,
    pending_oracle: &mut BTreeMap<(u16, u8), usize>,
    metrics: &mut ChaosMetrics,
    probe_seq: u8,
) {
    let payload = vec![0x11, probe_seq, 0x01]; // ZCL OnOff On
    if let Some(aps_cnt) = host.enqueue_unicast_with_options(
        dev.short,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        true,
        30,
        payload,
    ) {
        pending_oracle.insert((dev.short, aps_cnt), phase);
        metrics.oracle_sent_by_phase[phase] += 1;
    } else {
        panic!(
            "healthy oracle peer {:#06x} ({:?}) failed to enqueue unicast in phase {}",
            dev.short,
            dev.cohort,
            phase + 1
        );
    }
}

fn send_sed_poll(
    host: &mut ZigbeeHost,
    dev: &mut SimDevice,
    metrics: &mut ChaosMetrics,
    now_us: u64,
) {
    if dev.channel != host.config().channel {
        metrics.wrong_channel_dropped += 1;
        return;
    }
    let mac_seq = dev.next_mac_seq();
    let poll = build_mac_data_req_psdu(mac_seq, dev.short);
    let _ = host.handle_mac_psdu_rx_with_meta(&poll, Some(220), now_us);
    metrics.sed_polls += 1;
}

fn send_fragmented_rx(
    host: &mut ZigbeeHost,
    dev: &mut SimDevice,
    total_blocks: u8,
    metrics: &mut ChaosMetrics,
    now_us: u64,
) {
    let chunk_size = 50usize;
    let total_len = usize::from(total_blocks) * chunk_size;
    let mut full_payload = Vec::with_capacity(total_len);
    let zcl_seq = dev.next_zcl_seq();
    full_payload.push(0x01);
    full_payload.push(zcl_seq);
    full_payload.push(0x0A);
    for i in 3..total_len {
        full_payload.push((i as u8).wrapping_mul(11).wrapping_add(dev.idx as u8));
    }
    let aps_counter = dev.next_aps_cnt();

    for blk in 0..total_blocks {
        let start = usize::from(blk) * chunk_size;
        let end = start + chunk_size;
        let mut aps_hdr = ApsHeader::unicast_ha(1, 11, CLUSTER_ON_OFF, aps_counter, true);
        aps_hdr.extended_header = true;
        aps_hdr.ext_hdr = Some(ApsExtendedHeader {
            fragmentation: if blk == 0 { 0x01 } else { 0x02 },
            block_number: Some(if blk == 0 { total_blocks } else { blk }),
            ack_bitfield: None,
        });
        let mut aps_bytes = aps_hdr.encode();
        aps_bytes.extend_from_slice(&full_payload[start..end]);
        let fc = dev.next_fc();
        let nwk_seq = dev.next_nwk_seq();
        let mac_seq = dev.next_mac_seq();
        let psdu = build_nwk_psdu_with_key(
            dev.short,
            dev.ieee,
            COORD_SHORT,
            Addr::Short(COORD_SHORT),
            false,
            fc,
            nwk_seq,
            mac_seq,
            dev.active_key(),
            dev.key_seq,
            &aps_bytes,
        );
        if let Ok((HostEvent::ZclFrame { payload, .. }, _)) =
            host.handle_mac_psdu_rx_with_meta(&psdu, Some(225), now_us + u64::from(blk) * 5_000)
        {
            assert_eq!(
                payload, full_payload,
                "reassembled fragment payload mismatch"
            );
            metrics.frag_reassembled += 1;
        }
    }
}

fn exercise_battery_swap_fc_reset(
    host: &mut ZigbeeHost,
    dev: &mut SimDevice,
    parent_router_short: u16,
    metrics: &mut ChaosMetrics,
    now_us: u64,
) {
    // 1. Climb FC cleanly by 10 frames (guaranteed >= 10 above previous watermark).
    for _ in 0..10 {
        let zcl_seq = dev.next_zcl_seq();
        let zcl = build_zcl_report_attributes(
            zcl_seq,
            &[AttributeReport {
                attr_id: ZCL_ATTR_ON_OFF,
                value: ZclValue::Bool(true),
            }],
        );
        let mut aps =
            ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, dev.next_aps_cnt(), false).encode();
        aps.extend_from_slice(&zcl);
        let fc = dev.next_fc();
        let nwk_seq = dev.next_nwk_seq();
        let mac_seq = dev.next_mac_seq();
        let psdu = build_nwk_psdu_with_key(
            dev.short,
            dev.ieee,
            COORD_SHORT,
            Addr::Short(COORD_SHORT),
            false,
            fc,
            nwk_seq,
            mac_seq,
            dev.active_key(),
            dev.key_seq,
            &aps,
        );
        let _ = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(215), now_us)
            .expect("FC climb frame must be accepted");
    }

    // 2. Simulate battery swap: device resets NWK FC to 0, 1, 2 -> MUST be rejected as replay!
    for reset_fc in [0u32, 1u32, 2u32] {
        let mut aps =
            ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, dev.next_aps_cnt(), false).encode();
        aps.extend_from_slice(&[0x18, dev.next_zcl_seq(), 0x0A, 0x00, 0x00, 0x10, 0x00]);
        let nwk_seq = dev.next_nwk_seq();
        let mac_seq = dev.next_mac_seq();
        let psdu = build_nwk_psdu_with_key(
            dev.short,
            dev.ieee,
            COORD_SHORT,
            Addr::Short(COORD_SHORT),
            false,
            reset_fc,
            nwk_seq,
            mac_seq,
            dev.active_key(),
            dev.key_seq,
            &aps,
        );
        let res = host.handle_mac_psdu_rx_with_meta(&psdu, Some(215), now_us);
        assert!(
            matches!(res, Err(HostError::Nwk(NwkError::ReplayDetected))),
            "battery-swap reset FC={reset_fc} for {:#06x} must be rejected as ReplayDetected, got {res:?}",
            dev.short
        );
        metrics.fc_replay_rejections += 1;
    }

    // 3. Clean recovery via Trust Center Rejoin (`Update-Device(TrustCenterRejoin)`),
    //    resetting incoming_nwk_fc so subsequent FC=1 frame is accepted cleanly.
    let _ = host
        .handle_update_device(
            parent_router_short,
            UpdateDeviceCommand {
                device_ieee: dev.ieee,
                device_short: dev.short,
                status: UpdateDeviceStatus::TrustCenterRejoin,
            },
            now_us,
        )
        .expect("TC rejoin recovery must succeed");

    dev.nwk_fc = 1;
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, dev.next_aps_cnt(), false).encode();
    aps.extend_from_slice(&[0x18, dev.next_zcl_seq(), 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let fc = dev.next_fc();
    let nwk_seq = dev.next_nwk_seq();
    let mac_seq = dev.next_mac_seq();
    let psdu = build_nwk_psdu_with_key(
        dev.short,
        dev.ieee,
        COORD_SHORT,
        Addr::Short(COORD_SHORT),
        false,
        fc,
        nwk_seq,
        mac_seq,
        dev.active_key(),
        dev.key_seq,
        &aps,
    );
    let _ = host
        .handle_mac_psdu_rx_with_meta(&psdu, Some(215), now_us)
        .expect("post-rejoin FC=1 frame must be accepted after clean recovery");
    metrics.fc_recoveries += 1;
}

fn send_short_addr_collision(
    host: &mut ZigbeeHost,
    dev: &mut SimDevice,
    send_status_0d: bool,
    metrics: &mut ChaosMetrics,
    now_us: u64,
) {
    let collider_ieee = dev
        .colliding_ieee
        .expect("collision peer has colliding IEEE");
    let fc = dev.colliding_fc;
    dev.colliding_fc = dev.colliding_fc.wrapping_add(1);
    let seq = dev.colliding_seq;
    dev.colliding_seq = dev.colliding_seq.wrapping_add(1);

    if send_status_0d {
        // NWK Network Status 0x0D (Address Conflict)
        let cmd = build_network_status_cmd(&NetworkStatusCmd {
            status_code: NWK_STATUS_ADDRESS_CONFLICT,
            target_addr: Some(dev.short),
        });
        let psdu = build_nwk_psdu_with_key(
            dev.short,
            collider_ieee,
            NWK_BROADCAST_RX_ON_IDLE,
            Addr::Short(0xFFFF),
            true,
            fc,
            seq,
            seq,
            dev.active_key(),
            dev.key_seq,
            &cmd,
        );
        let _ = host.handle_mac_psdu_rx_with_meta(&psdu, Some(200), now_us);
    } else {
        // ZDO Device_annce (0x0013) from colliding IEEE claiming dev.short
        let mut zdo_payload = Vec::with_capacity(12);
        zdo_payload.push(seq); // TSN
        zdo_payload.extend_from_slice(&dev.short.to_le_bytes());
        zdo_payload.extend_from_slice(&collider_ieee.to_le_bytes());
        zdo_payload.push(0x8E); // FFD + mains + rx_on_when_idle
        let mut aps = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: zigbee_host::ApsDeliveryMode::Broadcast,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: Some(0),
            group_id: None,
            cluster_id: Some(ZDO_DEVICE_ANNCE),
            profile_id: Some(PROFILE_ZDO),
            src_endpoint: Some(0),
            aps_counter: seq,
            ext_hdr: None,
        }
        .encode();
        aps.extend_from_slice(&zdo_payload);
        let psdu = build_nwk_psdu_with_key(
            dev.short,
            collider_ieee,
            NWK_BROADCAST_RX_ON_IDLE,
            Addr::Short(0xFFFF),
            false,
            fc,
            seq,
            seq,
            dev.active_key(),
            dev.key_seq,
            &aps,
        );
        let _ = host.handle_mac_psdu_rx_with_meta(&psdu, Some(200), now_us);
    }
    metrics.collision_events += 1;
}

fn send_osram_route_error(
    host: &mut ZigbeeHost,
    dev: &mut SimDevice,
    target_short: u16,
    status_code: u8,
    metrics: &mut ChaosMetrics,
    now_us: u64,
) {
    let cmd = build_network_status_cmd(&NetworkStatusCmd {
        status_code,
        target_addr: Some(target_short),
    });
    let fc = dev.next_fc();
    let nwk_seq = dev.next_nwk_seq();
    let mac_seq = dev.next_mac_seq();
    let psdu = build_nwk_psdu_with_key(
        dev.short,
        dev.ieee,
        COORD_SHORT,
        Addr::Short(COORD_SHORT),
        true,
        fc,
        nwk_seq,
        mac_seq,
        dev.active_key(),
        dev.key_seq,
        &cmd,
    );
    let _ = host.handle_mac_psdu_rx_with_meta(&psdu, Some(195), now_us);
    metrics.osram_route_errors += 1;
}

#[test]
fn chaos_mesh_100dev_600s_four_phase_simulation() {
    let wall_start = Instant::now();
    let mut rng = SplitMix64::new(CHAOS_SEED);

    // 1. Initialize ZigbeeHost with capacity for 15 direct SEDs.
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, NWK_KEY_0, CHANNEL_INITIAL);
    cfg.extended_pan_id = COORD_IEEE;
    cfg.mtorr_period_us = None;
    cfg.max_end_device_children = 20;
    cfg.allow_rejoins_with_well_known_key = true;
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);

    let mut src_match = SrcMatchMirror::default();
    let init_frames = host.init_spinel_frames();
    src_match.observe_batch(&init_frames);

    // 2. Build 100-device heterogeneous roster (0x1001..=0x1064).
    let mut devices: Vec<SimDevice> = (0..ROSTER_LEN).map(SimDevice::new).collect();
    let mut verified_tclk_ieees: Vec<u64> = Vec::with_capacity(30);
    let mut metrics = ChaosMetrics::default();
    let mut pending_oracle: BTreeMap<(u16, u8), usize> = BTreeMap::new();

    let t0 = 1_000_000u64;
    host.sync_clock(t0);

    // Seed/join all 100 devices in Phase 1 (t0).
    let mut ikea_members = Vec::with_capacity(10);
    for dev in &mut devices {
        match dev.cohort {
            Cohort::HealthyRouter => {
                let tclk = derive_unique_tclk(dev.idx);
                host.import_backup_device(dev.short, dev.ieee, Some(tclk));
                verified_tclk_ieees.push(dev.ieee);
                // Announce 1-hop router link status so routers populate neighbor table.
                let ls = build_link_status_cmd(
                    &[LinkStatusEntry {
                        neighbor_addr: COORD_SHORT,
                        incoming_cost: 1,
                        outgoing_cost: 1,
                    }],
                    true,
                    true,
                );
                let fc = dev.next_fc();
                let seq = dev.next_nwk_seq();
                let mac_seq = dev.next_mac_seq();
                let psdu = build_nwk_psdu_with_key(
                    dev.short,
                    dev.ieee,
                    NWK_BROADCAST_ROUTERS,
                    Addr::Short(0xFFFF),
                    true,
                    fc,
                    seq,
                    mac_seq,
                    &NWK_KEY_0,
                    0,
                    &ls,
                );
                let _ = host.handle_mac_psdu_rx_with_meta(&psdu, Some(235), t0);
            }
            Cohort::HealthyDirectSed => {
                host.import_backup_device(dev.short, dev.ieee, None);
                assert!(
                    host.mark_backup_end_device(dev.short, false),
                    "SED {:#06x} must attach as direct sleepy child",
                    dev.short
                );
                // Negotiate 256-minute EndDeviceTimeout (index 8) so SEDs stay alive across 600 s.
                let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
                    requested_timeout: 8,
                    end_device_config: 0,
                });
                let fc = dev.next_fc();
                let seq = dev.next_nwk_seq();
                let mac_seq = dev.next_mac_seq();
                let psdu = build_nwk_psdu_with_key(
                    dev.short,
                    dev.ieee,
                    COORD_SHORT,
                    Addr::Short(COORD_SHORT),
                    true,
                    fc,
                    seq,
                    mac_seq,
                    &NWK_KEY_0,
                    0,
                    &ed_req,
                );
                let _ = host.handle_mac_psdu_rx_with_meta(&psdu, Some(220), t0);
                // Poll immediately to drain the EndDeviceTimeoutRsp from indirect_tx_queue.
                let poll = build_mac_data_req_psdu(dev.next_mac_seq(), dev.short);
                let _ = host.handle_mac_psdu_rx_with_meta(&poll, Some(220), t0 + 1_000);
            }
            Cohort::LegacyHa12 => {
                host.import_backup_device(dev.short, dev.ieee, None);
            }
            Cohort::StrictBdbInstallCode => {
                host.import_backup_device(dev.short, dev.ieee, None);
                let ic_key = derive_unique_tclk(dev.idx + 1_000);
                let new_tclk = derive_unique_tclk(dev.idx);
                host.register_install_code_key(dev.ieee, ic_key);
                let _transport_frame = host
                    .handle_tclk_request_key_with_new_key(dev.short, dev.ieee, new_tclk)
                    .expect("BDB install-code TCLK Request-Key must succeed");
                let (verified, _confirm_frame) = host
                    .handle_tclk_verify_key(
                        dev.short,
                        &VerifyKeyCommand {
                            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
                            src_ieee: dev.ieee,
                            initiator_hash: derive_key_verify_hash(&new_tclk),
                        },
                    )
                    .expect("BDB install-code TCLK Verify-Key must succeed");
                assert!(verified, "BDB install-code TCLK must verify");
                assert!(host.has_verified_tclk(dev.ieee));
                verified_tclk_ieees.push(dev.ieee);
            }
            Cohort::TuyaBlackhole => {
                host.import_backup_device(dev.short, dev.ieee, None);
                host.seed_source_route(dev.short, &[BASE_SHORT], t0);
            }
            Cohort::IkeaGroupcaster => {
                host.import_backup_device(dev.short, dev.ieee, None);
                ikea_members.push(dev.short);
            }
            Cohort::FragmentedPeer
            | Cohort::BatterySwapFcReset
            | Cohort::ShortAddrCollision
            | Cohort::OsramRouteStormer => {
                host.import_backup_device(dev.short, dev.ieee, None);
            }
        }
    }
    host.register_group(GROUP_IKEA_LIGHTS, ikea_members);

    // Drain initial join/timeout responses and sync SrcMatchMirror.
    drain_spinel_and_dispatch(
        &mut host,
        &mut devices,
        &mut src_match,
        &mut pending_oracle,
        &mut metrics,
        t0 + 2_000,
    );
    src_match.assert_matches_host(&host, "after Phase 1 seed");

    // Record initial_verified_tclks == 30 (20 Healthy Routers + 10 Strict BDB Install-Code).
    let initial_verified_tclks = host.verified_link_key_count();
    assert_eq!(initial_verified_tclks, 30);
    assert_eq!(verified_tclk_ieees.len(), 30);
    for &ieee in &verified_tclk_ieees {
        assert!(host.has_verified_tclk(ieee));
    }

    let mut probe_seq: u8 = 1;
    let mut phase_probe_cursor: [usize; 4] = [0; 4];

    // 3. Main 6,000-tick simulation loop (600 s simulated @ 100 ms/tick).
    for tick in 0..TOTAL_TICKS {
        let now_us = t0 + (tick + 1) * TICK_US;
        let phase = phase_for_tick(tick);
        let draining = tick >= DRAIN_START_TICK;

        // --------------------------------------------------------------------
        // Phase 2 transition (t = 150 s): Live NWK key rotation (seq 0 -> 1)
        // --------------------------------------------------------------------
        if tick == PHASE2_TICK {
            let switch_frame = host
                .rotate_network_key(NWK_KEY_1, 1)
                .expect("live NWK key rotation seq 0 -> 1 must succeed");
            src_match.observe_frame(&switch_frame);
            assert_eq!(host.config().network_key_seq_num, 1);

            // Half of the devices switch immediately; the other half exercise the 20 s
            // grace window under old key seq 0 before switching at tick 1600.
            for dev in &mut devices {
                if dev.idx % 2 == 0 {
                    dev.key_seq = 1;
                    dev.nwk_fc = 1;
                    dev.colliding_fc = 1;
                }
            }
        }

        // During grace window (ticks 1505..1595), verify old-key seq 0 frames still decrypt.
        if tick > PHASE2_TICK && tick < PHASE2_TICK + 100 && tick % 20 == 5 {
            let idx = 35 + ((tick as usize / 20) % 5) * 2; // odd Legacy HA 1.2 device still on seq 0
            let dev = &mut devices[idx];
            assert_eq!(dev.key_seq, 0);
            let mut aps =
                ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, dev.next_aps_cnt(), false).encode();
            aps.extend_from_slice(&[0x18, dev.next_zcl_seq(), 0x0A, 0x00, 0x00, 0x10, 0x01]);
            let fc = dev.next_fc();
            let nwk_seq = dev.next_nwk_seq();
            let mac_seq = dev.next_mac_seq();
            let psdu = build_nwk_psdu_with_key(
                dev.short,
                dev.ieee,
                COORD_SHORT,
                Addr::Short(COORD_SHORT),
                false,
                fc,
                nwk_seq,
                mac_seq,
                &NWK_KEY_0,
                0,
                &aps,
            );
            let _ = host
                .handle_mac_psdu_rx_with_meta(&psdu, Some(220), now_us)
                .expect("grace window must accept old key seq 0");
            metrics.grace_old_key_rx_ok += 1;
        }

        // Complete migration of remaining devices to key seq 1 before grace window closes.
        if tick == PHASE2_TICK + 120 {
            for dev in &mut devices {
                if dev.key_seq == 0 {
                    dev.key_seq = 1;
                    dev.nwk_fc = 1;
                    dev.colliding_fc = 1;
                }
            }
        }

        // Close grace window (t = 170 s): clear previous network key and verify rejection.
        if tick == PHASE2_CLEAR_PREV_TICK {
            host.clear_previous_network_key();
            let dev = &mut devices[36];
            let mut aps =
                ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, dev.next_aps_cnt(), false).encode();
            aps.extend_from_slice(&[0x18, dev.next_zcl_seq(), 0x0A, 0x00, 0x00, 0x10, 0x00]);
            let stale_psdu = build_nwk_psdu_with_key(
                dev.short,
                dev.ieee,
                COORD_SHORT,
                Addr::Short(COORD_SHORT),
                false,
                9_999,
                dev.next_nwk_seq(),
                dev.next_mac_seq(),
                &NWK_KEY_0,
                0,
                &aps,
            );
            let res = host.handle_mac_psdu_rx_with_meta(&stale_psdu, Some(220), now_us);
            assert!(
                res.is_err(),
                "old key seq 0 must be rejected after clear_previous_network_key()"
            );
            metrics.post_grace_old_key_rejected += 1;
        }

        // --------------------------------------------------------------------
        // Phase 3 transition (t = 300 s): Live channel switch (Ch 15 -> Ch 25)
        // --------------------------------------------------------------------
        if tick == PHASE3_TICK {
            let _update_id = host.bump_nwk_update_id();
            host.set_channel(CHANNEL_TARGET);
            assert_eq!(host.config().channel, CHANNEL_TARGET);

            // Simulate one stray poll on old channel 15 before devices migrate (dropped by air).
            send_sed_poll(&mut host, &mut devices[20], &mut metrics, now_us);

            for dev in &mut devices {
                dev.channel = CHANNEL_TARGET;
            }
        }

        // --------------------------------------------------------------------
        // Healthy Oracle Probes: probe all 35 healthy peers in EVERY phase
        // (after key rotation completes in Phase 2, and on Ch 25 in Phase 3/4)
        // --------------------------------------------------------------------
        let oracle_ready = match phase {
            0 => (20..PHASE2_TICK - 50).contains(&tick),
            1 => (PHASE2_CLEAR_PREV_TICK + 10..PHASE3_TICK - 50).contains(&tick),
            2 => (PHASE3_TICK + 10..PHASE4_TICK - 50).contains(&tick),
            _ => (PHASE4_TICK + 10..DRAIN_START_TICK - 30).contains(&tick),
        };
        if oracle_ready && tick % 10 == 0 {
            let cursor = phase_probe_cursor[phase];
            // Probe all 35 healthy oracle peers at least twice per phase (70 probes/phase).
            if cursor < 70 {
                let oracle_idx = cursor % 35;
                let dev = &devices[oracle_idx];
                probe_seq = probe_seq.wrapping_add(1);
                send_oracle_probe(
                    &mut host,
                    dev,
                    phase,
                    &mut pending_oracle,
                    &mut metrics,
                    probe_seq,
                );
                phase_probe_cursor[phase] = cursor + 1;
            }
        }

        // --------------------------------------------------------------------
        // Direct SED polling (keeps all 15 SEDs responsive within 7.68 s persistence)
        // --------------------------------------------------------------------
        // Poll 3 SEDs per tick -> every SED polls every 500 ms (0.5 s).
        for k in 0..3 {
            let sed_idx = 20 + (((tick as usize) * 3 + k) % 15);
            send_sed_poll(&mut host, &mut devices[sed_idx], &mut metrics, now_us);
        }

        // --------------------------------------------------------------------
        // Heterogeneous Chaos Cohorts (disabled during final 15 s drain window)
        // --------------------------------------------------------------------
        if !draining {
            let peak = phase == 3;

            // 1. Legacy HA 1.2 ZCL attribute reports
            if tick % (if peak { 5 } else { 15 }) == 1 {
                let idx = 35 + rng.next_usize(10);
                let dev = &mut devices[idx];
                let zcl = build_zcl_report_attributes(
                    dev.next_zcl_seq(),
                    &[AttributeReport {
                        attr_id: ZCL_ATTR_ON_OFF,
                        value: ZclValue::Bool((tick & 1) == 0),
                    }],
                );
                let mut aps =
                    ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, dev.next_aps_cnt(), false).encode();
                aps.extend_from_slice(&zcl);
                let fc = dev.next_fc();
                let nwk_seq = dev.next_nwk_seq();
                let mac_seq = dev.next_mac_seq();
                let psdu = build_nwk_psdu_with_key(
                    dev.short,
                    dev.ieee,
                    COORD_SHORT,
                    Addr::Short(COORD_SHORT),
                    false,
                    fc,
                    nwk_seq,
                    mac_seq,
                    dev.active_key(),
                    dev.key_seq,
                    &aps,
                );
                let _ = host.handle_mac_psdu_rx_with_meta(&psdu, Some(215), now_us);
            }

            // 2. Non-ACKing Tuya Routers: 0xEF00 reports + coordinator unicast blackholes
            if tick % (if peak { 4 } else { 12 }) == 2 {
                let idx = 55 + rng.next_usize(10);
                let dev = &mut devices[idx];
                let mut aps =
                    ApsHeader::unicast_ha(1, 1, CLUSTER_TUYA_EF00, dev.next_aps_cnt(), false)
                        .encode();
                aps.extend_from_slice(&[
                    0x19,
                    dev.next_zcl_seq(),
                    0x02,
                    0x00,
                    0x01,
                    0x01,
                    0x00,
                    0x01,
                    0x01,
                ]);
                let fc = dev.next_fc();
                let nwk_seq = dev.next_nwk_seq();
                let mac_seq = dev.next_mac_seq();
                let psdu = build_nwk_psdu_with_key(
                    dev.short,
                    dev.ieee,
                    COORD_SHORT,
                    Addr::Short(COORD_SHORT),
                    false,
                    fc,
                    nwk_seq,
                    mac_seq,
                    dev.active_key(),
                    dev.key_seq,
                    &aps,
                );
                if let Ok((HostEvent::ZclFrame { cluster_id, .. }, _)) =
                    host.handle_mac_psdu_rx_with_meta(&psdu, Some(205), now_us)
                {
                    assert_eq!(cluster_id, CLUSTER_TUYA_EF00);
                    metrics.tuya_ef00_rx += 1;
                }
                // Coordinator also sends unicast to Tuya router -> blackholed (no HoL blocking!).
                let _ = host.enqueue_unicast_with_options(
                    dev.short,
                    1,
                    1,
                    CLUSTER_TUYA_EF00,
                    PROFILE_HA,
                    true,
                    30,
                    vec![0x11, dev.next_zcl_seq(), 0x00, 0x00, 0x01],
                );
            }

            // 3. Bursty IKEA Groupcasters: RX groupcast bursts + StormShaper coalesced light cmds
            if tick % (if peak { 3 } else { 10 }) == 3 {
                let burst = if peak { 3 } else { 1 };
                for b in 0..burst {
                    let idx = 65 + rng.next_usize(10);
                    let dev = &mut devices[idx];
                    let mut aps = ApsHeader::groupcast_ha(
                        GROUP_IKEA_LIGHTS,
                        1,
                        CLUSTER_ON_OFF,
                        dev.next_aps_cnt(),
                    )
                    .encode();
                    aps.extend_from_slice(&[0x01, dev.next_zcl_seq(), (b & 1) as u8]);
                    let fc = dev.next_fc();
                    let nwk_seq = dev.next_nwk_seq();
                    let mac_seq = dev.next_mac_seq();
                    let bcast_dst = if (b & 1) == 0 {
                        NWK_BROADCAST_RX_ON_IDLE
                    } else {
                        NWK_BROADCAST_ALL
                    };
                    let psdu = build_nwk_psdu_with_key(
                        dev.short,
                        dev.ieee,
                        bcast_dst,
                        Addr::Short(0xFFFF),
                        false,
                        fc,
                        nwk_seq,
                        mac_seq,
                        dev.active_key(),
                        dev.key_seq,
                        &aps,
                    );
                    let _ = host.handle_mac_psdu_rx_with_meta(&psdu, Some(210), now_us);
                    let _ = host.command_light_on_off(dev.short, (tick & 1) == 0, now_us);
                    metrics.ikea_groupcasts += 1;
                }
            }

            // 4. Fragmented ubisys/Hue Peers (3-block 150B in P1-P3, 4-block 200B in P4)
            if tick % (if peak { 15 } else { 40 }) == 4 {
                let idx = 75 + rng.next_usize(8);
                let blocks = if peak { 4 } else { 3 };
                send_fragmented_rx(&mut host, &mut devices[idx], blocks, &mut metrics, now_us);
            }

            // 5. Battery-Swap FC-Reset Devices: exercise all 7 devices in Phase 1 and again in Phase 4
            let fc_phase_bit = 1u8 << phase;
            if (phase == 0 || phase == 3) && tick % 40 == 15 {
                let slot = ((tick / 40) as usize) % 7;
                let idx = 83 + slot;
                if (devices[idx].fc_reset_done_phases & fc_phase_bit) == 0 {
                    devices[idx].fc_reset_done_phases |= fc_phase_bit;
                    exercise_battery_swap_fc_reset(
                        &mut host,
                        &mut devices[idx],
                        BASE_SHORT,
                        &mut metrics,
                        now_us,
                    );
                }
            }

            // 6. Short-Addr Collision Pairs (Device_annce + NWK Status 0x0D)
            if tick % (if peak { 12 } else { 35 }) == 6 {
                let idx = 90 + rng.next_usize(5);
                let send_0d = (rng.next_u64() & 1) == 0;
                send_short_addr_collision(
                    &mut host,
                    &mut devices[idx],
                    send_0d,
                    &mut metrics,
                    now_us,
                );
            }

            // 7. Osram Route-Error Stormers (NWK Network Status flood)
            if tick % (if peak { 2 } else { 14 }) == 7 {
                let storm_burst = if peak { 3 } else { 1 };
                let codes = [
                    NWK_STATUS_LINK_FAILURE,
                    NWK_STATUS_NO_ROUTE_AVAILABLE,
                    NWK_STATUS_SOURCE_ROUTE_FAILURE,
                    NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE,
                ];
                for _ in 0..storm_burst {
                    let idx = 95 + rng.next_usize(5);
                    let target = BASE_SHORT + rng.next_usize(20) as u16;
                    let code = codes[rng.next_usize(codes.len())];
                    send_osram_route_error(
                        &mut host,
                        &mut devices[idx],
                        target,
                        code,
                        &mut metrics,
                        now_us,
                    );
                }
            }

            // Refresh router Link Status periodically so healthy routers stay fresh in neighbor table
            if tick % 150 == 8 {
                let idx = rng.next_usize(20);
                let dev = &mut devices[idx];
                let ls = build_link_status_cmd(
                    &[LinkStatusEntry {
                        neighbor_addr: COORD_SHORT,
                        incoming_cost: 1,
                        outgoing_cost: 1,
                    }],
                    true,
                    true,
                );
                let fc = dev.next_fc();
                let seq = dev.next_nwk_seq();
                let mac_seq = dev.next_mac_seq();
                let psdu = build_nwk_psdu_with_key(
                    dev.short,
                    dev.ieee,
                    NWK_BROADCAST_ROUTERS,
                    Addr::Short(0xFFFF),
                    true,
                    fc,
                    seq,
                    mac_seq,
                    dev.active_key(),
                    dev.key_seq,
                    &ls,
                );
                let _ = host.handle_mac_psdu_rx_with_meta(&psdu, Some(235), now_us);
            }
        }

        // --------------------------------------------------------------------
        // Drain Spinel TX, dispatch to virtual air, & verify invariants
        // --------------------------------------------------------------------
        drain_spinel_and_dispatch(
            &mut host,
            &mut devices,
            &mut src_match,
            &mut pending_oracle,
            &mut metrics,
            now_us,
        );

        let nb_len = host.neighbors().len();
        let sr_len = host.source_routes().iter_primary().count();
        let inf_len = host.in_flight_count();
        metrics.max_neighbors_seen = metrics.max_neighbors_seen.max(nb_len);
        metrics.max_source_routes_seen = metrics.max_source_routes_seen.max(sr_len);
        metrics.max_in_flight_seen = metrics.max_in_flight_seen.max(inf_len);

        assert!(
            nb_len <= MAX_NEIGHBORS,
            "neighbor table exceeded MAX_NEIGHBORS ({nb_len} > {MAX_NEIGHBORS}) at tick {tick}"
        );
        assert!(
            sr_len <= MAX_SOURCE_ROUTE_DESTS,
            "source_routes exceeded MAX_SOURCE_ROUTE_DESTS ({sr_len} > {MAX_SOURCE_ROUTE_DESTS}) at tick {tick}"
        );

        // Check SrcMatchMirror exact parity every 25 ticks (and every tick during drain).
        if tick % 25 == 0 || draining {
            src_match.assert_matches_host(&host, &format!("tick {tick}"));
        }

        // Phase 4 snapshot non-monotonic-growth samples.
        if phase == 3
            && (tick == 4_800 || tick == 5_100 || tick == 5_400 || tick == 5_700 || tick == 5_999)
        {
            let snap_bytes = encode_snapshot(&host.export_snapshot());
            metrics.snapshot_sizes_phase4.push(snap_bytes.len());
        }
    }

    let final_now_us = t0 + TOTAL_TICKS * TICK_US;

    // ========================================================================
    // MANDATORY ASSERTIONS
    // ========================================================================

    // 1. Zero verified-TCLK evictions: count == 30 and all 30 verified IEEEs intact.
    assert_eq!(
        host.verified_link_key_count(),
        initial_verified_tclks,
        "verified TCLK count drifted from {initial_verified_tclks}"
    );
    for &ieee in &verified_tclk_ieees {
        assert!(
            host.has_verified_tclk(ieee),
            "verified TCLK evicted for IEEE {ieee:#018x}"
        );
    }

    // 2. 100% delivery to all 35 healthy oracle peers across ALL 4 phases
    //    (including post-key-rotation under seq 1 and post-channel-switch on Ch 25).
    for phase in 0..4 {
        assert_eq!(
            metrics.oracle_sent_by_phase[phase],
            70,
            "expected 70 oracle probes (2x35) in phase {}",
            phase + 1
        );
        assert_eq!(
            metrics.oracle_delivered_by_phase[phase],
            metrics.oracle_sent_by_phase[phase],
            "phase {} oracle delivery dropped: {}/{}",
            phase + 1,
            metrics.oracle_delivered_by_phase[phase],
            metrics.oracle_sent_by_phase[phase]
        );
    }
    assert!(
        pending_oracle.is_empty(),
        "unacked oracle probes remaining after drain: {pending_oracle:?}"
    );

    // 3. Verify all chaos cohorts actually fired meaningfully.
    assert!(metrics.sed_polls >= 15_000, "SEDs must poll continuously");
    assert!(
        metrics.tuya_blackholed_tx >= 100,
        "Tuya blackhole must absorb TX"
    );
    assert!(
        metrics.tuya_ef00_rx >= 100,
        "Tuya 0xEF00 reports must be received"
    );
    assert!(metrics.ikea_groupcasts >= 200, "IKEA groupcasts must fire");
    assert!(
        metrics.frag_reassembled >= 50,
        "Fragmented ubisys/Hue frames must reassemble"
    );
    assert!(
        metrics.fc_replay_rejections >= 42,
        "all 7 battery-swap devices must reject 0/1/2 replays across P1 & P4 (got {})",
        metrics.fc_replay_rejections
    );
    assert_eq!(
        metrics.fc_recoveries, 14,
        "all 7 battery-swap devices must recover in P1 & P4"
    );
    assert!(
        metrics.collision_events >= 100,
        "short-addr collision events must fire"
    );
    assert!(
        metrics.osram_route_errors >= 200,
        "Osram route-error storms must fire"
    );
    assert!(
        metrics.grace_old_key_rx_ok >= 3,
        "key rotation grace window must accept seq 0"
    );
    assert_eq!(
        metrics.post_grace_old_key_rejected, 1,
        "post-grace seq 0 must be rejected"
    );
    assert_eq!(
        metrics.wrong_channel_dropped, 1,
        "pre-migration Ch 15 frame must be dropped"
    );

    // 4. Bounded tables & clean drain.
    assert!(host.neighbors().len() <= MAX_NEIGHBORS);
    assert!(host.source_routes().iter_primary().count() <= MAX_SOURCE_ROUTE_DESTS);
    assert!(host.export_device_count() <= MAX_DEVICES);
    assert_eq!(
        host.in_flight_count(),
        0,
        "in_flight_count must drain to 0 after drain window"
    );
    src_match.assert_matches_host(&host, "final post-drain check");

    // 5. Snapshot non-monotonic-growth check across Phase 4 + lossless round-trip restore.
    assert_eq!(metrics.snapshot_sizes_phase4.len(), 5);
    let snap_first = metrics.snapshot_sizes_phase4[0];
    let snap_last = *metrics.snapshot_sizes_phase4.last().unwrap();
    let snap_max = *metrics.snapshot_sizes_phase4.iter().max().unwrap();
    // Snapshot size must remain bounded and not grow monotonically without bound across Phase 4.
    assert!(
        snap_last <= snap_first + 256,
        "Phase 4 snapshot grew unboundedly: samples={:?}",
        metrics.snapshot_sizes_phase4
    );
    assert!(
        snap_max <= 16_384,
        "snapshot exceeded 16 KiB bound: max={snap_max}"
    );

    let final_snap = encode_snapshot(&host.export_snapshot());
    let mut restored_cfg =
        ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, NWK_KEY_1, CHANNEL_TARGET);
    restored_cfg.extended_pan_id = COORD_IEEE;
    restored_cfg.max_end_device_children = 20;
    let mut restored = ZigbeeHost::new(restored_cfg);
    restored
        .import_snapshot_bytes(&final_snap, final_now_us)
        .expect("final snapshot must round-trip cleanly");
    assert_eq!(restored.verified_link_key_count(), 30);

    let elapsed = wall_start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 3.0,
        "6,000-tick chaos simulation exceeded 3 s wall-clock budget: {:.3}s",
        elapsed.as_secs_f64()
    );

    println!(
        "chaos_mesh_100dev PASS in {:.3}s | oracle={:?}/{:?} | verified_tclk={} | \
         neighbors_max={}/{} | sr_max={}/{} | in_flight_max={} | tuya_bh={} | \
         ikea_gc={} | frag={} | fc_rej={} | fc_rec={} | coll={} | osram_err={} | \
         src_match_ops=({}+{}/{}+{}) | snap_p4={:?}",
        elapsed.as_secs_f64(),
        metrics.oracle_delivered_by_phase,
        metrics.oracle_sent_by_phase,
        host.verified_link_key_count(),
        metrics.max_neighbors_seen,
        MAX_NEIGHBORS,
        metrics.max_source_routes_seen,
        MAX_SOURCE_ROUTE_DESTS,
        metrics.max_in_flight_seen,
        metrics.tuya_blackholed_tx,
        metrics.ikea_groupcasts,
        metrics.frag_reassembled,
        metrics.fc_replay_rejections,
        metrics.fc_recoveries,
        metrics.collision_events,
        metrics.osram_route_errors,
        src_match.short_inserts,
        src_match.short_removes,
        src_match.ext_inserts,
        src_match.ext_removes,
        metrics.snapshot_sizes_phase4,
    );
}
