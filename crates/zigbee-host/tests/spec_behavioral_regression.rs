//! Independent black-box Zigbee PRO R22 (`05-3474-23`) behavioral & adversarial
//! regression test suite.
//!
//! Tests strictly against observable protocol contracts using public `ZigbeeHost` /
//! `StormShaper` APIs and real OTA 802.15.4 + NWK + APS + ZDP frames:
//! 1. Direct TC Rejoin + Anti-Replay Matrix (HA 1.2 non-TCLK & Z3.0 verified TCLK)
//! 2. Sleepy Sensor Roaming `Update-Device(DeviceLeft)` Race (HA 1.2 & Z3.0)
//! 3. 16-bit Short Address Conflict (`NWK Network Status 0x0D`, §3.6.1.11)
//! 4. Asymmetric Diamond Mesh Routing & `LinkStatus` Flapping
//! 5. Rapid Trusted Remote Broadcast Burst + Untrusted Flood Isolation
//! 6. `StormShaper` User Retry (>1 s) & Payload Boundary (0 B / 128 B / 129 B)

#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{build_zcl_on_off, parse_transport_key_aps, OnOffCmd, ZDO_DEVICE_ANNCE};
use zigbee_host::nwk::{
    build_link_status_cmd, build_network_status_cmd, build_rejoin_request_cmd,
    parse_network_status_cmd, parse_rejoin_response_cmd, parse_route_request_cmd, LinkStatusEntry,
    NetworkStatusCmd, RejoinRequestCmd, NWK_BROADCAST_ROUTERS, NWK_CMD_NETWORK_STATUS,
    NWK_CMD_REJOIN_RESPONSE, NWK_CMD_ROUTE_RECORD, NWK_CMD_ROUTE_REQUEST,
    NWK_STATUS_ADDRESS_CONFLICT, NWK_STATUS_SOURCE_ROUTE_FAILURE,
};
use zigbee_host::{
    build_zigbee_nonce, decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsHeader,
    HostError, HostEvent, NwkAuxSecHeader, NwkError, NwkFrameControl, NwkFrameType, NwkHeader,
    ScheduledTx, StormShaper, StormShaperConfig, UpdateDeviceCommand, UpdateDeviceStatus,
    ZigbeeHost, ZigbeeHostConfig, ZigbeeKeyType, CLUSTER_ON_OFF, PROFILE_HA,
    ZIGBEE_ALLIANCE_09_KEY,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x10, 0x12, 0x14, 0x16, 0x18, 0x1A, 0x1C, 0x1E,
];
const VERIFIED_TCLK_A: [u8; 16] = [
    0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90,
];

// ============================================================================
// OTA Frame Construction & Decoding Helpers
// ============================================================================

fn wrap_mac_data_spinel(mac_dst: u16, mac_src: u16, mac_seq: u8, nwk_bytes: &[u8]) -> Vec<u8> {
    let fcf = FrameControl {
        frame_type: FrameType::Data,
        security_enabled: false,
        frame_pending: false,
        ack_request: mac_dst != 0xFFFF,
        pan_id_compression: true,
        seq_num_suppression: false,
        ie_present: false,
        dst_addr_mode: AddrMode::Short,
        frame_version: FrameVersion::Ieee2003,
        src_addr_mode: AddrMode::Short,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf,
            seq_num: Some(mac_seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: nwk_bytes,
        },
        &mut psdu,
    )
    .expect("MAC frame builds");

    let mut sp_buf = [0u8; MAX_PSDU_LEN + 32];
    let sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        },
        &mut sp_buf,
    )
    .expect("Spinel frame encodes");
    sp_buf[..sp_len].to_vec()
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_spinel_with_radius(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    radius: u8,
    nwk_seq: u8,
    src_ieee: u64,
    nwk_fc: u32,
    nwk_frame_type: NwkFrameType,
    payload: &[u8],
) -> Vec<u8> {
    let nwk_fcf = match nwk_frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    let nwk_hdr = NwkHeader {
        frame_ctrl: nwk_fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::NetworkKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: nwk_fc,
        source_ieee: Some(src_ieee),
        key_seq_num: Some(0),
    };
    let enc =
        encrypt_nwk_frame(&nwk_hdr, &aux, payload, &TEST_NWK_KEY).expect("NWK encryption succeeds");
    let mac_dst = if nwk_dst >= 0xFFF8 {
        0xFFFF
    } else {
        COORD_SHORT
    };
    wrap_mac_data_spinel(mac_dst, mac_src, nwk_seq, &enc)
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_spinel(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    nwk_seq: u8,
    src_ieee: u64,
    nwk_fc: u32,
    nwk_frame_type: NwkFrameType,
    payload: &[u8],
) -> Vec<u8> {
    build_secured_nwk_spinel_with_radius(
        mac_src,
        nwk_src,
        nwk_dst,
        10,
        nwk_seq,
        src_ieee,
        nwk_fc,
        nwk_frame_type,
        payload,
    )
}

fn build_unsecured_rejoin_request_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_seq: u8,
    capability: u8,
) -> Vec<u8> {
    let mut nwk_fcf = NwkFrameControl::command_secured();
    nwk_fcf.security = false;
    nwk_fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: nwk_fcf,
        dst_addr: COORD_SHORT,
        src_addr: src_short,
        radius: 1,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk_bytes = nwk_hdr.encode();
    let cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability });
    nwk_bytes.extend_from_slice(&cmd);
    wrap_mac_data_spinel(COORD_SHORT, src_short, nwk_seq, &nwk_bytes)
}

fn build_device_annce_aps(
    aps_counter: u8,
    zdo_tsn: u8,
    nwk_addr: u16,
    ieee_addr: u64,
    capability: u8,
) -> Vec<u8> {
    let mut aps = ApsHeader::zdo(
        ApsDeliveryMode::Broadcast,
        ZDO_DEVICE_ANNCE,
        aps_counter,
        false,
    )
    .encode();
    aps.push(zdo_tsn);
    aps.extend_from_slice(&nwk_addr.to_le_bytes());
    aps.extend_from_slice(&ieee_addr.to_le_bytes());
    aps.push(capability);
    aps
}

fn build_zcl_on_off_unicast_aps(aps_counter: u8, zcl_tsn: u8, cmd: OnOffCmd) -> Vec<u8> {
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, false).encode();
    aps.extend_from_slice(&build_zcl_on_off(zcl_tsn, cmd));
    aps
}

fn build_zcl_on_off_groupcast_aps(
    group_id: u16,
    aps_counter: u8,
    zcl_tsn: u8,
    cmd: OnOffCmd,
) -> Vec<u8> {
    let mut aps = ApsHeader::groupcast_ha(group_id, 1, CLUSTER_ON_OFF, aps_counter).encode();
    aps.extend_from_slice(&build_zcl_on_off(zcl_tsn, cmd));
    aps
}

fn build_update_device_aps_encrypted(
    aps_counter: u8,
    aps_fc: u32,
    router_ieee: u64,
    router_tclk: &[u8; 16],
    cmd: &UpdateDeviceCommand,
) -> Vec<u8> {
    let aps_hdr = ApsHeader::command(aps_counter, true, false).encode();
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(router_ieee),
        key_seq_num: None,
    };
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux.encoded_len());
    aad.extend_from_slice(&aps_hdr);
    aad.extend_from_slice(&aux.encode_crypto());
    let mut ct = cmd.encode().to_vec();
    let nonce = build_zigbee_nonce(router_ieee, aps_fc, aux.sec_ctrl_crypto());
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        router_tclk,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .expect("APS CCM* encrypt succeeds");
    let mut out = aps_hdr;
    out.extend_from_slice(&aux.encode_wire());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    out
}

fn build_route_record_payload(relays: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + relays.len() * 2);
    out.push(NWK_CMD_ROUTE_RECORD);
    out.push(relays.len() as u8);
    for &r in relays {
        out.extend_from_slice(&r.to_le_bytes());
    }
    out
}

struct DecodedTx {
    mac_dst: Option<u16>,
    nwk_hdr: NwkHeader,
    nwk_secured: bool,
    nwk_payload: Vec<u8>,
}

fn decode_tx_spinel(raw: &[u8]) -> Option<DecodedTx> {
    let sp = decode_spinel_frame(raw).ok()?;
    if sp.header.iid != Iid::Zigbee || sp.prop != Some(SpinelProp::StreamRaw) {
        return None;
    }
    let mac = parse_frame(sp.payload).ok()?;
    if mac.prefix.fcf.frame_type != FrameType::Data {
        return None;
    }
    let mac_dst = match mac.prefix.dst_addr {
        Addr::Short(s) => Some(s),
        Addr::Extended(_) => None,
        Addr::None => return None,
    };
    let (hdr, hdr_len) = NwkHeader::parse(mac.payload).ok()?;
    if hdr.frame_ctrl.security {
        let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).ok()?;
        Some(DecodedTx {
            mac_dst,
            nwk_hdr: dec.header,
            nwk_secured: true,
            nwk_payload: dec.payload,
        })
    } else {
        Some(DecodedTx {
            mac_dst,
            nwk_hdr: hdr,
            nwk_secured: false,
            nwk_payload: mac.payload[hdr_len..].to_vec(),
        })
    }
}

fn drain_all_tx(
    host: &mut ZigbeeHost,
    start_us: u64,
    steps: usize,
    step_us: u64,
) -> Vec<DecodedTx> {
    let mut out = Vec::new();
    for i in 0..steps {
        let t = start_us + (i as u64) * step_us;
        for raw in host.tick(t) {
            if let Some(d) = decode_tx_spinel(&raw) {
                out.push(d);
            }
        }
    }
    out
}

// ============================================================================
// 1. Direct TC Rejoin + Anti-Replay Matrix (Zigbee PRO §4.6.3.1 / §4.7.3)
// ============================================================================

fn run_direct_tc_rejoin_anti_replay_scenario(
    tclk: Option<[u8; 16]>,
    allow_rejoins_with_well_known_key: bool,
) {
    let device_short: u16 = 0x2201;
    let device_ieee: u64 = 0x0015_8D00_1122_3344;
    let spoof_ieee: u64 = 0x0015_8D00_DEAD_BEEF;

    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.allow_rejoins_with_well_known_key = allow_rejoins_with_well_known_key;
    cfg.set_link_status_disabled_compat();
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);

    // Import existing device on the network; Permit-Join stays CLOSED.
    host.import_backup_device(device_short, device_ieee, tclk);
    assert!(!host.is_permit_join_open(1_000_000));

    // Anchor device's incoming NWK FC at 500 via authentic ZCL traffic.
    let init_frame = build_secured_nwk_spinel(
        device_short,
        device_short,
        COORD_SHORT,
        10,
        device_ieee,
        500,
        NwkFrameType::Data,
        &build_zcl_on_off_unicast_aps(1, 1, OnOffCmd::On),
    );
    let ev = host
        .handle_spinel_rx(&init_frame, 1_000_000)
        .expect("initial authentic ZCL frame accepted");
    assert!(matches!(ev, HostEvent::ZclFrame { src_addr, .. } if src_addr == device_short));
    assert_eq!(host.device_incoming_nwk_fc(device_short), 500);

    // Device performs Direct Trust Center Rejoin (unsecured NWK Rejoin Request, FFD mains capability 0x8E).
    let rejoin_req = build_unsecured_rejoin_request_spinel(device_short, device_ieee, 11, 0x8E);
    let ev = host
        .handle_spinel_rx(&rejoin_req, 2_000_000)
        .expect("direct TC rejoin accepted while Permit-Join closed");
    let assigned_short = match ev {
        HostEvent::RejoinResponded {
            device_ieee: ev_ieee,
            assigned_short,
            status,
            secured,
        } => {
            assert_eq!(ev_ieee, device_ieee);
            assert_eq!(status, 0x00, "rejoin status must be SUCCESS");
            assert!(!secured, "TC rejoin is unsecured");
            assigned_short
        }
        other => panic!("expected RejoinResponded, got {other:?}"),
    };

    // Verify coordinator emitted Rejoin Response (status=0) and Transport-Key encrypted under expected link key.
    let emitted = drain_all_tx(&mut host, 2_000_000, 10, 50_000);
    let has_rejoin_rsp = emitted.iter().any(|tx| {
        !tx.nwk_secured
            && tx.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Command
            && tx.nwk_payload.first() == Some(&NWK_CMD_REJOIN_RESPONSE)
            && parse_rejoin_response_cmd(&tx.nwk_payload)
                .map(|r| r.status == 0x00 && r.network_addr == assigned_short)
                .unwrap_or(false)
    });
    assert!(has_rejoin_rsp, "coordinator must emit NWK Rejoin Response");

    let expected_link_key = tclk.unwrap_or(ZIGBEE_ALLIANCE_09_KEY);
    let has_transport_key = emitted.iter().any(|tx| {
        !tx.nwk_secured
            && tx.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Data
            && parse_transport_key_aps(&tx.nwk_payload, &expected_link_key, Some(COORD_IEEE))
                .map(|(_, _, tk)| tk.network_key == TEST_NWK_KEY && tk.dst_ieee == device_ieee)
                .unwrap_or(false)
    });
    assert!(
        has_transport_key,
        "coordinator must emit APS Transport-Key encrypted under expected link key"
    );

    // (a) Premature ZCL Data at fc=0 BEFORE Device_annce MUST be rejected as replay!
    let premature_zcl = build_secured_nwk_spinel(
        assigned_short,
        assigned_short,
        COORD_SHORT,
        12,
        device_ieee,
        0,
        NwkFrameType::Data,
        &build_zcl_on_off_unicast_aps(2, 2, OnOffCmd::Off),
    );
    let res = host.handle_spinel_rx(&premature_zcl, 3_000_000);
    assert_eq!(
        res,
        Err(HostError::Nwk(NwkError::ReplayDetected)),
        "premature ZCL Data at fc=0 before Device_annce must be rejected as replay"
    );

    // (b) Spoofed Device_annce with mismatched IEEE at fc=0 MUST be rejected!
    let spoof_annce = build_secured_nwk_spinel(
        assigned_short,
        assigned_short,
        0xFFFD,
        13,
        device_ieee,
        0,
        NwkFrameType::Data,
        &build_device_annce_aps(3, 3, assigned_short, spoof_ieee, 0x8E),
    );
    let spoof_res = host.handle_spinel_rx(&spoof_annce, 3_100_000);
    assert!(
        !matches!(spoof_res, Ok(HostEvent::DeviceAnnounced(_))),
        "spoofed Device_annce with mismatched IEEE must be rejected, got {spoof_res:?}"
    );
    // Confirm the spoofed Device_annce did NOT re-anchor the frame counter:
    let still_premature = build_secured_nwk_spinel(
        assigned_short,
        assigned_short,
        COORD_SHORT,
        14,
        device_ieee,
        1,
        NwkFrameType::Data,
        &build_zcl_on_off_unicast_aps(4, 4, OnOffCmd::Off),
    );
    assert_eq!(
        host.handle_spinel_rx(&still_premature, 3_200_000),
        Err(HostError::Nwk(NwkError::ReplayDetected)),
        "spoofed Device_annce must not re-anchor incoming NWK frame counter"
    );

    // (c) Genuine Device_annce at fc=0 re-anchors and allows subsequent ZCL Data at fc=1, 2.
    let genuine_annce = build_secured_nwk_spinel(
        assigned_short,
        assigned_short,
        0xFFFD,
        15,
        device_ieee,
        0,
        NwkFrameType::Data,
        &build_device_annce_aps(5, 5, assigned_short, device_ieee, 0x8E),
    );
    let ev = host
        .handle_spinel_rx(&genuine_annce, 3_300_000)
        .expect("genuine Device_annce at fc=0 after TC rejoin must succeed");
    assert!(matches!(
        ev,
        HostEvent::DeviceAnnounced(a) if a.nwk_addr == assigned_short && a.ieee_addr == device_ieee
    ));

    let zcl_fc1 = build_secured_nwk_spinel(
        assigned_short,
        assigned_short,
        COORD_SHORT,
        16,
        device_ieee,
        1,
        NwkFrameType::Data,
        &build_zcl_on_off_unicast_aps(6, 6, OnOffCmd::On),
    );
    assert!(
        matches!(
            host.handle_spinel_rx(&zcl_fc1, 3_400_000),
            Ok(HostEvent::ZclFrame { src_addr, .. }) if src_addr == assigned_short
        ),
        "ZCL Data at fc=1 after Device_annce re-anchor must succeed"
    );

    let zcl_fc2 = build_secured_nwk_spinel(
        assigned_short,
        assigned_short,
        COORD_SHORT,
        17,
        device_ieee,
        2,
        NwkFrameType::Data,
        &build_zcl_on_off_unicast_aps(7, 7, OnOffCmd::Off),
    );
    assert!(
        matches!(
            host.handle_spinel_rx(&zcl_fc2, 3_500_000),
            Ok(HostEvent::ZclFrame { src_addr, .. }) if src_addr == assigned_short
        ),
        "ZCL Data at fc=2 after Device_annce re-anchor must succeed"
    );

    // (d) Replaying fc=0 or fc=1 after re-anchoring MUST be rejected as replay!
    let replay_fc0 = build_secured_nwk_spinel(
        assigned_short,
        assigned_short,
        0xFFFD,
        18,
        device_ieee,
        0,
        NwkFrameType::Data,
        &build_device_annce_aps(8, 8, assigned_short, device_ieee, 0x8E),
    );
    assert_eq!(
        host.handle_spinel_rx(&replay_fc0, 3_600_000),
        Err(HostError::Nwk(NwkError::ReplayDetected)),
        "replaying fc=0 after re-anchoring must be rejected"
    );

    let replay_fc1 = build_secured_nwk_spinel(
        assigned_short,
        assigned_short,
        COORD_SHORT,
        19,
        device_ieee,
        1,
        NwkFrameType::Data,
        &build_zcl_on_off_unicast_aps(9, 9, OnOffCmd::On),
    );
    assert_eq!(
        host.handle_spinel_rx(&replay_fc1, 3_700_000),
        Err(HostError::Nwk(NwkError::ReplayDetected)),
        "replaying fc=1 after re-anchoring must be rejected"
    );
}

trait ConfigExt {
    fn set_link_status_disabled_compat(&mut self);
}
impl ConfigExt for ZigbeeHostConfig {
    fn set_link_status_disabled_compat(&mut self) {
        self.mtorr_period_us = None;
    }
}

#[test]
fn tc_rejoin_anti_replay_ha12_non_tclk_with_well_known_key_policy() {
    run_direct_tc_rejoin_anti_replay_scenario(None, true);
}

#[test]
fn tc_rejoin_anti_replay_z30_verified_tclk_permit_join_closed() {
    run_direct_tc_rejoin_anti_replay_scenario(Some(VERIFIED_TCLK_A), false);
}

#[test]
fn tc_rejoin_ha12_denied_when_well_known_key_policy_false_and_pj_closed() {
    let device_short: u16 = 0x2202;
    let device_ieee: u64 = 0x0015_8D00_5566_7788;

    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.allow_rejoins_with_well_known_key = false;
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);
    host.import_backup_device(device_short, device_ieee, None);

    let rejoin_req = build_unsecured_rejoin_request_spinel(device_short, device_ieee, 1, 0x8E);
    let ev = host
        .handle_spinel_rx(&rejoin_req, 1_000_000)
        .expect("rejoin request handled");
    match ev {
        HostEvent::RejoinResponded { status, .. } => {
            assert_ne!(
                status, 0x00,
                "HA 1.2 direct TC rejoin must be denied when allow_rejoins_with_well_known_key=false and PJ closed"
            );
        }
        other => panic!("expected RejoinResponded(denied), got {other:?}"),
    }
}

// ============================================================================
// 2. Sleepy Sensor Roaming Update-Device(DeviceLeft) Race (HA 1.2 & Z3.0)
// ============================================================================

fn run_sleepy_sensor_roaming_update_device_left_race(tclk: Option<[u8; 16]>) {
    let router_a: u16 = 0x1001;
    let router_a_ieee: u64 = 0x0015_8D00_AAA0_0001;
    let router_b: u16 = 0x1002;
    let router_b_ieee: u64 = 0x0015_8D00_BBB0_0002;
    let sensor_short: u16 = 0x3001;
    let sensor_ieee: u64 = 0x0015_8D00_5E50_0001;

    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.allow_rejoins_with_well_known_key = tclk.is_none();
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);

    // Register routers A and B on the network.
    let router_a_tclk = [0x11; 16];
    let router_b_tclk = [0x22; 16];
    host.import_backup_device(router_a, router_a_ieee, Some(router_a_tclk));
    host.import_backup_device(router_b, router_b_ieee, Some(router_b_tclk));
    if let Some(key) = tclk {
        host.import_backup_device(sensor_short, sensor_ieee, Some(key));
    }

    // Open Permit-Join for initial join via Router A (for HA 1.2) or secured rejoin.
    host.permit_join(60, 1_000_000);
    let join_status = if tclk.is_some() {
        UpdateDeviceStatus::StandardSecuredRejoin
    } else {
        UpdateDeviceStatus::StandardUnsecuredJoin
    };
    let ud_join_a = UpdateDeviceCommand {
        device_ieee: sensor_ieee,
        device_short: sensor_short,
        status: join_status,
    };
    let frame_join_a = build_secured_nwk_spinel(
        router_a,
        router_a,
        COORD_SHORT,
        1,
        router_a_ieee,
        10,
        NwkFrameType::Data,
        &build_update_device_aps_encrypted(1, 1, router_a_ieee, &router_a_tclk, &ud_join_a),
    );
    let ev = host
        .handle_spinel_rx(&frame_join_a, 1_100_000)
        .expect("Router A Update-Device join accepted");
    assert!(matches!(
        ev,
        HostEvent::UpdateDevice { parent_short, .. } if parent_short == router_a
    ));
    let _ = drain_all_tx(&mut host, 1_100_000, 5, 50_000);

    // Establish initial route via Router A (hop-by-hop NWK security uses forwarding router's IEEE).
    let rr_a = build_secured_nwk_spinel(
        router_a,
        sensor_short,
        COORD_SHORT,
        2,
        router_a_ieee,
        11,
        NwkFrameType::Command,
        &build_route_record_payload(&[router_a]),
    );
    let _ = host.handle_spinel_rx(&rr_a, 1_200_000);

    // Sleepy sensor roams to Router B!
    let ud_roam_b = UpdateDeviceCommand {
        device_ieee: sensor_ieee,
        device_short: sensor_short,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    };
    let frame_roam_b = build_secured_nwk_spinel(
        router_b,
        router_b,
        COORD_SHORT,
        1,
        router_b_ieee,
        20,
        NwkFrameType::Data,
        &build_update_device_aps_encrypted(1, 1, router_b_ieee, &router_b_tclk, &ud_roam_b),
    );
    let ev = host
        .handle_spinel_rx(&frame_roam_b, 2_000_000)
        .expect("Router B Update-Device roam accepted");
    assert!(matches!(
        ev,
        HostEvent::UpdateDevice { parent_short, .. } if parent_short == router_b
    ));

    // Sensor reports Route Record via Router B.
    let rr_b = build_secured_nwk_spinel(
        router_b,
        sensor_short,
        COORD_SHORT,
        3,
        router_b_ieee,
        21,
        NwkFrameType::Command,
        &build_route_record_payload(&[router_b]),
    );
    let _ = host.handle_spinel_rx(&rr_b, 2_100_000);

    // Router A later sends STALE Update-Device(DeviceLeft) for the roamed sensor!
    let ud_stale_left_a = UpdateDeviceCommand {
        device_ieee: sensor_ieee,
        device_short: sensor_short,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let frame_stale_left_a = build_secured_nwk_spinel(
        router_a,
        router_a,
        COORD_SHORT,
        3,
        router_a_ieee,
        12,
        NwkFrameType::Data,
        &build_update_device_aps_encrypted(2, 2, router_a_ieee, &router_a_tclk, &ud_stale_left_a),
    );
    let ev_stale = host
        .handle_spinel_rx(&frame_stale_left_a, 3_000_000)
        .expect("stale Update-Device(DeviceLeft) handled without error");
    assert!(
        !matches!(ev_stale, HostEvent::DeviceLeft { .. }),
        "stale Update-Device(DeviceLeft) from old parent Router A must NOT emit DeviceLeft, got {ev_stale:?}"
    );

    // Verify sensor is still registered, TCLK preserved (if Z3.0), and still routed via Router B.
    assert_eq!(host.short_to_ieee(sensor_short), Some(sensor_ieee));
    assert_eq!(host.ieee_to_short(sensor_ieee), Some(sensor_short));
    if tclk.is_some() {
        assert!(
            host.has_verified_tclk(sensor_ieee),
            "stale DeviceLeft from Router A must not purge Z3.0 TCLK"
        );
    }
    let sr = host
        .source_routes()
        .build_subframe(sensor_short)
        .expect("source route via Router B must remain intact");
    assert_eq!(sr.relays, vec![router_b]);

    // Sensor traffic via Router B continues to work seamlessly.
    let zcl_from_sensor = build_secured_nwk_spinel(
        router_b,
        sensor_short,
        COORD_SHORT,
        4,
        router_b_ieee,
        22,
        NwkFrameType::Data,
        &build_zcl_on_off_unicast_aps(5, 5, OnOffCmd::On),
    );
    assert!(matches!(
        host.handle_spinel_rx(&zcl_from_sensor, 3_100_000),
        Ok(HostEvent::ZclFrame { src_addr, .. }) if src_addr == sensor_short
    ));

    // Now Router B (current parent) sends GENUINE Update-Device(DeviceLeft).
    let ud_genuine_left_b = UpdateDeviceCommand {
        device_ieee: sensor_ieee,
        device_short: sensor_short,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let frame_genuine_left_b = build_secured_nwk_spinel(
        router_b,
        router_b,
        COORD_SHORT,
        5,
        router_b_ieee,
        23,
        NwkFrameType::Data,
        &build_update_device_aps_encrypted(2, 2, router_b_ieee, &router_b_tclk, &ud_genuine_left_b),
    );
    let ev_left = host
        .handle_spinel_rx(&frame_genuine_left_b, 4_000_000)
        .expect("genuine Update-Device(DeviceLeft) from Router B accepted");
    assert_eq!(
        ev_left,
        HostEvent::DeviceLeft {
            short_addr: sensor_short,
            ieee: sensor_ieee,
            rejoin: false,
        },
        "genuine Update-Device(DeviceLeft) from current parent Router B must emit DeviceLeft"
    );

    // Transient routing state must always be purged on genuine Update-Device(DeviceLeft).
    assert_eq!(
        host.source_routes().build_subframe(sensor_short),
        None,
        "genuine Update-Device(DeviceLeft) from current parent must purge source route"
    );
    if tclk.is_some() {
        // Z3.0 security invariant (Z11-3): third-party Update-Device(DeviceLeft) clears
        // transient routing/neighbor state while preserving verified TCLK binding so a
        // third-party router cannot silently downgrade/evict a verified Z3.0 device.
        assert!(
            host.has_verified_tclk(sensor_ieee),
            "Z3.0 verified TCLK must be preserved on third-party Update-Device(DeviceLeft)"
        );
    } else {
        // HA 1.2 (non-TCLK): full device state is purged on genuine leave from current parent.
        assert_eq!(
            host.short_to_ieee(sensor_short),
            None,
            "genuine Update-Device(DeviceLeft) from current parent must purge HA 1.2 short_to_ieee"
        );
        assert_eq!(
            host.ieee_to_short(sensor_ieee),
            None,
            "genuine Update-Device(DeviceLeft) from current parent must purge HA 1.2 ieee_to_short"
        );
    }
}

#[test]
fn sleepy_sensor_roaming_stale_device_left_ignored_ha12() {
    run_sleepy_sensor_roaming_update_device_left_race(None);
}

#[test]
fn sleepy_sensor_roaming_stale_device_left_ignored_z30() {
    run_sleepy_sensor_roaming_update_device_left_race(Some(VERIFIED_TCLK_A));
}

// ============================================================================
// 3. 16-bit Short Address Conflict (NWK Network Status 0x0D, Zigbee PRO §3.6.1.11)
// ============================================================================

#[test]
fn short_address_conflict_emits_network_status_0x0d_preserves_victim_and_rate_limits() {
    let conflict_short: u16 = 0x4444;
    let ieee_a: u64 = 0x0015_8D00_AAAA_1111;
    let ieee_b: u64 = 0x0015_8D00_BBBB_2222;

    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);

    // Existing device A holds short S with verified TCLK.
    host.import_backup_device(conflict_short, ieee_a, Some(VERIFIED_TCLK_A));
    assert_eq!(host.short_to_ieee(conflict_short), Some(ieee_a));
    assert!(host.has_verified_tclk(ieee_a));

    // Colliding device B broadcasts Device_annce(S, IEEE_B).
    let collide_1 = build_secured_nwk_spinel(
        conflict_short,
        conflict_short,
        0xFFFD,
        1,
        ieee_b,
        10,
        NwkFrameType::Data,
        &build_device_annce_aps(1, 1, conflict_short, ieee_b, 0x8E),
    );
    let _ = host.handle_spinel_rx(&collide_1, 1_000_000);

    // Verify coordinator emitted NWK Network Status (0x0D, dst=S) broadcast.
    let emitted_1 = drain_all_tx(&mut host, 1_000_000, 15, 200_000);
    let conflict_frames_1: Vec<_> = emitted_1
        .iter()
        .filter(|tx| {
            tx.nwk_secured
                && tx.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Command
                && tx.nwk_hdr.dst_addr >= 0xFFF8
                && tx.nwk_payload.first() == Some(&NWK_CMD_NETWORK_STATUS)
                && parse_network_status_cmd(&tx.nwk_payload)
                    == Ok(NetworkStatusCmd {
                        status_code: NWK_STATUS_ADDRESS_CONFLICT,
                        target_addr: Some(conflict_short),
                    })
        })
        .collect();
    assert_eq!(
        conflict_frames_1.len(),
        1,
        "coordinator must emit exactly 1 NWK Network Status (0x0D, dst=0x4444) broadcast for a single collision"
    );

    // Verify device A's short_to_ieee binding and verified TCLK are preserved!
    assert_eq!(
        host.short_to_ieee(conflict_short),
        Some(ieee_a),
        "victim A's short_to_ieee binding must be preserved"
    );
    assert_eq!(
        host.ieee_to_short(ieee_a),
        Some(conflict_short),
        "victim A's ieee_to_short binding must be preserved"
    );
    assert!(
        host.has_verified_tclk(ieee_a),
        "victim A's verified TCLK must be preserved"
    );
    assert_eq!(host.device_link_key(ieee_a), VERIFIED_TCLK_A);

    // Collision storm: device B repeats colliding Device_annce 10 times rapidly (50 ms apart, monotonic).
    let mut storm_status_count = 0usize;
    for i in 0..10u8 {
        let t = 4_000_000 + u64::from(i) * 50_000;
        let collide_n = build_secured_nwk_spinel(
            conflict_short,
            conflict_short,
            0xFFFD,
            2 + i,
            ieee_b,
            11 + u32::from(i),
            NwkFrameType::Data,
            &build_device_annce_aps(2 + i, 2 + i, conflict_short, ieee_b, 0x8E),
        );
        let _ = host.handle_spinel_rx(&collide_n, t);
        for raw in host.tick(t + 10_000) {
            if let Some(tx) = decode_tx_spinel(&raw) {
                if tx.nwk_secured
                    && tx.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Command
                    && tx.nwk_payload.first() == Some(&NWK_CMD_NETWORK_STATUS)
                    && parse_network_status_cmd(&tx.nwk_payload)
                        == Ok(NetworkStatusCmd {
                            status_code: NWK_STATUS_ADDRESS_CONFLICT,
                            target_addr: Some(conflict_short),
                        })
                {
                    storm_status_count += 1;
                }
            }
        }
    }
    // Drain any queued broadcasts for another 10 seconds.
    for step in 0..100u64 {
        let t = 4_600_000 + step * 100_000;
        for raw in host.tick(t) {
            if let Some(tx) = decode_tx_spinel(&raw) {
                if tx.nwk_secured
                    && tx.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Command
                    && tx.nwk_payload.first() == Some(&NWK_CMD_NETWORK_STATUS)
                    && parse_network_status_cmd(&tx.nwk_payload)
                        == Ok(NetworkStatusCmd {
                            status_code: NWK_STATUS_ADDRESS_CONFLICT,
                            target_addr: Some(conflict_short),
                        })
                {
                    storm_status_count += 1;
                }
            }
        }
    }
    assert!(
        storm_status_count <= 3,
        "10-frame address conflict storm must be rate-limited (got {storm_status_count} 0x0D broadcasts)"
    );
    assert_eq!(host.short_to_ieee(conflict_short), Some(ieee_a));
    assert!(host.has_verified_tclk(ieee_a));
}

// ============================================================================
// 4. Asymmetric Diamond Mesh Routing & LinkStatus Flapping
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn send_link_status(
    host: &mut ZigbeeHost,
    router_short: u16,
    router_ieee: u64,
    nwk_seq: u8,
    nwk_fc: u32,
    coord_in_cost_at_router: u8,
    coord_out_cost_at_router: u8,
    now_us: u64,
) {
    let ls = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: coord_in_cost_at_router,
            outgoing_cost: coord_out_cost_at_router,
        }],
        true,
        true,
    );
    let frame = build_secured_nwk_spinel_with_radius(
        router_short,
        router_short,
        NWK_BROADCAST_ROUTERS,
        1,
        nwk_seq,
        router_ieee,
        nwk_fc,
        NwkFrameType::Command,
        &ls,
    );
    host.handle_spinel_rx(&frame, now_us)
        .expect("LinkStatus frame accepted");
}

fn is_mtorr(tx: &DecodedTx) -> bool {
    if !tx.nwk_secured || tx.nwk_hdr.frame_ctrl.frame_type != NwkFrameType::Command {
        return false;
    }
    if tx.nwk_payload.first() != Some(&NWK_CMD_ROUTE_REQUEST) {
        return false;
    }
    parse_route_request_cmd(&tx.nwk_payload)
        .map(|r| (r.options & 0x18) != 0 && r.dst_addr == NWK_BROADCAST_ROUTERS)
        .unwrap_or(false)
}

#[test]
fn asymmetric_diamond_primary_failure_does_not_promote_dead_backup_and_triggers_mtorr() {
    let r1: u16 = 0x1001;
    let r1_ieee: u64 = 0x0015_8D00_0001_0001;
    let r2: u16 = 0x1002;
    let r2_ieee: u64 = 0x0015_8D00_0001_0002;
    let dest_d: u16 = 0x5000;
    let dest_ieee: u64 = 0x0015_8D00_0005_0000;

    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);

    host.import_backup_device(r1, r1_ieee, None);
    host.import_backup_device(r2, r2_ieee, None);
    host.import_backup_device(dest_d, dest_ieee, None);

    // Both R1 and R2 start healthy (symmetric links with coordinator).
    send_link_status(&mut host, r1, r1_ieee, 1, 1, 1, 1, 1_000_000);
    send_link_status(&mut host, r2, r2_ieee, 1, 1, 1, 1, 1_050_000);
    assert_eq!(host.neighbors().get(r1).map(|e| e.outgoing_cost), Some(1));
    assert_eq!(host.neighbors().get(r2).map(|e| e.outgoing_cost), Some(1));

    // Establish backup [R2] then primary [R1] for destination D via Route Records
    // (hop-by-hop NWK security uses the forwarding router's IEEE and frame counter).
    let rr_r2 = build_secured_nwk_spinel(
        r2,
        dest_d,
        COORD_SHORT,
        1,
        r2_ieee,
        2,
        NwkFrameType::Command,
        &build_route_record_payload(&[r2]),
    );
    host.handle_spinel_rx(&rr_r2, 1_100_000)
        .expect("RouteRecord via R2 accepted");
    let rr_r1 = build_secured_nwk_spinel(
        r1,
        dest_d,
        COORD_SHORT,
        2,
        r1_ieee,
        2,
        NwkFrameType::Command,
        &build_route_record_payload(&[r1]),
    );
    host.handle_spinel_rx(&rr_r1, 1_200_000)
        .expect("RouteRecord via R1 accepted");
    assert_eq!(
        host.source_routes()
            .build_subframe(dest_d)
            .map(|s| s.relays),
        Some(vec![r1])
    );

    // R2 becomes asymmetric: reports incoming_cost=0 for coordinator -> coordinator's outgoing_cost to R2 = 0.
    send_link_status(&mut host, r2, r2_ieee, 2, 3, 0, 1, 2_000_000);
    assert_eq!(
        host.neighbors().get(r2).map(|e| e.outgoing_cost),
        Some(0),
        "R2 outgoing_cost must be 0 (asymmetric)"
    );

    // Primary R1 fails via SOURCE_ROUTE_FAILURE (0x0B) Network Status!
    let srf = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_SOURCE_ROUTE_FAILURE,
        target_addr: Some(dest_d),
    });
    let srf_frame = build_secured_nwk_spinel(
        r1,
        r1,
        COORD_SHORT,
        3,
        r1_ieee,
        3,
        NwkFrameType::Command,
        &srf,
    );
    host.handle_spinel_rx(&srf_frame, 3_000_000)
        .expect("SOURCE_ROUTE_FAILURE accepted");

    // Also test MAC NO_ACK failover trigger if needed: verify R2 is NOT promoted!
    if let Some(sub) = host.source_routes().build_subframe(dest_d) {
        assert_ne!(
            sub.relays,
            vec![r2],
            "coordinator must NOT promote dead asymmetric backup [R2]"
        );
    }

    let emitted = drain_all_tx(&mut host, 3_000_000, 10, 100_000);
    assert!(
        emitted.iter().any(is_mtorr),
        "coordinator must trigger failover MTORR when primary fails and only backup is asymmetric"
    );
}

#[test]
fn asymmetric_diamond_no_ack_does_not_promote_dead_backup_and_triggers_mtorr() {
    let r1: u16 = 0x1011;
    let r1_ieee: u64 = 0x0015_8D00_0011_0001;
    let r2: u16 = 0x1012;
    let r2_ieee: u64 = 0x0015_8D00_0011_0002;
    let dest_d: u16 = 0x5010;
    let dest_ieee: u64 = 0x0015_8D00_0051_0000;

    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);

    host.import_backup_device(r1, r1_ieee, None);
    host.import_backup_device(r2, r2_ieee, None);
    host.import_backup_device(dest_d, dest_ieee, None);

    send_link_status(&mut host, r1, r1_ieee, 1, 1, 1, 1, 1_000_000);
    send_link_status(&mut host, r2, r2_ieee, 1, 1, 1, 1, 1_050_000);
    host.seed_source_route(dest_d, &[r2], 1_100_000);
    host.seed_source_route(dest_d, &[r1], 1_200_000);

    // R2 becomes asymmetric (outgoing_cost = 0).
    send_link_status(&mut host, r2, r2_ieee, 2, 2, 0, 1, 2_000_000);
    assert_eq!(host.neighbors().get(r2).map(|e| e.outgoing_cost), Some(0));

    // Primary R1 fails via MAC NO_ACK (strike threshold).
    host.handle_mac_no_ack_for_dst(dest_d, 3_000_000);
    host.handle_mac_no_ack_for_dst(dest_d, 3_050_000);

    if let Some(sub) = host.source_routes().build_subframe(dest_d) {
        assert_ne!(
            sub.relays,
            vec![r2],
            "NO_ACK failover must NOT promote dead asymmetric backup [R2]"
        );
    }

    let emitted = drain_all_tx(&mut host, 3_100_000, 10, 100_000);
    assert!(
        emitted.iter().any(is_mtorr),
        "NO_ACK failover with only asymmetric backup must trigger MTORR"
    );
}

#[test]
fn link_status_asymmetric_primary_demotes_r1_and_promotes_healthy_r2() {
    let r1: u16 = 0x1021;
    let r1_ieee: u64 = 0x0015_8D00_0021_0001;
    let r2: u16 = 0x1022;
    let r2_ieee: u64 = 0x0015_8D00_0021_0002;
    let dest_d: u16 = 0x5020;
    let dest_ieee: u64 = 0x0015_8D00_0052_0000;

    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);

    host.import_backup_device(r1, r1_ieee, None);
    host.import_backup_device(r2, r2_ieee, None);
    host.import_backup_device(dest_d, dest_ieee, None);

    // R1 starts healthy (out=1), R2 is healthy (out=3).
    send_link_status(&mut host, r1, r1_ieee, 1, 1, 1, 1, 1_000_000);
    send_link_status(&mut host, r2, r2_ieee, 1, 1, 3, 1, 1_050_000);
    assert_eq!(host.neighbors().get(r2).map(|e| e.outgoing_cost), Some(3));

    // Seed backup [R2], then primary [R1].
    host.seed_source_route(dest_d, &[r2], 1_100_000);
    host.seed_source_route(dest_d, &[r1], 1_200_000);
    assert_eq!(
        host.source_routes()
            .build_subframe(dest_d)
            .map(|s| s.relays),
        Some(vec![r1])
    );

    // R1's LinkStatus drops outgoing_cost to 0 while R2 remains healthy (out=3).
    send_link_status(&mut host, r1, r1_ieee, 2, 2, 0, 1, 2_000_000);
    assert_eq!(host.neighbors().get(r1).map(|e| e.outgoing_cost), Some(0));

    // Coordinator must demote [R1] and promote healthy [R2]!
    assert_eq!(
        host.source_routes()
            .build_subframe(dest_d)
            .map(|s| s.relays),
        Some(vec![r2]),
        "coordinator must demote asymmetric primary [R1] and promote healthy backup [R2]"
    );

    // Verify an outgoing unicast to D actually routes through R2 over the air!
    host.command_unicast_zcl(dest_d, 1, CLUSTER_ON_OFF, build_zcl_on_off(1, OnOffCmd::On));
    let emitted = drain_all_tx(&mut host, 2_100_000, 5, 50_000);
    let routed_via_r2 = emitted.iter().any(|tx| {
        tx.nwk_secured
            && tx.nwk_hdr.dst_addr == dest_d
            && tx.mac_dst == Some(r2)
            && tx
                .nwk_hdr
                .source_route
                .as_ref()
                .map(|sr| sr.relays == vec![r2])
                .unwrap_or(false)
    });
    assert!(
        routed_via_r2,
        "unicast to D must now be source-routed via promoted healthy backup R2"
    );
}

// ============================================================================
// 5. Rapid Trusted Remote Broadcast Burst + Untrusted Flood Isolation
// ============================================================================

#[test]
fn rapid_trusted_remote_broadcast_burst_isolated_from_untrusted_flood() {
    let trusted_short: u16 = 0x6001;
    let trusted_ieee: u64 = 0x0015_8D00_7001_0001;
    let untrusted_short: u16 = 0x6099;
    let untrusted_ieee: u64 = 0x0015_8D00_9999_9999;
    let group_id: u16 = 0x1001;

    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);

    // Trusted remote is a known joined device; untrusted_short/ieee is NOT registered.
    host.import_backup_device(trusted_short, trusted_ieee, Some(VERIFIED_TCLK_A));

    let mut trusted_delivered = 0usize;

    // Interleave 12 unique trusted groupcast button presses with 12 untrusted flood broadcasts
    // within 2 seconds (150 ms apart).
    for i in 0..12u8 {
        let t = 1_000_000 + u64::from(i) * 150_000;

        // Untrusted source floods a broadcast with unique nwk_seq, aps_counter, and nwk_fc.
        let flood = build_secured_nwk_spinel(
            untrusted_short,
            untrusted_short,
            0xFFFD,
            100 + i,
            untrusted_ieee,
            u32::from(i) + 1,
            NwkFrameType::Data,
            &build_zcl_on_off_groupcast_aps(group_id, 100 + i, 100 + i, OnOffCmd::Toggle),
        );
        let _ = host.handle_spinel_rx(&flood, t);

        // Trusted remote sends a unique groupcast button press.
        let trusted_press = build_secured_nwk_spinel(
            trusted_short,
            trusted_short,
            0xFFFD,
            1 + i,
            trusted_ieee,
            u32::from(i) + 1,
            NwkFrameType::Data,
            &build_zcl_on_off_groupcast_aps(group_id, 1 + i, 1 + i, OnOffCmd::Toggle),
        );
        let ev = host
            .handle_spinel_rx(&trusted_press, t + 10_000)
            .expect("trusted remote press must be accepted");
        if matches!(ev, HostEvent::ZclFrame { src_addr, .. } if src_addr == trusted_short) {
            trusted_delivered += 1;
        }
    }

    // Verify all 12 unique trusted presses were delivered and ALL 12 exact duplicates are rejected
    // (the simultaneous untrusted flood must NEVER evict trusted dedup entries).
    assert_eq!(
        trusted_delivered, 12,
        "all 12 unique trusted remote groupcast presses within 2s must be delivered"
    );
    let mut trusted_dups_rejected = 0usize;
    for i in 0..12u8 {
        let dup_trusted = build_secured_nwk_spinel(
            0x1001, // rebroadcast by a neighbor router
            trusted_short,
            0xFFFD,
            1 + i,
            trusted_ieee,
            50 + u32::from(i),
            NwkFrameType::Data,
            &build_zcl_on_off_groupcast_aps(group_id, 1 + i, 1 + i, OnOffCmd::Toggle),
        );
        let res = host.handle_spinel_rx(&dup_trusted, 2_800_000 + u64::from(i) * 5_000);
        if !matches!(res, Ok(HostEvent::ZclFrame { .. })) {
            trusted_dups_rejected += 1;
        }
    }
    assert_eq!(
        trusted_dups_rejected, 12,
        "all 12 exact duplicates of trusted presses must be rejected (untrusted flood must not evict trusted entries)"
    );

    // Verify the untrusted flood's dedup footprint was strictly capped (< 12 entries retained,
    // so replaying all 12 untrusted broadcasts proves older untrusted entries were evicted
    // within their own capped quota rather than growing unbounded or evicting trusted entries).
    let mut untrusted_dups_rejected = 0usize;
    for i in 0..12u8 {
        let dup_untrusted = build_secured_nwk_spinel(
            0x1001,
            untrusted_short,
            0xFFFD,
            100 + i,
            untrusted_ieee,
            50 + u32::from(i),
            NwkFrameType::Data,
            &build_zcl_on_off_groupcast_aps(group_id, 100 + i, 100 + i, OnOffCmd::Toggle),
        );
        let res = host.handle_spinel_rx(&dup_untrusted, 2_900_000 + u64::from(i) * 5_000);
        if !matches!(res, Ok(HostEvent::ZclFrame { .. })) {
            untrusted_dups_rejected += 1;
        }
    }
    assert!(
        untrusted_dups_rejected < 12,
        "untrusted source broadcast dedup table occupancy must be strictly capped (< 12, got {untrusted_dups_rejected}/12)"
    );
}

// ============================================================================
// 6. StormShaper User Retry (>1 s) & Payload Boundary (0 B / 128 B / 129 B)
// ============================================================================

#[test]
fn storm_shaper_default_config_never_swallows_user_retry_after_1s() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let bulb: u16 = 0x2001;

    // First ON at t = 1.0 s.
    assert!(shaper.enqueue_light_on_off(bulb, true, 1_000_000));
    shaper.update_light_state_at(bulb, true, 1_000_000);
    let tx1 = shaper.tick(1_200_000);
    assert_eq!(tx1.len(), 1, "first ON command must emit");

    // User retries ON after > 1 s (t = 2.05 s) -> MUST NOT be silently swallowed!
    assert!(
        shaper.enqueue_light_on_off(bulb, true, 2_050_000),
        "repeated ON separated by >1s must be accepted under default config"
    );
    let tx2 = shaper.tick(2_200_000);
    assert_eq!(tx2.len(), 1, "retried ON command after >1s must emit");

    // Now test repeated OFF commands separated by > 1 s.
    assert!(shaper.enqueue_light_on_off(bulb, false, 4_000_000));
    shaper.update_light_state_at(bulb, false, 4_000_000);
    let tx3 = shaper.tick(4_200_000);
    assert_eq!(tx3.len(), 1, "first OFF command must emit");

    // User retries OFF after > 1 s (t = 5.05 s) -> MUST NOT be silently swallowed!
    assert!(
        shaper.enqueue_light_on_off(bulb, false, 5_050_000),
        "repeated OFF separated by >1s must be accepted under default config"
    );
    let tx4 = shaper.tick(5_200_000);
    assert_eq!(tx4.len(), 1, "retried OFF command after >1s must emit");
}

#[test]
fn storm_shaper_payload_boundary_0_128_129_roundtrip_losslessly() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let lengths = [0usize, 128usize, 129usize];

    let mut expected_payloads: Vec<Vec<u8>> = Vec::new();
    for (idx, &len) in lengths.iter().enumerate() {
        let payload: Vec<u8> = (0..len)
            .map(|b| ((b.wrapping_mul(31)).wrapping_add(idx * 17)) as u8)
            .collect();
        expected_payloads.push(payload.clone());

        assert!(shaper.enqueue_unicast(
            0x2100 + idx as u16,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            payload,
        ));
    }

    let mut received: Vec<Vec<u8>> = Vec::new();
    for step in 0..10u64 {
        let t = 1_000_000 + step * 50_000;
        for item in shaper.tick(t) {
            if let ScheduledTx::Unicast(u) = item {
                received.push(u.payload.as_slice().to_vec());
            }
        }
    }

    assert_eq!(
        received.len(),
        expected_payloads.len(),
        "all 3 boundary payloads (0B, 128B, 129B) must be emitted"
    );
    for (i, (got, exp)) in received.iter().zip(expected_payloads.iter()).enumerate() {
        assert_eq!(
            got,
            exp,
            "payload boundary case #{i} (len={}) corrupted during StormShaper round-trip",
            exp.len()
        );
    }
}
