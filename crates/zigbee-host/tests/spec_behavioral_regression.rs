// SPDX-License-Identifier: MIT OR Apache-2.0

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

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]
#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_zcl_on_off, decrypt_aps_command_payload, parse_transport_key_aps,
    parse_transport_link_key_aps, ConfirmKeyCommand, OnOffCmd, RequestKeyCommand, VerifyKeyCommand,
    APS_STATUS_SUCCESS, ZDO_DEVICE_ANNCE,
};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_link_status_cmd, build_network_status_cmd,
    build_rejoin_request_cmd, parse_leave_cmd, parse_network_status_cmd, parse_rejoin_response_cmd,
    parse_route_request_cmd, EndDeviceTimeoutReqCmd, LinkStatusEntry, NetworkStatusCmd,
    RejoinRequestCmd, NWK_BROADCAST_ROUTERS, NWK_CMD_LEAVE, NWK_CMD_NETWORK_STATUS,
    NWK_CMD_REJOIN_RESPONSE, NWK_CMD_ROUTE_RECORD, NWK_CMD_ROUTE_REQUEST,
    NWK_STATUS_ADDRESS_CONFLICT, NWK_STATUS_SOURCE_ROUTE_FAILURE,
};
use zigbee_host::{
    build_zigbee_nonce, decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType,
    ApsHeader, HostError, HostEvent, NwkAuxSecHeader, NwkError, NwkFrameControl, NwkFrameType,
    NwkHeader, ScheduledTx, StormShaper, StormShaperConfig, UpdateDeviceCommand,
    UpdateDeviceStatus, ZigbeeHost, ZigbeeHostConfig, ZigbeeKeyType, CLUSTER_ON_OFF,
    MAC_CMD_DATA_REQUEST, MAC_TRANSACTION_PERSISTENCE_TIME_US, PROFILE_HA, ZIGBEE_ALLIANCE_09_KEY,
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

    // (c) For HA 1.2 (no TCLK), genuine Device_annce at fc=0 re-anchors and allows subsequent
    // ZCL Data at fc=1, 2. For Z3.0 verified-TCLK devices (V1-TR-1 #1), unauthenticated direct
    // Device_annce at fc=0 MUST NOT rewind incoming_nwk_fc (anti-downgrade), while strictly
    // monotonic traffic (fc=501) still succeeds.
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
    if tclk.is_some() {
        assert_eq!(
            host.handle_spinel_rx(&genuine_annce, 3_300_000),
            Err(HostError::Nwk(NwkError::ReplayDetected)),
            "verified-TCLK device must reject unauthenticated direct Device_annce low-FC rewind"
        );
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
        assert_eq!(
            host.handle_spinel_rx(&zcl_fc1, 3_400_000),
            Err(HostError::Nwk(NwkError::ReplayDetected)),
            "verified-TCLK device must reject ZCL Data at fc=1 after rejected low-FC Device_annce"
        );
        let zcl_fc501 = build_secured_nwk_spinel(
            assigned_short,
            assigned_short,
            COORD_SHORT,
            17,
            device_ieee,
            501,
            NwkFrameType::Data,
            &build_zcl_on_off_unicast_aps(7, 7, OnOffCmd::Off),
        );
        assert!(
            matches!(
                host.handle_spinel_rx(&zcl_fc501, 3_500_000),
                Ok(HostEvent::ZclFrame { src_addr, .. }) if src_addr == assigned_short
            ),
            "ZCL Data at strictly-increasing fc=501 must succeed"
        );
        return;
    }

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

// ============================================================================
// 7. Flooded Relayed Device_annce Never Overwrites a Valid 1-Hop Source Route
//    (Zigbee PRO r22 §2.4.3.1.11 / §3.6.3.5)
// ============================================================================

#[test]
fn flooded_relayed_device_annce_never_overwrites_valid_1hop_source_route() {
    let r1: u16 = 0x5101;
    let r1_ieee: u64 = 0x0015_8D00_5101_0001;
    let r2: u16 = 0x5102;
    let r2_ieee: u64 = 0x0015_8D00_5102_0002;
    let leaf: u16 = 0x5110;
    let leaf_ieee: u64 = 0x0015_8D00_5110_0010;

    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.set_link_status_disabled_compat();
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);

    host.import_backup_device(r1, r1_ieee, None);
    host.import_backup_device(r2, r2_ieee, None);
    host.import_backup_device(leaf, leaf_ieee, None);

    // Establish healthy bidirectional links for both R1 and R2 via NWK Link Status.
    for (idx, (rtr, rtr_ieee)) in [(r1, r1_ieee), (r2, r2_ieee)].into_iter().enumerate() {
        let ls = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: COORD_SHORT,
                incoming_cost: 1,
                outgoing_cost: 1,
            }],
            true,
            true,
        );
        let rx = build_secured_nwk_spinel(
            rtr,
            rtr,
            NWK_BROADCAST_ROUTERS,
            1 + idx as u8,
            rtr_ieee,
            10 + idx as u32,
            NwkFrameType::Command,
            &ls,
        );
        let _ = host
            .handle_spinel_rx(&rx, 1_000_000 + (idx as u64) * 50_000)
            .expect("LinkStatus accepted");
    }

    // Leaf establishes a valid 1-hop source route [R1] via NWK Route Record.
    let rr = build_secured_nwk_spinel(
        r1,
        leaf,
        COORD_SHORT,
        5,
        r1_ieee,
        20,
        NwkFrameType::Command,
        &build_route_record_payload(&[r1]),
    );
    let _ = host
        .handle_spinel_rx(&rr, 1_200_000)
        .expect("Route Record via R1 accepted");
    assert_eq!(
        host.source_routes().get_relays(leaf),
        Some(&[r1][..]),
        "initial 1-hop source route must be [R1]"
    );

    // Arbitrary neighbor router R2 floods a relayed Device_annce for leaf
    // (MAC src = R2, NWK src = leaf, AuxSec src_ieee = R2).
    let annce_aps = build_device_annce_aps(1, 1, leaf, leaf_ieee, 0x80);
    let flooded_annce = build_secured_nwk_spinel(
        r2,
        leaf,
        0xFFFD,
        6,
        r2_ieee,
        30,
        NwkFrameType::Data,
        &annce_aps,
    );
    let ev = host
        .handle_spinel_rx(&flooded_annce, 1_500_000)
        .expect("relayed Device_annce handled");
    assert!(matches!(
        ev,
        HostEvent::DeviceAnnounced(a) if a.nwk_addr == leaf && a.ieee_addr == leaf_ieee
    ));

    // Observable contract: flooded Device_annce from R2 MUST NOT overwrite [R1] with [R2].
    assert_eq!(
        host.source_routes().get_relays(leaf),
        Some(&[r1][..]),
        "flooded Device_annce from arbitrary router R2 must NOT overwrite valid [R1] source route"
    );

    // Confirm an actual OTA unicast to leaf still source-routes through R1!
    host.command_unicast_zcl(leaf, 1, CLUSTER_ON_OFF, build_zcl_on_off(1, OnOffCmd::On));
    let emitted = drain_all_tx(&mut host, 1_600_000, 5, 50_000);
    let routed_via_r1 = emitted.iter().any(|tx| {
        tx.nwk_secured
            && tx.nwk_hdr.dst_addr == leaf
            && tx.mac_dst == Some(r1)
            && tx
                .nwk_hdr
                .source_route
                .as_ref()
                .map(|sr| sr.relays == vec![r1])
                .unwrap_or(false)
    });
    assert!(
        routed_via_r1,
        "unicast to leaf must still route OTA via R1, not flooded rebroadcaster R2"
    );
}

// ============================================================================
// 8. Install-Code Post-Verify-Key Slot Reuse & Pending TCLK FIFO Eviction
//    (BDB 13-0402-13 §10.1–10.2.5)
// ============================================================================

fn build_aps_command_encrypted(
    aps_counter: u8,
    aps_fc: u32,
    src_ieee: u64,
    link_key: &[u8; 16],
    cmd_bytes: &[u8],
) -> Vec<u8> {
    let aps_hdr = ApsHeader::command(aps_counter, true, false).encode();
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(src_ieee),
        key_seq_num: None,
    };
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux.encoded_len());
    aad.extend_from_slice(&aps_hdr);
    aad.extend_from_slice(&aux.encode_crypto());
    let mut ct = cmd_bytes.to_vec();
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_crypto());
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        link_key,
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

fn build_aps_command_unsecured(aps_counter: u8, cmd_bytes: &[u8]) -> Vec<u8> {
    let mut out = ApsHeader::command(aps_counter, false, false).encode();
    out.extend_from_slice(cmd_bytes);
    out
}

fn parse_confirm_key_from_tx(
    txs: &[DecodedTx],
    dst_ieee: u64,
    tclk: Option<&[u8; 16]>,
) -> Option<ConfirmKeyCommand> {
    for tx in txs {
        if !tx.nwk_secured || tx.nwk_hdr.frame_ctrl.frame_type != NwkFrameType::Data {
            continue;
        }
        let Ok((aps_hdr, hdr_len)) = ApsHeader::parse(&tx.nwk_payload) else {
            continue;
        };
        if aps_hdr.frame_type != ApsFrameType::Command {
            continue;
        }
        let parsed = if aps_hdr.security {
            tclk.and_then(|k| {
                decrypt_aps_command_payload(&tx.nwk_payload, hdr_len, k, Some(COORD_IEEE))
                    .ok()
                    .and_then(|(_, pt)| ConfirmKeyCommand::parse(&pt).ok())
            })
        } else {
            ConfirmKeyCommand::parse(&tx.nwk_payload[hdr_len..]).ok()
        };
        if let Some(ck) = parsed {
            if ck.dst_ieee == dst_ieee {
                return Some(ck);
            }
        }
    }
    None
}

#[test]
fn install_code_post_verify_key_slot_reuse_and_pending_tclk_fifo_eviction() {
    // --- Part A: Install-code slot is freed upon successful Verify-Key ---
    // Fill all 32 install-code slots (devices 1..=32). Complete full TCLK
    // Request-Key -> Transport-Key -> Verify-Key -> Confirm-Key for device 1.
    // Then register device 33's install code: because device 1's slot was
    // freed on Verify-Key, device 2..=32 are NOT evicted and both device 2
    // and device 33 succeed joining under `bdbJoinUsesInstallCodeKey = true`.
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.tclk_rng_seed = Some([0x5A; 32]);
    cfg.set_link_status_disabled_compat();
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);
    host.set_join_uses_install_code_key(true);

    let router_short: u16 = 0x6100;
    let router_ieee: u64 = 0x0015_8D00_6100_0001;
    let router_tclk = [0x33u8; 16];
    host.import_backup_device(router_short, router_ieee, Some(router_tclk));

    let ic_ieee = |idx: u16| -> u64 { 0x0015_8D00_7000_0000 + u64::from(idx) };
    let ic_key = |idx: u16| -> [u8; 16] {
        let mut k = [0xA0u8; 16];
        k[0] = (idx & 0xFF) as u8;
        k[15] = ((idx >> 8) as u8) ^ 0x55;
        k
    };

    for idx in 1..=32u16 {
        host.register_install_code_key(ic_ieee(idx), ic_key(idx));
    }

    // Device 1 joins on the network and performs TCLK exchange using its install code key.
    let dev1_short: u16 = 0x6201;
    let dev1_ieee = ic_ieee(1);
    let dev1_ic_key = ic_key(1);
    host.import_backup_device(dev1_short, dev1_ieee, None);

    let req_key_aps = build_aps_command_encrypted(
        1,
        1,
        dev1_ieee,
        &dev1_ic_key,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let req_key_rx = build_secured_nwk_spinel(
        dev1_short,
        dev1_short,
        COORD_SHORT,
        1,
        dev1_ieee,
        10,
        NwkFrameType::Data,
        &req_key_aps,
    );
    let _ = host
        .handle_spinel_rx(&req_key_rx, 1_000_000)
        .expect("Request-Key encrypted with install-code key accepted");

    let txs = drain_all_tx(&mut host, 1_000_000, 6, 50_000);
    let staged_tclk = txs
        .iter()
        .find_map(|tx| {
            parse_transport_link_key_aps(&tx.nwk_payload, &dev1_ic_key, Some(COORD_IEEE))
                .ok()
                .filter(|(_, _, tk)| tk.dst_ieee == dev1_ieee)
                .map(|(_, _, tk)| tk.link_key)
        })
        .expect("Transport-Key(TCLK) must be encrypted under device 1's install-code key");

    // Wrong Verify-Key hash first -> must fail and NOT verify device 1.
    let bad_vk = VerifyKeyCommand {
        key_type: 0x04,
        src_ieee: dev1_ieee,
        initiator_hash: [0xFFu8; 16],
    };
    let bad_vk_rx = build_secured_nwk_spinel(
        dev1_short,
        dev1_short,
        COORD_SHORT,
        2,
        dev1_ieee,
        11,
        NwkFrameType::Data,
        &build_aps_command_unsecured(2, &bad_vk.encode()),
    );
    let bad_ev = host
        .handle_spinel_rx(&bad_vk_rx, 2_000_000)
        .expect("bad Verify-Key handled");
    assert_eq!(
        bad_ev,
        HostEvent::TclkVerifyFailed {
            device_ieee: dev1_ieee
        }
    );
    let bad_txs = drain_all_tx(&mut host, 2_000_000, 5, 50_000);
    // On failed Verify-Key, Confirm-Key(SECURITY_FAIL) is still encrypted under dev1's
    // install-code key (proving the install-code key was NOT removed on failed Verify-Key).
    let bad_ck = parse_confirm_key_from_tx(&bad_txs, dev1_ieee, Some(&dev1_ic_key))
        .expect("Confirm-Key emitted on failed Verify-Key");
    assert_ne!(bad_ck.status, APS_STATUS_SUCCESS);
    assert!(!host.has_verified_tclk(dev1_ieee));

    // Valid Verify-Key -> promotes TCLK and frees device 1's install-code slot.
    let good_vk = VerifyKeyCommand::for_tclk(dev1_ieee, &staged_tclk);
    let good_vk_rx = build_secured_nwk_spinel(
        dev1_short,
        dev1_short,
        COORD_SHORT,
        3,
        dev1_ieee,
        12,
        NwkFrameType::Data,
        &build_aps_command_unsecured(3, &good_vk.encode()),
    );
    let _ = host
        .handle_spinel_rx(&good_vk_rx, 3_000_000)
        .expect("valid Verify-Key accepted");
    let good_txs = drain_all_tx(&mut host, 3_000_000, 5, 50_000);
    let good_ck = parse_confirm_key_from_tx(&good_txs, dev1_ieee, Some(&staged_tclk))
        .expect("Confirm-Key(SUCCESS) emitted on valid Verify-Key");
    assert_eq!(good_ck.status, APS_STATUS_SUCCESS);
    assert!(host.has_verified_tclk(dev1_ieee));

    // Now register device 33's install code. Because device 1's slot was freed,
    // device 2 (and all 2..=32) must still retain their install codes!
    host.register_install_code_key(ic_ieee(33), ic_key(33));
    host.permit_join(120, 4_000_000);

    for (step, (idx, short)) in [(2u16, 0x6202u16), (33u16, 0x6221u16)]
        .into_iter()
        .enumerate()
    {
        let ieee = ic_ieee(idx);
        let key = ic_key(idx);
        let ud = UpdateDeviceCommand {
            device_ieee: ieee,
            device_short: short,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        let ud_rx = build_secured_nwk_spinel(
            router_short,
            router_short,
            COORD_SHORT,
            20 + step as u8,
            router_ieee,
            50 + step as u32,
            NwkFrameType::Data,
            &build_update_device_aps_encrypted(
                10 + step as u8,
                10 + step as u32,
                router_ieee,
                &router_tclk,
                &ud,
            ),
        );
        let t = 4_100_000 + (step as u64) * 500_000;
        let ev = host
            .handle_spinel_rx(&ud_rx, t)
            .expect("Update-Device for install-code device accepted");
        assert!(matches!(ev, HostEvent::UpdateDevice { .. }));
        let join_txs = drain_all_tx(&mut host, t, 6, 50_000);
        // Tunnelled Transport-Key to router is APS-encrypted under router_tclk, or
        // direct; verify coordinator actually emitted a Tunnel/Transport-Key frame!
        assert!(
            !join_txs.is_empty(),
            "device {idx} must be accepted under join_uses_install_code_key (slot must not have been evicted)"
        );
        assert_eq!(
            host.ieee_to_short(ieee),
            Some(short),
            "device {idx} with preserved install code must be registered on join"
        );
        let _ = key;
    }

    // --- Part B: Pending TCLK queue FIFO eviction across > MAX_PENDING_TCLK ---
    // Issue Request-Key(TCLK) for (MAX_PENDING_TCLK + 2) distinct devices rotating
    // their TCLK in order. The oldest 2 devices (d=0, d=1) must be evicted in
    // strict FIFO order while the newest MAX_PENDING_TCLK devices (e.g. d=2 and
    // d=MAX_PENDING_TCLK+1) still complete Verify-Key -> Confirm-Key(SUCCESS).
    let mut cfg2 = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg2.tclk_rng_seed = Some([0x7B; 32]);
    cfg2.set_link_status_disabled_compat();
    let mut host2 = ZigbeeHost::new(cfg2);
    host2.set_periodic_link_status(false);

    const PENDING_TCLK_CAP: usize = 64;
    let total = PENDING_TCLK_CAP + 2;
    let mut staged_keys: Vec<(u16, u64, [u8; 16], [u8; 16])> = Vec::with_capacity(total);

    for i in 0..total {
        let short = 0x7000 + i as u16;
        let ieee = 0x0015_8D00_8000_0000 + i as u64;
        let mut old_tclk = [0x42u8; 16];
        old_tclk[0] = i as u8;
        host2.import_backup_device(short, ieee, Some(old_tclk));

        let req_aps = build_aps_command_encrypted(
            1,
            1,
            ieee,
            &old_tclk,
            &RequestKeyCommand::trust_center_link_key().encode(),
        );
        let rx = build_secured_nwk_spinel(
            short,
            short,
            COORD_SHORT,
            (i & 0xFF) as u8,
            ieee,
            10,
            NwkFrameType::Data,
            &req_aps,
        );
        let t = 1_000_000 + (i as u64) * 100_000;
        let _ = host2
            .handle_spinel_rx(&rx, t)
            .expect("Request-Key accepted");
        let emitted = drain_all_tx(&mut host2, t, 4, 20_000);
        let key = emitted
            .iter()
            .find_map(|tx| {
                parse_transport_link_key_aps(&tx.nwk_payload, &old_tclk, Some(COORD_IEEE))
                    .ok()
                    .filter(|(_, _, tk)| tk.dst_ieee == ieee)
                    .map(|(_, _, tk)| tk.link_key)
            })
            .expect("Transport-Key(TCLK) emitted for Request-Key");
        assert_ne!(key, old_tclk, "new staged TCLK must differ from old TCLK");
        staged_keys.push((short, ieee, old_tclk, key));
    }

    // Oldest entry (index 0) was evicted -> Verify-Key for new staged key MUST fail
    // (Confirm-Key encrypted under old_tclk with non-SUCCESS status).
    let (short_0, ieee_0, old_0, key_0) = staged_keys[0];
    let vk_0 = VerifyKeyCommand::for_tclk(ieee_0, &key_0);
    let vk_0_rx = build_secured_nwk_spinel(
        short_0,
        short_0,
        COORD_SHORT,
        200,
        ieee_0,
        20,
        NwkFrameType::Data,
        &build_aps_command_unsecured(2, &vk_0.encode()),
    );
    let _ = host2.handle_spinel_rx(&vk_0_rx, 8_000_000);
    let txs_0 = drain_all_tx(&mut host2, 8_000_000, 4, 20_000);
    let ck_0 = parse_confirm_key_from_tx(&txs_0, ieee_0, Some(&old_0))
        .expect("Confirm-Key emitted for evicted oldest entry");
    assert_ne!(
        ck_0.status, APS_STATUS_SUCCESS,
        "evicted oldest pending TCLK entry must fail Verify-Key"
    );

    // Surviving oldest (index 2) and newest (index total-1) MUST both succeed Verify-Key!
    for (step, &idx) in [2usize, total - 1].iter().enumerate() {
        let (short_i, ieee_i, _old_i, key_i) = staged_keys[idx];
        let vk = VerifyKeyCommand::for_tclk(ieee_i, &key_i);
        let vk_rx = build_secured_nwk_spinel(
            short_i,
            short_i,
            COORD_SHORT,
            210 + step as u8,
            ieee_i,
            20,
            NwkFrameType::Data,
            &build_aps_command_unsecured(2, &vk.encode()),
        );
        let t = 8_500_000 + (step as u64) * 200_000;
        let _ = host2
            .handle_spinel_rx(&vk_rx, t)
            .expect("Verify-Key for surviving pending TCLK accepted");
        let txs_i = drain_all_tx(&mut host2, t, 4, 20_000);
        let ck_i = parse_confirm_key_from_tx(&txs_i, ieee_i, Some(&key_i))
            .expect("Confirm-Key(SUCCESS) emitted for surviving pending TCLK");
        assert_eq!(
            ck_i.status, APS_STATUS_SUCCESS,
            "surviving pending TCLK entry #{idx} must succeed Verify-Key"
        );
        assert!(host2.has_verified_tclk(ieee_i));
    }
}

// ============================================================================
// 11. Aged-Out SED 30 s Poll Indirect Leave(rejoin=1) Without 7.68 s Livelock
// ============================================================================

fn build_mac_data_request_spinel(src_short: u16, mac_seq: u8) -> Vec<u8> {
    let fcf = FrameControl {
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
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf,
            seq_num: Some(mac_seq),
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
    .expect("MAC Data Request builds");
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

#[test]
fn aged_out_sed_30s_poll_receives_indirect_leave_without_livelock() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.set_link_status_disabled_compat();
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);

    let sed_short: u16 = 0x5123;
    let sed_ieee: u64 = 0x0015_8D00_CAFE_0001;
    host.import_backup_device(sed_short, sed_ieee, Some(VERIFIED_TCLK_A));
    assert!(host.mark_backup_end_device(sed_short, false));

    // Register SED as a direct sleepy child with index 0 (10 s) End Device Timeout.
    let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 0,
        end_device_config: 0,
    });
    let ed_req_rx = build_secured_nwk_spinel(
        sed_short,
        sed_short,
        COORD_SHORT,
        1,
        sed_ieee,
        1,
        NwkFrameType::Command,
        &ed_req,
    );
    let ev_ed = host
        .handle_spinel_rx(&ed_req_rx, 1_000_000)
        .expect("End_Device_Timeout_Req accepted");
    assert_eq!(
        host.end_device_timeout_secs(sed_short),
        Some(10),
        "ev_ed={ev_ed:?}"
    );
    let _ = host.tick(1_000_000);

    // Poll once to drain End_Device_Timeout_Rsp.
    let poll0 = build_mac_data_request_spinel(sed_short, 2);
    let ev0 = host
        .handle_spinel_rx(&poll0, 1_100_000)
        .expect("initial poll succeeds");
    assert!(matches!(
        ev0,
        HostEvent::IndirectPoll {
            device_ieee,
            frame_sent: true
        } if device_ieee == sed_ieee
    ));
    let _ = host.tick(1_100_000);
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);

    // Advance past the 10 s child aging timeout so the SED is aged out.
    let _ = host.tick(15_000_000);
    assert_eq!(host.end_device_timeout_secs(sed_short), None);

    // Poll #1 at t0 = 20 s: SrcMatch was empty so the SED sleeps for 30 s, while
    // coordinator queues NWK Leave(request=1, rejoin=1) and arms SrcMatch.
    let t0 = 20_000_000u64;
    let poll1 = build_mac_data_request_spinel(sed_short, 3);
    let ev1 = host
        .handle_spinel_rx(&poll1, t0)
        .expect("aged-out poll #1 succeeds");
    assert!(matches!(
        ev1,
        HostEvent::IndirectPoll {
            device_ieee,
            frame_sent: false
        } if device_ieee == sed_ieee
    ));
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        1,
        "aged-out poll #1 must enqueue indirect NWK Leave(rejoin=1)"
    );
    let t0_frames = host.tick(t0);
    assert!(
        t0_frames.iter().any(|raw| {
            decode_spinel_frame(raw).ok().is_some_and(|sp| {
                sp.cmd == SpinelCmd::PropValueInsert
                    && matches!(
                        sp.prop,
                        Some(
                            SpinelProp::MacSrcMatchShortEntries | SpinelProp::MacSrcMatchExtEntries
                        )
                    )
            })
        }),
        "coordinator must arm MacSrcMatch on aged-out poll #1 so poll #2 sees FP=1"
    );

    // Advance well past standard 7.68 s macTransactionPersistenceTime (at +8 s, +15 s, +25 s):
    // aged-out Leave MUST survive and MUST NOT clear MacSrcMatch before poll #2 arrives.
    for delta_us in [8_000_000u64, 15_000_000, 25_000_000] {
        let mid_frames = host.tick(t0 + delta_us);
        assert!(
            !mid_frames.iter().any(|raw| {
                decode_spinel_frame(raw).ok().is_some_and(|sp| {
                    sp.cmd == SpinelCmd::PropValueRemove
                        && matches!(
                            sp.prop,
                            Some(
                                SpinelProp::MacSrcMatchShortEntries
                                    | SpinelProp::MacSrcMatchExtEntries
                            )
                        )
                })
            }),
            "MacSrcMatch must not be cleared at t0 + {} s before poll #2",
            delta_us / 1_000_000
        );
        assert_eq!(
            host.indirect_tx_len(sed_ieee),
            1,
            "aged-out Leave must persist past 7.68 s (checked at t0 + {} s)",
            delta_us / 1_000_000
        );
    }

    // Poll #2 at t0 + 30 s (> 7.68 s): SED MUST receive encrypted NWK Leave(request=1, rejoin=1).
    let t_poll2 = t0 + 30_000_000;
    let poll2 = build_mac_data_request_spinel(sed_short, 4);
    let ev2 = host
        .handle_spinel_rx(&poll2, t_poll2)
        .expect("aged-out poll #2 succeeds");
    assert!(
        matches!(
            ev2,
            HostEvent::IndirectPoll {
                device_ieee,
                frame_sent: true
            } if device_ieee == sed_ieee
        ),
        "poll #2 at t0 + 30 s must deliver queued Leave instead of livelocking"
    );
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);

    let poll2_raw = host.tick(t_poll2);
    let leave_cmd = poll2_raw
        .iter()
        .filter_map(|raw| decode_tx_spinel(raw))
        .find_map(|tx| {
            if tx.mac_dst == Some(sed_short)
                && tx.nwk_secured
                && tx.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Command
                && tx.nwk_payload.first() == Some(&NWK_CMD_LEAVE)
            {
                parse_leave_cmd(&tx.nwk_payload).ok()
            } else {
                None
            }
        })
        .expect("poll #2 must emit encrypted NWK Leave to aged-out SED");
    assert!(leave_cmd.request, "NWK Leave must set request=1");
    assert!(leave_cmd.rejoin, "NWK Leave must set rejoin=1");
    assert!(!leave_cmd.remove_children);
    assert!(
        poll2_raw.iter().any(|raw| {
            decode_spinel_frame(raw).ok().is_some_and(|sp| {
                sp.cmd == SpinelCmd::PropValueRemove
                    && matches!(
                        sp.prop,
                        Some(
                            SpinelProp::MacSrcMatchShortEntries | SpinelProp::MacSrcMatchExtEntries
                        )
                    )
            })
        }),
        "delivering queued Leave must clear MacSrcMatch"
    );

    // Standard (non-aged-out) indirect TX entries MUST still expire at exact 7.68 s.
    let normal_ieee: u64 = 0x0015_8D00_CAFE_0002;
    let t_normal = t_poll2 + 1_000_000;
    host.enqueue_indirect_tx_at(normal_ieee, vec![0x61, 0x88, 0x01, 0x00, 0x00], t_normal);
    assert_eq!(host.indirect_tx_len(normal_ieee), 1);
    let _ = host.tick(t_normal + MAC_TRANSACTION_PERSISTENCE_TIME_US - 1);
    assert_eq!(
        host.indirect_tx_len(normal_ieee),
        1,
        "standard indirect entry must survive until 7.68 s - 1 us"
    );
    let _ = host.tick(t_normal + MAC_TRANSACTION_PERSISTENCE_TIME_US);
    assert_eq!(
        host.indirect_tx_len(normal_ieee),
        0,
        "standard indirect entry must expire at exact 7.68 s"
    );

    // An unpolled aged-out Leave MUST still eventually expire at 65 s and clear MacSrcMatch.
    let t_unpolled = t_normal + 10_000_000;
    let poll3 = build_mac_data_request_spinel(sed_short, 5);
    let _ = host
        .handle_spinel_rx(&poll3, t_unpolled)
        .expect("poll #3 after cooldown enqueues Leave");
    assert_eq!(host.indirect_tx_len(sed_ieee), 1);
    let _ = host.tick(t_unpolled + 60_000_000);
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        1,
        "unpolled aged-out Leave must still be pending at 60 s"
    );
    let expired_frames = host.tick(t_unpolled + 65_000_000);
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        0,
        "unpolled aged-out Leave must expire at 65 s"
    );
    assert!(
        expired_frames.iter().any(|raw| {
            decode_spinel_frame(raw).ok().is_some_and(|sp| {
                sp.cmd == SpinelCmd::PropValueRemove
                    && matches!(
                        sp.prop,
                        Some(
                            SpinelProp::MacSrcMatchShortEntries | SpinelProp::MacSrcMatchExtEntries
                        )
                    )
            })
        }),
        "expiring unpolled aged-out Leave at 65 s must clear MacSrcMatch"
    );
}
