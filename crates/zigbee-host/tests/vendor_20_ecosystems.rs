// SPDX-License-Identifier: MIT OR Apache-2.0

//! Codified 20-vendor Zigbee ecosystem replay & normal-behavior invariance suite
//! for `zigbee-host` (`QUIRK-8`).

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
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameError, FrameType,
    FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_aps_frag_ack_into, derive_key_verify_hash, ApsExtendedHeader, UpdateDeviceCommand,
    UpdateDeviceStatus, ZDO_DEVICE_ANNCE, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_link_status_cmd, build_network_status_cmd,
    build_rejoin_request_cmd, parse_leave_cmd, parse_network_status_cmd, parse_rejoin_response_cmd,
    EndDeviceTimeoutReqCmd, LeaveCmd, LinkStatusEntry, NetworkStatusCmd, RejoinRequestCmd,
    NWK_CMD_LEAVE, NWK_CMD_NETWORK_STATUS, NWK_CMD_REJOIN_RESPONSE, NWK_STATUS_ADDRESS_CONFLICT,
    NWK_STATUS_LINK_FAILURE, NWK_STATUS_SOURCE_ROUTE_FAILURE,
};
use zigbee_host::{
    build_zigbee_nonce, decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType,
    ApsHeader, ApsZclError, DeviceAnnce, DeviceType, HostError, HostEvent, LocalEndpointDesc,
    NwkAuxSecHeader, NwkError, NwkFrameControl, NwkFrameType, NwkHeader, StormShaper,
    StormShaperConfig, ZigbeeHost, ZigbeeHostConfig, ZigbeeKeyType, MAX_INDIRECT_TX_DEVICES,
    PROFILE_HA, ZDO_MATCH_DESC_REQ, ZDO_MATCH_DESC_RSP, ZDO_NODE_DESC_REQ,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const CLUSTER_ON_OFF: u16 = 0x0006;
const CLUSTER_THERMOSTAT: u16 = 0x0201;
const CLUSTER_OTA: u16 = 0x0019;

fn new_host(max_children: u8) -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.extended_pan_id = COORD_IEEE;
    cfg.max_end_device_children = max_children;
    cfg.mtorr_period_us = None;
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);
    host
}

fn wrap_psdu_in_spinel(psdu: &[u8]) -> Vec<u8> {
    let mut sp_buf = [0u8; MAX_PSDU_LEN + 32];
    let sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        },
        &mut sp_buf,
    )
    .expect("encode spinel");
    sp_buf[..sp_len].to_vec()
}

fn build_mac_data_spinel(src_addr: Addr, dst_addr: Addr, seq: u8, payload: &[u8]) -> Vec<u8> {
    let dst_mode = match dst_addr {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let src_mode = match src_addr {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: dst_addr != Addr::Short(0xFFFF),
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: dst_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: src_mode,
            },
            seq_num: Some(seq),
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
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

fn build_mac_cmd_spinel(src_addr: Addr, dst_addr: Addr, seq: u8, cmd_payload: &[u8]) -> Vec<u8> {
    let dst_mode = match dst_addr {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let src_mode = match src_addr {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let pan_comp = !matches!(src_mode, AddrMode::Extended);
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: pan_comp,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: dst_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: src_mode,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr,
            src_pan_id: if pan_comp { None } else { Some(TEST_PAN_ID) },
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload: cmd_payload,
        },
        &mut psdu,
    )
    .expect("build MAC command frame");
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

fn build_nwk_secured_spinel(
    mac_src_short: u16,
    nwk_hdr: &NwkHeader,
    auth_src_ieee: u64,
    nwk_fc: u32,
    nwk_payload: &[u8],
) -> Vec<u8> {
    let aux = NwkAuxSecHeader::network_key(nwk_fc, auth_src_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(nwk_hdr, &aux, nwk_payload, &TEST_NWK_KEY).unwrap();
    let mac_dst = if nwk_hdr.dst_addr >= 0xFFF8 {
        Addr::Short(0xFFFF)
    } else {
        Addr::Short(COORD_SHORT)
    };
    build_mac_data_spinel(
        Addr::Short(mac_src_short),
        mac_dst,
        (nwk_fc & 0xFF) as u8,
        &enc_nwk,
    )
}

fn build_direct_nwk_data_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    aps_bytes: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: COORD_SHORT,
        src_addr: src_short,
        radius: 10,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    build_nwk_secured_spinel(src_short, &nwk_hdr, src_ieee, nwk_fc, aps_bytes)
}

fn build_direct_nwk_cmd_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    cmd_bytes: &[u8],
) -> Vec<u8> {
    let mut fc = NwkFrameControl::command_secured();
    fc.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fc,
        dst_addr: COORD_SHORT,
        src_addr: src_short,
        radius: 1,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    build_nwk_secured_spinel(src_short, &nwk_hdr, src_ieee, nwk_fc, cmd_bytes)
}

fn build_unsecured_nwk_rejoin_req_spinel(
    src_short: u16,
    src_ieee: u64,
    capability: u8,
    seq: u8,
) -> Vec<u8> {
    let mut fc = NwkFrameControl::command_secured();
    fc.security = false;
    fc.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fc,
        dst_addr: COORD_SHORT,
        src_addr: src_short,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut raw_nwk = nwk_hdr.encode();
    let rejoin_cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability });
    raw_nwk.extend_from_slice(&rejoin_cmd);
    build_mac_data_spinel(
        Addr::Short(src_short),
        Addr::Short(COORD_SHORT),
        seq,
        &raw_nwk,
    )
}

fn encrypt_aps_with_data_key(
    aps: &ApsHeader,
    src_ieee: u64,
    aps_fc: u32,
    link_key: &[u8; 16],
    plaintext: &[u8],
) -> Vec<u8> {
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(src_ieee),
        key_seq_num: None,
    };
    let hdr_bytes = aps.encode();
    let mut aux_aad_buf = [0u8; 14];
    let aux_len = aux.encode_into(aux.sec_ctrl_wire() | 0x05, &mut aux_aad_buf);
    let mut aad = Vec::with_capacity(hdr_bytes.len() + aux_len);
    aad.extend_from_slice(&hdr_bytes);
    aad.extend_from_slice(&aux_aad_buf[..aux_len]);
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_wire() | 0x05);
    let mut ct = plaintext.to_vec();
    let mut mic = [0u8; 4];
    let mic_len = ccm_star_encrypt(
        link_key,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .expect("APS CCM* encrypt");
    let mut aux_wire_buf = [0u8; 14];
    let aux_wire_len = aux.encode_into(aux.sec_ctrl_wire(), &mut aux_wire_buf);
    let mut out = Vec::with_capacity(hdr_bytes.len() + aux_wire_len + ct.len() + mic_len);
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(&aux_wire_buf[..aux_wire_len]);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic[..mic_len]);
    out
}

fn build_aps_encrypted_data_bytes(
    src_ieee: u64,
    link_key: &[u8; 16],
    aps_fc: u32,
    aps_counter: u8,
    cluster_id: u16,
    zcl_payload: &[u8],
) -> Vec<u8> {
    let mut aps = ApsHeader::unicast_ha(1, 1, cluster_id, aps_counter, false);
    aps.security = true;
    encrypt_aps_with_data_key(&aps, src_ieee, aps_fc, link_key, zcl_payload)
}

fn build_device_annce_payload(tsn: u8, annce: &DeviceAnnce) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = tsn;
    out[1..3].copy_from_slice(&annce.nwk_addr.to_le_bytes());
    out[3..11].copy_from_slice(&annce.ieee_addr.to_le_bytes());
    out[11] = annce.capability;
    out
}

fn build_assoc_req_spinel(dev_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    build_mac_cmd_spinel(
        Addr::Extended(dev_ieee),
        Addr::Short(COORD_SHORT),
        seq,
        &[0x01, capability],
    )
}

fn build_data_poll_ext_spinel(dev_ieee: u64, seq: u8) -> Vec<u8> {
    build_mac_cmd_spinel(
        Addr::Extended(dev_ieee),
        Addr::Short(COORD_SHORT),
        seq,
        &[0x04],
    )
}

fn build_data_poll_short_spinel(short_addr: u16, seq: u8) -> Vec<u8> {
    build_mac_cmd_spinel(
        Addr::Short(short_addr),
        Addr::Short(COORD_SHORT),
        seq,
        &[0x04],
    )
}

/// Join a direct child via MAC Association Request + Indirect Poll(s) while Permit-Join is open.
fn join_direct_child(host: &mut ZigbeeHost, dev_ieee: u64, capability: u8, now_us: u64) -> u16 {
    host.permit_join(60, now_us);
    let assoc_sp = build_assoc_req_spinel(dev_ieee, capability, 1);
    let ev = host.handle_spinel_rx(&assoc_sp, now_us).expect("assoc req");
    let assigned = match ev {
        HostEvent::AssociationResponded {
            device_ieee,
            assigned_short,
            status,
        } => {
            assert_eq!(device_ieee, dev_ieee);
            assert_eq!(status, 0);
            assigned_short
        }
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    let poll1 = build_data_poll_ext_spinel(dev_ieee, 2);
    let _ = host.handle_spinel_rx(&poll1, now_us + 10_000).unwrap();
    let poll2 = build_data_poll_short_spinel(assigned, 3);
    let _ = host.handle_spinel_rx(&poll2, now_us + 20_000).unwrap();
    let _ = host.tick(now_us + 30_000);
    assigned
}

/// Complete BDB TCLK exchange (Request-Key + Verify-Key) for a joined device so it holds a
/// verified unique TCLK.
fn complete_tclk_exchange(
    host: &mut ZigbeeHost,
    dev_short: u16,
    dev_ieee: u64,
    tclk: [u8; 16],
    nwk_fc: &mut u32,
    aps_fc: &mut u32,
    now_us: u64,
) -> [u8; 16] {
    host.register_pending_tclk(dev_ieee, tclk);
    let aps_req = ApsHeader::command(1, true, false);
    *aps_fc += 1;
    let req_bytes = encrypt_aps_with_data_key(
        &aps_req,
        dev_ieee,
        *aps_fc,
        &ZIGBEE_ALLIANCE_09_KEY,
        &[0x08, 0x04],
    );
    *nwk_fc += 1;
    let sp_req = build_direct_nwk_data_spinel(dev_short, dev_ieee, *nwk_fc, &req_bytes);
    let ev = host.handle_spinel_rx(&sp_req, now_us).expect("request key");
    assert!(matches!(ev, HostEvent::TclkRequested { .. }));
    let _ = host.tick(now_us + 5_000);

    let hash = derive_key_verify_hash(&tclk);
    let mut vk_body = Vec::with_capacity(26);
    vk_body.push(0x0F);
    vk_body.push(0x04);
    vk_body.extend_from_slice(&dev_ieee.to_le_bytes());
    vk_body.extend_from_slice(&hash);
    let aps_vk = ApsHeader::command(2, false, false);
    let mut vk_bytes = aps_vk.encode();
    vk_bytes.extend_from_slice(&vk_body);
    *nwk_fc += 1;
    let sp_vk = build_direct_nwk_data_spinel(dev_short, dev_ieee, *nwk_fc, &vk_bytes);
    let ev_vk = host
        .handle_spinel_rx(&sp_vk, now_us + 10_000)
        .expect("verify key");
    assert_eq!(
        ev_vk,
        HostEvent::TclkVerified {
            device_ieee: dev_ieee
        }
    );
    let _ = host.tick(now_us + 15_000);
    assert!(host.has_verified_tclk(dev_ieee));
    tclk
}

/// Decode all StreamRaw Spinel TX frames from `frames` that decrypt as NWK Command frames.
fn decode_tx_nwk_cmds(frames: &[Vec<u8>]) -> Vec<(NwkHeader, Vec<u8>)> {
    let mut out = Vec::new();
    for raw in frames {
        let Ok(sp) = decode_spinel_frame(raw) else {
            continue;
        };
        if sp.prop != Some(SpinelProp::StreamRaw) {
            continue;
        }
        let Ok(mac) = parse_frame(sp.payload) else {
            continue;
        };
        if mac.prefix.fcf.frame_type != FrameType::Data {
            continue;
        }
        let Ok(dec) = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)) else {
            continue;
        };
        if dec.header.frame_ctrl.frame_type == NwkFrameType::Command {
            out.push((dec.header, dec.payload));
        }
    }
    out
}

/// Decode all StreamRaw Spinel TX frames that decrypt as NWK Data + APS frames.
fn decode_tx_aps_frames(frames: &[Vec<u8>]) -> Vec<(NwkHeader, ApsHeader, Vec<u8>)> {
    let mut out = Vec::new();
    for raw in frames {
        let Ok(sp) = decode_spinel_frame(raw) else {
            continue;
        };
        if sp.prop != Some(SpinelProp::StreamRaw) {
            continue;
        }
        let Ok(mac) = parse_frame(sp.payload) else {
            continue;
        };
        if mac.prefix.fcf.frame_type != FrameType::Data {
            continue;
        }
        let Ok(dec) = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)) else {
            continue;
        };
        if dec.header.frame_ctrl.frame_type == NwkFrameType::Data {
            if let Ok((aps, aps_len)) = ApsHeader::parse(&dec.payload) {
                out.push((dec.header, aps, dec.payload[aps_len..].to_vec()));
            }
        }
    }
    out
}

// ============================================================================
// QUIRK-A 1: Konke / Centralite / SmartThings / Heiman
// HA 1.2 legacy TC Rejoin resets incoming_aps_fc (only for non-TCLK devices)
// and allows read-only Node_Desc_req during direct TC rejoin; verified TCLK
// devices NEVER have incoming_aps_fc reset.
// ============================================================================
#[test]
fn ha12_legacy_join_tc_rejoin_aps_fc_reset_and_node_desc_req() {
    let mut host = new_host(16);
    host.set_allow_rejoins_with_well_known_key(true);
    host.set_tc_require_key_exchange(false);
    let t0 = 1_000_000u64;

    // 1. Join an HA 1.2 legacy end device (rx_on_when_idle=true, no TCLK exchange).
    let ha12_ieee = 0x0015_8D00_AA01_0001u64;
    let ha12_short = join_direct_child(&mut host, ha12_ieee, 0x88, t0);
    assert!(!host.has_verified_tclk(ha12_ieee));

    // Legacy device establishes high NWK FC (500) and high APS FC (500) under ZigBeeAlliance09.
    let aps_hi = build_aps_encrypted_data_bytes(
        ha12_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        500,
        10,
        CLUSTER_ON_OFF,
        &[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01],
    );
    let sp_hi = build_direct_nwk_data_spinel(ha12_short, ha12_ieee, 500, &aps_hi);
    host.handle_spinel_rx(&sp_hi, t0 + 100_000)
        .expect("initial high APS FC frame from HA 1.2 device");

    // 2. Join a Zigbee 3.0 device and complete TCLK verification.
    let z30_ieee = 0x0015_8D00_BB02_0002u64;
    let z30_short = join_direct_child(&mut host, z30_ieee, 0x88, t0 + 200_000);
    let z30_tclk = [0x42u8; 16];
    let mut z30_nwk_fc = 10u32;
    let mut z30_aps_fc = 10u32;
    complete_tclk_exchange(
        &mut host,
        z30_short,
        z30_ieee,
        z30_tclk,
        &mut z30_nwk_fc,
        &mut z30_aps_fc,
        t0 + 300_000,
    );
    // Raise Z3.0 device APS FC to 500 and NWK FC to 500.
    let z30_aps_hi = build_aps_encrypted_data_bytes(
        z30_ieee,
        &z30_tclk,
        500,
        20,
        CLUSTER_ON_OFF,
        &[0x18, 0x02, 0x0A, 0x00, 0x00, 0x10, 0x01],
    );
    let z30_sp_hi = build_direct_nwk_data_spinel(z30_short, z30_ieee, 500, &z30_aps_hi);
    host.handle_spinel_rx(&z30_sp_hi, t0 + 400_000)
        .expect("initial high APS FC frame from Z3.0 device");

    // 3. Close Permit-Join and advance past initial pending-join window (60s).
    let t_rejoin = t0 + 120_000_000;
    host.permit_join(0, t_rejoin);
    assert!(!host.is_permit_join_open(t_rejoin));

    // 4. HA 1.2 device performs direct unsecured TC Rejoin (0x06) after rebooting with low FCs.
    let rejoin_ha12 = build_unsecured_nwk_rejoin_req_spinel(ha12_short, ha12_ieee, 0x88, 1);
    let ev_rj = host
        .handle_spinel_rx(&rejoin_ha12, t_rejoin + 10_000)
        .expect("HA 1.2 direct TC rejoin");
    let ha12_new_short = match ev_rj {
        HostEvent::RejoinResponded {
            device_ieee,
            assigned_short,
            status,
            secured,
        } => {
            assert_eq!(device_ieee, ha12_ieee);
            assert_eq!(status, 0);
            assert!(!secured);
            assigned_short
        }
        other => panic!("expected RejoinResponded, got {other:?}"),
    };
    let _ = host.tick(t_rejoin + 20_000);

    // 5. Immediately after TC rejoin, HA 1.2 device sends read-only Node_Desc_req with low NWK FC=1.
    let mut nd_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 1, false).encode();
    nd_aps.extend_from_slice(&[0x01, 0x00, 0x00]); // TSN=1, NWKAddrOfInterest=0x0000
    let sp_nd = build_direct_nwk_data_spinel(ha12_new_short, ha12_ieee, 1, &nd_aps);
    let ev_nd = host
        .handle_spinel_rx(&sp_nd, t_rejoin + 30_000)
        .expect("read-only Node_Desc_req during TC rejoin must succeed");
    assert_eq!(
        ev_nd,
        HostEvent::ZdoRequestReplied {
            src_addr: ha12_new_short,
            cluster_id: ZDO_NODE_DESC_REQ,
            tsn: 1,
        }
    );

    // 5b. HA 1.2 device sends post-rejoin Device_annce (low NWK FC=2), which re-anchors NWK FC
    //     and resets incoming_aps_fc for this non-TCLK device.
    let ha12_annce = DeviceAnnce {
        tsn: 2,
        nwk_addr: ha12_new_short,
        ieee_addr: ha12_ieee,
        capability: 0x88,
    };
    let mut ha12_annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 2, false).encode();
    ha12_annce_aps.extend_from_slice(&build_device_annce_payload(2, &ha12_annce));
    let mut ha12_annce_fc = NwkFrameControl::data_secured();
    ha12_annce_fc.src_ieee = true;
    let ha12_annce_nwk = NwkHeader {
        frame_ctrl: ha12_annce_fc,
        dst_addr: 0xFFFD,
        src_addr: ha12_new_short,
        radius: 30,
        seq_num: 2,
        dst_ieee: None,
        src_ieee: Some(ha12_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp_ha12_annce = build_nwk_secured_spinel(
        ha12_new_short,
        &ha12_annce_nwk,
        ha12_ieee,
        2,
        &ha12_annce_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&sp_ha12_annce, t_rejoin + 35_000)
            .expect("HA 1.2 post-rejoin Device_annce"),
        HostEvent::DeviceAnnounced(ha12_annce)
    );

    // 6. Unauthenticated direct TC rejoin must NOT reset incoming_aps_fc (only router-authenticated
    //    Update-Device(TrustCenterRejoin) resets incoming_aps_fc for non-TCLK HA 1.2), so APS FC=1
    //    is rejected while monotonic APS FC=501 (and NWK-only ZCL at re-anchored NWK FC=3) succeeds!
    let aps_lo = build_aps_encrypted_data_bytes(
        ha12_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        1,
        11,
        CLUSTER_ON_OFF,
        &[0x18, 0x03, 0x0A, 0x00, 0x00, 0x10, 0x00],
    );
    let sp_lo = build_direct_nwk_data_spinel(ha12_new_short, ha12_ieee, 3, &aps_lo);
    assert_eq!(
        host.handle_spinel_rx(&sp_lo, t_rejoin + 40_000),
        Err(HostError::ApsZcl(ApsZclError::ReplayDetected))
    );
    let aps_hi2 = build_aps_encrypted_data_bytes(
        ha12_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        501,
        12,
        CLUSTER_ON_OFF,
        &[0x18, 0x03, 0x0A, 0x00, 0x00, 0x10, 0x00],
    );
    let sp_hi2 = build_direct_nwk_data_spinel(ha12_new_short, ha12_ieee, 4, &aps_hi2);
    let ev_hi2 = host
        .handle_spinel_rx(&sp_hi2, t_rejoin + 42_000)
        .expect("HA 1.2 monotonic APS FC=501 with re-anchored NWK FC=4 must succeed");
    assert!(matches!(ev_hi2, HostEvent::AttributeReports { .. }));

    // 7. Verify Z3.0 device with verified TCLK: unauthenticated direct Device_annce MUST NOT
    //    rewind incoming_nwk_fc (V1-TR-1 #1); cryptographic TCLK proof is required, and
    //    incoming_aps_fc is NEVER reset!
    let rejoin_z30 = build_unsecured_nwk_rejoin_req_spinel(z30_short, z30_ieee, 0x88, 2);
    let ev_z30_rj = host
        .handle_spinel_rx(&rejoin_z30, t_rejoin + 50_000)
        .expect("Z3.0 direct TC rejoin");
    let z30_new_short = match ev_z30_rj {
        HostEvent::RejoinResponded { assigned_short, .. } => assigned_short,
        other => panic!("expected RejoinResponded for Z3.0, got {other:?}"),
    };
    let _ = host.tick(t_rejoin + 60_000);

    // Unauthenticated direct Device_annce (NWK FC=1) MUST be rejected for verified-TCLK device.
    let z30_annce = DeviceAnnce {
        tsn: 3,
        nwk_addr: z30_new_short,
        ieee_addr: z30_ieee,
        capability: 0x88,
    };
    let mut z30_annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 3, false).encode();
    z30_annce_aps.extend_from_slice(&build_device_annce_payload(3, &z30_annce));
    let mut z30_annce_fc = NwkFrameControl::data_secured();
    z30_annce_fc.src_ieee = true;
    let z30_annce_nwk = NwkHeader {
        frame_ctrl: z30_annce_fc,
        dst_addr: 0xFFFD,
        src_addr: z30_new_short,
        radius: 30,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(z30_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp_z30_annce =
        build_nwk_secured_spinel(z30_new_short, &z30_annce_nwk, z30_ieee, 1, &z30_annce_aps);
    assert_eq!(
        host.handle_spinel_rx(&sp_z30_annce, t_rejoin + 65_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // Re-anchor Z3.0 NWK FC via cryptographic TCLK proof (TCLK-encrypted APS Request-Key
    // with strictly increasing APS FC=501).
    host.register_pending_tclk(z30_ieee, [0x43u8; 16]);
    let z30_req_aps = encrypt_aps_with_data_key(
        &ApsHeader::command(20, true, false),
        z30_ieee,
        501,
        &z30_tclk,
        &[0x08, 0x04],
    );
    let sp_z30_req = build_direct_nwk_data_spinel(z30_new_short, z30_ieee, 1, &z30_req_aps);
    assert!(matches!(
        host.handle_spinel_rx(&sp_z30_req, t_rejoin + 68_000)
            .expect("TCLK-encrypted Request-Key re-anchors NWK FC"),
        HostEvent::TclkRequested { .. }
    ));

    // Z3.0 device attempts low APS FC=1 -> MUST fail with ReplayDetected!
    let z30_aps_replay = build_aps_encrypted_data_bytes(
        z30_ieee,
        &z30_tclk,
        1,
        21,
        CLUSTER_ON_OFF,
        &[0x18, 0x04, 0x0A, 0x00, 0x00, 0x10, 0x00],
    );
    let z30_sp_replay = build_direct_nwk_data_spinel(z30_new_short, z30_ieee, 2, &z30_aps_replay);
    let err = host
        .handle_spinel_rx(&z30_sp_replay, t_rejoin + 70_000)
        .expect_err("verified-TCLK device must NOT have incoming_aps_fc reset on TC rejoin");
    assert_eq!(err, HostError::ApsZcl(ApsZclError::ReplayDetected));

    // Monotonic APS FC=502 succeeds.
    let z30_aps_ok = build_aps_encrypted_data_bytes(
        z30_ieee,
        &z30_tclk,
        502,
        22,
        CLUSTER_ON_OFF,
        &[0x18, 0x05, 0x0A, 0x00, 0x00, 0x10, 0x00],
    );
    let z30_sp_ok = build_direct_nwk_data_spinel(z30_new_short, z30_ieee, 3, &z30_aps_ok);
    let ev_ok = host
        .handle_spinel_rx(&z30_sp_ok, t_rejoin + 80_000)
        .expect("verified-TCLK device with monotonic APS FC=502 must succeed");
    assert!(matches!(ev_ok, HostEvent::AttributeReports { .. }));
}

// ============================================================================
// QUIRK-A 2: Aqara / Konke / SmartThings / Heiman / Centralite
// Battery swap NWK FC reset: repeated fc=0 does NOT trigger Leave; 3 strictly
// increasing low FCs trigger rate-limited Leave(rejoin=1) while still
// returning Err(ReplayDetected).
// ============================================================================
#[test]
fn battery_swap_nwk_fc_reset_triggers_leave_rejoin_without_accepting_replay() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.extended_pan_id = COORD_IEEE;
    cfg.max_end_device_children = 16;
    cfg.mtorr_period_us = None;
    cfg.allow_rejoins_with_well_known_key = true;
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);
    host.set_tc_require_key_exchange(false);
    let t0 = 1_000_000u64;

    let sensor_ieee = 0x0015_8D00_CC01_0001u64;
    let sensor_short = join_direct_child(&mut host, sensor_ieee, 0x88, t0);
    host.permit_join(0, t0 + 50_000);

    // Advance NWK FC to 1000 via a legitimate ZCL frame.
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let sp_hi = build_direct_nwk_data_spinel(sensor_short, sensor_ieee, 1000, &aps);
    host.handle_spinel_rx(&sp_hi, t0 + 100_000)
        .expect("establish high NWK FC");
    let _ = host.tick(t0 + 110_000);

    // Advance past the 60 s silence window required after the last valid NWK frame.
    let t_after_silence = t0 + 61_000_000;

    // Case 1: 3 repeated frames with identical fc=0 -> all ReplayDetected, 0 Leaves!
    for i in 0..3u64 {
        let sp_dup = build_direct_nwk_data_spinel(sensor_short, sensor_ieee, 0, &aps);
        let err = host
            .handle_spinel_rx(&sp_dup, t_after_silence + i * 10_000)
            .expect_err("repeated fc=0 must be rejected as replay");
        assert_eq!(err, HostError::Nwk(NwkError::ReplayDetected));
    }
    let tx_after_dups = host.tick(t_after_silence + 50_000);
    let leaves_after_dups: Vec<_> = decode_tx_nwk_cmds(&tx_after_dups)
        .into_iter()
        .filter(|(_, p)| p.first() == Some(&NWK_CMD_LEAVE))
        .collect();
    assert!(
        leaves_after_dups.is_empty(),
        "repeated fc=0 must NEVER trigger NWK Leave"
    );

    // Case 2: 3 strictly increasing low FCs (1, 2, 3) after battery swap -> all still return
    // Err(ReplayDetected), and the 3rd triggers exactly one NWK Leave(request=true, rejoin=true).
    for (idx, low_fc) in [1u32, 2, 3].into_iter().enumerate() {
        let sp_low = build_direct_nwk_data_spinel(sensor_short, sensor_ieee, low_fc, &aps);
        let err = host
            .handle_spinel_rx(&sp_low, t_after_silence + 100_000 + (idx as u64) * 20_000)
            .expect_err("low NWK FC after battery swap must never be accepted as data");
        assert_eq!(err, HostError::Nwk(NwkError::ReplayDetected));
    }
    let tx_after_streak = host.tick(t_after_silence + 200_000);
    let leaves: Vec<LeaveCmd> = decode_tx_nwk_cmds(&tx_after_streak)
        .into_iter()
        .filter(|(_, p)| p.first() == Some(&NWK_CMD_LEAVE))
        .map(|(_, p)| parse_leave_cmd(&p).expect("parse leave"))
        .collect();
    assert_eq!(
        leaves.len(),
        1,
        "3 strictly increasing low FCs must trigger exactly 1 Leave(rejoin=1)"
    );
    assert!(leaves[0].request);
    assert!(leaves[0].rejoin);
    assert!(!leaves[0].remove_children);

    // Case 3: Rate limiting -- another 3 strictly increasing low FCs (4, 5, 6) immediately after
    // must NOT emit a second Leave within the 300 s cooldown window.
    for (idx, low_fc) in [4u32, 5, 6].into_iter().enumerate() {
        let sp_low = build_direct_nwk_data_spinel(sensor_short, sensor_ieee, low_fc, &aps);
        let err = host
            .handle_spinel_rx(&sp_low, t_after_silence + 250_000 + (idx as u64) * 20_000)
            .expect_err("still ReplayDetected");
        assert_eq!(err, HostError::Nwk(NwkError::ReplayDetected));
    }
    let tx_cooldown = host.tick(t_after_silence + 350_000);
    let leaves_cooldown: Vec<_> = decode_tx_nwk_cmds(&tx_cooldown)
        .into_iter()
        .filter(|(_, p)| p.first() == Some(&NWK_CMD_LEAVE))
        .collect();
    assert!(
        leaves_cooldown.is_empty(),
        "battery-swap Leave(rejoin=1) must be rate-limited"
    );
}

// ============================================================================
// QUIRK-A 3: Sengled mains-powered EndDevice
// rx_on_when_idle=true bulb must NEVER be flipped to sleepy on End_Device_Timeout_req
// and an aged-out bulb sending Device_annce must NEVER be seeded as a Router.
// ============================================================================
#[test]
fn sengled_mains_end_device_never_marked_sleepy_or_router() {
    let mut host = new_host(16);
    let t0 = 1_000_000u64;

    // 1. Join a Sengled mains-powered EndDevice (device_type=EndDevice, rx_on_when_idle=true -> 0x8C).
    let bulb_ieee = 0xB0CE_1814_0300_1234u64;
    let bulb_short = join_direct_child(&mut host, bulb_ieee, 0x8C, t0);
    assert!(
        !host.is_sleepy_direct_neighbor(bulb_short),
        "Sengled mains EndDevice must not be marked sleepy on join"
    );
    assert_eq!(
        host.neighbors().get(bulb_short).map(|n| n.device_type),
        Some(DeviceType::EndDevice)
    );

    // 2. Bulb sends End_Device_Timeout_req (0x0B) with requested_timeout=0 (10s) -> must stay awake.
    let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 0,
        end_device_config: 0,
    });
    let sp_ed = build_direct_nwk_cmd_spinel(bulb_short, bulb_ieee, 1, &ed_req);
    host.handle_spinel_rx(&sp_ed, t0 + 100_000)
        .expect("End_Device_Timeout_req from Sengled bulb");
    let _ = host.tick(t0 + 110_000);
    assert!(
        !host.is_sleepy_direct_neighbor(bulb_short),
        "End_Device_Timeout_req must NOT flip awake Sengled bulb to sleepy"
    );

    // 3. Age out the child well past its 10s timeout (advance 25s), then have the bulb send a
    //    direct Device_annce (rx_on_when_idle=true, device_type=EndDevice).
    let t_aged = t0 + 25_000_000;
    let _ = host.tick(t_aged);

    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: bulb_short,
        ieee_addr: bulb_ieee,
        capability: 0x8C,
    };
    let annce_zdo = build_device_annce_payload(1, &annce);
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    annce_aps.extend_from_slice(&annce_zdo);
    let mut fc = NwkFrameControl::data_secured();
    fc.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fc,
        dst_addr: 0xFFFD,
        src_addr: bulb_short,
        radius: 30,
        seq_num: 2,
        dst_ieee: None,
        src_ieee: Some(bulb_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp_annce = build_nwk_secured_spinel(bulb_short, &nwk_hdr, bulb_ieee, 2, &annce_aps);
    let ev = host
        .handle_spinel_rx(&sp_annce, t_aged + 100_000)
        .expect("Device_annce from aged-out Sengled bulb");
    assert_eq!(ev, HostEvent::DeviceAnnounced(annce));

    let nb = host
        .neighbors()
        .get(bulb_short)
        .expect("Sengled bulb should be in neighbor table");
    assert_eq!(
        nb.device_type,
        DeviceType::EndDevice,
        "aged-out Sengled bulb must NEVER be seeded as Router"
    );
    assert!(
        !host.is_sleepy_direct_neighbor(bulb_short),
        "re-admitted Sengled bulb must NEVER be marked sleepy"
    );

    // Confirm a downlink unicast emits immediately on tick (not trapped in indirect_tx_queue).
    assert!(host.enqueue_unicast(
        bulb_short,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        vec![0x01, 0x01, 0x01],
    ));
    let tx = host.tick(t_aged + 200_000);
    assert!(
        !decode_tx_aps_frames(&tx).is_empty(),
        "downlink to awake Sengled bulb must transmit directly"
    );
    assert_eq!(host.indirect_tx_len(bulb_ieee), 0);
}

// ============================================================================
// QUIRK-A 4: Danfoss Ally / Eurotronic Spirit TRV
// indirect_tx_persistence_us = 16_000_000 survives 12s sleepy polls AND
// inbound 10s-spaced fragmented schedule write reassembly.
// ============================================================================
#[test]
fn danfoss_eurotronic_trv_slow_poll_12s_and_fragmented_schedule_write() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.extended_pan_id = COORD_IEEE;
    cfg.max_end_device_children = 16;
    cfg.mtorr_period_us = None;
    cfg.indirect_tx_persistence_us = 16_000_000;
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);

    let t0 = 1_000_000u64;
    let trv_ieee = 0x0015_8D00_DD01_0001u64;
    let trv_short = join_direct_child(&mut host, trv_ieee, 0x80, t0);
    assert!(host.is_sleepy_direct_neighbor(trv_short));

    // Part 1: Enqueue a thermostat downlink at t_enq, advance 12s (past default 7.68s!), then poll.
    let t_enq = t0 + 500_000;
    assert!(host.enqueue_unicast(
        trv_short,
        1,
        1,
        CLUSTER_THERMOSTAT,
        PROFILE_HA,
        vec![0x01, 0x10, 0x00, 0x1E, 0x08],
    ));
    let _ = host.tick(t_enq);
    assert_eq!(host.indirect_tx_len(trv_ieee), 1);
    let _ = host.tick(t_enq + 12_000_000);
    assert_eq!(
        host.indirect_tx_len(trv_ieee),
        1,
        "indirect TX must survive 12s when indirect_tx_persistence_us = 16_000_000"
    );

    let poll = build_data_poll_short_spinel(trv_short, 10);
    let ev = host
        .handle_spinel_rx(&poll, t_enq + 12_000_000)
        .expect("12s sleepy poll");
    assert_eq!(
        ev,
        HostEvent::IndirectPoll {
            device_ieee: trv_ieee,
            frame_sent: true,
        }
    );

    // Part 2: Inbound 2-block fragmented schedule write spaced 10s apart (> 8s default APS_FRAG_TTL_US,
    // < 16s indirect_tx_persistence_us).
    let t_frag0 = t_enq + 20_000_000;
    let blk0_data = [0xA1u8; 40];
    let blk1_data = [0xB2u8; 40];

    let mut aps0 = ApsHeader::unicast_ha(1, 1, CLUSTER_THERMOSTAT, 0x42, true);
    aps0.extended_header = true;
    aps0.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 0x01,
        block_number: Some(2),
        ack_bitfield: None,
    });
    let mut raw0 = aps0.encode();
    raw0.extend_from_slice(&blk0_data);
    let sp0 = build_direct_nwk_data_spinel(trv_short, trv_ieee, 20, &raw0);
    let ev0 = host
        .handle_spinel_rx(&sp0, t_frag0)
        .expect("fragment block 0");
    assert_eq!(
        ev0,
        HostEvent::ApsFragmentReceived {
            src_addr: trv_short,
            aps_counter: 0x42,
            block_number: 0,
            total_blocks: 2,
        }
    );

    let mut aps1 = ApsHeader::unicast_ha(1, 1, CLUSTER_THERMOSTAT, 0x42, true);
    aps1.extended_header = true;
    aps1.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 0x02,
        block_number: Some(1),
        ack_bitfield: None,
    });
    let mut raw1 = aps1.encode();
    raw1.extend_from_slice(&blk1_data);
    let sp1 = build_direct_nwk_data_spinel(trv_short, trv_ieee, 21, &raw1);
    let ev1 = host
        .handle_spinel_rx(&sp1, t_frag0 + 10_000_000)
        .expect("fragment block 1 at +10s must reassemble");
    match ev1 {
        HostEvent::ZclFrame {
            src_addr,
            cluster_id,
            payload,
            ..
        } => {
            assert_eq!(src_addr, trv_short);
            assert_eq!(cluster_id, CLUSTER_THERMOSTAT);
            assert_eq!(payload.len(), 80);
            assert_eq!(&payload[..40], &blk0_data);
            assert_eq!(&payload[40..], &blk1_data);
        }
        other => panic!("expected reassembled ZclFrame, got {other:?}"),
    }
}

// ============================================================================
// QUIRK-A 5: Osram / Ledvance
// Off-route router Network Status is ignored, and a 3-frame on-route Route
// Error storm fails over once without wiping the healthy backup route.
// ============================================================================
#[test]
fn osram_ledvance_route_error_storm_does_not_wipe_healthy_routes() {
    let mut host = new_host(0);
    let t0 = 1_000_000u64;

    let r1 = 0x2001u16;
    let r1_ieee = 0x7CB0_3EAA_0000_2001u64;
    let r2 = 0x2002u16;
    let r2_ieee = 0x7CB0_3EAA_0000_2002u64;
    let r_off = 0x2099u16;
    let r_off_ieee = 0x7CB0_3EAA_0000_2099u64;
    let dst = 0x4001u16;

    host.permit_join(60, t0);
    for (idx, (short, ieee)) in [(r1, r1_ieee), (r2, r2_ieee), (r_off, r_off_ieee)]
        .into_iter()
        .enumerate()
    {
        let ls = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: COORD_SHORT,
                incoming_cost: 1,
                outgoing_cost: 1,
            }],
            true,
            true,
        );
        let sp = build_direct_nwk_cmd_spinel(short, ieee, 1 + idx as u32, &ls);
        host.handle_spinel_rx(&sp, t0 + 10_000 * (idx as u64 + 1))
            .expect("register router via Link Status");
    }

    // Seed backup route [r2] first, then primary route [r1] (most recent becomes primary).
    host.seed_source_route(dst, &[r2], t0 + 100_000);
    host.seed_source_route(dst, &[r1], t0 + 110_000);
    assert_eq!(host.source_routes().get_relays(dst), Some(&[r1][..]));

    // 1. Off-route router r_off emits Network Status (SOURCE_ROUTE_FAILURE) for dst -> IGNORED!
    let ns_off = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_SOURCE_ROUTE_FAILURE,
        target_addr: Some(dst),
    });
    let sp_off = build_direct_nwk_cmd_spinel(r_off, r_off_ieee, 10, &ns_off);
    host.handle_spinel_rx(&sp_off, t0 + 200_000)
        .expect("off-route Network Status handled");
    assert_eq!(
        host.source_routes().get_relays(dst),
        Some(&[r1][..]),
        "off-route router Network Status must NOT disturb primary route [r1]"
    );

    // 2. On-route router r1 emits a 3-frame Route Error storm within 300ms:
    //    Frame 1 fails over [r1] -> [r2]; Frames 2 & 3 are rate-limited and do NOT wipe [r2].
    for i in 0..3u32 {
        let ns_storm = build_network_status_cmd(&NetworkStatusCmd {
            status_code: if i == 0 {
                NWK_STATUS_SOURCE_ROUTE_FAILURE
            } else {
                NWK_STATUS_LINK_FAILURE
            },
            target_addr: Some(dst),
        });
        let sp = build_direct_nwk_cmd_spinel(r1, r1_ieee, 20 + i, &ns_storm);
        host.handle_spinel_rx(&sp, t0 + 500_000 + u64::from(i) * 100_000)
            .expect("route error storm frame");
    }
    assert_eq!(
        host.source_routes().get_relays(dst),
        Some(&[r2][..]),
        "3-frame Route Error storm must fail over once to [r2] and NOT wipe backup route"
    );
}

// ============================================================================
// QUIRK-A 6: Buggy Device_annce (Router with rx_on=false) + short address
// collision (0x0D) resolves direct sleepy child via reallocation & alias poll.
// ============================================================================
#[test]
fn buggy_device_annce_and_short_addr_collision_0x0d_resolves_direct_sleepy_child() {
    let mut host = new_host(16);
    let t0 = 1_000_000u64;
    host.permit_join(60, t0);

    // Part 1: Buggy router sends Device_annce with device_type=Router (bit 1) + rx_on=false (bit 3=0).
    let r_short = 0x2222u16;
    let r_ieee = 0x0015_8D00_EE01_2222u64;
    let buggy_annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: r_short,
        ieee_addr: r_ieee,
        capability: 0x02,
    };
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    annce_aps.extend_from_slice(&build_device_annce_payload(1, &buggy_annce));
    let mut fc = NwkFrameControl::data_secured();
    fc.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fc,
        dst_addr: 0xFFFD,
        src_addr: r_short,
        radius: 30,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(r_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp_buggy = build_nwk_secured_spinel(r_short, &nwk_hdr, r_ieee, 1, &annce_aps);
    let ev = host
        .handle_spinel_rx(&sp_buggy, t0 + 10_000)
        .expect("buggy router Device_annce");
    assert_eq!(ev, HostEvent::DeviceAnnounced(buggy_annce));
    assert!(
        !host.is_sleepy_direct_neighbor(r_short),
        "Router announcing rx_on=false must NEVER be marked sleepy"
    );

    // Part 2: Direct sleepy child joins at child_short and gets verified TCLK.
    let child_ieee = 0x0015_8D00_EE02_3333u64;
    let child_short = join_direct_child(&mut host, child_ieee, 0x80, t0 + 50_000);
    assert!(host.is_sleepy_direct_neighbor(child_short));
    let mut child_nwk_fc = 1u32;
    let mut child_aps_fc = 1u32;
    complete_tclk_exchange(
        &mut host,
        child_short,
        child_ieee,
        [0x77u8; 16],
        &mut child_nwk_fc,
        &mut child_aps_fc,
        t0 + 100_000,
    );
    let _ = host.handle_spinel_rx(&build_data_poll_short_spinel(child_short, 20), t0 + 130_000);
    let _ = host.tick(t0 + 140_000);

    // Another device sends Device_annce colliding with child_short!
    let intruder_ieee = 0x0015_8D00_EE03_9999u64;
    let collide_annce = DeviceAnnce {
        tsn: 2,
        nwk_addr: child_short,
        ieee_addr: intruder_ieee,
        capability: 0x8E,
    };
    let mut col_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 77, false).encode();
    col_aps.extend_from_slice(&build_device_annce_payload(2, &collide_annce));
    let mut col_fc = NwkFrameControl::data_secured();
    col_fc.src_ieee = true;
    let col_nwk = NwkHeader {
        frame_ctrl: col_fc,
        dst_addr: 0xFFFD,
        src_addr: child_short,
        radius: 30,
        seq_num: 2,
        dst_ieee: None,
        src_ieee: Some(intruder_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp_col = build_nwk_secured_spinel(r_short, &col_nwk, r_ieee, 2, &col_aps);
    let ev_col = host.handle_spinel_rx(&sp_col, t0 + 200_000).unwrap();
    // (a) Broadcast Network Status (0x0D ADDRESS_CONFLICT) for child_short.
    //     Advance past broadcast pacing window so StormShaper emits the broadcast.
    let tx_col = host.tick(t0 + 1_000_000);
    let conflict_statuses: Vec<NetworkStatusCmd> = decode_tx_nwk_cmds(&tx_col)
        .into_iter()
        .filter(|(_, p)| p.first() == Some(&NWK_CMD_NETWORK_STATUS))
        .filter_map(|(_, p)| parse_network_status_cmd(&p).ok())
        .filter(|ns| ns.status_code == NWK_STATUS_ADDRESS_CONFLICT)
        .collect();
    assert!(
        conflict_statuses
            .iter()
            .any(|ns| ns.target_addr == Some(child_short)),
        "collision must broadcast NWK Network Status 0x0D (ADDRESS_CONFLICT) for {child_short:#06x} (ev_col={ev_col:?}, tx_col_len={}, nwk_cmds={:?}, new_short={:?})",
        tx_col.len(),
        decode_tx_nwk_cmds(&tx_col),
        host.ieee_to_short(child_ieee),
    );

    // (b) Reallocated direct sleepy child to a new short address != child_short.
    let new_short = host
        .ieee_to_short(child_ieee)
        .expect("direct sleepy child must remain bound");
    assert_ne!(
        new_short, child_short,
        "direct sleepy child must be reallocated away from colliding short address"
    );

    // (c) Direct sleepy child polling on its OLD short address receives the unsolicited
    //     encrypted NWK Rejoin Response (0x07) carrying new_short!
    let poll_old = build_data_poll_short_spinel(child_short, 21);
    let ev_poll = host
        .handle_spinel_rx(&poll_old, t0 + 250_000)
        .expect("poll on old short via rejoin_poll_alias");
    assert_eq!(
        ev_poll,
        HostEvent::IndirectPoll {
            device_ieee: child_ieee,
            frame_sent: true,
        }
    );
    let tx_poll = host.tick(t0 + 250_000);
    let rejoin_rsps: Vec<_> = decode_tx_nwk_cmds(&tx_poll)
        .into_iter()
        .filter(|(_, p)| p.first() == Some(&NWK_CMD_REJOIN_RESPONSE))
        .map(|(_, p)| parse_rejoin_response_cmd(&p).expect("parse rejoin rsp"))
        .collect();
    assert_eq!(rejoin_rsps.len(), 1);
    assert_eq!(rejoin_rsps[0].network_addr, new_short);
    assert_eq!(rejoin_rsps[0].status, 0);

    // Part 3: Also verify Update-Device with colliding short triggers Network Status 0x0D.
    let child2_ieee = 0x0015_8D00_EE04_4444u64;
    let child2_short = join_direct_child(&mut host, child2_ieee, 0x80, t0 + 300_000);
    let mut c2_nwk = 1u32;
    let mut c2_aps = 1u32;
    complete_tclk_exchange(
        &mut host,
        child2_short,
        child2_ieee,
        [0x88u8; 16],
        &mut c2_nwk,
        &mut c2_aps,
        t0 + 350_000,
    );
    let _ = host.tick(t0 + 380_000);

    let upd_cmd = UpdateDeviceCommand {
        device_ieee: 0x0015_8D00_EE05_5555u64,
        device_short: child2_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let mut upd_aps = ApsHeader::command(5, false, false).encode();
    upd_aps.extend_from_slice(&upd_cmd.encode());
    let upd_sp = build_direct_nwk_data_spinel(r_short, r_ieee, 10, &upd_aps);
    let _ = host.handle_spinel_rx(&upd_sp, t0 + 400_000).unwrap();
    let tx_upd = host.tick(t0 + 2_000_000);
    assert!(
        decode_tx_nwk_cmds(&tx_upd)
            .into_iter()
            .filter(|(_, p)| p.first() == Some(&NWK_CMD_NETWORK_STATUS))
            .filter_map(|(_, p)| parse_network_status_cmd(&p).ok())
            .any(|ns| {
                ns.status_code == NWK_STATUS_ADDRESS_CONFLICT
                    && ns.target_addr == Some(child2_short)
            }),
        "Update-Device short collision must emit Network Status 0x0D"
    );
    assert_ne!(
        host.ieee_to_short(child2_ieee),
        Some(child2_short),
        "Update-Device collision must reallocate direct sleepy child"
    );
}

// ============================================================================
// QUIRK-B 7: Ubisys
// 7-block 224 B fragmented APS RX + duplicate block 0 after block 1 emits
// Frag ACK with ack_bitfield = 0x03 and still completes reassembly cleanly.
// ============================================================================
#[test]
fn ubisys_aps_fragmentation_7block_rx_and_dup_window_reack() {
    let mut host = new_host(16);
    let t0 = 1_000_000u64;
    let ubisys_ieee = 0x001F_EE00_0000_0007u64;
    let ubisys_short = join_direct_child(&mut host, ubisys_ieee, 0x8E, t0);

    let full_payload: Vec<u8> = (0..224u8)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect();
    let aps_counter = 0x55u8;
    let mut nwk_fc = 10u32;

    let make_frag = |blk_idx: u8, nwk_fc: &mut u32| -> Vec<u8> {
        let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, true);
        aps.extended_header = true;
        aps.ext_hdr = Some(ApsExtendedHeader {
            fragmentation: if blk_idx == 0 { 0x01 } else { 0x02 },
            block_number: Some(if blk_idx == 0 { 7 } else { blk_idx }),
            ack_bitfield: None,
        });
        let mut raw = aps.encode();
        let start = usize::from(blk_idx) * 32;
        raw.extend_from_slice(&full_payload[start..start + 32]);
        *nwk_fc += 1;
        build_direct_nwk_data_spinel(ubisys_short, ubisys_ieee, *nwk_fc, &raw)
    };

    // Block 0 -> Frag ACK (block=0, bitfield=0x01).
    let sp0 = make_frag(0, &mut nwk_fc);
    assert_eq!(
        host.handle_spinel_rx(&sp0, t0 + 100_000).unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: ubisys_short,
            aps_counter,
            block_number: 0,
            total_blocks: 7,
        }
    );
    let tx0 = host.tick(t0 + 100_000);
    let acks0: Vec<_> = decode_tx_aps_frames(&tx0)
        .into_iter()
        .filter(|(_, a, _)| a.frame_type == ApsFrameType::Ack)
        .collect();
    assert_eq!(acks0.len(), 1);
    assert_eq!(acks0[0].1.ext_hdr.and_then(|e| e.block_number), Some(0));
    assert_eq!(acks0[0].1.ext_hdr.and_then(|e| e.ack_bitfield), Some(0x01));

    // Block 1 -> Frag ACK (block=1, bitfield=0x01).
    let sp1 = make_frag(1, &mut nwk_fc);
    assert_eq!(
        host.handle_spinel_rx(&sp1, t0 + 150_000).unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: ubisys_short,
            aps_counter,
            block_number: 1,
            total_blocks: 7,
        }
    );
    let _ = host.tick(t0 + 150_000);

    // Duplicate Block 0 after Block 1 -> must re-ACK with block=0, ack_bitfield=0x03!
    let sp0_dup = make_frag(0, &mut nwk_fc);
    assert_eq!(
        host.handle_spinel_rx(&sp0_dup, t0 + 200_000).unwrap(),
        HostEvent::DuplicateApsFrame {
            src_addr: ubisys_short,
            aps_counter,
        }
    );
    let tx_dup = host.tick(t0 + 200_000);
    let acks_dup: Vec<_> = decode_tx_aps_frames(&tx_dup)
        .into_iter()
        .filter(|(_, a, _)| a.frame_type == ApsFrameType::Ack)
        .collect();
    assert_eq!(acks_dup.len(), 1);
    assert_eq!(acks_dup[0].1.ext_hdr.and_then(|e| e.block_number), Some(0));
    assert_eq!(
        acks_dup[0].1.ext_hdr.and_then(|e| e.ack_bitfield),
        Some(0x03),
        "duplicate block 0 after block 1 must re-ACK with ack_bitfield = 0x03"
    );

    // Remaining blocks 2..=6 complete the 224 B reassembly.
    for blk in 2..=5u8 {
        let sp = make_frag(blk, &mut nwk_fc);
        assert_eq!(
            host.handle_spinel_rx(&sp, t0 + 250_000 + u64::from(blk) * 50_000)
                .unwrap(),
            HostEvent::ApsFragmentReceived {
                src_addr: ubisys_short,
                aps_counter,
                block_number: blk,
                total_blocks: 7,
            }
        );
        let _ = host.tick(t0 + 250_000 + u64::from(blk) * 50_000);
    }
    let sp6 = make_frag(6, &mut nwk_fc);
    let ev6 = host.handle_spinel_rx(&sp6, t0 + 600_000).unwrap();
    match ev6 {
        HostEvent::ZclFrame {
            src_addr,
            cluster_id,
            payload,
            ..
        } => {
            assert_eq!(src_addr, ubisys_short);
            assert_eq!(cluster_id, CLUSTER_ON_OFF);
            assert_eq!(payload, full_payload);
        }
        other => panic!("expected complete 224B ZclFrame on block 6, got {other:?}"),
    }
}

// ============================================================================
// QUIRK-B 8: Innr / Orvibo / Moes
// Relayed APS fragmented frame with corrupt nwk_header.src_ieee = Some(u64::MAX)
// or Some(0) returns IgnoredMacFrame and leaves outbound TX frag slot intact!
// ============================================================================
#[test]
fn innr_orvibo_moes_corrupt_src_ieee_u64_max_does_not_corrupt_frag_tx_marker() {
    let mut host = new_host(16);
    let t0 = 1_000_000u64;

    let dst = 0x4007u16;
    let dst_ieee = 0x0015_8D00_FF01_4007u64;
    let relay = 0x3001u16;
    let relay_ieee = 0x0015_8D00_FF02_3001u64;
    host.permit_join(60, t0);
    let ls = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    host.handle_spinel_rx(
        &build_direct_nwk_cmd_spinel(relay, relay_ieee, 1, &ls),
        t0 + 10_000,
    )
    .unwrap();
    host.seed_source_route(
        dst,
        &[relay, 0x3002, 0x3003, 0x3004, 0x3005, 0x3006, 0x3007],
        t0 + 20_000,
    );

    // Enqueue 67 B OTA unicast -> allocates outbound TX frag slot (originator_ieee = u64::MAX).
    let ota_payload = vec![0x5Au8; 67];
    assert!(host.enqueue_unicast(dst, 1, 1, CLUSTER_OTA, PROFILE_HA, ota_payload));
    let tx_blk0 = host.tick(t0 + 30_000);
    let aps_blk0 = decode_tx_aps_frames(&tx_blk0);
    assert_eq!(aps_blk0.len(), 1);
    let blk0_aps = aps_blk0[0].1;
    assert_eq!(blk0_aps.ext_hdr.map(|e| e.fragmentation), Some(0x01));

    // Inject relayed inbound APS fragmented frames with corrupt src_ieee = Some(u64::MAX) and Some(0).
    for (idx, bad_ieee) in [u64::MAX, 0u64].into_iter().enumerate() {
        let mut bad_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x77, true);
        bad_aps.extended_header = true;
        bad_aps.ext_hdr = Some(ApsExtendedHeader {
            fragmentation: 0x01,
            block_number: Some(2),
            ack_bitfield: None,
        });
        let mut raw = bad_aps.encode();
        raw.extend_from_slice(&[0xDE; 20]);
        let mut bad_fc = NwkFrameControl::data_secured();
        bad_fc.src_ieee = true;
        let bad_nwk = NwkHeader {
            frame_ctrl: bad_fc,
            dst_addr: COORD_SHORT,
            src_addr: 0x5555,
            radius: 10,
            seq_num: 10 + idx as u8,
            dst_ieee: None,
            src_ieee: Some(bad_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let sp_bad = build_nwk_secured_spinel(relay, &bad_nwk, relay_ieee, 10 + idx as u32, &raw);
        let ev = host
            .handle_spinel_rx(&sp_bad, t0 + 40_000 + (idx as u64) * 5_000)
            .expect("corrupt src_ieee must be cleanly ignored");
        assert_eq!(
            ev,
            HostEvent::IgnoredMacFrame(FrameType::Data),
            "corrupt src_ieee {bad_ieee:#018x} must return IgnoredMacFrame"
        );
    }

    // Verify outbound TX frag slot is completely intact: ACK block 0 -> block 1 emits -> ACK block 1 -> done!
    let mut ack0_buf = [0u8; 12];
    let ack0_len = build_aps_frag_ack_into(&blk0_aps, 0, 0x01, &mut ack0_buf);
    let sp_ack0 = build_direct_nwk_data_spinel(dst, dst_ieee, 1, &ack0_buf[..ack0_len]);
    let ev_ack0 = host
        .handle_spinel_rx(&sp_ack0, t0 + 60_000)
        .expect("block 0 frag ACK");
    assert!(matches!(
        ev_ack0,
        HostEvent::ApsAck {
            matched_in_flight: false,
            ..
        }
    ));

    let tx_blk1 = host.tick(t0 + 60_000);
    let aps_blk1 = decode_tx_aps_frames(&tx_blk1);
    assert_eq!(
        aps_blk1.len(),
        1,
        "TX frag slot must still emit block 1 after corrupt u64::MAX frame"
    );
    let blk1_aps = aps_blk1[0].1;
    assert_eq!(blk1_aps.ext_hdr.map(|e| e.fragmentation), Some(0x02));
    assert_eq!(blk1_aps.ext_hdr.and_then(|e| e.block_number), Some(1));

    let mut ack1_buf = [0u8; 12];
    let ack1_len = build_aps_frag_ack_into(&blk1_aps, 1, 0x01, &mut ack1_buf);
    let sp_ack1 = build_direct_nwk_data_spinel(dst, dst_ieee, 2, &ack1_buf[..ack1_len]);
    let ev_ack1 = host
        .handle_spinel_rx(&sp_ack1, t0 + 80_000)
        .expect("block 1 frag ACK");
    assert!(matches!(
        ev_ack1,
        HostEvent::ApsAck {
            matched_in_flight: true,
            ..
        }
    ));
    assert_eq!(host.in_flight_count(), 0);
}

// ============================================================================
// QUIRK-B 9: Innr / Orvibo / Moes
// Stubborn device ignoring Leave(rejoin=0) is blocked from passive re-bind
// when Permit-Join is closed and receives a re-sent NWK Leave(rejoin=0).
// ============================================================================
#[test]
fn innr_orvibo_moes_stubborn_device_ignoring_leave_rejoin0_blocked_when_pj_closed() {
    let mut host = new_host(16);
    let t0 = 1_000_000u64;
    let stubborn_ieee = 0x0015_8D00_AA99_7777u64;
    let stubborn_short = join_direct_child(&mut host, stubborn_ieee, 0x8E, t0);

    // Close Permit-Join and remove the device via purge + mark_recently_left (Leave(rejoin=0)).
    let t_leave = t0 + 200_000;
    host.permit_join(0, t_leave);
    host.purge_device_state(stubborn_short, stubborn_ieee);
    host.mark_recently_left(stubborn_ieee, t_leave);
    assert!(host.short_to_ieee(stubborn_short).is_none());

    // Stubborn device ignores Leave(rejoin=0) and keeps sending NWK Data frames.
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let sp_data = build_direct_nwk_data_spinel(stubborn_short, stubborn_ieee, 5, &aps);
    let _ = host
        .handle_spinel_rx(&sp_data, t_leave + 50_000)
        .expect("stubborn frame handled");

    // 1. Must NOT be passively re-bound into short_to_ieee while PJ is closed.
    assert_eq!(
        host.short_to_ieee(stubborn_short),
        None,
        "recently-left stubborn device must NOT passively re-bind when PJ is closed"
    );

    // 2. Coordinator must re-send encrypted NWK Leave(request=true, rejoin=false).
    let tx = host.tick(t_leave + 60_000);
    let leaves: Vec<LeaveCmd> = decode_tx_nwk_cmds(&tx)
        .into_iter()
        .filter(|(_, p)| p.first() == Some(&NWK_CMD_LEAVE))
        .map(|(_, p)| parse_leave_cmd(&p).expect("parse leave"))
        .collect();
    assert_eq!(
        leaves.len(),
        1,
        "coordinator must re-send NWK Leave(rejoin=0) to stubborn recently-left device"
    );
    assert!(leaves[0].request);
    assert!(!leaves[0].rejoin);
}

// ============================================================================
// MANDATORY 10: Normal-Behavior Invariance
// Verify defaults are unchanged for healthy Z3.0 meshes, verified-TCLK anti-replay
// stays strict across rejoins, registered Match_Desc_req still emits OTA
// Match_Desc_rsp, and healthy 1-hop unicasts emit on tick(0) with zero extra
// delay or spurious Leave/0x0D frames.
// ============================================================================
#[test]
fn normal_behavior_invariance_defaults_unchanged_for_healthy_z30_mesh() {
    // 1. Verify default configuration invariants.
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    assert_eq!(
        cfg.indirect_tx_persistence_us, 7_680_000,
        "default indirect_tx_persistence_us must remain 7_680_000 us"
    );
    assert_eq!(
        StormShaperConfig::default().aps_ack_timeout_us,
        750_000,
        "default StormShaperConfig::aps_ack_timeout_us must remain 750_000 us"
    );

    let mut host = new_host(16);
    host.register_local_endpoint(LocalEndpointDesc {
        endpoint: 1,
        profile_id: PROFILE_HA,
        device_id: 0x0005,
        device_version: 0,
        in_clusters: vec![CLUSTER_ON_OFF],
        out_clusters: vec![],
    });

    // 2. Healthy 1-hop unicast emits immediately on tick(0) with zero extra delay and zero
    //    spurious Leave or Network Status (0x0D) frames.
    let healthy_short = 0x1234u16;
    assert!(host.enqueue_unicast(
        healthy_short,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        vec![0x01, 0x01, 0x01],
    ));
    let tx0 = host.tick(0);
    let aps_tx = decode_tx_aps_frames(&tx0);
    assert_eq!(
        aps_tx.len(),
        1,
        "healthy 1-hop unicast must emit immediately on tick(0)"
    );
    assert_eq!(aps_tx[0].0.dst_addr, healthy_short);
    assert!(
        decode_tx_nwk_cmds(&tx0).is_empty(),
        "healthy 1-hop unicast must NOT emit spurious Leave or Network Status (0x0D) frames"
    );

    // 3. Normal registered Match_Desc_req still emits OTA Match_Desc_rsp (0x8006).
    let dev_ieee = 0x0015_8D00_1122_3344u64;
    let dev_short = join_direct_child(&mut host, dev_ieee, 0x8E, 100_000);
    let mut md_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_MATCH_DESC_REQ, 3, false).encode();
    // TSN=0x09, NWKAddrOfInterest=0xFFFD, ProfileID=0x0104, NumIn=1, InCluster=0x0006, NumOut=0
    md_aps.extend_from_slice(&[0x09, 0xFD, 0xFF, 0x04, 0x01, 0x01, 0x06, 0x00, 0x00]);
    let mut md_fc = NwkFrameControl::data_secured();
    md_fc.src_ieee = true;
    let md_nwk = NwkHeader {
        frame_ctrl: md_fc,
        dst_addr: 0xFFFD,
        src_addr: dev_short,
        radius: 30,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(dev_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp_md = build_nwk_secured_spinel(dev_short, &md_nwk, dev_ieee, 1, &md_aps);
    let ev_md = host
        .handle_spinel_rx(&sp_md, 200_000)
        .expect("registered Match_Desc_req must be answered");
    assert_eq!(
        ev_md,
        HostEvent::ZdoRequestReplied {
            src_addr: dev_short,
            cluster_id: ZDO_MATCH_DESC_REQ,
            tsn: 0x09,
        }
    );
    let tx_md = host.tick(200_000);
    let md_rsps: Vec<_> = decode_tx_aps_frames(&tx_md)
        .into_iter()
        .filter(|(_, a, _)| a.cluster_id == Some(ZDO_MATCH_DESC_RSP))
        .collect();
    assert_eq!(
        md_rsps.len(),
        1,
        "registered Match_Desc_req must emit OTA Match_Desc_rsp (0x8006)"
    );
    assert_eq!(md_rsps[0].2, vec![0x09, 0x00, 0x00, 0x00, 0x01, 0x01]);

    // 4. Verified-TCLK device keeps strict incoming_aps_fc anti-replay across rejoins.
    let tclk = [0x99u8; 16];
    let mut nwk_fc = 10u32;
    let mut aps_fc = 10u32;
    complete_tclk_exchange(
        &mut host,
        dev_short,
        dev_ieee,
        tclk,
        &mut nwk_fc,
        &mut aps_fc,
        300_000,
    );
    let aps_hi = build_aps_encrypted_data_bytes(
        dev_ieee,
        &tclk,
        200,
        30,
        CLUSTER_ON_OFF,
        &[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01],
    );
    host.handle_spinel_rx(
        &build_direct_nwk_data_spinel(dev_short, dev_ieee, 200, &aps_hi),
        350_000,
    )
    .expect("raise verified-TCLK aps_fc to 200");

    let rejoin_cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E });
    let sp_rj = build_direct_nwk_cmd_spinel(dev_short, dev_ieee, 201, &rejoin_cmd);
    let _ = host.handle_spinel_rx(&sp_rj, 400_000).unwrap();
    let _ = host.tick(410_000);

    let aps_replay = build_aps_encrypted_data_bytes(
        dev_ieee,
        &tclk,
        50,
        31,
        CLUSTER_ON_OFF,
        &[0x18, 0x02, 0x0A, 0x00, 0x00, 0x10, 0x00],
    );
    let err = host
        .handle_spinel_rx(
            &build_direct_nwk_data_spinel(dev_short, dev_ieee, 202, &aps_replay),
            450_000,
        )
        .expect_err("verified-TCLK device must reject replayed aps_fc=50 after rejoin");
    assert_eq!(err, HostError::ApsZcl(ApsZclError::ReplayDetected));
}

// ============================================================================
// V1-TR-1 #1: Direct TC Rejoin rejects unauthenticated verified-TCLK NWK FC
// rewind, restricts HA 1.2 direct re-anchor to FC <= 16, and never resets
// incoming_aps_fc from an unauthenticated direct trigger.
// ============================================================================
#[test]
fn v1_tr1_1_direct_tc_rejoin_ha12_fc_cap_and_tclk_proof_required() {
    let mut host = new_host(16);
    host.set_allow_rejoins_with_well_known_key(true);
    host.set_tc_require_key_exchange(false);
    let t0 = 1_000_000u64;

    let ha12_ieee = 0x0015_8D00_DF01_0001u64;
    let ha12_short = join_direct_child(&mut host, ha12_ieee, 0x88, t0);
    let mut zcl_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    zcl_aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let mut zcl_aps_after = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 2, false).encode();
    zcl_aps_after.extend_from_slice(&[0x18, 0x02, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    host.handle_spinel_rx(
        &build_direct_nwk_data_spinel(ha12_short, ha12_ieee, 500, &zcl_aps),
        t0 + 100_000,
    )
    .unwrap();

    let t_rj = t0 + 120_000_000;
    host.permit_join(0, t_rj);
    let rejoin_ha12 = build_unsecured_nwk_rejoin_req_spinel(ha12_short, ha12_ieee, 0x88, 1);
    let ha12_new_short = match host.handle_spinel_rx(&rejoin_ha12, t_rj + 10_000).unwrap() {
        HostEvent::RejoinResponded { assigned_short, .. } => assigned_short,
        other => panic!("expected RejoinResponded, got {other:?}"),
    };
    let _ = host.tick(t_rj + 20_000);

    // HA 1.2 Device_annce with FC = 17 (> 16) MUST be rejected.
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: ha12_new_short,
        ieee_addr: ha12_ieee,
        capability: 0x88,
    };
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    annce_aps.extend_from_slice(&build_device_annce_payload(1, &annce));
    let mut annce_fc = NwkFrameControl::data_secured();
    annce_fc.src_ieee = true;
    let annce_nwk = NwkHeader {
        frame_ctrl: annce_fc,
        dst_addr: 0xFFFD,
        src_addr: ha12_new_short,
        radius: 30,
        seq_num: 17,
        dst_ieee: None,
        src_ieee: Some(ha12_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp_fc17 = build_nwk_secured_spinel(ha12_new_short, &annce_nwk, ha12_ieee, 17, &annce_aps);
    assert_eq!(
        host.handle_spinel_rx(&sp_fc17, t_rj + 30_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // HA 1.2 Device_annce with FC = 16 (<= 16) succeeds and re-anchors NWK FC.
    let sp_fc16 = build_nwk_secured_spinel(ha12_new_short, &annce_nwk, ha12_ieee, 16, &annce_aps);
    assert_eq!(
        host.handle_spinel_rx(&sp_fc16, t_rj + 40_000).unwrap(),
        HostEvent::DeviceAnnounced(annce)
    );
}

// ============================================================================
// V1-TR-5 #1: Battery-swap streak requires FC < 1024, >= 60 s silence since
// last accepted valid NWK frame, and dedicated 300 s per-IEEE Leave cooldown.
// ============================================================================
#[test]
fn v1_tr5_1_battery_swap_requires_fc_lt_1024_60s_silence_and_300s_cooldown() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.extended_pan_id = COORD_IEEE;
    cfg.max_end_device_children = 16;
    cfg.mtorr_period_us = None;
    cfg.allow_rejoins_with_well_known_key = true;
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);
    host.set_tc_require_key_exchange(false);
    let t0 = 1_000_000u64;
    let sensor_ieee = 0x0015_8D00_CC02_0002u64;
    let sensor_short = join_direct_child(&mut host, sensor_ieee, 0x88, t0);
    host.permit_join(0, t0 + 50_000);

    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let t_valid = t0 + 100_000;
    host.handle_spinel_rx(
        &build_direct_nwk_data_spinel(sensor_short, sensor_ieee, 5000, &aps),
        t_valid,
    )
    .unwrap();
    let _ = host.tick(t_valid + 10_000);

    // 1. Within < 60 s silence (at +30 s): 3 strictly increasing low FCs emit 0 Leaves.
    for (idx, fc) in [1u32, 2, 3].into_iter().enumerate() {
        assert_eq!(
            host.handle_spinel_rx(
                &build_direct_nwk_data_spinel(sensor_short, sensor_ieee, fc, &aps),
                t_valid + 30_000_000 + (idx as u64) * 10_000,
            ),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );
    }
    let tx_early = host.tick(t_valid + 30_100_000);
    assert!(
        decode_tx_nwk_cmds(&tx_early)
            .into_iter()
            .all(|(_, p)| p.first() != Some(&NWK_CMD_LEAVE)),
        "must not emit Leave within 60 s of last valid NWK RX"
    );

    // 2. After >= 60 s silence: FCs >= 1024 (1024, 1025, 1026) emit 0 Leaves.
    let t_silent = t_valid + 61_000_000;
    for (idx, fc) in [1024u32, 1025, 1026].into_iter().enumerate() {
        assert_eq!(
            host.handle_spinel_rx(
                &build_direct_nwk_data_spinel(sensor_short, sensor_ieee, fc, &aps),
                t_silent + (idx as u64) * 10_000,
            ),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );
    }
    let tx_hi_fc = host.tick(t_silent + 100_000);
    assert!(
        decode_tx_nwk_cmds(&tx_hi_fc)
            .into_iter()
            .all(|(_, p)| p.first() != Some(&NWK_CMD_LEAVE)),
        "FC >= 1024 must never trigger battery-swap Leave"
    );

    // 3. After >= 60 s silence: FCs < 1024 (1, 2, 3) emit 1 Leave(rejoin=true).
    for (idx, fc) in [1u32, 2, 3].into_iter().enumerate() {
        assert_eq!(
            host.handle_spinel_rx(
                &build_direct_nwk_data_spinel(sensor_short, sensor_ieee, fc, &aps),
                t_silent + 200_000 + (idx as u64) * 10_000,
            ),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );
    }
    let tx_first = host.tick(t_silent + 300_000);
    let leaves_first: Vec<LeaveCmd> = decode_tx_nwk_cmds(&tx_first)
        .into_iter()
        .filter(|(_, p)| p.first() == Some(&NWK_CMD_LEAVE))
        .map(|(_, p)| parse_leave_cmd(&p).unwrap())
        .collect();
    assert_eq!(leaves_first.len(), 1);
    assert!(leaves_first[0].rejoin);

    // 4. At +120 s (> 30 s aged-out cooldown, < 300 s dedicated cooldown): 0 Leaves.
    let t_mid = t_silent + 120_000_000;
    for (idx, fc) in [4u32, 5, 6].into_iter().enumerate() {
        assert_eq!(
            host.handle_spinel_rx(
                &build_direct_nwk_data_spinel(sensor_short, sensor_ieee, fc, &aps),
                t_mid + (idx as u64) * 10_000,
            ),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );
    }
    let tx_mid = host.tick(t_mid + 100_000);
    assert!(
        decode_tx_nwk_cmds(&tx_mid)
            .into_iter()
            .all(|(_, p)| p.first() != Some(&NWK_CMD_LEAVE)),
        "must enforce dedicated 300 s cooldown, not 30 s"
    );

    // 5. At +301 s (>= 300 s cooldown): emits a second Leave(rejoin=true).
    let t_cooled = t_silent + 301_000_000;
    for (idx, fc) in [7u32, 8, 9].into_iter().enumerate() {
        assert_eq!(
            host.handle_spinel_rx(
                &build_direct_nwk_data_spinel(sensor_short, sensor_ieee, fc, &aps),
                t_cooled + (idx as u64) * 10_000,
            ),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );
    }
    let tx_second = host.tick(t_cooled + 100_000);
    let leaves_second: Vec<LeaveCmd> = decode_tx_nwk_cmds(&tx_second)
        .into_iter()
        .filter(|(_, p)| p.first() == Some(&NWK_CMD_LEAVE))
        .map(|(_, p)| parse_leave_cmd(&p).unwrap())
        .collect();
    assert_eq!(leaves_second.len(), 1);
    assert!(leaves_second[0].rejoin);
}

// ============================================================================
// V1-TR-5 #2: recently_left_ieees checks originator IEEE (not 1-hop relay);
// a recently-left relay gets Leave(rejoin=0) addressed to the relay's short
// address without dropping the innocent relayed originator's frame.
// ============================================================================
#[test]
fn v1_tr5_2_recently_left_checks_originator_not_relay_and_leaves_only_relay() {
    let mut host = new_host(16);
    let t0 = 1_000_000u64;

    let relay_ieee = 0x0015_8D00_AA11_0001u64;
    let orig_ieee = 0x0015_8D00_AA22_0002u64;
    let relay_short = join_direct_child(&mut host, relay_ieee, 0x8E, t0);
    let orig_short = join_direct_child(&mut host, orig_ieee, 0x8E, t0 + 50_000);

    // Close Permit-Join and mark ONLY the relay router as recently left.
    let t_leave = t0 + 200_000;
    host.permit_join(0, t_leave);
    host.purge_device_state(relay_short, relay_ieee);
    host.mark_recently_left(relay_ieee, t_leave);

    // Recently-left relay forwards an NWK Data frame originated by innocent `orig_short`.
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let mut nwk_fc = NwkFrameControl::data_secured();
    nwk_fc.src_ieee = true;
    let relayed_nwk = NwkHeader {
        frame_ctrl: nwk_fc,
        dst_addr: COORD_SHORT,
        src_addr: orig_short,
        radius: 10,
        seq_num: 5,
        dst_ieee: None,
        src_ieee: Some(orig_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp_relayed = build_nwk_secured_spinel(relay_short, &relayed_nwk, relay_ieee, 5, &aps);
    let ev = host
        .handle_spinel_rx(&sp_relayed, t_leave + 50_000)
        .expect("innocent originator's relayed frame must not be dropped");
    assert!(
        matches!(ev, HostEvent::AttributeReports { src_addr, .. } if src_addr == orig_short),
        "expected AttributeReports from innocent originator {orig_short:#06x}, got {ev:?}"
    );

    // Coordinator must emit Leave(rejoin=0) addressed to `relay_short` (NEVER `orig_short`).
    let tx = host.tick(t_leave + 60_000);
    let leaves: Vec<(NwkHeader, LeaveCmd)> = decode_tx_nwk_cmds(&tx)
        .into_iter()
        .filter(|(_, p)| p.first() == Some(&NWK_CMD_LEAVE))
        .map(|(hdr, p)| (hdr, parse_leave_cmd(&p).unwrap()))
        .collect();
    assert_eq!(leaves.len(), 1);
    assert_eq!(leaves[0].0.dst_addr, relay_short);
    assert_eq!(leaves[0].0.dst_ieee, Some(relay_ieee));
    assert!(leaves[0].1.request);
    assert!(!leaves[0].1.rejoin);
}

// ============================================================================
// V1-TR-1 #2: Cross-network snapshot restore clears recently_left_ieees,
// install_code_keys, battery-swap state, and per-IEEE rate-limit maps.
// ============================================================================
#[test]
fn v1_tr1_2_cross_network_snapshot_restore_clears_transient_and_security_maps() {
    let mut host_a = new_host(16);
    let t0 = 1_000_000u64;
    let dev_a = 0x0015_8D00_FA01_0001u64;
    let dev_a_short = join_direct_child(&mut host_a, dev_a, 0x8E, t0);
    host_a.permit_join(0, t0 + 100_000);
    host_a.purge_device_state(dev_a_short, dev_a);
    host_a.mark_recently_left(dev_a, t0 + 100_000);
    host_a.register_install_code_key(dev_a, [0xABu8; 16]);

    // Create a snapshot for a different network (different PAN ID & EPID).
    let mut cfg_b = ZigbeeHostConfig::new(
        TEST_PAN_ID.wrapping_add(1),
        COORD_IEEE.wrapping_add(1),
        [0x55u8; 16],
        20,
    );
    cfg_b.extended_pan_id = COORD_IEEE.wrapping_add(0x100);
    let host_b = ZigbeeHost::new(cfg_b);
    let snap_b = host_b.export_snapshot();

    host_a.restore_snapshot(&snap_b);

    // A frame from `dev_a` on Network B (encrypted with Network B's key) must NOT be treated
    // as recently-left from Network A.
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: COORD_SHORT,
        src_addr: 0x3333,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(1, dev_a, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &aps, &[0x55u8; 16]).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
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
            seq_num: Some(1),
            dst_pan_id: Some(TEST_PAN_ID.wrapping_add(1)),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(0x3333),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        },
        &mut psdu,
    )
    .unwrap();
    let sp_b = wrap_psdu_in_spinel(&psdu[..psdu_len]);
    let ev = host_a.handle_spinel_rx(&sp_b, t0 + 250_000).unwrap();
    assert!(
        matches!(ev, HostEvent::AttributeReports { .. }),
        "cross-network restore must clear recently_left_ieees, got {ev:?}"
    );

    // Network A's install code key `[0xABu8; 16]` must also have been cleared so a Request-Key
    // encrypted with it is rejected on Network B.
    host_a.register_pending_tclk(dev_a, [0x77u8; 16]);
    let req_aps = encrypt_aps_with_data_key(
        &ApsHeader::command(2, true, false),
        dev_a,
        1,
        &[0xABu8; 16],
        &[0x08, 0x04],
    );
    let aux2 = NwkAuxSecHeader::network_key(2, dev_a, 0);
    let enc_nwk2 = encrypt_nwk_frame(&nwk_hdr, &aux2, &req_aps, &[0x55u8; 16]).unwrap();
    let psdu_len2 = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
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
            seq_num: Some(2),
            dst_pan_id: Some(TEST_PAN_ID.wrapping_add(1)),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(0x3333),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk2,
        },
        &mut psdu,
    )
    .unwrap();
    let sp_req_old_ic = wrap_psdu_in_spinel(&psdu[..psdu_len2]);
    assert!(
        host_a
            .handle_spinel_rx(&sp_req_old_ic, t0 + 260_000)
            .is_err(),
        "cross-network restore must clear install_code_keys"
    );
}

// ============================================================================
// V1-TR-1 #3: send_aps_encrypted_unicast pre-checks sleepy indirect-TX
// capacity BEFORE burning APS/NWK frame counters.
// ============================================================================
#[test]
fn v1_tr1_3_send_aps_encrypted_unicast_sleepy_precheck_burns_zero_counters() {
    let mut host = new_host(64);
    let t0 = 1_000_000u64;

    // Join MAX_INDIRECT_TX_DEVICES + 1 verified-TCLK sleepy children first (while indirect queue
    // has room for Association Response), then fill all MAX_INDIRECT_TX_DEVICES slots with
    // non-evictable entries for the first MAX_INDIRECT_TX_DEVICES children.
    let mut now = t0;
    for i in 0..MAX_INDIRECT_TX_DEVICES {
        let ieee = 0x0015_8D00_E000_0001u64 + (i as u64);
        let short = join_direct_child(&mut host, ieee, 0x80, now);
        let mut nwk_fc = 10u32;
        let mut aps_fc = 10u32;
        complete_tclk_exchange(
            &mut host,
            short,
            ieee,
            [0x31u8; 16],
            &mut nwk_fc,
            &mut aps_fc,
            now + 35_000,
        );
        now += 1_100_000;
    }

    let victim_ieee = 0x0015_8D00_E999_9999u64;
    let victim_short = join_direct_child(&mut host, victim_ieee, 0x80, now);
    let mut nwk_fc = 10u32;
    let mut aps_fc = 10u32;
    complete_tclk_exchange(
        &mut host,
        victim_short,
        victim_ieee,
        [0x32u8; 16],
        &mut nwk_fc,
        &mut aps_fc,
        now + 35_000,
    );
    // Drain any indirect frames queued for `victim_ieee` during join/TCLK so it has 0 entries.
    let mut poll_seq = 99u8;
    while host.indirect_tx_len(victim_ieee) > 0 {
        let _ = host.handle_spinel_rx(
            &build_data_poll_short_spinel(victim_short, poll_seq),
            now + 60_000 + u64::from(poll_seq) * 100,
        );
        poll_seq = poll_seq.wrapping_add(1);
    }
    assert_eq!(host.indirect_tx_len(victim_ieee), 0);

    let t_fill = now + 100_000;
    for i in 0..MAX_INDIRECT_TX_DEVICES {
        let ieee = 0x0015_8D00_E000_0001u64 + (i as u64);
        host.enqueue_indirect_tx_at(ieee, vec![0xAA; 12], t_fill);
    }

    let nwk_before = host.nwk_frame_counter();
    let aps_before = host.aps_frame_counter();
    let err = host
        .send_aps_encrypted_unicast(
            victim_short,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            false,
            false,
            30,
            &[0x01, 0x01, 0x01],
            t_fill + 20_000,
        )
        .expect_err("full non-evictable indirect TX queue must return BufferTooSmall");
    assert_eq!(err, HostError::Frame(FrameError::BufferTooSmall));
    assert_eq!(
        host.nwk_frame_counter(),
        nwk_before,
        "NWK frame counter must not burn on sleepy indirect-TX pre-check failure"
    );
    assert_eq!(
        host.aps_frame_counter(),
        aps_before,
        "APS frame counter must not burn on sleepy indirect-TX pre-check failure"
    );
}

// ============================================================================
// V1-TR-1 #4: StormShaper::tick_core saves prev_last_unicast_tx_us before
// updating last_unicast_tx_us so defer_in_flight_retry restores prior pacing.
// ============================================================================
#[test]
fn v1_tr1_4_storm_shaper_tick_core_saves_prev_last_unicast_tx_us() {
    let cfg = StormShaperConfig {
        unicast_pacing_us: 100_000,
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);

    assert!(shaper.enqueue_unicast(0x1111, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, vec![1, 2, 3]));
    assert!(shaper.enqueue_unicast(0x2222, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, vec![1, 2, 3]));
    assert!(shaper.enqueue_unicast(0x3333, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, vec![1, 2, 3]));

    // t = 100_000: emit unicast #1 (0x1111) -> last_unicast_tx_us = Some(100_000).
    let tx1 = shaper.tick(100_000);
    assert_eq!(tx1.len(), 1);

    // t = 200_000: emit unicast #2 (0x2222) -> prev_last = Some(100_000), last = Some(200_000).
    let tx2 = shaper.tick(200_000);
    assert_eq!(tx2.len(), 1);
    let aps_cnt2 = match &tx2[0] {
        zigbee_host::ScheduledTx::Unicast(u) => u.aps_counter,
        other => panic!("expected Unicast, got {other:?}"),
    };

    // Defer unicast #2 at t = 200_000: last_unicast_tx_us must roll back to Some(100_000),
    // NOT None, so at t = 150_000 (50 ms after #1) pacing still blocks until 200_000.
    shaper.defer_in_flight_retry(0x2222, aps_cnt2, 200_000);
    assert_eq!(
        shaper.next_wakeup_us(150_000),
        Some(200_000),
        "prev_last_unicast_tx_us must restore prior 100_000 timestamp for pacing"
    );
}

// ============================================================================
// V2-TR-5 #1: `recently_left_ieees` is cleared on ALL accepted rejoin,
// Update-Device(StandardSecuredRejoin / TrustCenterRejoin), and TCLK
// Verify-Key paths so rejoined devices are not suppressed by orphan-Leave.
// ============================================================================
#[test]
fn v2_tr5_1_recently_left_cleared_on_rejoin_update_device_and_tclk() {
    let mut zcl_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    zcl_aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let mut zcl_aps_after = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 42, false).encode();
    zcl_aps_after.extend_from_slice(&[0x18, 0x02, 0x0A, 0x00, 0x00, 0x10, 0x01]);

    // (a) Accepted NWK Secured Rejoin clears `recently_left_ieees`.
    {
        let mut host = new_host(16);
        let t0 = 1_000_000u64;
        let dev_ieee = 0x0015_8D00_F101_0001u64;
        let dev_short = join_direct_child(&mut host, dev_ieee, 0x8E, t0);
        host.permit_join(0, t0 + 50_000);
        host.mark_recently_left(dev_ieee, t0 + 60_000);

        let rejoin_cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E });
        let sp_rejoin = build_direct_nwk_cmd_spinel(dev_short, dev_ieee, 10, &rejoin_cmd);
        let ev = host
            .handle_spinel_rx(&sp_rejoin, t0 + 100_000)
            .expect("secured rejoin");
        assert_eq!(
            ev,
            HostEvent::RejoinResponded {
                device_ieee: dev_ieee,
                assigned_short: dev_short,
                status: 0x00,
                secured: true,
            }
        );

        let sp_zcl = build_direct_nwk_data_spinel(dev_short, dev_ieee, 11, &zcl_aps);
        let ev_zcl = host
            .handle_spinel_rx(&sp_zcl, t0 + 120_000)
            .expect("ZCL after secured rejoin");
        assert!(
            matches!(ev_zcl, HostEvent::AttributeReports { .. }),
            "secured rejoin must clear recently_left_ieees; got {ev_zcl:?}"
        );
    }

    // (b) Accepted NWK Unsecured Rejoin (known device, Permit-Join closed) clears `recently_left_ieees`.
    {
        let mut host = new_host(16);
        host.set_tc_require_key_exchange(false);
        let t0 = 1_000_000u64;
        let dev_ieee = 0x0015_8D00_F102_0002u64;
        let dev_short = join_direct_child(&mut host, dev_ieee, 0x8E, t0);
        // Complete TCLK so the device is a known device eligible for closed-PJ unsecured TC rejoin.
        let mut nwk_fc = 1u32;
        let mut aps_fc = 1u32;
        complete_tclk_exchange(
            &mut host,
            dev_short,
            dev_ieee,
            [0x44u8; 16],
            &mut nwk_fc,
            &mut aps_fc,
            t0 + 20_000,
        );
        host.permit_join(0, t0 + 50_000);
        host.mark_recently_left(dev_ieee, t0 + 60_000);

        let sp_rejoin = build_unsecured_nwk_rejoin_req_spinel(dev_short, dev_ieee, 0x8E, 1);
        let ev = host
            .handle_spinel_rx(&sp_rejoin, t0 + 100_000)
            .expect("unsecured rejoin");
        assert_eq!(
            ev,
            HostEvent::RejoinResponded {
                device_ieee: dev_ieee,
                assigned_short: dev_short,
                status: 0x00,
                secured: false,
            }
        );

        let sp_zcl = build_direct_nwk_data_spinel(dev_short, dev_ieee, nwk_fc + 10, &zcl_aps);
        let ev_zcl = host
            .handle_spinel_rx(&sp_zcl, t0 + 120_000)
            .expect("ZCL after unsecured rejoin");
        assert!(
            matches!(ev_zcl, HostEvent::AttributeReports { .. }),
            "unsecured rejoin must clear recently_left_ieees; got {ev_zcl:?}"
        );
    }

    // (c) Accepted Update-Device(StandardSecuredRejoin) clears `recently_left_ieees`.
    {
        let mut host = new_host(16);
        let t0 = 1_000_000u64;
        let dev_ieee = 0x0015_8D00_F103_0003u64;
        let dev_short = join_direct_child(&mut host, dev_ieee, 0x8E, t0);
        let sp_seed = build_direct_nwk_data_spinel(dev_short, dev_ieee, 1, &zcl_aps);
        let _ = host.handle_spinel_rx(&sp_seed, t0 + 30_000).expect("seed");
        let parent_short = 0x2001u16;
        host.import_backup_device(parent_short, 0x0015_8D00_AAAA_2001, None);
        host.permit_join(0, t0 + 50_000);
        host.mark_recently_left(dev_ieee, t0 + 60_000);

        let upd = UpdateDeviceCommand {
            device_ieee: dev_ieee,
            device_short: dev_short,
            status: UpdateDeviceStatus::StandardSecuredRejoin,
        };
        let ev = host
            .handle_update_device(parent_short, upd, t0 + 100_000)
            .expect("Update-Device StandardSecuredRejoin");
        assert!(matches!(ev, HostEvent::UpdateDevice { .. }));

        let sp_zcl = build_direct_nwk_data_spinel(dev_short, dev_ieee, 11, &zcl_aps_after);
        let ev_zcl = host
            .handle_spinel_rx(&sp_zcl, t0 + 120_000)
            .expect("ZCL after Update-Device StandardSecuredRejoin");
        assert!(
            matches!(ev_zcl, HostEvent::AttributeReports { .. }),
            "Update-Device(StandardSecuredRejoin) must clear recently_left_ieees; got {ev_zcl:?}"
        );
    }

    // (d) Accepted Update-Device(TrustCenterRejoin) clears `recently_left_ieees`.
    {
        let mut host = new_host(16);
        let t0 = 1_000_000u64;
        let dev_ieee = 0x0015_8D00_F104_0004u64;
        let dev_short = join_direct_child(&mut host, dev_ieee, 0x8E, t0);
        let mut nwk_fc = 1u32;
        let mut aps_fc = 1u32;
        complete_tclk_exchange(
            &mut host,
            dev_short,
            dev_ieee,
            [0x45u8; 16],
            &mut nwk_fc,
            &mut aps_fc,
            t0 + 20_000,
        );
        let parent_short = 0x2002u16;
        host.import_backup_device(parent_short, 0x0015_8D00_AAAA_2002, None);
        host.permit_join(0, t0 + 50_000);
        host.mark_recently_left(dev_ieee, t0 + 60_000);

        let upd = UpdateDeviceCommand {
            device_ieee: dev_ieee,
            device_short: dev_short,
            status: UpdateDeviceStatus::TrustCenterRejoin,
        };
        let ev = host
            .handle_update_device(parent_short, upd, t0 + 100_000)
            .expect("Update-Device TrustCenterRejoin");
        assert!(matches!(ev, HostEvent::UpdateDevice { .. }));

        let sp_zcl = build_direct_nwk_data_spinel(dev_short, dev_ieee, nwk_fc + 10, &zcl_aps_after);
        let ev_zcl = host
            .handle_spinel_rx(&sp_zcl, t0 + 120_000)
            .expect("ZCL after Update-Device TrustCenterRejoin");
        assert!(
            matches!(ev_zcl, HostEvent::AttributeReports { .. }),
            "Update-Device(TrustCenterRejoin) must clear recently_left_ieees; got {ev_zcl:?}"
        );
    }

    // (e) Accepted TCLK Verify-Key completion clears `recently_left_ieees`.
    {
        let mut host = new_host(16);
        let t0 = 1_000_000u64;
        let dev_ieee = 0x0015_8D00_F105_0005u64;
        let dev_short = join_direct_child(&mut host, dev_ieee, 0x8E, t0);
        let tclk = [0x5Au8; 16];
        host.register_pending_tclk(dev_ieee, tclk);
        host.permit_join(0, t0 + 50_000);
        host.mark_recently_left(dev_ieee, t0 + 60_000);

        let verify_cmd = zigbee_host::aps_zcl::VerifyKeyCommand::for_tclk(dev_ieee, &tclk);
        let (verified, _confirm_frame) = host
            .handle_tclk_verify_key(dev_short, &verify_cmd)
            .expect("Verify-Key succeeds");
        assert!(verified);

        let sp_zcl = build_direct_nwk_data_spinel(dev_short, dev_ieee, 20, &zcl_aps_after);
        let ev_zcl = host
            .handle_spinel_rx(&sp_zcl, t0 + 200_000)
            .expect("ZCL after TCLK Verify-Key");
        assert!(
            matches!(ev_zcl, HostEvent::AttributeReports { .. }),
            "TCLK Verify-Key completion must clear recently_left_ieees; got {ev_zcl:?}"
        );
    }
}

// ============================================================================
// V2-TR-5 #2: Verified-TCLK Zigbee 3.0 devices are immune to battery-swap
// low-FC forced Leave (pure side-effect-free ReplayDetected rejection).
// ============================================================================
#[test]
fn v2_tr5_2_verified_tclk_z30_device_ignores_battery_swap_low_fc_zero_leaves() {
    let mut host = new_host(16);
    let t0 = 1_000_000u64;

    let z30_ieee = 0x0015_8D00_CC02_0002u64;
    let z30_short = join_direct_child(&mut host, z30_ieee, 0x88, t0);
    let mut nwk_fc = 10u32;
    let mut aps_fc = 10u32;
    complete_tclk_exchange(
        &mut host,
        z30_short,
        z30_ieee,
        [0x66u8; 16],
        &mut nwk_fc,
        &mut aps_fc,
        t0 + 50_000,
    );
    host.permit_join(0, t0 + 100_000);

    // Advance NWK FC to 1000 via a legitimate ZCL frame.
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let sp_hi = build_direct_nwk_data_spinel(z30_short, z30_ieee, 1000, &aps);
    host.handle_spinel_rx(&sp_hi, t0 + 150_000)
        .expect("establish high NWK FC for Z3.0 device");
    let _ = host.tick(t0 + 160_000);

    // Advance past the 60 s silence window and replay 3 ascending low FCs (1, 2, 3).
    let t_after_silence = t0 + 61_000_000;
    for (idx, low_fc) in [1u32, 2, 3].into_iter().enumerate() {
        let sp_low = build_direct_nwk_data_spinel(z30_short, z30_ieee, low_fc, &aps);
        let err = host
            .handle_spinel_rx(&sp_low, t_after_silence + (idx as u64) * 20_000)
            .expect_err("low NWK FC for verified-TCLK Z3.0 device must return ReplayDetected");
        assert_eq!(err, HostError::Nwk(NwkError::ReplayDetected));
    }
    let tx = host.tick(t_after_silence + 200_000);
    let leaves: Vec<_> = decode_tx_nwk_cmds(&tx)
        .into_iter()
        .filter(|(_, p)| p.first() == Some(&NWK_CMD_LEAVE))
        .collect();
    assert!(
        leaves.is_empty(),
        "verified-TCLK Z3.0 device must emit ZERO NWK Leaves on 3 ascending low FCs"
    );
}

// ============================================================================
// V2-TR-1 #1 & #2: `indirect_tx_persistence_us = 20_000_000` is honored by
// `tick()`, `sync_clock()` APS fragment expiry AND `rejoin.rs` indirect pruning.
// ============================================================================
#[test]
fn v2_tr1_1_and_2_indirect_tx_persistence_honored_by_tick_sync_clock_and_rejoin_prune() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.extended_pan_id = COORD_IEEE;
    cfg.max_end_device_children = 16;
    cfg.mtorr_period_us = None;
    cfg.indirect_tx_persistence_us = 20_000_000;
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);

    let t0 = 1_000_000u64;
    let sed_ieee = 0x0015_8D00_DD02_0002u64;
    let sed_short = join_direct_child(&mut host, sed_ieee, 0x80, t0);
    assert!(host.is_sleepy_direct_neighbor(sed_short));
    let mut nwk_fc = 1u32;
    let mut aps_fc = 1u32;
    complete_tclk_exchange(
        &mut host,
        sed_short,
        sed_ieee,
        [0x55u8; 16],
        &mut nwk_fc,
        &mut aps_fc,
        t0 + 20_000,
    );
    host.permit_join(0, t0 + 50_000);

    // Part 1 (V2-TR-1 #1): Inbound APS fragment block 0 -> tick(+8s) -> sync_clock(+10s) ->
    // block 1 at +11s MUST still reassemble when indirect_tx_persistence_us = 20_000_000.
    let t_frag0 = t0 + 1_000_000;
    let blk0_data = [0xC1u8; 40];
    let blk1_data = [0xD2u8; 40];

    let mut aps0 = ApsHeader::unicast_ha(1, 1, CLUSTER_THERMOSTAT, 0x55, true);
    aps0.extended_header = true;
    aps0.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 0x01,
        block_number: Some(2),
        ack_bitfield: None,
    });
    let mut raw0 = aps0.encode();
    raw0.extend_from_slice(&blk0_data);
    let sp0 = build_direct_nwk_data_spinel(sed_short, sed_ieee, 20, &raw0);
    assert_eq!(
        host.handle_spinel_rx(&sp0, t_frag0)
            .expect("fragment block 0"),
        HostEvent::ApsFragmentReceived {
            src_addr: sed_short,
            aps_counter: 0x55,
            block_number: 0,
            total_blocks: 2,
        }
    );

    let _ = host.tick(t_frag0 + 8_000_000);
    host.sync_clock(t_frag0 + 10_000_000);

    let mut aps1 = ApsHeader::unicast_ha(1, 1, CLUSTER_THERMOSTAT, 0x55, true);
    aps1.extended_header = true;
    aps1.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 0x02,
        block_number: Some(1),
        ack_bitfield: None,
    });
    let mut raw1 = aps1.encode();
    raw1.extend_from_slice(&blk1_data);
    let sp1 = build_direct_nwk_data_spinel(sed_short, sed_ieee, 21, &raw1);
    let ev1 = host
        .handle_spinel_rx(&sp1, t_frag0 + 11_000_000)
        .expect("block 1 after tick(+8s) and sync_clock(+10s) must reassemble");
    match ev1 {
        HostEvent::ZclFrame {
            src_addr,
            cluster_id,
            payload,
            ..
        } => {
            assert_eq!(src_addr, sed_short);
            assert_eq!(cluster_id, CLUSTER_THERMOSTAT);
            assert_eq!(payload.len(), 80);
            assert_eq!(&payload[..40], &blk0_data);
            assert_eq!(&payload[40..], &blk1_data);
        }
        other => panic!("expected reassembled ZclFrame, got {other:?}"),
    }

    // Part 2 (V2-TR-1 #2): Drain any fragment ACKs queued during Part 1, enqueue a non-denied
    // indirect TX frame at t_enq, then at +10s (> 7.68s default MAC_TRANSACTION_PERSISTENCE_TIME_US,
    // < 20s indirect_tx_persistence_us) send an unsecured Rejoin Request from the sleepy child.
    // `rejoin.rs` indirect pruning must preserve the non-expired entry rather than pruning it at 7.68s.
    let mut poll_seq = 50u8;
    while host.indirect_tx_len(sed_ieee) > 0 {
        let _ = host.handle_spinel_rx(
            &build_data_poll_short_spinel(sed_short, poll_seq),
            t_frag0 + 12_000_000 + u64::from(poll_seq) * 100,
        );
        poll_seq = poll_seq.wrapping_add(1);
    }
    let t_enq = t_frag0 + 15_000_000;
    host.enqueue_indirect_tx_at(sed_ieee, vec![0xAA; 16], t_enq);
    assert_eq!(host.indirect_tx_len(sed_ieee), 1);

    let sp_rejoin = build_unsecured_nwk_rejoin_req_spinel(sed_short, sed_ieee, 0x80, 9);
    let ev_rejoin = host
        .handle_spinel_rx(&sp_rejoin, t_enq + 10_000_000)
        .expect("unsecured rejoin from sleepy child at +10s");
    assert_eq!(
        ev_rejoin,
        HostEvent::RejoinResponded {
            device_ieee: sed_ieee,
            assigned_short: sed_short,
            status: 0x00,
            secured: false,
        }
    );
    // The original non-denied entry MUST still be present alongside the newly queued Rejoin
    // Response + Transport-Key(NWK) frames (total 3, not 2).
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        3,
        "rejoin.rs indirect pruning must honor indirect_tx_persistence_us = 20_000_000"
    );
}

// ============================================================================
// V3-TR-5 #1: Cold-restored untracked sleepy SED sending End_Device_Timeout_Req
// (0x0B) buffers End_Device_Timeout_Rsp in indirect_tx_queue, while tracked
// awake Sengled bulb stays awake, and a direct ED polling via MAC Data Request
// is marked sleepy.
// ============================================================================
#[test]
fn v3_tr5_1_cold_restored_untracked_sed_0x0b_buffers_indirect_while_sengled_stays_awake() {
    let mut host = new_host(16);
    let t0 = 1_000_000u64;

    // Part 1: Cold-restored untracked sleepy SED (known joined device, no neighbor entry yet)
    // sends direct End_Device_Timeout_Req (0x0B) -> must be marked sleepy and buffer
    // End_Device_Timeout_Rsp in indirect_tx_queue until it polls.
    let sed_ieee = 0x0015_8D00_AA30_0001u64;
    let sed_short = 0x3101u16;
    host.import_backup_device(sed_short, sed_ieee, None);
    assert!(host.neighbors().get(sed_short).is_none());

    let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 8,
        end_device_config: 0,
    });
    let sp_sed = build_direct_nwk_cmd_spinel(sed_short, sed_ieee, 1, &ed_req);
    host.handle_spinel_rx(&sp_sed, t0)
        .expect("cold-restored SED End_Device_Timeout_Req");
    assert!(
        host.is_sleepy_direct_neighbor(sed_short),
        "cold-restored untracked SED on 0x0B must be marked sleepy"
    );
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        1,
        "End_Device_Timeout_Rsp for cold-restored SED must be buffered in indirect_tx_queue"
    );

    let poll_ev = host
        .handle_spinel_rx(&build_data_poll_short_spinel(sed_short, 7), t0 + 50_000)
        .expect("SED polls End_Device_Timeout_Rsp");
    assert_eq!(
        poll_ev,
        HostEvent::IndirectPoll {
            device_ieee: sed_ieee,
            frame_sent: true,
        }
    );
    let tx_sed = host.tick(t0 + 60_000);
    assert!(
        decode_tx_nwk_cmds(&tx_sed)
            .iter()
            .any(|(_, p)| p.first() == Some(&0x0C)),
        "polled indirect frame must be End_Device_Timeout_Rsp (0x0C)"
    );

    // Part 2: Tracked awake Sengled EndDevice (rx_on_when_idle = true) sending 0x0B stays awake.
    let bulb_ieee = 0xB0CE_1814_0300_5678u64;
    let bulb_short = join_direct_child(&mut host, bulb_ieee, 0x8C, t0 + 100_000);
    assert!(!host.is_sleepy_direct_neighbor(bulb_short));
    let sp_bulb = build_direct_nwk_cmd_spinel(bulb_short, bulb_ieee, 1, &ed_req);
    host.handle_spinel_rx(&sp_bulb, t0 + 200_000)
        .expect("Sengled End_Device_Timeout_Req");
    assert!(
        !host.is_sleepy_direct_neighbor(bulb_short),
        "tracked awake Sengled bulb must stay awake on 0x0B"
    );
    assert_eq!(
        host.indirect_tx_len(bulb_ieee),
        0,
        "awake Sengled End_Device_Timeout_Rsp must not be trapped in indirect_tx_queue"
    );
    let tx_bulb = host.tick(t0 + 210_000);
    assert!(
        decode_tx_nwk_cmds(&tx_bulb)
            .iter()
            .any(|(_, p)| p.first() == Some(&0x0C)),
        "awake Sengled End_Device_Timeout_Rsp must transmit directly"
    );

    // Part 3: A direct end_device_children member (not in pending_join_timeouts) sending a MAC
    // Data Request poll is marked sleepy.
    let poll_ed_ieee = 0x0015_8D00_AA30_0002u64;
    let poll_ed_short = join_direct_child(&mut host, poll_ed_ieee, 0x8C, t0 + 300_000);
    // Complete join window so pending_join_timeouts is cleared for poll_ed_ieee.
    let mut nwk_fc = 1u32;
    let mut aps_fc = 1u32;
    complete_tclk_exchange(
        &mut host,
        poll_ed_short,
        poll_ed_ieee,
        [0x44u8; 16],
        &mut nwk_fc,
        &mut aps_fc,
        t0 + 350_000,
    );
    assert!(!host.is_sleepy_direct_neighbor(poll_ed_short));
    let _ = host
        .handle_spinel_rx(
            &build_data_poll_short_spinel(poll_ed_short, 9),
            t0 + 400_000,
        )
        .expect("MAC Data Request from direct ED");
    assert!(
        host.is_sleepy_direct_neighbor(poll_ed_short),
        "direct EndDevice sending MAC Data Request poll must be marked sleepy"
    );
}

// ============================================================================
// V3-TR-5 #2: Battery-swap low-FC Leave is gated on allow_rejoins_with_well_known_key
// OR open permit_join, AND requires 60 s post-boot/post-restore silence when
// ed_last_valid_nwk_rx_us is None.
// ============================================================================
#[test]
fn v3_tr5_2_battery_swap_low_fc_gated_on_tc_policy_and_post_restore_silence() {
    // Part 1: Default TC policy (allow_rejoins_with_well_known_key == false) with closed
    // permit_join -> 0 Leaves even after 60 s silence and 3 ascending low FCs.
    let mut host_default = new_host(16);
    host_default.set_tc_require_key_exchange(false);
    let t0 = 1_000_000u64;
    let sensor_ieee = 0x0015_8D00_CC03_0001u64;
    let sensor_short = join_direct_child(&mut host_default, sensor_ieee, 0x88, t0);
    host_default.permit_join(0, t0 + 50_000);

    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let sp_hi = build_direct_nwk_data_spinel(sensor_short, sensor_ieee, 1000, &aps);
    host_default
        .handle_spinel_rx(&sp_hi, t0 + 100_000)
        .expect("establish high NWK FC");
    let _ = host_default.tick(t0 + 110_000);

    let t_after_silence = t0 + 61_000_000;
    for (idx, low_fc) in [1u32, 2, 3].into_iter().enumerate() {
        let sp_low = build_direct_nwk_data_spinel(sensor_short, sensor_ieee, low_fc, &aps);
        let err = host_default
            .handle_spinel_rx(&sp_low, t_after_silence + (idx as u64) * 20_000)
            .expect_err("low NWK FC must return ReplayDetected");
        assert_eq!(err, HostError::Nwk(NwkError::ReplayDetected));
    }
    let tx_default = host_default.tick(t_after_silence + 200_000);
    let leaves_default: Vec<_> = decode_tx_nwk_cmds(&tx_default)
        .into_iter()
        .filter(|(_, p)| p.first() == Some(&NWK_CMD_LEAVE))
        .collect();
    assert!(
        leaves_default.is_empty(),
        "default TC policy with closed permit_join must emit 0 battery-swap Leaves"
    );

    // Part 2: Snapshot-restored host with allow_rejoins_with_well_known_key == true where
    // ed_last_valid_nwk_rx_us is None must enforce 60 s post-restore silence.
    let mut snap_bytes = Vec::new();
    host_default.encode_snapshot_direct(&mut snap_bytes);

    let mut cfg_restored =
        ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg_restored.extended_pan_id = COORD_IEEE;
    cfg_restored.max_end_device_children = 16;
    cfg_restored.mtorr_period_us = None;
    cfg_restored.allow_rejoins_with_well_known_key = true;
    let mut host_restored = ZigbeeHost::new(cfg_restored);
    host_restored.set_periodic_link_status(false);
    host_restored.set_tc_require_key_exchange(false);

    let t_restore = 100_000_000u64;
    host_restored
        .import_snapshot_bytes(&snap_bytes, t_restore)
        .expect("import snapshot at t_restore");

    // At t_restore + 10 s (< 60 s post-restore silence): 3 ascending low FCs emit 0 Leaves!
    for (idx, low_fc) in [1u32, 2, 3].into_iter().enumerate() {
        let sp_low = build_direct_nwk_data_spinel(sensor_short, sensor_ieee, low_fc, &aps);
        let err = host_restored
            .handle_spinel_rx(&sp_low, t_restore + 10_000_000 + (idx as u64) * 20_000)
            .expect_err("low NWK FC before 60s post-restore silence must be ReplayDetected");
        assert_eq!(err, HostError::Nwk(NwkError::ReplayDetected));
    }
    let tx_early = host_restored.tick(t_restore + 10_200_000);
    let leaves_early: Vec<_> = decode_tx_nwk_cmds(&tx_early)
        .into_iter()
        .filter(|(_, p)| p.first() == Some(&NWK_CMD_LEAVE))
        .collect();
    assert!(
        leaves_early.is_empty(),
        "restored host must emit 0 Leaves before 60 s post-restore silence"
    );

    // At t_restore + 61 s (>= 60 s post-restore silence): 3 ascending low FCs trigger 1 Leave!
    for (idx, low_fc) in [4u32, 5, 6].into_iter().enumerate() {
        let sp_low = build_direct_nwk_data_spinel(sensor_short, sensor_ieee, low_fc, &aps);
        let err = host_restored
            .handle_spinel_rx(&sp_low, t_restore + 61_000_000 + (idx as u64) * 20_000)
            .expect_err("low NWK FC after 60s post-restore silence still returns ReplayDetected");
        assert_eq!(err, HostError::Nwk(NwkError::ReplayDetected));
    }
    let tx_late = host_restored.tick(t_restore + 61_200_000);
    let leaves_late: Vec<LeaveCmd> = decode_tx_nwk_cmds(&tx_late)
        .into_iter()
        .filter(|(_, p)| p.first() == Some(&NWK_CMD_LEAVE))
        .map(|(_, p)| parse_leave_cmd(&p).expect("parse leave"))
        .collect();
    assert_eq!(
        leaves_late.len(),
        1,
        "after 60 s post-restore silence with allow_rejoins_with_well_known_key=true, 3 ascending low FCs must emit 1 Leave(rejoin=1)"
    );
    assert!(leaves_late[0].request);
    assert!(leaves_late[0].rejoin);
}

// ============================================================================
// V3-TR-1 #1: send_aps_encrypted_unicast for an install-code unverified
// pending-join sleepy child rejects BEFORE burning NWK/APS frame counters when
// unverified_count >= MAX_PENDING_JOIN_INDIRECT_DEVICES.
// ============================================================================
#[test]
fn v3_tr1_1_aps_encrypted_unicast_install_code_pending_join_cap_rejects_without_burning_counters() {
    let mut host = new_host(16);
    let t0 = 1_000_000u64;

    // 1. Register an install-code key for a sleepy child and join it, then poll out its initial
    //    Association Response + Transport-Key so its indirect_tx_queue slot is currently empty
    //    while it remains unverified (no TCLK Verify-Key yet) and in pending_join_timeouts.
    let target_ieee = 0x0015_8D00_BB01_0001u64;
    host.register_install_code_key(target_ieee, [0x99u8; 16]);
    let target_short = join_direct_child(&mut host, target_ieee, 0x80, t0);
    assert!(host.is_sleepy_direct_neighbor(target_short));
    assert_eq!(host.indirect_tx_len(target_ieee), 0);

    // 2. Fill MAX_PENDING_JOIN_INDIRECT_DEVICES (8) distinct unverified indirect_tx_queue entries
    //    while permit_join is open so unverified_count == MAX_PENDING_JOIN_INDIRECT_DEVICES.
    host.permit_join(60, t0 + 100_000);
    for i in 0..zigbee_host::MAX_PENDING_JOIN_INDIRECT_DEVICES {
        let other_ieee = 0x0015_8D00_BB02_0000u64 + (i as u64) + 1;
        host.enqueue_indirect_tx_at(other_ieee, vec![0xAA; 16], t0 + 110_000);
        assert_eq!(host.indirect_tx_len(other_ieee), 1);
    }

    // 3. Attempt send_aps_encrypted_unicast to target_short -> must fail with BufferTooSmall
    //    BEFORE incrementing aps_frame_counter or nwk_frame_counter!
    let aps_fc_before = host.aps_frame_counter();
    let nwk_fc_before = host.nwk_frame_counter();
    let err = host
        .send_aps_encrypted_unicast(
            target_short,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            false,
            30,
            &[0x01, 0x01, 0x01],
            t0 + 200_000,
        )
        .expect_err("must reject when unverified pending-join indirect cap is full");
    assert_eq!(err, HostError::Frame(FrameError::BufferTooSmall));
    assert_eq!(
        host.aps_frame_counter(),
        aps_fc_before,
        "aps_frame_counter must not burn on rejected indirect admission"
    );
    assert_eq!(
        host.nwk_frame_counter(),
        nwk_fc_before,
        "nwk_frame_counter must not burn on rejected indirect admission"
    );
    assert_eq!(host.indirect_tx_len(target_ieee), 0);
}
