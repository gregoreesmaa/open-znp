// SPDX-License-Identifier: MIT OR Apache-2.0

//! Codified 20-vendor Zigbee ecosystem NCP-level quirk replay suite
//! for `zigbee-ncp` (`QUIRK-8`).

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "tables-256"
))]
#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::nwk::{parse_leave_cmd, LeaveCmd, NWK_CMD_LEAVE};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, zigbee_install_code_crc16, ApsDeliveryMode, ApsHeader,
    NwkAuxSecHeader, NwkFrameControl, NwkFrameType, NwkHeader, PROFILE_HA, ZDO_MATCH_DESC_REQ,
    ZDO_MATCH_DESC_RSP,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, app_cnf_cmd, bdb_mode, util_cmd, zdo_cmd, AfDataRequest, AfIncomingMsg, AfRegisterReq,
    AppCnfBdbAddInstallCodeReq, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, SysOsalNvWriteReq,
    ZdoMgmtPermitJoinReq, ZdoMsgCbIncoming, ZdoMsgCbRegisterReq, ZnpStatus, NV_PRECFGKEY,
};

const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];
const AF_OPT_EN_SECURITY: u8 = 0x40;
const AF_OPT_ACK_REQUEST: u8 = 0x10;
const CLUSTER_ON_OFF: u16 = 0x0006;
const CLUSTER_OTA: u16 = 0x0019;
const CLUSTER_IAS_ZONE: u16 = 0x0500;
const CLUSTER_TEMP_MEASUREMENT: u16 = 0x0402;

fn decode_znp(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_znp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp(&ncp.drain_znp_tx())
}

fn form_test_network() -> ZigbeeNcp<InMemoryNvStore> {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        1_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 15,
        }
        .to_frame(),
        2_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        3_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: PROFILE_HA,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![CLUSTER_ON_OFF, CLUSTER_IAS_ZONE, CLUSTER_TEMP_MEASUREMENT],
            out_clusters: vec![CLUSTER_OTA, CLUSTER_IAS_ZONE],
        }
        .to_frame(),
        4_000,
    );
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    ncp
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

fn build_mac_cmd_spinel(
    pan_id: u16,
    src_addr: Addr,
    dst_addr: Addr,
    seq: u8,
    cmd_payload: &[u8],
) -> Vec<u8> {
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
            dst_pan_id: Some(pan_id),
            dst_addr,
            src_pan_id: if pan_comp { None } else { Some(pan_id) },
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload: cmd_payload,
        },
        &mut psdu,
    )
    .expect("build MAC command");
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

fn build_nwk_data_spinel(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    dst_short: u16,
    nwk_fc: u32,
    aps_bytes: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: dst_short,
        src_addr: src_short,
        radius: 10,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, aps_bytes, &TEST_NWK_KEY).unwrap();
    let mac_dst = if dst_short >= 0xFFF8 {
        Addr::Short(0xFFFF)
    } else {
        Addr::Short(COORD_SHORT)
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: dst_short < 0xFFF8,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some((nwk_fc & 0xFF) as u8),
            dst_pan_id: Some(pan_id),
            dst_addr: mac_dst,
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        },
        &mut psdu,
    )
    .expect("build MAC data");
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

fn make_install_code_with_crc(raw: &[u8; 16]) -> Vec<u8> {
    let crc = zigbee_install_code_crc16(raw);
    let mut out = raw.to_vec();
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Open permit-join and associate a direct device (router or end-device) with the NCP.
/// Returns the assigned short address.
fn associate_direct_device(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    dev_ieee: u64,
    capability: u8,
    now_us: u64,
) -> u16 {
    let pan_id = ncp.server().pan_id();
    let _ = send_znp(
        ncp,
        &ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: 0xFFFC,
            duration: 60,
            tc_significance: 0x01,
        }
        .to_frame(),
        now_us,
    );
    let _ = ncp.drain_spinel_tx();

    let assoc_sp = build_mac_cmd_spinel(
        pan_id,
        Addr::Extended(dev_ieee),
        Addr::Short(COORD_SHORT),
        1,
        &[0x01, capability],
    );
    ncp.feed_spinel_frame(&assoc_sp, now_us + 10_000).unwrap();
    let znp_ev = decode_znp(&ncp.drain_znp_tx());
    let tc_ind = znp_ev
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::TC_DEV_IND
        })
        .expect("expected ZDO_TC_DEV_IND on direct association");
    let assigned_short = u16::from_le_bytes([tc_ind.payload[0], tc_ind.payload[1]]);
    // Poll to drain Association Response + Transport-Key(NWK).
    let poll1 = build_mac_cmd_spinel(
        pan_id,
        Addr::Extended(dev_ieee),
        Addr::Short(COORD_SHORT),
        2,
        &[0x04],
    );
    ncp.feed_spinel_frame(&poll1, now_us + 20_000).unwrap();
    ncp.tick(now_us + 90_000);
    let poll2 = build_mac_cmd_spinel(
        pan_id,
        Addr::Short(assigned_short),
        Addr::Short(COORD_SHORT),
        3,
        &[0x04],
    );
    ncp.feed_spinel_frame(&poll2, now_us + 100_000).unwrap();
    ncp.tick(now_us + 110_000);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    assigned_short
}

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
// QUIRK-B NCP 1: Bosch / Schneider Electric (Wiser)
// AF_OPT_EN_SECURITY (0x40) succeeds for install-code-keyed device PRIOR to
// Verify-Key, while still failing closed with ApsSecurityFail for well-known
// ZigBeeAlliance09 devices!
// ============================================================================
#[test]
fn bosch_schneider_install_code_aps_security_tx_before_verify_key() {
    let mut ncp = form_test_network();
    let bosch_ieee = 0x0015_8D00_B05C_0001u64;
    let wk_ieee = 0x0015_8D00_0000_0009u64;

    // 1. Register install code for Bosch/Schneider device via APP_CNF_BDB_ADD_INSTALLCODE.
    let raw_code: [u8; 16] = [
        0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16, 0xD5,
        0x05,
    ];
    let ic_rsp = send_znp(
        &mut ncp,
        &AppCnfBdbAddInstallCodeReq {
            install_code_format: 0x01,
            ieee_addr: bosch_ieee.to_le_bytes(),
            install_code: make_install_code_with_crc(&raw_code),
        }
        .to_frame(),
        10_000,
    );
    assert!(ic_rsp.iter().any(|f| {
        f.cmd_type == MtCmdType::Srsp
            && f.subsys == MtSubsys::AppCnf
            && f.cmd1 == app_cnf_cmd::BDB_ADD_INSTALLCODE
            && f.payload == [ZnpStatus::Success.as_u8()]
    }));

    // 2. Associate both devices (neither has completed Verify-Key yet!).
    let bosch_short = associate_direct_device(&mut ncp, bosch_ieee, 0x8E, 20_000);
    let wk_short = associate_direct_device(&mut ncp, wk_ieee, 0x8E, 200_000);
    assert!(
        !ncp.host().unwrap().has_verified_tclk(bosch_ieee),
        "Bosch device has not completed Verify-Key yet"
    );
    assert!(
        ncp.host().unwrap().has_custom_link_key_short(bosch_short),
        "Bosch device must have custom install-code link key"
    );
    assert!(
        !ncp.host().unwrap().has_custom_link_key_short(wk_short),
        "well-known device must NOT have custom link key"
    );

    // 3. AF_DATA_REQUEST with AF_OPT_EN_SECURITY (0x40) to install-code Bosch device -> SUCCESS!
    let bosch_srsp = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: bosch_short,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 1,
            options: AF_OPT_EN_SECURITY | AF_OPT_ACK_REQUEST,
            radius: 30,
            data: vec![0x01, 0x01, 0x01],
        }
        .to_frame(),
        400_000,
    );
    let bosch_status = bosch_srsp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_REQUEST
        })
        .expect("AF_DATA_REQUEST SRSP for Bosch")
        .payload[0];
    assert_eq!(
        bosch_status,
        ZnpStatus::Success.as_u8(),
        "AF_OPT_EN_SECURITY must succeed for install-code device before Verify-Key"
    );
    ncp.tick(410_000);
    let tx_bosch = ncp.drain_spinel_tx();
    let aps_tx = decode_tx_aps_frames(&tx_bosch);
    assert!(
        aps_tx
            .iter()
            .any(|(nwk, aps, _)| nwk.dst_addr == bosch_short && aps.security),
        "APS-encrypted frame must be emitted OTA for install-code Bosch device"
    );

    // 4. AF_DATA_REQUEST with AF_OPT_EN_SECURITY (0x40) to well-known device -> ApsSecurityFail!
    let wk_srsp = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: wk_short,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 2,
            options: AF_OPT_EN_SECURITY | AF_OPT_ACK_REQUEST,
            radius: 30,
            data: vec![0x01, 0x02, 0x01],
        }
        .to_frame(),
        450_000,
    );
    let wk_status = wk_srsp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_REQUEST
        })
        .expect("AF_DATA_REQUEST SRSP for well-known device")
        .payload[0];
    assert_eq!(
        wk_status,
        ZnpStatus::ApsSecurityFail.as_u8(),
        "AF_OPT_EN_SECURITY must fail closed with ApsSecurityFail for well-known ZigBeeAlliance09 device"
    );
}

// ============================================================================
// QUIRK-B NCP 2: Legrand / Netatmo
// Broadcast Match_Desc_req for manufacturer cluster 0xFC01 (no local endpoint
// matches) emits 0 OTA Match_Desc_rsp frames AND still delivers
// ZDO_MSG_CB_INCOMING (0x0006) to the ZNP host!
// ============================================================================
#[test]
fn legrand_netatmo_broadcast_match_desc_fc01_delivers_zdo_msg_cb_incoming() {
    let mut ncp = form_test_network();
    let pan_id = ncp.server().pan_id();

    // Register ZDO callback for Match_Desc_req (0x0006).
    let reg_rsp = send_znp(
        &mut ncp,
        &ZdoMsgCbRegisterReq {
            cluster_id: ZDO_MATCH_DESC_REQ,
        }
        .to_frame(),
        10_000,
    );
    assert!(reg_rsp.iter().any(|f| {
        f.cmd_type == MtCmdType::Srsp
            && f.subsys == MtSubsys::Zdo
            && f.cmd1 == zdo_cmd::MSG_CB_REGISTER
            && f.payload == [ZnpStatus::Success.as_u8()]
    }));
    let _ = ncp.drain_spinel_tx();

    // Inject broadcast Match_Desc_req (0x0006) from Legrand device for cluster 0xFC01.
    let legrand_short = 0x5101u16;
    let legrand_ieee = 0x0004_7400_0000_5101u64;
    let mut md_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_MATCH_DESC_REQ, 0x11, false).encode();
    // TSN=0x2A, NWKAddrOfInterest=0xFFFD, ProfileID=0x0104, NumIn=1, InCluster=0xFC01, NumOut=0
    md_aps.extend_from_slice(&[0x2A, 0xFD, 0xFF, 0x04, 0x01, 0x01, 0x01, 0xFC, 0x00]);
    let sp = build_nwk_data_spinel(pan_id, legrand_short, legrand_ieee, 0xFFFD, 1, &md_aps);
    ncp.feed_spinel_frame(&sp, 50_000).unwrap();
    ncp.tick(60_000);

    // 1. Zero OTA Match_Desc_rsp (0x8006) frames emitted.
    let spinel_tx = ncp.drain_spinel_tx();
    let ota_md_rsps: Vec<_> = decode_tx_aps_frames(&spinel_tx)
        .into_iter()
        .filter(|(_, aps, _)| aps.cluster_id == Some(ZDO_MATCH_DESC_RSP))
        .collect();
    assert!(
        ota_md_rsps.is_empty(),
        "broadcast Match_Desc_req for unmatched cluster 0xFC01 must emit 0 OTA Match_Desc_rsp frames"
    );

    // 2. ZDO_MSG_CB_INCOMING (0x45FF) for cluster 0x0006 IS delivered to the ZNP host!
    let znp_tx = decode_znp(&ncp.drain_znp_tx());
    let cb_frame = znp_tx
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MSG_CB_INCOMING
        })
        .expect("expected ZDO_MSG_CB_INCOMING AREQ for Legrand Match_Desc_req(0xFC01)");
    let cb = ZdoMsgCbIncoming::decode(&cb_frame.payload).expect("decode ZdoMsgCbIncoming");
    assert_eq!(cb.src_addr, legrand_short);
    assert_eq!(cb.cluster_id, ZDO_MATCH_DESC_REQ);
    assert_eq!(cb.seq_num, 0x2A);
}

// ============================================================================
// QUIRK-B NCP 3: Develco / Frient / Salus
// Sleepy IAS Zone sensor joins directly, sends Zone Enroll Request (0x0500),
// coordinator ZNP host replies with Zone Enroll Response while sensor is
// sleepy, and the sensor receives it cleanly on its next indirect poll.
// ============================================================================
#[test]
fn develco_frient_salus_ias_zone_fast_enroll_sleepy_join() {
    let mut ncp = form_test_network();
    let pan_id = ncp.server().pan_id();

    let sensor_ieee = 0x0015_BC00_1A00_0500u64;
    // Sleepy EndDevice (capability = 0x80: rx_on_when_idle=false, EndDevice).
    let sensor_short = associate_direct_device(&mut ncp, sensor_ieee, 0x80, 20_000);
    assert!(ncp.host().unwrap().is_sleepy_direct_neighbor(sensor_short));

    // 1. Sensor sends ZCL IAS Zone (0x0500) Zone Enroll Request (cmd 0x01, ZoneType=0x000D motion, Mfg=0x1015).
    let mut enroll_req_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_IAS_ZONE, 0x01, false).encode();
    enroll_req_aps.extend_from_slice(&[0x19, 0x01, 0x01, 0x0D, 0x00, 0x15, 0x10]);
    let sp_req = build_nwk_data_spinel(
        pan_id,
        sensor_short,
        sensor_ieee,
        COORD_SHORT,
        1,
        &enroll_req_aps,
    );
    ncp.feed_spinel_frame(&sp_req, 200_000).unwrap();
    let znp_in = decode_znp(&ncp.drain_znp_tx());
    let af_in = znp_in
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG
        })
        .expect("IAS Zone Enroll Request must arrive as AF_INCOMING_MSG");
    let incoming = AfIncomingMsg::decode(&af_in.payload).expect("decode AF_INCOMING_MSG");
    assert_eq!(incoming.src_addr, sensor_short);
    assert_eq!(incoming.cluster_id, CLUSTER_IAS_ZONE);

    // 2. ZNP host immediately sends IAS Zone Enroll Response (cmd 0x00, code=0x00 Success, zone_id=0x01).
    let enroll_rsp = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: sensor_short,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_IAS_ZONE,
            trans_id: 0x01,
            options: AF_OPT_ACK_REQUEST,
            radius: 30,
            data: vec![0x11, 0x01, 0x00, 0x00, 0x01],
        }
        .to_frame(),
        210_000,
    );
    assert!(enroll_rsp.iter().any(|f| {
        f.cmd_type == MtCmdType::Srsp
            && f.subsys == MtSubsys::Af
            && f.cmd1 == af_cmd::DATA_REQUEST
            && f.payload == [ZnpStatus::Success.as_u8()]
    }));
    ncp.tick(215_000);
    let _ = ncp.drain_spinel_tx();

    // Frame must be buffered in indirect_tx_queue awaiting sleepy sensor's poll.
    assert_eq!(
        ncp.host().unwrap().indirect_tx_len(sensor_ieee),
        1,
        "IAS Zone Enroll Response must be queued indirectly for sleepy child"
    );

    // 3. Sensor polls 250ms later -> receives the IAS Zone Enroll Response immediately!
    let poll = build_mac_cmd_spinel(
        pan_id,
        Addr::Short(sensor_short),
        Addr::Short(COORD_SHORT),
        10,
        &[0x04],
    );
    ncp.feed_spinel_frame(&poll, 465_000).unwrap();
    ncp.tick(470_000);
    let tx_after_poll = ncp.drain_spinel_tx();
    let aps_tx = decode_tx_aps_frames(&tx_after_poll);
    assert!(
        aps_tx.iter().any(|(nwk, aps, payload)| {
            nwk.dst_addr == sensor_short
                && aps.cluster_id == Some(CLUSTER_IAS_ZONE)
                && payload == &[0x11, 0x01, 0x00, 0x00, 0x01]
        }),
        "sleepy IAS Zone sensor must receive Zone Enroll Response on indirect poll"
    );
}

// ============================================================================
// QUIRK-B NCP 4: ThirdReality / Sonoff
// 300 OTA (0x0019) frames wrapping aps_counter across 0..=255 + 40 rapid
// ReportAttributes frames delivered with 0 false duplicate drops!
// ============================================================================
#[test]
fn thirdreality_sonoff_ota_0019_and_rapid_attr_report_burst() {
    let mut ncp = form_test_network();
    let pan_id = ncp.server().pan_id();
    let dev_ieee = 0x0015_8D00_3300_0019u64;
    let dev_short = associate_direct_device(&mut ncp, dev_ieee, 0x8E, 20_000);

    // 1. 300 OTA (0x0019) ImageBlockRequest frames spaced 40ms apart (12s total, wrapping
    //    aps_counter past 256 so counter 0..43 repeat after > 8s APS dup TTL!).
    let mut ota_delivered = 0usize;
    let mut nwk_fc = 1u32;
    let mut now_us = 300_000u64;
    for i in 0..300u32 {
        let aps_cnt = (i & 0xFF) as u8;
        let mut ota_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_OTA, aps_cnt, false).encode();
        // ZCL cluster-specific ImageBlockRequest (cmd 0x03) with offset = i * 64.
        let offset = i * 64;
        ota_aps.extend_from_slice(&[0x11, aps_cnt, 0x03, 0x00]);
        ota_aps.extend_from_slice(&offset.to_le_bytes());
        let sp = build_nwk_data_spinel(pan_id, dev_short, dev_ieee, COORD_SHORT, nwk_fc, &ota_aps);
        nwk_fc += 1;
        now_us += 40_000;
        ncp.feed_spinel_frame(&sp, now_us).unwrap();
        let znp_out = decode_znp(&ncp.drain_znp_tx());
        ota_delivered += znp_out
            .iter()
            .filter(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Af
                    && f.cmd1 == af_cmd::INCOMING_MSG
            })
            .filter_map(|f| AfIncomingMsg::decode(&f.payload).ok())
            .filter(|m| m.cluster_id == CLUSTER_OTA)
            .count();
        let _ = ncp.drain_spinel_tx();
    }
    assert_eq!(
        ota_delivered, 300,
        "all 300 OTA (0x0019) frames wrapping aps_counter must be delivered with 0 false dup drops"
    );

    // 2. 40 rapid ReportAttributes (0x0A) frames spaced 5ms apart with distinct aps_counters.
    now_us += 9_000_000; // fresh dup window after OTA burst
    let mut report_delivered = 0usize;
    for i in 0..40u8 {
        let aps_cnt = 100u8.wrapping_add(i);
        let mut rep_aps =
            ApsHeader::unicast_ha(1, 1, CLUSTER_TEMP_MEASUREMENT, aps_cnt, false).encode();
        // ZCL ReportAttributes (0x0A), attr 0x0000 (MeasuredValue), Int16 (0x29), temp = 2100 + i
        let temp: i16 = 2100 + i16::from(i);
        rep_aps.extend_from_slice(&[0x18, i, 0x0A, 0x00, 0x00, 0x29]);
        rep_aps.extend_from_slice(&temp.to_le_bytes());
        let sp = build_nwk_data_spinel(pan_id, dev_short, dev_ieee, COORD_SHORT, nwk_fc, &rep_aps);
        nwk_fc += 1;
        now_us += 5_000;
        ncp.feed_spinel_frame(&sp, now_us).unwrap();
        let znp_out = decode_znp(&ncp.drain_znp_tx());
        report_delivered += znp_out
            .iter()
            .filter(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Af
                    && f.cmd1 == af_cmd::INCOMING_MSG
            })
            .filter_map(|f| AfIncomingMsg::decode(&f.payload).ok())
            .filter(|m| m.cluster_id == CLUSTER_TEMP_MEASUREMENT)
            .count();
        let _ = ncp.drain_spinel_tx();
    }
    assert_eq!(
        report_delivered, 40,
        "all 40 rapid ReportAttributes frames must be delivered with 0 false dup drops"
    );
}

// ============================================================================
// QUIRK-B NCP 5: Innr / Orvibo / Moes
// Truncated ZDO responses clamp declared list/length counts against actual
// payload bytes, AND ZDO_MGMT_LEAVE_REQ(rejoin=0) calls mark_recently_left
// so a stubborn device cannot passively re-bind when Permit-Join is closed.
// ============================================================================
#[test]
fn innr_orvibo_moes_truncated_zdo_rsp_clamps_list_counts_and_mgmt_leave_blocks_rebind() {
    let mut ncp = form_test_network();
    let pan_id = ncp.server().pan_id();
    let dev_ieee = 0x0015_8D00_AA88_6666u64;
    let dev_short = associate_direct_device(&mut ncp, dev_ieee, 0x8E, 20_000);

    // Part 1a: Truncated Active_EP_rsp (0x8005): declares 10 endpoints, but only 2 bytes follow.
    let mut active_ep_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, 0x8005, 0x01, false).encode();
    active_ep_aps.extend_from_slice(&[
        0x01, // TSN
        0x00, // Status = SUCCESS
        (dev_short & 0xFF) as u8,
        (dev_short >> 8) as u8,
        10,   // Declared ActiveEPCount = 10 (truncated!)
        0x01, // EP 1
        0x02, // EP 2
    ]);
    let sp_aep = build_nwk_data_spinel(pan_id, dev_short, dev_ieee, COORD_SHORT, 1, &active_ep_aps);
    ncp.feed_spinel_frame(&sp_aep, 200_000).unwrap();
    let znp_aep = decode_znp(&ncp.drain_znp_tx());
    let aep_areq = znp_aep
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::ACTIVE_EP_RSP
        })
        .expect("expected ZDO_ACTIVE_EP_RSP AREQ");
    // Layout: [SrcAddr(2), Status(1), NwkAddr(2), ActiveEPCount(1), ActiveEPList...]
    assert_eq!(
        aep_areq.payload[5], 2,
        "truncated Active_EP_rsp must clamp ActiveEPCount from 10 to 2"
    );

    // Part 1b: Truncated Mgmt_Lqi_rsp (0x8031): declares 5 neighbor entries, but only 1 (22 B) follows.
    let mut lqi_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, 0x8031, 0x02, false).encode();
    lqi_aps.extend_from_slice(&[
        0x02, // TSN
        0x00, // Status = SUCCESS
        5,    // NeighborTableEntries
        0,    // StartIndex
        5,    // Declared NeighborTableListCount = 5 (truncated!)
    ]);
    lqi_aps.extend_from_slice(&[0xAA; 22]); // Only 1 full 22-byte LQI record + 5 trailing junk bytes
    lqi_aps.extend_from_slice(&[0xBB; 5]);
    let sp_lqi = build_nwk_data_spinel(pan_id, dev_short, dev_ieee, COORD_SHORT, 2, &lqi_aps);
    ncp.feed_spinel_frame(&sp_lqi, 220_000).unwrap();
    let znp_lqi = decode_znp(&ncp.drain_znp_tx());
    let lqi_areq = znp_lqi
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MGMT_LQI_RSP
        })
        .expect("expected ZDO_MGMT_LQI_RSP AREQ");
    // Layout: [SrcAddr(2), Status(1), NeighborTableEntries(1), StartIndex(1), ListCount(1), ...]
    assert_eq!(
        lqi_areq.payload[5], 1,
        "truncated Mgmt_Lqi_rsp must clamp NeighborTableListCount from 5 to 1"
    );

    // Part 2: Close Permit-Join and issue local ZDO_MGMT_LEAVE_REQ(dst=0x0000, rejoin=false) for dev_ieee.
    let t_leave = 300_000u64;
    let _ = send_znp(
        &mut ncp,
        &ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: 0xFFFC,
            duration: 0,
            tc_significance: 0x01,
        }
        .to_frame(),
        t_leave,
    );
    let mut leave_req_payload = Vec::with_capacity(11);
    leave_req_payload.extend_from_slice(&COORD_SHORT.to_le_bytes());
    leave_req_payload.extend_from_slice(&dev_ieee.to_le_bytes());
    leave_req_payload.push(0x00); // remove_children=false, rejoin=false
    let leave_srsp = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LEAVE_REQ, leave_req_payload),
        t_leave + 10_000,
    );
    assert!(leave_srsp.iter().any(|f| {
        f.cmd_type == MtCmdType::Srsp
            && f.subsys == MtSubsys::Zdo
            && f.cmd1 == zdo_cmd::MGMT_LEAVE_REQ
            && f.payload == [ZnpStatus::Success.as_u8()]
    }));
    ncp.tick(t_leave + 20_000);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    assert!(
        ncp.host().unwrap().short_to_ieee(dev_short).is_none(),
        "device binding must be purged by Mgmt_Leave_req(rejoin=0)"
    );

    // Stubborn device ignores Leave(rejoin=0) and keeps sending NWK Data frames while PJ is closed.
    let mut stubborn_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x33, false).encode();
    stubborn_aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let sp_stubborn =
        build_nwk_data_spinel(pan_id, dev_short, dev_ieee, COORD_SHORT, 10, &stubborn_aps);
    ncp.feed_spinel_frame(&sp_stubborn, t_leave + 100_000)
        .unwrap();
    ncp.tick(t_leave + 110_000);

    // Must NOT passively re-bind AND coordinator must re-send NWK Leave(rejoin=0)!
    assert!(
        ncp.host().unwrap().short_to_ieee(dev_short).is_none(),
        "Mgmt_Leave_req(rejoin=0) must block passive re-bind of stubborn device while PJ is closed"
    );
    let tx_after_stubborn = ncp.drain_spinel_tx();
    let leaves: Vec<LeaveCmd> = decode_tx_nwk_cmds(&tx_after_stubborn)
        .into_iter()
        .filter(|(_, p)| p.first() == Some(&NWK_CMD_LEAVE))
        .map(|(_, p)| parse_leave_cmd(&p).expect("parse NWK Leave"))
        .collect();
    assert_eq!(
        leaves.len(),
        1,
        "coordinator must re-send NWK Leave(rejoin=0) to stubborn device"
    );
    assert!(leaves[0].request);
    assert!(!leaves[0].rejoin);
}

#[test]
fn truncated_zdo_complex_user_nwk_disc_and_bind_rsp_clamp_counts() {
    let mut ncp = form_test_network();
    let pan_id = ncp.server().pan_id();
    let dev_ieee = 0x0015_8D00_AA88_7777u64;
    let dev_short = associate_direct_device(&mut ncp, dev_ieee, 0x8E, 20_000);
    let mut nwk_fc = 1u32;
    let mut now_us = 200_000u64;

    // 1. Truncated Complex_Desc_rsp (0x8010): declares length 20, only 3 bytes follow.
    let mut complex_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, 0x8010, 0x01, false).encode();
    complex_aps.extend_from_slice(&[
        0x01, // TSN
        0x00, // Status = SUCCESS
        (dev_short & 0xFF) as u8,
        (dev_short >> 8) as u8,
        20, // Declared ComplexDescriptorLength = 20 (truncated!)
        0x11,
        0x22,
        0x33,
    ]);
    let sp = build_nwk_data_spinel(
        pan_id,
        dev_short,
        dev_ieee,
        COORD_SHORT,
        nwk_fc,
        &complex_aps,
    );
    nwk_fc += 1;
    now_us += 10_000;
    ncp.feed_spinel_frame(&sp, now_us).unwrap();
    let znp = decode_znp(&ncp.drain_znp_tx());
    let areq = znp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::COMPLEX_DESC_RSP
        })
        .expect("expected ZDO_COMPLEX_DESC_RSP AREQ");
    assert_eq!(
        areq.payload[5], 3,
        "truncated Complex_Desc_rsp must clamp length from 20 to 3"
    );

    // 2. Truncated User_Desc_rsp (0x8011): declares length 16, only 4 bytes follow.
    let mut user_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, 0x8011, 0x02, false).encode();
    user_aps.extend_from_slice(&[
        0x02, // TSN
        0x00, // Status = SUCCESS
        (dev_short & 0xFF) as u8,
        (dev_short >> 8) as u8,
        16, // Declared UserLength = 16 (truncated!)
        b'T',
        b'E',
        b'S',
        b'T',
    ]);
    let sp = build_nwk_data_spinel(pan_id, dev_short, dev_ieee, COORD_SHORT, nwk_fc, &user_aps);
    nwk_fc += 1;
    now_us += 10_000;
    ncp.feed_spinel_frame(&sp, now_us).unwrap();
    let znp = decode_znp(&ncp.drain_znp_tx());
    let areq = znp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::USER_DESC_RSP
        })
        .expect("expected ZDO_USER_DESC_RSP AREQ");
    assert_eq!(
        areq.payload[5], 4,
        "truncated User_Desc_rsp must clamp length from 16 to 4"
    );

    // 3. Truncated Mgmt_Nwk_Disc_rsp (0x8030): declares 5 entries, only 1 full 12-byte entry + 7 trailing bytes.
    let mut disc_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, 0x8030, 0x03, false).encode();
    disc_aps.extend_from_slice(&[
        0x03, // TSN
        0x00, // Status = SUCCESS
        5,    // NetworkCount
        0,    // StartIndex
        5,    // Declared NetworkListCount = 5 (truncated!)
    ]);
    disc_aps.extend_from_slice(&[0xAA; 12]);
    disc_aps.extend_from_slice(&[0xBB; 7]);
    let sp = build_nwk_data_spinel(pan_id, dev_short, dev_ieee, COORD_SHORT, nwk_fc, &disc_aps);
    nwk_fc += 1;
    now_us += 10_000;
    ncp.feed_spinel_frame(&sp, now_us).unwrap();
    let znp = decode_znp(&ncp.drain_znp_tx());
    let areq = znp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MGMT_NWK_DISC_RSP
        })
        .expect("expected ZDO_MGMT_NWK_DISC_RSP AREQ");
    assert_eq!(
        areq.payload[5], 1,
        "truncated Mgmt_Nwk_Disc_rsp must clamp NetworkListCount from 5 to 1"
    );

    // 4a. Truncated Mgmt_Bind_rsp (0x8033): declares 5 entries; entry 1 (mode 0x01, 14 B) +
    // entry 2 (mode 0x03, 21 B) are complete, entry 3 (mode 0x03) is truncated to 15 B.
    let mut bind_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, 0x8033, 0x04, false).encode();
    bind_aps.extend_from_slice(&[
        0x04, // TSN
        0x00, // Status = SUCCESS
        5,    // BindingTableEntries
        0,    // StartIndex
        5,    // Declared BindingTableListCount = 5 (truncated!)
    ]);
    // Entry 1: DstAddrMode = 0x01 (14 bytes total)
    let mut e1 = [0x11u8; 14];
    e1[11] = 0x01;
    bind_aps.extend_from_slice(&e1);
    // Entry 2: DstAddrMode = 0x03 (21 bytes total)
    let mut e2 = [0x22u8; 21];
    e2[11] = 0x03;
    bind_aps.extend_from_slice(&e2);
    // Entry 3: DstAddrMode = 0x03 truncated to 15 bytes
    let mut e3 = [0x33u8; 15];
    e3[11] = 0x03;
    bind_aps.extend_from_slice(&e3);
    let sp = build_nwk_data_spinel(pan_id, dev_short, dev_ieee, COORD_SHORT, nwk_fc, &bind_aps);
    nwk_fc += 1;
    now_us += 10_000;
    ncp.feed_spinel_frame(&sp, now_us).unwrap();
    let znp = decode_znp(&ncp.drain_znp_tx());
    let areq = znp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MGMT_BIND_RSP
        })
        .expect("expected ZDO_MGMT_BIND_RSP AREQ");
    assert_eq!(
        areq.payload[5], 2,
        "truncated Mgmt_Bind_rsp must clamp BindingTableListCount from 5 to 2"
    );

    // 4b. Mgmt_Bind_rsp with invalid DstAddrMode (0x02) on entry 2 stops walking at 1.
    let mut bind_bad_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, 0x8033, 0x05, false).encode();
    bind_bad_aps.extend_from_slice(&[0x05, 0x00, 3, 0, 3]);
    bind_bad_aps.extend_from_slice(&e1);
    let mut e_bad = [0x44u8; 21];
    e_bad[11] = 0x02; // invalid DstAddrMode
    bind_bad_aps.extend_from_slice(&e_bad);
    let sp = build_nwk_data_spinel(
        pan_id,
        dev_short,
        dev_ieee,
        COORD_SHORT,
        nwk_fc,
        &bind_bad_aps,
    );
    now_us += 10_000;
    ncp.feed_spinel_frame(&sp, now_us).unwrap();
    let znp = decode_znp(&ncp.drain_znp_tx());
    let areq = znp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MGMT_BIND_RSP
        })
        .expect("expected ZDO_MGMT_BIND_RSP AREQ (bad mode)");
    assert_eq!(
        areq.payload[5], 1,
        "Mgmt_Bind_rsp with invalid DstAddrMode on entry 2 must clamp count to 1"
    );
}

#[cfg(feature = "tables-256")]
#[test]
fn tables_256_enables_nv_full_even_under_feature_unification() {
    assert_eq!(zigbee_znp::server::MAX_GROUPS, 64);
    assert_eq!(zigbee_znp::server::MAX_ZDO_CALLBACKS, 64);
    assert_eq!(zigbee_znp::server::MAX_AF_ENDPOINTS, 32);
    assert_eq!(zigbee_znp::server::MAX_ASSOC_DEVICES, 118);
}

#[test]
fn util_assoc_remove_and_add_clear_stale_non_ep1_group_membership() {
    const CLUSTER_GROUPS: u16 = 0x0004;
    let mut ncp = form_test_network();
    let mut now_us = 20_000u64;

    let util_add = |ncp: &mut ZigbeeNcp<InMemoryNvStore>, short: u16, ieee: u64, t: u64| {
        let mut p = Vec::with_capacity(11);
        p.extend_from_slice(&short.to_le_bytes());
        p.extend_from_slice(&ieee.to_le_bytes());
        p.push(0x04); // OTHER (router)
        let rsp = send_znp(
            ncp,
            &MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_ADD, p),
            t,
        );
        assert!(rsp.iter().any(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::Util
                && f.cmd1 == util_cmd::ASSOC_ADD
                && f.payload == [ZnpStatus::Success.as_u8()]
        }));
    };

    let util_remove = |ncp: &mut ZigbeeNcp<InMemoryNvStore>, ieee: u64, t: u64| {
        let rsp = send_znp(
            ncp,
            &MtFrame::sreq(
                MtSubsys::Util,
                util_cmd::ASSOC_REMOVE,
                ieee.to_le_bytes().to_vec(),
            ),
            t,
        );
        assert!(rsp.iter().any(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::Util
                && f.cmd1 == util_cmd::ASSOC_REMOVE
                && f.payload == [ZnpStatus::Success.as_u8()]
        }));
    };

    let send_add_group =
        |ncp: &mut ZigbeeNcp<InMemoryNvStore>, short: u16, ep: u8, gid: u16, tsn: u8, t: u64| {
            let mut zcl = vec![0x01, tsn, 0x00]; // cluster-specific AddGroup (cmd 0x00)
            zcl.extend_from_slice(&gid.to_le_bytes());
            zcl.push(0x00); // empty group name
            let rsp = send_znp(
                ncp,
                &AfDataRequest {
                    dst_addr: short,
                    dst_endpoint: ep,
                    src_endpoint: 1,
                    cluster_id: CLUSTER_GROUPS,
                    trans_id: tsn,
                    options: AF_OPT_ACK_REQUEST,
                    radius: 30,
                    data: zcl,
                }
                .to_frame(),
                t,
            );
            assert!(rsp.iter().any(|f| {
                f.cmd_type == MtCmdType::Srsp
                    && f.subsys == MtSubsys::Af
                    && f.cmd1 == af_cmd::DATA_REQUEST
                    && f.payload == [ZnpStatus::Success.as_u8()]
            }));
        };

    // Part 1: UTIL_ASSOC_REMOVE + UTIL_ASSOC_ADD with a different IEEE at the same short address
    // must clear the old device's non-EP1 group taint so EP1 group coalescing succeeds.
    let short_a = 0x3001u16;
    let short_b = 0x3002u16;
    let ieee_a1 = 0x0015_8D00_3001_0001u64;
    let ieee_a2 = 0x0015_8D00_3001_0002u64;
    let ieee_b = 0x0015_8D00_3002_0001u64;
    let gid1 = 0x2001u16;

    util_add(&mut ncp, short_a, ieee_a1, now_us);
    now_us += 10_000;
    util_add(&mut ncp, short_b, ieee_b, now_us);
    now_us += 10_000;

    // Taint group 0x2001 with non-EP1 membership on short_a (EP 2), plus EP 1 on short_b.
    send_add_group(&mut ncp, short_a, 2, gid1, 1, now_us);
    now_us += 30_000;
    send_add_group(&mut ncp, short_b, 1, gid1, 2, now_us);
    now_us += 100_000;
    ncp.tick(now_us);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    // Remove ieee_a1 via UTIL_ASSOC_REMOVE, then add a new device ieee_a2 at short_a on EP 1.
    util_remove(&mut ncp, ieee_a1, now_us);
    now_us += 10_000;
    util_add(&mut ncp, short_a, ieee_a2, now_us);
    now_us += 10_000;
    send_add_group(&mut ncp, short_a, 1, gid1, 3, now_us);
    now_us += 100_000;
    ncp.tick(now_us);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    // Two DDR=1 ZCL On/Off::Off unicasts to short_a & short_b must coalesce into 1 groupcast.
    for (idx, &short) in [short_a, short_b].iter().enumerate() {
        let tsn = 10 + idx as u8;
        let _ = send_znp(
            &mut ncp,
            &AfDataRequest {
                dst_addr: short,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: tsn,
                options: 0x00,
                radius: 30,
                data: vec![0x11, tsn, 0x00], // fcf=0x11 (cluster-specific, DDR=1), cmd=0x00 (Off)
            }
            .to_frame(),
            now_us + (idx as u64) * 2_000,
        );
    }
    now_us += 120_000;
    ncp.tick(now_us);
    let tx1 = decode_tx_aps_frames(&ncp.drain_spinel_tx());
    assert!(
        tx1.iter()
            .any(|(_, aps, _)| aps.delivery_mode == ApsDeliveryMode::Group
                && aps.group_id == Some(gid1)),
        "UTIL_ASSOC_REMOVE must clear stale non_ep1_group_members so group 0x2001 coalesces"
    );
    assert_eq!(ncp.host().unwrap().shaper_stats().coalesced_groupcasts, 1);

    // Part 2: Direct UTIL_ASSOC_ADD overwriting a short address with a different IEEE (without
    // prior UTIL_ASSOC_REMOVE) must also clear stale non_ep1_group_members / group_member_ieee.
    let short_c = 0x3003u16;
    let short_d = 0x3004u16;
    let ieee_c1 = 0x0015_8D00_3003_0001u64;
    let ieee_c2 = 0x0015_8D00_3003_0002u64;
    let ieee_d = 0x0015_8D00_3004_0001u64;
    let gid2 = 0x2002u16;

    now_us += 50_000;
    util_add(&mut ncp, short_c, ieee_c1, now_us);
    now_us += 10_000;
    util_add(&mut ncp, short_d, ieee_d, now_us);
    now_us += 10_000;
    send_add_group(&mut ncp, short_c, 2, gid2, 20, now_us);
    now_us += 30_000;
    send_add_group(&mut ncp, short_d, 1, gid2, 21, now_us);
    now_us += 100_000;
    ncp.tick(now_us);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    // Overwrite short_c directly with ieee_c2 via UTIL_ASSOC_ADD, then add short_c EP 1 to gid2.
    util_add(&mut ncp, short_c, ieee_c2, now_us);
    now_us += 10_000;
    send_add_group(&mut ncp, short_c, 1, gid2, 22, now_us);
    now_us += 100_000;
    ncp.tick(now_us);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    for (idx, &short) in [short_c, short_d].iter().enumerate() {
        let tsn = 30 + idx as u8;
        let _ = send_znp(
            &mut ncp,
            &AfDataRequest {
                dst_addr: short,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: tsn,
                options: 0x00,
                radius: 30,
                data: vec![0x11, tsn, 0x00],
            }
            .to_frame(),
            now_us + (idx as u64) * 2_000,
        );
    }
    now_us += 120_000;
    ncp.tick(now_us);
    let tx2 = decode_tx_aps_frames(&ncp.drain_spinel_tx());
    assert!(
        tx2.iter()
            .any(|(_, aps, _)| aps.delivery_mode == ApsDeliveryMode::Group && aps.group_id == Some(gid2)),
        "UTIL_ASSOC_ADD with different IEEE must clear stale non_ep1_group_members so group 0x2002 coalesces"
    );
    assert_eq!(ncp.host().unwrap().shaper_stats().coalesced_groupcasts, 2);
}

// ============================================================================
// V3-TR-2 #1: persist_host_fc_with_rotation latches fc_mirror_dirty,
// fc_mirror_key_rotated, and fc_host_write_dirty BEFORE early return on
// NV_ITEM_HOST_FC write failure so retry updates EX_NWK_SEC_MATERIAL_TABLE.
// ============================================================================
#[test]
fn v3_tr2_1_early_host_fc_nv_failure_preserves_key_rotation_mirror_across_retry() {
    use zigbee_znp::nv::{
        EX_NWK_SEC_MATERIAL_TABLE, NV_OSAL_SUB_ID, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK,
    };
    use zigbee_znp::NvStore;

    const NV_SYS_ID_INTERNAL: u8 = 0xFE;
    const NV_ITEM_HOST_FC: u16 = 0x0003;
    const NV_SUB_HOST_FC: u16 = 0x0000;

    #[derive(Default)]
    struct FaultyHostFcNv {
        inner: InMemoryNvStore,
        fail_host_fc: bool,
        host_fc_write_attempts: usize,
    }

    impl NvStore for FaultyHostFcNv {
        fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
            self.inner.get(sys_id, item_id, sub_id)
        }
        fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
            let _ = self.try_set(sys_id, item_id, sub_id, value);
        }
        fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
            if sys_id == NV_SYS_ID_INTERNAL
                && item_id == NV_ITEM_HOST_FC
                && sub_id == NV_SUB_HOST_FC
            {
                self.host_fc_write_attempts += 1;
                if self.fail_host_fc {
                    return false;
                }
            }
            self.inner.try_set(sys_id, item_id, sub_id, value)
        }
        fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
            self.inner.delete(sys_id, item_id, sub_id)
        }
        fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
            self.inner.len(sys_id, item_id, sub_id)
        }
    }

    let mut nv = FaultyHostFcNv::default();
    let sec_mat_init = [0u8; 12];
    nv.inner.set(
        NV_SYS_ID_ZSTACK,
        EX_NWK_SEC_MATERIAL_TABLE,
        0,
        &sec_mat_init,
    );

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    let send =
        |ncp: &mut ZigbeeNcp<FaultyHostFcNv>, frame: &MtFrame, now_us: u64| -> Vec<MtFrame> {
            ncp.feed_znp_bytes(&frame.encode(), now_us);
            decode_znp(&ncp.drain_znp_tx())
        };

    let _ = send(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        1_000,
    );
    let _ = send(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 15,
        }
        .to_frame(),
        2_000,
    );
    let _ = send(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        3_000,
    );
    let _ = ncp.drain_spinel_tx();

    // Raise pre-rotation NWK FC to 50_000 and persist into EX_NWK_SEC_MATERIAL_TABLE.
    ncp.host_mut().unwrap().raise_nwk_frame_counter(50_000);
    let mut high_sec_mat = ncp
        .server()
        .nv()
        .get(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0)
        .expect("EX_NWK_SEC_MATERIAL_TABLE present");
    high_sec_mat[0..4].copy_from_slice(&50_000u32.to_le_bytes());
    ncp.server_mut().nv_mut().inner.set(
        NV_SYS_ID_ZSTACK,
        EX_NWK_SEC_MATERIAL_TABLE,
        0,
        &high_sec_mat,
    );
    ncp.tick(10_000_000);

    // Stage alternate key (seq=1) via ZDO_EXT_UPDATE_NWK_KEY (0x254E).
    let mut upd_payload = Vec::with_capacity(19);
    upd_payload.extend_from_slice(&0xFFFCu16.to_le_bytes());
    upd_payload.push(1);
    upd_payload.extend_from_slice(&[0x77u8; 16]);
    let upd_rsp = send(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_UPDATE_NWK_KEY, upd_payload),
        11_000_000,
    );
    assert!(upd_rsp.iter().any(|f| {
        f.cmd_type == MtCmdType::Srsp
            && f.subsys == MtSubsys::Zdo
            && f.cmd1 == zdo_cmd::EXT_UPDATE_NWK_KEY
            && f.payload == [ZnpStatus::Success.as_u8()]
    }));

    // Inject NV_ITEM_HOST_FC write failure right before ZDO_EXT_SWITCH_NWK_KEY (0x254F).
    ncp.server_mut().nv_mut().fail_host_fc = true;
    ncp.server_mut().nv_mut().host_fc_write_attempts = 0;

    let mut sw_payload = Vec::with_capacity(3);
    sw_payload.extend_from_slice(&0xFFFCu16.to_le_bytes());
    sw_payload.push(1);
    let _ = send(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_SWITCH_NWK_KEY, sw_payload),
        12_000_000,
    );
    assert!(
        ncp.server().nv().host_fc_write_attempts >= 1,
        "key switch must attempt NV_ITEM_HOST_FC write"
    );
    // EX_NWK_SEC_MATERIAL_TABLE still holds the pre-rotation 50_000 because NV_ITEM_HOST_FC failed early.
    let sec_before_retry = ncp
        .server()
        .nv()
        .get(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0)
        .unwrap();
    let fc_before_retry = u32::from_le_bytes([
        sec_before_retry[0],
        sec_before_retry[1],
        sec_before_retry[2],
        sec_before_retry[3],
    ]);
    assert_eq!(fc_before_retry, 50_000);

    // Clear the NV fault, advance past backoff, and tick -> retry must preserve key_rotated & mirror!
    ncp.server_mut().nv_mut().fail_host_fc = false;
    let attempts_before = ncp.server().nv().host_fc_write_attempts;
    ncp.tick(25_000_000);

    assert!(
        ncp.server().nv().host_fc_write_attempts > attempts_before,
        "retry must rewrite NV_ITEM_HOST_FC after early failure"
    );
    let sec_after_retry = ncp
        .server()
        .nv()
        .get(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0)
        .unwrap();
    let fc_after_retry = u32::from_le_bytes([
        sec_after_retry[0],
        sec_after_retry[1],
        sec_after_retry[2],
        sec_after_retry[3],
    ]);
    assert!(
        fc_after_retry < 1_000,
        "EX_NWK_SEC_MATERIAL_TABLE must be reset to post-rotation FC on retry (got {fc_after_retry})"
    );
    let host_fc_raw = ncp
        .server()
        .nv()
        .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, NV_SUB_HOST_FC)
        .unwrap();
    let host_fc_after = u32::from_le_bytes([
        host_fc_raw[0],
        host_fc_raw[1],
        host_fc_raw[2],
        host_fc_raw[3],
    ]);
    assert!(
        host_fc_after < 1_000,
        "NV_ITEM_HOST_FC must reflect post-rotation FC on retry (got {host_fc_after})"
    );
    // Keep NV_SYS_ID_OSAL / NV_OSAL_SUB_ID referenced cleanly.
    let _ = (NV_SYS_ID_OSAL, NV_OSAL_SUB_ID);
}

// ============================================================================
// V3-TR-2 #2: AppCnfBdbAddInstallCodeReq, ZnpAction, and ZnpActionRef Debug
// redact secret install codes and network keys.
// ============================================================================
#[test]
fn v3_tr2_2_install_code_and_znp_action_debug_redacts_secrets() {
    use zeroize::Zeroizing;
    use zigbee_znp::{ZnpAction, ZnpActionRef};

    let secret_ic = vec![222u8, 173, 190, 239, 202, 254, 186, 190];
    let secret_key = [
        195u8, 167, 211, 229, 241, 139, 157, 179, 199, 213, 227, 233, 243, 149, 163, 181,
    ];

    let req = AppCnfBdbAddInstallCodeReq {
        install_code_format: 0x01,
        ieee_addr: [1, 2, 3, 4, 5, 6, 7, 8],
        install_code: secret_ic.clone(),
    };
    let req_eq = AppCnfBdbAddInstallCodeReq {
        install_code_format: 0x01,
        ieee_addr: [1, 2, 3, 4, 5, 6, 7, 8],
        install_code: secret_ic.clone(),
    };
    let req_neq = AppCnfBdbAddInstallCodeReq {
        install_code_format: 0x01,
        ieee_addr: [1, 2, 3, 4, 5, 6, 7, 8],
        install_code: vec![1u8; 8],
    };
    assert_eq!(req, req_eq);
    assert_ne!(req, req_neq);

    let act_ic = ZnpAction::AddInstallCode {
        format: 0x01,
        ieee_addr: [1, 2, 3, 4, 5, 6, 7, 8],
        code: secret_ic.clone(),
    };
    let act_form = ZnpAction::FormNetwork {
        channel_mask: 1 << 15,
        pan_id: 0x1A62,
        extended_pan_id: [1; 8],
        network_key: Some(Zeroizing::new(secret_key)),
    };
    let ref_ic = ZnpActionRef::AddInstallCode {
        format: 0x01,
        ieee_addr: [1, 2, 3, 4, 5, 6, 7, 8],
        code: &secret_ic,
    };
    let ref_form = ZnpActionRef::FormNetwork {
        channel_mask: 1 << 15,
        pan_id: 0x1A62,
        extended_pan_id: [1; 8],
        network_key: Some(Zeroizing::new(secret_key)),
    };

    for (label, dbg) in [
        ("AppCnfBdbAddInstallCodeReq", format!("{req:?}")),
        ("ZnpAction::AddInstallCode", format!("{act_ic:?}")),
        ("ZnpActionRef::AddInstallCode", format!("{ref_ic:?}")),
    ] {
        assert!(
            dbg.contains("[REDACTED]"),
            "{label} Debug must contain [REDACTED]: {dbg}"
        );
        for forbidden in ["222", "173", "190", "239", "202", "254"] {
            assert!(
                !dbg.contains(forbidden),
                "{label} Debug leaked secret byte {forbidden}: {dbg}"
            );
        }
    }

    for (label, dbg) in [
        ("ZnpAction::FormNetwork", format!("{act_form:?}")),
        ("ZnpActionRef::FormNetwork", format!("{ref_form:?}")),
    ] {
        assert!(
            dbg.contains("[REDACTED]"),
            "{label} Debug must contain [REDACTED]: {dbg}"
        );
        for forbidden in ["195", "167", "211", "229", "241"] {
            assert!(
                !dbg.contains(forbidden),
                "{label} Debug leaked network_key byte {forbidden}: {dbg}"
            );
        }
    }
}

// ============================================================================
// V3-TR-2 #3: Malformed 3-byte EXT_ADD_GROUP and non-Sreq GP_SEC_RSP must NOT
// mutate group_members or gp_keys.
// ============================================================================
#[test]
fn v3_tr2_3_malformed_ext_add_group_and_non_sreq_gp_sec_rsp_do_not_mutate_state() {
    use zigbee_znp::NvStore;

    let mut ncp = form_test_network();
    let mut now_us = 100_000u64;

    // 1. Send 70 malformed 3-byte ZDO_EXT_ADD_GROUP SREQs (missing group_name_len).
    //    Before the fix, 64 of these filled group_members to MAX_GROUPS, blocking real groups.
    for i in 0..70u16 {
        let gid = 0x5000u16 + i;
        let payload = vec![1, (gid & 0xFF) as u8, (gid >> 8) as u8];
        let rsp = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_ADD_GROUP, payload),
            now_us,
        );
        now_us += 1_000;
        assert!(
            rsp.iter().any(|f| {
                f.cmd_type == MtCmdType::Srsp
                    && f.subsys == MtSubsys::Zdo
                    && f.cmd1 == zdo_cmd::EXT_ADD_GROUP
                    && f.payload == [ZnpStatus::InvalidParam.as_u8()]
            }),
            "malformed 3-byte EXT_ADD_GROUP must return InvalidParam"
        );
    }
    assert!(
        ncp.server().groups().is_empty(),
        "malformed 3-byte EXT_ADD_GROUP must not register any server groups"
    );
    // Also send a non-Sreq (AREQ) valid-length EXT_ADD_GROUP.
    let _ = send_znp(
        &mut ncp,
        &MtFrame::areq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ADD_GROUP,
            vec![1, 0x99, 0x50, 0],
        ),
        now_us,
    );
    now_us += 1_000;

    // Verify group_members was NOT filled to MAX_GROUPS by adding 2 devices to group 0x6001
    // and confirming groupcast coalescing still works.
    let short_a = 0x4101u16;
    let short_b = 0x4102u16;
    let ieee_a = 0x0015_8D00_4101_0001u64;
    let ieee_b = 0x0015_8D00_4102_0001u64;
    let gid = 0x6001u16;
    for (short, ieee) in [(short_a, ieee_a), (short_b, ieee_b)] {
        let mut p = Vec::with_capacity(11);
        p.extend_from_slice(&short.to_le_bytes());
        p.extend_from_slice(&ieee.to_le_bytes());
        p.push(0x00);
        let _ = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_ADD, p),
            now_us,
        );
        now_us += 2_000;
        let _ = send_znp(
            &mut ncp,
            &AfDataRequest {
                dst_addr: short,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: 0x0004,
                trans_id: (short & 0xFF) as u8,
                options: 0x00,
                radius: 30,
                data: vec![0x01, 1, 0x00, (gid & 0xFF) as u8, (gid >> 8) as u8, 0x00],
            }
            .to_frame(),
            now_us,
        );
        now_us += 10_000;
    }
    now_us += 100_000;
    ncp.tick(now_us);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    for (idx, &short) in [short_a, short_b].iter().enumerate() {
        let tsn = 40 + idx as u8;
        let _ = send_znp(
            &mut ncp,
            &AfDataRequest {
                dst_addr: short,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: tsn,
                options: 0x00,
                radius: 30,
                data: vec![0x11, tsn, 0x00],
            }
            .to_frame(),
            now_us + (idx as u64) * 2_000,
        );
    }
    now_us += 120_000;
    ncp.tick(now_us);
    let tx = decode_tx_aps_frames(&ncp.drain_spinel_tx());
    assert!(
        tx.iter()
            .any(|(_, aps, _)| aps.delivery_mode == ApsDeliveryMode::Group
                && aps.group_id == Some(gid)),
        "malformed 3-byte EXT_ADD_GROUP must not exhaust MAX_GROUPS and block group 0x6001 coalescing"
    );

    // 2. Non-Sreq GP_SEC_RSP (AREQ) must NOT mutate gp_keys (and must not trigger snapshot save).
    #[cfg(feature = "green-power")]
    {
        use zigbee_znp::gp_cmd;
        const NV_SYS_ID_INTERNAL: u8 = 0xFE;
        const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;
        const NV_SUB_HOST_SNAPSHOT: u16 = 0x0000;

        let snap_before = ncp.server().nv().get(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
        );

        let mut gp_payload = vec![0u8; 38];
        gp_payload[0] = 0x00; // status = Success
        gp_payload[1] = 0x01; // dgp_handle
        gp_payload[2] = 0x00; // app_id = SrcId
        gp_payload[3..7].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        gp_payload[16] = 0x02; // sec_level = 2
        gp_payload[17] = 0x04; // key_type = 4 (individual)
        gp_payload[18..34].copy_from_slice(&[0x42u8; 16]);
        gp_payload[34..38].copy_from_slice(&1u32.to_le_bytes());

        // Send as AREQ -> must be ignored (gp_keys not mutated, snapshot unchanged).
        let _ = send_znp(
            &mut ncp,
            &MtFrame::areq(MtSubsys::Gp, gp_cmd::SEC_RSP, gp_payload.clone()),
            now_us + 50_000,
        );
        let snap_after_areq = ncp.server().nv().get(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
        );
        assert_eq!(
            snap_before, snap_after_areq,
            "non-Sreq GP_SEC_RSP (AREQ) must NOT mutate gp_keys or persist snapshot"
        );

        // Control check: sending the exact same payload as SREQ DOES capture the key & save snapshot.
        let _ = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, gp_payload),
            now_us + 60_000,
        );
        let snap_after_sreq = ncp.server().nv().get(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
        );
        assert_ne!(
            snap_before, snap_after_sreq,
            "valid Sreq GP_SEC_RSP must capture the GP key and persist updated snapshot"
        );
    }
}
