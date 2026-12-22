// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spec-vector and regression test suite for Inter-PAN / Touchlink (`13-0402` §10,
//! ZCL Touchlink Commissioning cluster `0x1000`, ZLL profile `0xC05E`):
//!
//! 1. All 5 Touchlink / Inter-PAN wire formats:
//!    - Scan Request (`0x00`, broadcast Inter-PAN)
//!    - Scan Response (`0x01`, unicast extended-address Inter-PAN RX)
//!    - Identify Request (`0x06`, unicast extended-address Inter-PAN TX)
//!    - Reset to Factory New Request (`0x07`, unicast extended-address Inter-PAN TX)
//!    - Inter-PAN Groupcast (`0x0F` / `dst_addr_mode = 0x01`, APS Group delivery mode)
//! 2. Full Z2M-style Touchlink sequence on Channel 26 with FCC Ch 26 TX power cap
//!    and post-`AF_INTER_PAN_CTL(Clr)` restoration.
//! 3. Regression tests for:
//!    - Direct-radio Ch 26 TX power preservation (`apply_direct_radio_tx_power`)
//!    - Spinel RCP Ch 26 TX power restoration when `tx_power_dbm == None`
//!    - Foreign-PAN `AF_DATA_REQUEST_EXT` with `dst_endpoint == 0` (must not be
//!      hijacked by local ZDO or deprived of `AF_DATA_CONFIRM`).

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    ApsDeliveryMode, ApsFrameType, ApsHeader, HostEvent, CLUSTER_TOUCHLINK, NWK_INTERPAN_FCF,
    PROFILE_ZLL,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::server::DEFAULT_TX_POWER_DBM;
use zigbee_znp::{
    af_cmd, bdb_mode, AfDataConfirm, AfDataRequestExt, AfIncomingMsgExt, AfInterPanCtlReq,
    AfRegisterReq, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    InterPanCtlCmd, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, SysOsalNvWriteReq,
    SysSetTxPowerReq, ZnpStatus, NV_PANID, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const BULB_IEEE: u64 = 0x0017_8801_08AB_CDEF;
const TEST_PAN_ID: u16 = 0x1A62;
const FOREIGN_PAN_ID: u16 = 0x4321;
const TEST_CHANNEL: u8 = 15;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];

fn decode_znp_frames(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn wrap_spinel_rx_psdu(psdu: &[u8]) -> Vec<u8> {
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: psdu,
    };
    let mut raw = vec![0u8; psdu.len() + 16];
    let len = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(len);
    raw
}

fn send_znp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp_frames(&ncp.drain_znp_tx())
}

fn form_test_network() -> ZigbeeNcp<InMemoryNvStore> {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x5A; 32]));
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame(),
        1_000,
    );
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        2_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame(),
        3_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        4_000,
    );
    ncp.tick(5_000);
    let _ = ncp.drain_spinel_tx();
    assert!(ncp.host().is_some());
    assert_eq!(ncp.host().unwrap().config().pan_id, TEST_PAN_ID);
    assert_eq!(ncp.host().unwrap().config().channel, TEST_CHANNEL);
    ncp
}

fn register_touchlink_ep12(ncp: &mut ZigbeeNcp<InMemoryNvStore>, now_us: u64) {
    let af_reg = send_znp(
        ncp,
        &AfRegisterReq {
            endpoint: 12,
            app_prof_id: PROFILE_ZLL,
            app_device_id: 0x0840,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![CLUSTER_TOUCHLINK],
            out_clusters: vec![CLUSTER_TOUCHLINK],
        }
        .to_frame(),
        now_us,
    );
    assert_eq!(af_reg[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let ctl_reg = send_znp(
        ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Reg.as_u8(),
            data: [12, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
        now_us + 1_000,
    );
    assert_eq!(ctl_reg[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(ncp.server().interpan_endpoint(), Some(12));
}

fn short_addr_bytes(addr: u16) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..2].copy_from_slice(&addr.to_le_bytes());
    out
}

fn build_scan_response_zcl(seq: u8, tx_id: [u8; 4]) -> Vec<u8> {
    // ZCL Cluster-Specific, Server->Client (0x19), Disable Default Response
    // Command 0x01: Scan Response (Touchlink 13-0402 §10.2.2)
    let mut zcl = vec![0x19, seq, 0x01];
    zcl.extend_from_slice(&tx_id); // Inter-PAN transaction ID
    zcl.push(0x00); // RSSI correction
    zcl.push(0x02); // Zigbee info (Router)
    zcl.push(0x13); // Touchlink info (Factory New | Addr Assign | Link Initiator)
    zcl.extend_from_slice(&0x0010u16.to_le_bytes()); // Key bitmask (master key)
    zcl.extend_from_slice(&0xCAFE_BABEu32.to_le_bytes()); // Response ID
    zcl.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes()); // Extended PAN ID
    zcl.push(0x00); // Network update ID
    zcl.push(26); // Logical channel
    zcl.extend_from_slice(&FOREIGN_PAN_ID.to_le_bytes()); // PAN ID
    zcl.extend_from_slice(&0x0001u16.to_le_bytes()); // Network address
    zcl.push(0x01); // Number of sub-devices
    zcl.push(0x00); // Total group identifiers
    zcl
}

#[test]
fn touchlink_wire_format_scan_request_0x00() {
    let mut ncp = form_test_network();
    register_touchlink_ep12(&mut ncp, 10_000);

    // ZCL Cluster-Specific, Client->Server (0x11), Disable Default Response, cmd 0x00 (Scan Request)
    let scan_req_zcl = vec![0x11, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x02, 0x12];
    let rsps = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: short_addr_bytes(0xFFFF),
            dst_endpoint: 0xFE,
            dst_pan_id: 0xFFFF,
            src_endpoint: 12,
            cluster_id: CLUSTER_TOUCHLINK,
            trans_id: 0x10,
            options: 0x00,
            radius: 30,
            data: scan_req_zcl.clone(),
        }
        .to_frame(),
        20_000,
    );

    let confirm = rsps
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("AF_DATA_CONFIRM expected for Scan Request");
    let confirm = AfDataConfirm::decode(&confirm.payload).unwrap();
    assert_eq!(confirm.status, ZnpStatus::Success.as_u8());
    assert_eq!(confirm.endpoint, 12);
    assert_eq!(confirm.trans_id, 0x10);

    let spinel_tx = ncp.drain_spinel_tx();
    assert_eq!(spinel_tx.len(), 1);
    let sp = decode_spinel_frame(&spinel_tx[0]).unwrap();
    assert_eq!(sp.cmd, SpinelCmd::PropValueSet);
    assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));

    let mac = parse_frame(sp.payload).unwrap();
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::Data);
    assert!(!mac.prefix.fcf.pan_id_compression);
    assert!(!mac.prefix.fcf.ack_request);
    assert_eq!(mac.prefix.dst_pan_id, Some(0xFFFF));
    assert_eq!(mac.prefix.dst_addr, Addr::Short(0xFFFF));
    assert_eq!(mac.prefix.src_pan_id, Some(TEST_PAN_ID));
    assert_eq!(mac.prefix.src_addr, Addr::Extended(COORD_IEEE));
    assert_eq!(&mac.payload[..2], &NWK_INTERPAN_FCF);

    let (aps, aps_len) = ApsHeader::parse(&mac.payload[2..]).unwrap();
    assert_eq!(aps.frame_type, ApsFrameType::InterPan);
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Broadcast);
    assert_eq!(aps.cluster_id, Some(CLUSTER_TOUCHLINK));
    assert_eq!(aps.profile_id, Some(PROFILE_ZLL));
    assert_eq!(&mac.payload[2 + aps_len..], scan_req_zcl.as_slice());
}

#[test]
fn touchlink_wire_format_scan_response_0x01_rx() {
    let mut ncp = form_test_network();
    register_touchlink_ep12(&mut ncp, 10_000);

    let scan_rsp_zcl = build_scan_response_zcl(0x01, [0xDE, 0xAD, 0xBE, 0xEF]);
    let rsp_aps = ApsHeader::interpan(
        ApsDeliveryMode::Unicast,
        None,
        CLUSTER_TOUCHLINK,
        PROFILE_ZLL,
    );
    let mut mac_payload = Vec::new();
    mac_payload.extend_from_slice(&NWK_INTERPAN_FCF);
    mac_payload.extend_from_slice(&rsp_aps.encode());
    mac_payload.extend_from_slice(&scan_rsp_zcl);

    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(9),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Extended(COORD_IEEE),
            src_pan_id: Some(FOREIGN_PAN_ID),
            src_addr: Addr::Extended(BULB_IEEE),
            aux_security: None,
            header_ies: &[],
            payload: &mac_payload,
        },
        &mut psdu,
    )
    .unwrap();

    let ev = ncp
        .feed_spinel_frame(&wrap_spinel_rx_psdu(&psdu[..psdu_len]), 25_000)
        .unwrap();
    assert!(matches!(
        ev,
        Some(HostEvent::InterPanFrame {
            src_pan_id: FOREIGN_PAN_ID,
            src_ieee: Some(BULB_IEEE),
            src_short: None,
            cluster_id: CLUSTER_TOUCHLINK,
            profile_id: PROFILE_ZLL,
            group_id: None,
            was_broadcast: false,
            ..
        })
    ));

    let znp_inds = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(znp_inds.len(), 1);
    assert_eq!(znp_inds[0].cmd_type, MtCmdType::Areq);
    assert_eq!(znp_inds[0].subsys, MtSubsys::Af);
    assert_eq!(znp_inds[0].cmd1, af_cmd::INCOMING_MSG_EXT);
    let inc = AfIncomingMsgExt::decode(&znp_inds[0].payload).unwrap();
    assert_eq!(inc.group_id, 0);
    assert_eq!(inc.cluster_id, CLUSTER_TOUCHLINK);
    assert_eq!(inc.src_addr_mode, 0x03);
    assert_eq!(inc.src_addr, BULB_IEEE.to_le_bytes());
    assert_eq!(inc.src_endpoint, 0xFE);
    assert_eq!(inc.src_pan_id, FOREIGN_PAN_ID);
    assert_eq!(inc.dst_endpoint, 12);
    assert_eq!(inc.was_broadcast, 0);
    assert_eq!(inc.data, scan_rsp_zcl);
}

#[test]
fn touchlink_wire_format_identify_0x06_and_reset_to_factory_new_0x07() {
    let mut ncp = form_test_network();
    register_touchlink_ep12(&mut ncp, 10_000);

    // 1. Touchlink Identify Request (cmd 0x06): [0x11, seq, 0x06, tx_id(4), duration_le16]
    let identify_zcl = vec![0x11, 0x02, 0x06, 0xDE, 0xAD, 0xBE, 0xEF, 0x0A, 0x00];
    let id_rsps = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x03,
            dst_addr: BULB_IEEE.to_le_bytes(),
            dst_endpoint: 0xFE,
            dst_pan_id: 0xFFFF,
            src_endpoint: 12,
            cluster_id: CLUSTER_TOUCHLINK,
            trans_id: 0x21,
            options: 0x00,
            radius: 30,
            data: identify_zcl.clone(),
        }
        .to_frame(),
        20_000,
    );
    assert!(id_rsps
        .iter()
        .any(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM));

    let spinel_id = ncp.drain_spinel_tx();
    assert_eq!(spinel_id.len(), 1);
    let sp = decode_spinel_frame(&spinel_id[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::Data);
    assert!(!mac.prefix.fcf.pan_id_compression);
    assert!(mac.prefix.fcf.ack_request);
    assert_eq!(mac.prefix.dst_pan_id, Some(0xFFFF));
    assert_eq!(mac.prefix.dst_addr, Addr::Extended(BULB_IEEE));
    assert_eq!(mac.prefix.src_pan_id, Some(TEST_PAN_ID));
    assert_eq!(mac.prefix.src_addr, Addr::Extended(COORD_IEEE));
    assert_eq!(&mac.payload[..2], &NWK_INTERPAN_FCF);
    let (aps, aps_len) = ApsHeader::parse(&mac.payload[2..]).unwrap();
    assert_eq!(aps.frame_type, ApsFrameType::InterPan);
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Unicast);
    assert_eq!(aps.cluster_id, Some(CLUSTER_TOUCHLINK));
    assert_eq!(aps.profile_id, Some(PROFILE_ZLL));
    assert_eq!(&mac.payload[2 + aps_len..], identify_zcl.as_slice());

    // 2. Touchlink Reset to Factory New Request (cmd 0x07): [0x11, seq, 0x07, tx_id(4)]
    let reset_zcl = vec![0x11, 0x03, 0x07, 0xDE, 0xAD, 0xBE, 0xEF];
    let rst_rsps = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x03,
            dst_addr: BULB_IEEE.to_le_bytes(),
            dst_endpoint: 0xFE,
            dst_pan_id: 0xFFFF,
            src_endpoint: 12,
            cluster_id: CLUSTER_TOUCHLINK,
            trans_id: 0x22,
            options: 0x00,
            radius: 30,
            data: reset_zcl.clone(),
        }
        .to_frame(),
        30_000,
    );
    let confirm = rst_rsps
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("AF_DATA_CONFIRM expected for Reset to Factory New");
    let confirm = AfDataConfirm::decode(&confirm.payload).unwrap();
    assert_eq!(confirm.status, ZnpStatus::Success.as_u8());
    assert_eq!(confirm.endpoint, 12);
    assert_eq!(confirm.trans_id, 0x22);

    let spinel_rst = ncp.drain_spinel_tx();
    assert_eq!(spinel_rst.len(), 1);
    let sp = decode_spinel_frame(&spinel_rst[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    assert!(!mac.prefix.fcf.pan_id_compression);
    assert!(mac.prefix.fcf.ack_request);
    assert_eq!(mac.prefix.dst_addr, Addr::Extended(BULB_IEEE));
    assert_eq!(&mac.payload[..2], &NWK_INTERPAN_FCF);
    let (aps, aps_len) = ApsHeader::parse(&mac.payload[2..]).unwrap();
    assert_eq!(aps.frame_type, ApsFrameType::InterPan);
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Unicast);
    assert_eq!(aps.cluster_id, Some(CLUSTER_TOUCHLINK));
    assert_eq!(aps.profile_id, Some(PROFILE_ZLL));
    assert_eq!(&mac.payload[2 + aps_len..], reset_zcl.as_slice());
}

#[test]
fn touchlink_wire_format_interpan_groupcast_0x0f_tx_and_rx() {
    let mut ncp = form_test_network();
    register_touchlink_ep12(&mut ncp, 10_000);

    let group_id: u16 = 0x1234;
    // Inter-PAN Groupcast (APS delivery_mode = Group = 0b11, APS FCF = 0x0F).
    let group_zcl = vec![0x11, 0x04, 0x00, 0xAA, 0xBB, 0xCC, 0xDD];

    // TX path via AF_DATA_REQUEST_EXT with dst_addr_mode = 0x01 (Group).
    let tx_rsps = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x01,
            dst_addr: short_addr_bytes(group_id),
            dst_endpoint: 0xFE,
            dst_pan_id: 0xFFFF,
            src_endpoint: 12,
            cluster_id: CLUSTER_TOUCHLINK,
            trans_id: 0x31,
            options: 0x00,
            radius: 30,
            data: group_zcl.clone(),
        }
        .to_frame(),
        20_000,
    );
    let confirm = tx_rsps
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("AF_DATA_CONFIRM expected for Inter-PAN Groupcast");
    let confirm = AfDataConfirm::decode(&confirm.payload).unwrap();
    assert_eq!(confirm.status, ZnpStatus::Success.as_u8());
    assert_eq!(confirm.endpoint, 12);
    assert_eq!(confirm.trans_id, 0x31);

    let spinel_tx = ncp.drain_spinel_tx();
    assert_eq!(spinel_tx.len(), 1);
    let sp = decode_spinel_frame(&spinel_tx[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    assert!(!mac.prefix.fcf.pan_id_compression);
    assert!(!mac.prefix.fcf.ack_request);
    assert_eq!(mac.prefix.dst_pan_id, Some(0xFFFF));
    assert_eq!(mac.prefix.dst_addr, Addr::Short(0xFFFF));
    assert_eq!(mac.prefix.src_pan_id, Some(TEST_PAN_ID));
    assert_eq!(mac.prefix.src_addr, Addr::Extended(COORD_IEEE));
    assert_eq!(&mac.payload[..2], &NWK_INTERPAN_FCF);
    // APS FCF byte: frame_type = InterPan (0b11) | delivery_mode = Group (0b11 << 2) = 0x0F.
    assert_eq!(mac.payload[2], 0x0F);
    let (aps, aps_len) = ApsHeader::parse(&mac.payload[2..]).unwrap();
    assert_eq!(aps.frame_type, ApsFrameType::InterPan);
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Group);
    assert_eq!(aps.group_id, Some(group_id));
    assert_eq!(aps.cluster_id, Some(CLUSTER_TOUCHLINK));
    assert_eq!(aps.profile_id, Some(PROFILE_ZLL));
    assert_eq!(&mac.payload[2 + aps_len..], group_zcl.as_slice());

    // RX path: inject an incoming Inter-PAN Groupcast (APS FCF 0x0F) from a foreign PAN.
    let rx_aps = ApsHeader::interpan(
        ApsDeliveryMode::Group,
        Some(group_id),
        CLUSTER_TOUCHLINK,
        PROFILE_ZLL,
    );
    let rx_aps_bytes = rx_aps.encode();
    assert_eq!(rx_aps_bytes[0], 0x0F);
    let mut rx_mac_payload = Vec::new();
    rx_mac_payload.extend_from_slice(&NWK_INTERPAN_FCF);
    rx_mac_payload.extend_from_slice(&rx_aps_bytes);
    rx_mac_payload.extend_from_slice(&group_zcl);

    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(12),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: Some(FOREIGN_PAN_ID),
            src_addr: Addr::Extended(BULB_IEEE),
            aux_security: None,
            header_ies: &[],
            payload: &rx_mac_payload,
        },
        &mut psdu,
    )
    .unwrap();

    let ev = ncp
        .feed_spinel_frame(&wrap_spinel_rx_psdu(&psdu[..psdu_len]), 30_000)
        .unwrap();
    assert!(matches!(
        ev,
        Some(HostEvent::InterPanFrame {
            src_pan_id: FOREIGN_PAN_ID,
            src_ieee: Some(BULB_IEEE),
            cluster_id: CLUSTER_TOUCHLINK,
            profile_id: PROFILE_ZLL,
            group_id: Some(0x1234),
            was_broadcast: true,
            ..
        })
    ));

    let znp_inds = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(znp_inds.len(), 1);
    let inc = AfIncomingMsgExt::decode(&znp_inds[0].payload).unwrap();
    assert_eq!(inc.group_id, group_id);
    assert_eq!(inc.cluster_id, CLUSTER_TOUCHLINK);
    assert_eq!(inc.src_endpoint, 0xFE);
    assert_eq!(inc.src_pan_id, FOREIGN_PAN_ID);
    assert_eq!(inc.dst_endpoint, 12);
    assert_eq!(inc.data, group_zcl);
}

#[test]
fn z2m_full_touchlink_sequence_on_ch26_with_power_cap_and_restore() {
    let mut ncp = form_test_network();

    // Configure +9 dBm TX power before Touchlink scan on Ch 26.
    let pwr_rsp = send_znp(
        &mut ncp,
        &SysSetTxPowerReq { tx_power: 9 }.to_frame(),
        6_000,
    );
    assert_eq!(pwr_rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(ncp.server().tx_power(), 9);
    let _ = ncp.drain_spinel_tx();

    // 1. AF_REGISTER(12, 0xC05E) + AF_INTER_PAN_CTL(Reg, 12).
    register_touchlink_ep12(&mut ncp, 10_000);

    // 2. AF_INTER_PAN_CTL(Set, 26): must cap PhyTxPower to <= 0 dBm BEFORE PhyChan(26).
    let set_rsp = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [26, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
        20_000,
    );
    assert_eq!(set_rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let set_spinel = ncp.drain_spinel_tx();
    assert_eq!(set_spinel.len(), 2);
    let sp0 = decode_spinel_frame(&set_spinel[0]).unwrap();
    let sp1 = decode_spinel_frame(&set_spinel[1]).unwrap();
    assert_eq!(sp0.prop, Some(SpinelProp::PhyTxPower));
    assert_eq!(sp0.payload[0] as i8, 0);
    assert_eq!(sp1.prop, Some(SpinelProp::PhyChan));
    assert_eq!(sp1.payload, &[26]);
    assert_eq!(ncp.server().tx_power(), 0);

    // 3. Scan Request (0x00).
    let tx_id = [0x11, 0x22, 0x33, 0x44];
    let mut scan_req = vec![0x11, 0x01, 0x00];
    scan_req.extend_from_slice(&tx_id);
    scan_req.extend_from_slice(&[0x02, 0x12]);
    let rsps = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: short_addr_bytes(0xFFFF),
            dst_endpoint: 0xFE,
            dst_pan_id: 0xFFFF,
            src_endpoint: 12,
            cluster_id: CLUSTER_TOUCHLINK,
            trans_id: 0x40,
            options: 0x00,
            radius: 30,
            data: scan_req,
        }
        .to_frame(),
        30_000,
    );
    assert!(rsps
        .iter()
        .any(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM));
    assert_eq!(ncp.drain_spinel_tx().len(), 1);

    // 4. Scan Response (0x01) from unjoined bulb on Ch 26.
    let scan_rsp_zcl = build_scan_response_zcl(0x01, tx_id);
    let rsp_aps = ApsHeader::interpan(
        ApsDeliveryMode::Unicast,
        None,
        CLUSTER_TOUCHLINK,
        PROFILE_ZLL,
    );
    let mut rsp_payload = Vec::new();
    rsp_payload.extend_from_slice(&NWK_INTERPAN_FCF);
    rsp_payload.extend_from_slice(&rsp_aps.encode());
    rsp_payload.extend_from_slice(&scan_rsp_zcl);
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(1),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Extended(COORD_IEEE),
            src_pan_id: Some(FOREIGN_PAN_ID),
            src_addr: Addr::Extended(BULB_IEEE),
            aux_security: None,
            header_ies: &[],
            payload: &rsp_payload,
        },
        &mut psdu,
    )
    .unwrap();
    let _ = ncp
        .feed_spinel_frame(&wrap_spinel_rx_psdu(&psdu[..psdu_len]), 40_000)
        .unwrap();
    let inds = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(inds.len(), 1);
    assert_eq!(inds[0].cmd1, af_cmd::INCOMING_MSG_EXT);

    // 5. Identify Request (0x06).
    let mut id_zcl = vec![0x11, 0x02, 0x06];
    id_zcl.extend_from_slice(&tx_id);
    id_zcl.extend_from_slice(&5u16.to_le_bytes());
    let rsps = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x03,
            dst_addr: BULB_IEEE.to_le_bytes(),
            dst_endpoint: 0xFE,
            dst_pan_id: 0xFFFF,
            src_endpoint: 12,
            cluster_id: CLUSTER_TOUCHLINK,
            trans_id: 0x41,
            options: 0x00,
            radius: 30,
            data: id_zcl,
        }
        .to_frame(),
        50_000,
    );
    assert!(rsps
        .iter()
        .any(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM));
    assert_eq!(ncp.drain_spinel_tx().len(), 1);

    // 6. Reset to Factory New Request (0x07).
    let mut rst_zcl = vec![0x11, 0x03, 0x07];
    rst_zcl.extend_from_slice(&tx_id);
    let rsps = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x03,
            dst_addr: BULB_IEEE.to_le_bytes(),
            dst_endpoint: 0xFE,
            dst_pan_id: 0xFFFF,
            src_endpoint: 12,
            cluster_id: CLUSTER_TOUCHLINK,
            trans_id: 0x42,
            options: 0x00,
            radius: 30,
            data: rst_zcl,
        }
        .to_frame(),
        60_000,
    );
    assert!(rsps
        .iter()
        .any(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM));
    assert_eq!(ncp.drain_spinel_tx().len(), 1);

    // 7. AF_INTER_PAN_CTL(Clr): must switch PhyChan(15) BEFORE restoring PhyTxPower(+9).
    let clr_rsp = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Clr.as_u8(),
            data: [0; 4],
            data_len: 0,
        }
        .to_frame(),
        70_000,
    );
    assert_eq!(clr_rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let clr_spinel = ncp.drain_spinel_tx();
    assert_eq!(clr_spinel.len(), 2);
    let sp0 = decode_spinel_frame(&clr_spinel[0]).unwrap();
    let sp1 = decode_spinel_frame(&clr_spinel[1]).unwrap();
    assert_eq!(sp0.prop, Some(SpinelProp::PhyChan));
    assert_eq!(sp0.payload, &[TEST_CHANNEL]);
    assert_eq!(sp1.prop, Some(SpinelProp::PhyTxPower));
    assert_eq!(sp1.payload[0] as i8, 9);
    assert_eq!(ncp.server().tx_power(), 9);
}

#[test]
fn regression_spinel_ch26_tx_power_restore_when_tx_power_dbm_is_none() {
    // Regression for Fix 2: when SYS_SET_TX_POWER was never called (`tx_power_dbm == None`),
    // entering Ch 26 caps PhyTxPower to 0 dBm, and leaving Ch 26 MUST still emit
    // PhyTxPower(DEFAULT_TX_POWER_DBM) AFTER PhyChan(home_ch) and restore server.tx_power().
    let mut ncp = form_test_network();
    assert_eq!(ncp.server().tx_power(), DEFAULT_TX_POWER_DBM);

    let set_rsp = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [26, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
        10_000,
    );
    assert_eq!(set_rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let set_spinel = ncp.drain_spinel_tx();
    assert_eq!(set_spinel.len(), 2);
    let sp0 = decode_spinel_frame(&set_spinel[0]).unwrap();
    let sp1 = decode_spinel_frame(&set_spinel[1]).unwrap();
    assert_eq!(sp0.prop, Some(SpinelProp::PhyTxPower));
    assert_eq!(sp0.payload[0] as i8, 0);
    assert_eq!(sp1.prop, Some(SpinelProp::PhyChan));
    assert_eq!(sp1.payload, &[26]);
    assert_eq!(ncp.server().tx_power(), 0);

    // Leave Ch 26 back to home channel 15.
    let clr_rsp = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Clr.as_u8(),
            data: [0; 4],
            data_len: 0,
        }
        .to_frame(),
        20_000,
    );
    assert_eq!(clr_rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let clr_spinel = ncp.drain_spinel_tx();
    assert_eq!(
        clr_spinel.len(),
        2,
        "leaving Ch 26 with tx_power_dbm == None must emit PhyChan then PhyTxPower(DEFAULT)"
    );
    let sp0 = decode_spinel_frame(&clr_spinel[0]).unwrap();
    let sp1 = decode_spinel_frame(&clr_spinel[1]).unwrap();
    assert_eq!(sp0.prop, Some(SpinelProp::PhyChan));
    assert_eq!(sp0.payload, &[TEST_CHANNEL]);
    assert_eq!(sp1.prop, Some(SpinelProp::PhyTxPower));
    assert_eq!(sp1.payload[0] as i8, DEFAULT_TX_POWER_DBM);
    assert_eq!(ncp.server().tx_power(), DEFAULT_TX_POWER_DBM);
}

#[test]
fn regression_foreign_pan_af_data_request_ext_dst_ep_zero_not_hijacked_by_zdo() {
    // Regression for Fix 3: foreign-PAN AF_DATA_REQUEST_EXT frames with dst_endpoint == 0
    // targeting short 0x0000, coord IEEE, or broadcast 0xFFFF MUST be transmitted as
    // Inter-PAN frames and emit AF_DATA_CONFIRM, never hijacked by local ZDO.
    let mut ncp = form_test_network();
    register_touchlink_ep12(&mut ncp, 10_000);

    // Case A: dst_addr_mode = 0x02, dst_addr = 0x0000 (COORD_SHORT_ADDR), dst_ep = 0, foreign PAN.
    let payload_a = vec![0x11, 0x01, 0x00, 0x01, 0x02, 0x03, 0x04];
    let rsps_a = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: short_addr_bytes(0x0000),
            dst_endpoint: 0,
            dst_pan_id: FOREIGN_PAN_ID,
            src_endpoint: 12,
            cluster_id: CLUSTER_TOUCHLINK,
            trans_id: 0x51,
            options: 0x00,
            radius: 30,
            data: payload_a.clone(),
        }
        .to_frame(),
        20_000,
    );
    assert!(
        !rsps_a.iter().any(|f| f.subsys == MtSubsys::Zdo),
        "foreign-PAN dst_ep=0 to 0x0000 must not be hijacked by local ZDO"
    );
    let confirm_a = rsps_a
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("AF_DATA_CONFIRM expected for foreign-PAN dst_ep=0 (short 0x0000)");
    let confirm_a = AfDataConfirm::decode(&confirm_a.payload).unwrap();
    assert_eq!(confirm_a.status, ZnpStatus::Success.as_u8());
    assert_eq!(confirm_a.endpoint, 12);
    assert_eq!(confirm_a.trans_id, 0x51);
    let spinel_a = ncp.drain_spinel_tx();
    assert_eq!(spinel_a.len(), 1);
    let mac_a = parse_frame(decode_spinel_frame(&spinel_a[0]).unwrap().payload).unwrap();
    assert_eq!(mac_a.prefix.dst_pan_id, Some(FOREIGN_PAN_ID));
    assert_eq!(&mac_a.payload[..2], &NWK_INTERPAN_FCF);

    // Case B: dst_addr_mode = 0x03, dst_addr = COORD_IEEE, dst_ep = 0, foreign PAN.
    let rsps_b = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x03,
            dst_addr: COORD_IEEE.to_le_bytes(),
            dst_endpoint: 0,
            dst_pan_id: FOREIGN_PAN_ID,
            src_endpoint: 12,
            cluster_id: CLUSTER_TOUCHLINK,
            trans_id: 0x52,
            options: 0x00,
            radius: 30,
            data: payload_a.clone(),
        }
        .to_frame(),
        30_000,
    );
    assert!(
        !rsps_b.iter().any(|f| f.subsys == MtSubsys::Zdo),
        "foreign-PAN dst_ep=0 to COORD_IEEE must not be hijacked by local ZDO"
    );
    let confirm_b = rsps_b
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("AF_DATA_CONFIRM expected for foreign-PAN dst_ep=0 (COORD_IEEE)");
    let confirm_b = AfDataConfirm::decode(&confirm_b.payload).unwrap();
    assert_eq!(confirm_b.status, ZnpStatus::Success.as_u8());
    assert_eq!(confirm_b.endpoint, 12);
    assert_eq!(confirm_b.trans_id, 0x52);
    let spinel_b = ncp.drain_spinel_tx();
    assert_eq!(spinel_b.len(), 1);
    let mac_b = parse_frame(decode_spinel_frame(&spinel_b[0]).unwrap().payload).unwrap();
    assert_eq!(mac_b.prefix.dst_pan_id, Some(FOREIGN_PAN_ID));
    assert_eq!(mac_b.prefix.dst_addr, Addr::Extended(COORD_IEEE));
    assert_eq!(&mac_b.payload[..2], &NWK_INTERPAN_FCF);

    // Case C: broadcast 0xFFFF with dst_ep = 0, dst_pan_id = 0xFFFF, cluster 0x0000
    // (must not trigger broadcast ZDO loopback and must still emit AF_DATA_CONFIRM).
    let rsps_c = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: short_addr_bytes(0xFFFF),
            dst_endpoint: 0,
            dst_pan_id: 0xFFFF,
            src_endpoint: 12,
            cluster_id: 0x0000,
            trans_id: 0x53,
            options: 0x00,
            radius: 30,
            data: payload_a,
        }
        .to_frame(),
        40_000,
    );
    assert!(
        !rsps_c.iter().any(|f| f.subsys == MtSubsys::Zdo),
        "foreign-PAN broadcast dst_ep=0 must not trigger ZDO loopback"
    );
    let confirm_c = rsps_c
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("AF_DATA_CONFIRM expected for foreign-PAN broadcast dst_ep=0");
    let confirm_c = AfDataConfirm::decode(&confirm_c.payload).unwrap();
    assert_eq!(confirm_c.status, ZnpStatus::Success.as_u8());
    assert_eq!(confirm_c.endpoint, 12);
    assert_eq!(confirm_c.trans_id, 0x53);
    assert_eq!(ncp.drain_spinel_tx().len(), 1);
}

#[cfg(all(feature = "ffi", feature = "radio-direct"))]
mod direct_radio_ch26_regression {
    use super::*;
    use core::ffi::c_void;
    use std::collections::BTreeMap;
    use zigbee_ncp::ffi::{
        zigbee_ncp_create_direct_radio, zigbee_ncp_destroy, zigbee_ncp_feed_znp_bytes,
        ZigbeeNcpNvVtable, ZigbeeNcpRadioVtable,
    };

    #[derive(Default)]
    struct MapNvCtx {
        items: BTreeMap<(u8, u16, u16), Vec<u8>>,
    }

    unsafe extern "C" fn map_nv_get(
        ctx: *mut c_void,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        out_buf: *mut u8,
        buf_cap: usize,
    ) -> i32 {
        let map = unsafe { &*(ctx as *const MapNvCtx) };
        match map.items.get(&(sys_id, item_id, sub_id)) {
            None => -1,
            Some(v) if v.len() > buf_cap => -2,
            Some(v) => {
                unsafe { core::ptr::copy_nonoverlapping(v.as_ptr(), out_buf, v.len()) };
                v.len() as i32
            }
        }
    }

    unsafe extern "C" fn map_nv_set(
        ctx: *mut c_void,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        data: *const u8,
        len: usize,
    ) -> i32 {
        let map = unsafe { &mut *(ctx as *mut MapNvCtx) };
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(data, len) }
        };
        map.items.insert((sys_id, item_id, sub_id), slice.to_vec());
        0
    }

    unsafe extern "C" fn map_nv_del(
        ctx: *mut c_void,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
    ) -> i32 {
        let map = unsafe { &mut *(ctx as *mut MapNvCtx) };
        i32::from(map.items.remove(&(sys_id, item_id, sub_id)).is_some())
    }

    unsafe extern "C" fn map_nv_len(
        ctx: *mut c_void,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
    ) -> i32 {
        let map = unsafe { &*(ctx as *const MapNvCtx) };
        match map.items.get(&(sys_id, item_id, sub_id)) {
            None => -1,
            Some(v) => v.len() as i32,
        }
    }

    #[derive(Default)]
    struct ZnpCapture {
        frames: Vec<Vec<u8>>,
    }

    unsafe extern "C" fn capture_znp_tx(data: *const u8, len: usize, ctx: *mut c_void) {
        let cap = unsafe { &mut *(ctx as *mut ZnpCapture) };
        let slice = unsafe { core::slice::from_raw_parts(data, len) };
        cap.frames.push(slice.to_vec());
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum RadioOrderEvent {
        SetChannel(u8),
        SetTxPower(i8),
    }

    #[derive(Default)]
    struct MockRadioCtx {
        channel_calls: Vec<u8>,
        tx_power_calls: Vec<i8>,
        order_events: Vec<RadioOrderEvent>,
        tx_psdu_rc: i32,
    }

    unsafe extern "C" fn radio_tx_psdu(
        ctx: *mut c_void,
        _psdu: *const u8,
        _psdu_len: usize,
        _channel: u8,
        _ack_req: bool,
        _tx_token: u8,
    ) -> i32 {
        let r = unsafe { &*(ctx as *const MockRadioCtx) };
        r.tx_psdu_rc
    }

    unsafe extern "C" fn radio_set_enabled(_ctx: *mut c_void, _enabled: bool) {}

    unsafe extern "C" fn radio_set_channel(ctx: *mut c_void, channel: u8) {
        let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
        r.channel_calls.push(channel);
        r.order_events.push(RadioOrderEvent::SetChannel(channel));
    }

    unsafe extern "C" fn radio_set_tx_power(ctx: *mut c_void, power_dbm: i8) -> i8 {
        let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
        r.tx_power_calls.push(power_dbm);
        r.order_events.push(RadioOrderEvent::SetTxPower(power_dbm));
        power_dbm
    }

    unsafe extern "C" fn radio_set_pan_id(_ctx: *mut c_void, _pan_id: u16) {}
    unsafe extern "C" fn radio_set_short_addr(_ctx: *mut c_void, _short_addr: u16) {}
    unsafe extern "C" fn radio_set_ext_addr(_ctx: *mut c_void, _ext_addr: u64) {}

    fn feed_znp(handle: *mut zigbee_ncp::ffi::ZigbeeNcpHandle, frame: &MtFrame, now_us: u64) {
        let wire = frame.encode();
        unsafe { zigbee_ncp_feed_znp_bytes(handle, wire.as_ptr(), wire.len(), now_us) };
    }

    #[test]
    fn regression_direct_radio_ch26_tx_power_preserved_and_restored() {
        // Regression for Fix 1: entering Ch 26 via AF_INTER_PAN_CTL(Set, 26) must NOT
        // permanently clobber `self.tx_power_dbm` to Some(0) in `apply_direct_radio_tx_power`,
        // so AF_INTER_PAN_CTL(Clr) restores the requested +10 dBm on Ch 15.
        let mut nv_ctx = MapNvCtx::default();
        let mut znp_cap = ZnpCapture::default();
        let mut radio_ctx = MockRadioCtx::default();
        let seed = [0xA5u8; 32];

        let nv = ZigbeeNcpNvVtable {
            ctx: (&mut nv_ctx as *mut MapNvCtx).cast(),
            get: Some(map_nv_get),
            set: Some(map_nv_set),
            del: Some(map_nv_del),
            len: Some(map_nv_len),
        };
        let radio = ZigbeeNcpRadioVtable {
            ctx: (&mut radio_ctx as *mut MockRadioCtx).cast(),
            tx_psdu: Some(radio_tx_psdu),
            set_enabled: Some(radio_set_enabled),
            set_channel: Some(radio_set_channel),
            set_tx_power: Some(radio_set_tx_power),
            set_pan_id: Some(radio_set_pan_id),
            set_short_addr: Some(radio_set_short_addr),
            set_ext_addr: Some(radio_set_ext_addr),
            src_match_enable: None,
            src_match_short: None,
            src_match_ext: None,
            src_match_clear: None,
            start_energy_scan: None,
            stop_energy_scan: None,
            reset: None,
        };

        let handle = unsafe {
            zigbee_ncp_create_direct_radio(
                COORD_IEEE,
                seed.as_ptr(),
                nv,
                Some(capture_znp_tx),
                (&mut znp_cap as *mut ZnpCapture).cast(),
                radio,
            )
        };
        assert!(!handle.is_null());

        feed_znp(
            handle,
            &SysOsalNvWriteReq {
                id: NV_PANID,
                offset: 0,
                value: TEST_PAN_ID.to_le_bytes().to_vec(),
            }
            .to_frame(),
            1_000,
        );
        feed_znp(
            handle,
            &SysOsalNvWriteReq {
                id: NV_PRECFGKEY,
                offset: 0,
                value: TEST_NWK_KEY.to_vec(),
            }
            .to_frame(),
            2_000,
        );
        feed_znp(
            handle,
            &AppCnfBdbSetChannelReq {
                is_primary: true,
                channel_mask: 1u32 << TEST_CHANNEL,
            }
            .to_frame(),
            3_000,
        );
        feed_znp(handle, &SysSetTxPowerReq { tx_power: 10 }.to_frame(), 4_000);
        feed_znp(
            handle,
            &AppCnfBdbStartCommissioningReq {
                mode: bdb_mode::NETWORK_FORMATION,
            }
            .to_frame(),
            5_000,
        );
        assert_eq!(radio_ctx.channel_calls.last(), Some(&TEST_CHANNEL));
        assert_eq!(radio_ctx.tx_power_calls.last(), Some(&10));

        radio_ctx.channel_calls.clear();
        radio_ctx.tx_power_calls.clear();
        radio_ctx.order_events.clear();

        // Enter Ch 26 via AF_INTER_PAN_CTL(Set, 26): hardware must drop to 0 dBm BEFORE tuning Ch 26.
        feed_znp(
            handle,
            &AfInterPanCtlReq {
                cmd: InterPanCtlCmd::Set.as_u8(),
                data: [26, 0, 0, 0],
                data_len: 1,
            }
            .to_frame(),
            10_000,
        );
        assert_eq!(radio_ctx.channel_calls, vec![26]);
        assert_eq!(radio_ctx.tx_power_calls, vec![0]);
        assert_eq!(
            radio_ctx.order_events,
            vec![
                RadioOrderEvent::SetTxPower(0),
                RadioOrderEvent::SetChannel(26),
            ],
            "FCC Ch 26: set_tx_power(<=0 dBm) must run BEFORE set_channel(26)"
        );

        radio_ctx.channel_calls.clear();
        radio_ctx.tx_power_calls.clear();
        radio_ctx.order_events.clear();

        // Leave Ch 26 via AF_INTER_PAN_CTL(Clr): hardware must tune Ch 15 BEFORE raising to +10 dBm.
        feed_znp(
            handle,
            &AfInterPanCtlReq {
                cmd: InterPanCtlCmd::Clr.as_u8(),
                data: [0; 4],
                data_len: 0,
            }
            .to_frame(),
            20_000,
        );
        assert_eq!(radio_ctx.channel_calls, vec![TEST_CHANNEL]);
        assert_eq!(
            radio_ctx.tx_power_calls,
            vec![10],
            "radio-direct must restore +10 dBm after leaving Ch 26"
        );
        assert_eq!(
            radio_ctx.order_events,
            vec![
                RadioOrderEvent::SetChannel(TEST_CHANNEL),
                RadioOrderEvent::SetTxPower(10),
            ],
            "leaving Ch 26: set_channel must run BEFORE raising set_tx_power"
        );

        unsafe { zigbee_ncp_destroy(handle) };
    }

    #[test]
    fn regression_direct_radio_tx_queue_overflow_emits_af_confirm() {
        use zigbee_ncp::ffi::zigbee_ncp_tick;
        use zigbee_znp::MtFrameDecoder;

        let mut nv_ctx = MapNvCtx::default();
        let mut znp_cap = ZnpCapture::default();
        let mut radio_ctx = MockRadioCtx {
            tx_psdu_rc: -1, // BUSY so frames stay queued
            ..MockRadioCtx::default()
        };
        let seed = [0x5Au8; 32];

        let nv = ZigbeeNcpNvVtable {
            ctx: (&mut nv_ctx as *mut MapNvCtx).cast(),
            get: Some(map_nv_get),
            set: Some(map_nv_set),
            del: Some(map_nv_del),
            len: Some(map_nv_len),
        };
        let radio = ZigbeeNcpRadioVtable {
            ctx: (&mut radio_ctx as *mut MockRadioCtx).cast(),
            tx_psdu: Some(radio_tx_psdu),
            set_enabled: Some(radio_set_enabled),
            set_channel: Some(radio_set_channel),
            set_tx_power: Some(radio_set_tx_power),
            set_pan_id: Some(radio_set_pan_id),
            set_short_addr: Some(radio_set_short_addr),
            set_ext_addr: Some(radio_set_ext_addr),
            src_match_enable: None,
            src_match_short: None,
            src_match_ext: None,
            src_match_clear: None,
            start_energy_scan: None,
            stop_energy_scan: None,
            reset: None,
        };

        let handle = unsafe {
            zigbee_ncp_create_direct_radio(
                COORD_IEEE,
                seed.as_ptr(),
                nv,
                Some(capture_znp_tx),
                (&mut znp_cap as *mut ZnpCapture).cast(),
                radio,
            )
        };
        assert!(!handle.is_null());

        feed_znp(
            handle,
            &SysOsalNvWriteReq {
                id: NV_PANID,
                offset: 0,
                value: TEST_PAN_ID.to_le_bytes().to_vec(),
            }
            .to_frame(),
            1_000,
        );
        feed_znp(
            handle,
            &SysOsalNvWriteReq {
                id: NV_PRECFGKEY,
                offset: 0,
                value: TEST_NWK_KEY.to_vec(),
            }
            .to_frame(),
            2_000,
        );
        feed_znp(
            handle,
            &AppCnfBdbSetChannelReq {
                is_primary: true,
                channel_mask: 1u32 << TEST_CHANNEL,
            }
            .to_frame(),
            3_000,
        );
        feed_znp(
            handle,
            &AppCnfBdbStartCommissioningReq {
                mode: bdb_mode::NETWORK_FORMATION,
            }
            .to_frame(),
            5_000,
        );
        feed_znp(
            handle,
            &AfRegisterReq {
                endpoint: 12,
                app_prof_id: 0x0104,
                app_device_id: 0x0000,
                app_dev_ver: 0,
                latency_req: 0,
                in_clusters: vec![CLUSTER_TOUCHLINK],
                out_clusters: vec![CLUSTER_TOUCHLINK],
            }
            .to_frame(),
            6_000,
        );
        znp_cap.frames.clear();

        // Queue 26 broadcast inter-PAN frames while radio returns BUSY (-1), overflowing the 24-slot DirectTxQueue.
        for i in 0..26u8 {
            feed_znp(
                handle,
                &AfDataRequestExt {
                    dst_addr_mode: 0x02,
                    dst_addr: short_addr_bytes(0xFFFF),
                    dst_endpoint: 0xFE,
                    dst_pan_id: 0xFFFF,
                    src_endpoint: 12,
                    cluster_id: CLUSTER_TOUCHLINK,
                    trans_id: 1 + i,
                    options: 0x00,
                    radius: 30,
                    data: vec![0x11, i, 0x00, 0x01, 0x02, 0x03, 0x04],
                }
                .to_frame(),
                10_000 + u64::from(i) * 1_000,
            );
        }

        // Advance past DIRECT_TX_BUSY_TIMEOUT_US (500 ms) so the head frame times out as CCA_FAIL.
        unsafe { zigbee_ncp_tick(handle, 600_000) };

        let mut decoder = MtFrameDecoder::new();
        let mut decoded_frames = Vec::new();
        for raw in &znp_cap.frames {
            decoded_frames.extend(decoder.feed(raw));
        }
        let confirms: Vec<AfDataConfirm> = decoded_frames
            .iter()
            .filter(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Af
                    && f.cmd1 == af_cmd::DATA_CONFIRM
            })
            .filter_map(|f| AfDataConfirm::decode(&f.payload).ok())
            .collect();

        assert!(
            confirms.len() >= 2,
            "overflowed frames and timed-out head frame must emit AF_DATA_CONFIRM (got {})",
            confirms.len()
        );

        unsafe { zigbee_ncp_destroy(handle) };
    }
}

#[cfg(feature = "radio-spinel")]
#[test]
fn regression_spinel_form_ch26_emits_tx_power_before_phy_chan_and_clears_interpan() {
    use ieee802154_core::spinel::SpinelProp;

    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame(),
        1_000,
    );
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        2_000,
    );
    // Request +10 dBm before forming on Ch 26.
    let _ = send_znp(
        &mut ncp,
        &SysSetTxPowerReq { tx_power: 10 }.to_frame(),
        3_000,
    );
    // Set a stale inter-PAN channel (Ch 11) before forming to confirm handle_form_network clears it.
    let _ = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [11, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
        4_000,
    );
    let _ = ncp.drain_spinel_tx();

    // Form coordinator on Channel 26.
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 26,
        }
        .to_frame(),
        5_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        6_000,
    );

    assert_eq!(
        ncp.server().interpan_channel(),
        None,
        "handle_form_network must clear stale inter-PAN channel"
    );

    let spinel_frames = ncp.drain_spinel_tx();
    let mut tx_power_pos: Option<(usize, i8)> = None;
    let mut phy_chan_pos: Option<(usize, u8)> = None;
    for (idx, raw) in spinel_frames.iter().enumerate() {
        let sp = decode_spinel_frame(raw).expect("valid Spinel frame");
        match sp.prop {
            Some(SpinelProp::PhyTxPower) if !sp.payload.is_empty() => {
                tx_power_pos = Some((idx, sp.payload[0] as i8));
            }
            Some(SpinelProp::PhyChan) if !sp.payload.is_empty() => {
                phy_chan_pos = Some((idx, sp.payload[0]));
            }
            _ => {}
        }
    }

    let (pwr_idx, pwr_dbm) = tx_power_pos.expect("expected PhyTxPower in RCP init sequence");
    let (ch_idx, ch) = phy_chan_pos.expect("expected PhyChan in RCP init sequence");
    assert_eq!(ch, 26);
    assert!(
        pwr_dbm <= 0,
        "Ch 26 formation must clamp PhyTxPower to <= 0 dBm (got {pwr_dbm})"
    );
    assert!(
        pwr_idx < ch_idx,
        "Ch 26 formation must emit PhyTxPower (idx {pwr_idx}) BEFORE PhyChan (idx {ch_idx})"
    );
}
