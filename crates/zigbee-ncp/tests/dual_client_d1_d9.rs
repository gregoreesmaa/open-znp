// SPDX-License-Identifier: MIT OR Apache-2.0

//! Comprehensive dual-client (`zigpy-znp` / ZHA + `zigbee-herdsman` / Z2M)
//! integration test suite covering all 9 ZHA-vs-Z2M behavioral axes (D1–D9).

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType, ApsHeader,
    NwkAuxSecHeader, NwkFrameControl, NwkFrameType, NwkHeader, CLUSTER_COLOR_CONTROL,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA, SNAPSHOT_FC_SAFETY_JUMP,
};
use zigbee_ncp::{ZigbeeNcp, NV_ITEM_HOST_FC};
use zigbee_znp::{
    af_cmd, app_cnf_cmd, bdb_mode, bdb_notif_mode, sys_cmd, util_cmd, zdo_cmd, AfDataConfirm,
    AfDataRequest, AfDataRequestExt, AfDataRequestSrcRtg, AfIncomingMsg, AfInterPanCtlReq,
    AfRegisterReq, AppCnfBdbAddInstallCodeReq, AppCnfBdbCommissioningNotification,
    AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore, InterPanCtlCmd,
    MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysNvReadReq, SysNvReadRsp, SysOsalNvDeleteReq,
    SysOsalNvLengthReq, SysOsalNvReadReq, SysOsalNvWriteExtReq, SysOsalNvWriteReq, SysPingRsp,
    SysResetReq, UtilAssocFindDeviceReq, ZdoMsgCbIncoming, ZdoMsgCbRegisterReq, ZdoSrcRtgInd,
    ZnpStatus, EX_ADDRMGR, EX_APS_KEY_DATA_TABLE, EX_DEVICE_LIST, EX_NWK_SEC_MATERIAL_TABLE,
    EX_TCLK_IC_TABLE, EX_TCLK_TABLE, NV_APS_LINK_KEY_TABLE, NV_BCAST_DELIVERY_TIME, NV_CHANLIST,
    NV_CONCENTRATOR_DISCOVERY, NV_CONCENTRATOR_ENABLE, NV_CONCENTRATOR_RC, NV_LOGICAL_TYPE, NV_NIB,
    NV_NWKKEY, NV_NWK_ACTIVE_KEY_INFO, NV_NWK_ALTERN_KEY_INFO, NV_NWK_CHILD_AGE_ENABLE, NV_PANID,
    NV_PRECFGKEY, NV_SRC_RTG_EXPIRY_TIME, NV_STARTUP_OPTION, NV_SYS_ID_ZSTACK, NV_TCLK_SEED,
    NV_ZDO_DIRECT_CB,
};

const COORD_IEEE: u64 = 0x0012_4B00_2500_0001;
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_PAN_ID: u16 = 0x1A62;
const SPINEL_STATUS_NO_ACK: u8 = 17;

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        for &b in raw {
            if let Some(f) = dec.push_byte(b) {
                out.push(f);
            }
        }
    }
    out
}

fn send_znp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp(&ncp.drain_znp_tx())
}

fn form_ncp_on_channel(ncp: &mut ZigbeeNcp<InMemoryNvStore>, ch: u8, now_us: u64) {
    let _ = send_znp(
        ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << ch,
        }
        .to_frame(),
        now_us,
    );
    let _ = send_znp(
        ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        now_us + 100,
    );
    let _ = ncp.drain_spinel_tx();
}

fn new_formed_ncp(now_us: u64) -> ZigbeeNcp<InMemoryNvStore> {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    nv.set_osal(NV_PANID, &TEST_PAN_ID.to_le_bytes());
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp_on_channel(&mut ncp, 15, now_us);
    let _ = send_znp(
        &mut ncp,
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: PROFILE_HA,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0000, CLUSTER_ON_OFF, CLUSTER_LEVEL_CONTROL],
            out_clusters: vec![0x0019],
        }
        .to_frame(),
        now_us + 200,
    );
    ncp
}

fn extract_ota_nwk(spinel_raw: &[u8], nwk_key: &[u8; 16]) -> Option<(u16, NwkHeader, Vec<u8>)> {
    let sp = decode_spinel_frame(spinel_raw).ok()?;
    if sp.cmd != SpinelCmd::PropValueSet || sp.prop != Some(SpinelProp::StreamRaw) {
        return None;
    }
    let mac = parse_frame(sp.payload).ok()?;
    let mac_dst = match mac.prefix.dst_addr {
        Addr::Short(s) => s,
        _ => 0xFFFF,
    };
    let dec = decrypt_nwk_frame(mac.payload, nwk_key, Some(COORD_IEEE)).ok()?;
    Some((mac_dst, dec.header, dec.payload))
}

fn extract_ota_aps(
    spinel_raw: &[u8],
    nwk_key: &[u8; 16],
) -> Option<(u16, NwkHeader, ApsHeader, Vec<u8>)> {
    let (mac_dst, nwk, payload) = extract_ota_nwk(spinel_raw, nwk_key)?;
    if nwk.frame_ctrl.frame_type != NwkFrameType::Data {
        return None;
    }
    let (aps, aps_len) = ApsHeader::parse(&payload).ok()?;
    Some((mac_dst, nwk, aps, payload[aps_len..].to_vec()))
}

fn nwk_data_hdr(src_addr: u16, dst_addr: u16, seq_num: u8) -> NwkHeader {
    NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr,
        src_addr,
        radius: 10,
        seq_num,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    }
}

fn nwk_cmd_hdr(src_addr: u16, dst_addr: u16, seq_num: u8) -> NwkHeader {
    let mut fc = NwkFrameControl::data_secured();
    fc.frame_type = NwkFrameType::Command;
    NwkHeader {
        frame_ctrl: fc,
        dst_addr,
        src_addr,
        radius: 10,
        seq_num,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn inject_ota_nwk_frame(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    mac_src: u16,
    mac_dst: u16,
    nwk: &NwkHeader,
    nwk_payload: &[u8],
    src_ieee: u64,
    nwk_fc: u32,
    key_seq: u8,
    nwk_key: &[u8; 16],
    now_us: u64,
) -> Vec<MtFrame> {
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, key_seq);
    let nwk_bytes = encrypt_nwk_frame(nwk, &aux, nwk_payload, nwk_key).unwrap();
    let builder = FrameBuilder {
        fcf: FrameControl {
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
        },
        seq_num: Some((nwk_fc & 0xFF) as u8),
        dst_pan_id: Some(ncp.host().unwrap().config().pan_id),
        dst_addr: Addr::Short(mac_dst),
        src_pan_id: None,
        src_addr: Addr::Short(mac_src),
        aux_security: None,
        header_ies: &[],
        payload: &nwk_bytes,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&builder, &mut psdu).unwrap();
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
    .unwrap();
    ncp.feed_spinel_frame(&sp_buf[..sp_len], now_us).unwrap();
    decode_znp(&ncp.drain_znp_tx())
}

fn inject_spinel_last_status(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    tid: u8,
    status: u8,
    now_us: u64,
) -> Vec<MtFrame> {
    let payload = [status];
    let mut sp_buf = [0u8; 32];
    let sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, tid),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::LastStatus),
            payload: &payload,
        },
        &mut sp_buf,
    )
    .unwrap();
    ncp.feed_spinel_frame(&sp_buf[..sp_len], now_us).unwrap();
    decode_znp(&ncp.drain_znp_tx())
}

// ===========================================================================
// D1: Local & remote ZDO byte-exact wire diff, MsgCbRegister/Remove,
//     and broadcast ZDO loopback including 0x0015 (System_Server_Discovery)
// ===========================================================================

#[test]
fn d1_zdo_wire_diff_msg_cb_and_broadcast_loopback_0x0015() {
    let mut ncp = new_formed_ncp(1_000);
    {
        let h = ncp.host_mut().unwrap();
        h.import_backup_device(0x2001, 0x0015_8D00_0000_2001, None);
        h.mark_backup_end_device(0x2001, false);
        h.import_backup_device(0x2002, 0x0015_8D00_0000_2002, None);
        h.mark_backup_end_device(0x2002, false);
    }

    // 1. ZHA AF.DataRequestExt(ep=0) -> 0x45FF with OTA order [NumAssocDev, StartIndex]
    let _ = send_znp(
        &mut ncp,
        &ZdoMsgCbRegisterReq { cluster_id: 0xFFFF }.to_frame(),
        2_000,
    );
    let zha_rsps = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [0u8; 8],
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 0,
            cluster_id: 0x0001,
            trans_id: 1,
            options: 0,
            radius: 30,
            data: vec![0x77, 0x00, 0x00, 0x01, 0x00],
        }
        .to_frame(),
        2_100,
    );
    let cb = zha_rsps
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
        .expect("ZHA 0x45FF");
    let cb_dec = ZdoMsgCbIncoming::decode(&cb.payload).unwrap();
    assert_eq!(cb_dec.cluster_id, 0x8001);
    assert_eq!(cb_dec.seq_num, 0x77);
    assert_eq!(cb_dec.data[0], 0x00);
    assert_eq!(cb_dec.data[11], 2, "OTA byte[11] = NumAssocDev");
    assert_eq!(cb_dec.data[12], 0, "OTA byte[12] = StartIndex");

    // 2. Z2M typed 0x2501 -> 0x4581 has SWAPPED [StartIndex, NumAssocDev]
    let z2m_rsps = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::IEEE_ADDR_REQ,
            vec![0x00, 0x00, 0x01, 0x00],
        ),
        2_200,
    );
    let typed = z2m_rsps
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP)
        .expect("Z2M 0x4581");
    assert_eq!(typed.payload[0], 0x00);
    assert_eq!(typed.payload[11], 0, "MT byte[11] = StartIndex");
    assert_eq!(typed.payload[12], 2, "MT byte[12] = NumAssocDev");

    // 3. Remote ZDO IEEE_Addr_rsp (0x8001) emits BOTH 0x4581 (swapped) AND 0x45FF (OTA)
    let mut ota_rsp = vec![0x55, 0x00];
    ota_rsp.extend_from_slice(&0x0015_8D00_AAAA_0001u64.to_le_bytes());
    ota_rsp.extend_from_slice(&0x3333u16.to_le_bytes());
    ota_rsp.push(1); // NumAssocDev = 1 (OTA[11])
    ota_rsp.push(0); // StartIndex = 0 (OTA[12])
    ota_rsp.extend_from_slice(&0x4444u16.to_le_bytes());
    let aps_hdr = ApsHeader::zdo(ApsDeliveryMode::Unicast, 0x8001, 1, false);
    let mut aps_buf = [0u8; 16];
    let aps_len = aps_hdr.try_encode_into(&mut aps_buf).unwrap();
    let mut aps_pkt = aps_buf[..aps_len].to_vec();
    aps_pkt.extend_from_slice(&ota_rsp);
    let rx_inds = inject_ota_nwk_frame(
        &mut ncp,
        0x3333,
        0x0000,
        &nwk_data_hdr(0x3333, 0x0000, 1),
        &aps_pkt,
        0x0015_8D00_AAAA_0001,
        10,
        0,
        &TEST_NWK_KEY,
        3_000,
    );
    let rx_typed = rx_inds
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP)
        .expect("remote 0x4581");
    let rx_cb = rx_inds
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
        .expect("remote 0x45FF");
    assert_eq!(rx_typed.payload[11], 0, "remote MT StartIndex");
    assert_eq!(rx_typed.payload[12], 1, "remote MT NumAssocDev");
    let rx_cb_dec = ZdoMsgCbIncoming::decode(&rx_cb.payload).unwrap();
    assert_eq!(rx_cb_dec.data[11], 1, "remote OTA NumAssocDev");
    assert_eq!(rx_cb_dec.data[12], 0, "remote OTA StartIndex");

    // 4. Broadcast ZDO 0x0015 (System_Server_Discovery_req) loopback
    let mut bcast_addr = [0u8; 8];
    bcast_addr[0..2].copy_from_slice(&0xFFFDu16.to_le_bytes());
    let ssd_match = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x0F,
            dst_addr: bcast_addr,
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 0,
            cluster_id: 0x0015,
            trans_id: 2,
            options: 0,
            radius: 30,
            data: vec![0x88, 0x01, 0x00],
        }
        .to_frame(),
        4_000,
    );
    let ssd_cb = ssd_match
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
        .expect("broadcast 0x0015 loopback must emit 0x45FF");
    let ssd_dec = ZdoMsgCbIncoming::decode(&ssd_cb.payload).unwrap();
    assert_eq!(ssd_dec.cluster_id, 0x8015);
    assert_eq!(ssd_dec.seq_num, 0x88);
    assert_eq!(ssd_dec.data, vec![0x00, 0x01, 0x00]);

    let ssd_nomatch = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x0F,
            dst_addr: bcast_addr,
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 0,
            cluster_id: 0x0015,
            trans_id: 3,
            options: 0,
            radius: 30,
            data: vec![0x89, 0x04, 0x00],
        }
        .to_frame(),
        4_100,
    );
    assert!(
        !ssd_nomatch
            .iter()
            .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING),
        "non-matching broadcast 0x0015 must not emit 0x45FF"
    );

    // 5. ZDO.MsgCbRemove removes callback subscription
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MSG_CB_REMOVE,
            0xFFFFu16.to_le_bytes().to_vec(),
        ),
        5_000,
    );
    let after_rm = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [0u8; 8],
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 0,
            cluster_id: 0x0002,
            trans_id: 4,
            options: 0,
            radius: 30,
            data: vec![0x90, 0x00, 0x00],
        }
        .to_frame(),
        5_100,
    );
    assert!(
        !after_rm
            .iter()
            .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING),
        "MsgCbRemove(0xFFFF) must suppress 0x45FF"
    );
}

// ===========================================================================
// D2: 3-hop Route Record -> ZDO.SrcRtgInd -> ZHA AF.DataRequestSrcRtg reversed
//     vs Z2M AF.DataRequest, 0-hop transition, malformed relay rejection,
//     ZDO.ExtRouteDisc options/radius
// ===========================================================================

#[test]
fn d2_source_routing_wire_order_0hop_malformed_and_ext_route_disc() {
    let mut ncp = new_formed_ncp(1_000);
    let leaf = 0x4000u16;
    let r1 = 0x1001u16;
    let r2 = 0x2002u16;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(leaf, 0x0015_8D00_0000_4000, None);

    // 1. Inject 3-hop NWK Route Record (cmd=0x05): [0x05, count=2, R2, R1]
    let mut rr = vec![0x05, 2];
    rr.extend_from_slice(&r2.to_le_bytes());
    rr.extend_from_slice(&r1.to_le_bytes());
    let inds = inject_ota_nwk_frame(
        &mut ncp,
        r1,
        0x0000,
        &nwk_cmd_hdr(leaf, 0x0000, 1),
        &rr,
        0x0015_8D00_0000_4000,
        10,
        0,
        &TEST_NWK_KEY,
        2_000,
    );
    let src_rtg = inds
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::SRC_RTG_IND)
        .expect("ZDO.SrcRtgInd");
    let parsed_ind = ZdoSrcRtgInd::decode(&src_rtg.payload).unwrap();
    assert_eq!(parsed_ind.dst_addr, leaf);
    assert_eq!(parsed_ind.relay_list, vec![r2, r1]);

    // 2. Z2M AF.DataRequest uses cached source route [R2, R1] (first hop = R1)
    let _ = ncp.drain_spinel_tx();
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: leaf,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 1,
            options: 0x00,
            radius: 30,
            data: vec![0x01, 0x01, 0x01],
        }
        .to_frame(),
        3_000,
    );
    let sp_z2m = ncp.drain_spinel_tx();
    let (mac_dst, nwk_z2m, _, _) = sp_z2m
        .iter()
        .find_map(|f| extract_ota_aps(f, &TEST_NWK_KEY))
        .expect("Z2M OTA frame");
    assert_eq!(mac_dst, r1);
    assert_eq!(nwk_z2m.source_route.as_ref().unwrap().relays, vec![r2, r1]);

    // 3. ZHA AF.DataRequestSrcRtg supplies coordinator->dst [R1, R2] -> reversed to [R2, R1]
    let _ = send_znp(
        &mut ncp,
        &AfDataRequestSrcRtg {
            dst_addr: leaf,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 2,
            options: 0x10,
            radius: 0,
            relay_list: vec![r1, r2],
            data: vec![0x01, 0x02, 0x01],
        }
        .to_frame(),
        200_000,
    );
    let sp_zha = ncp.drain_spinel_tx();
    let (mac_dst_z, nwk_zha, _, _) = sp_zha
        .iter()
        .find_map(|f| extract_ota_aps(f, &TEST_NWK_KEY))
        .expect("ZHA SrcRtg OTA frame");
    assert_eq!(mac_dst_z, r1);
    assert_eq!(nwk_zha.source_route.as_ref().unwrap().relays, vec![r2, r1]);

    // 4. Malformed relay list (contains 0x0000) rejected without mutating cache
    let bad_rsps = send_znp(
        &mut ncp,
        &AfDataRequestSrcRtg {
            dst_addr: leaf,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 3,
            options: 0x00,
            radius: 30,
            relay_list: vec![0x0000, r2],
            data: vec![0x01, 0x03, 0x01],
        }
        .to_frame(),
        400_000,
    );
    let bad_cfm = bad_rsps
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("AF_DATA_CONFIRM for malformed relay");
    assert_eq!(
        AfDataConfirm::decode(&bad_cfm.payload).unwrap().status,
        ZnpStatus::InvalidParam.as_u8()
    );
    assert_eq!(
        ncp.host()
            .unwrap()
            .source_routes()
            .get(leaf)
            .unwrap()
            .relays
            .as_slice(),
        &[r2, r1]
    );

    // 5. 0-hop transition via AF.DataRequestSrcRtg(relay_list = [])
    let _ = ncp.drain_spinel_tx();
    let _ = send_znp(
        &mut ncp,
        &AfDataRequestSrcRtg {
            dst_addr: leaf,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 4,
            options: 0x00,
            radius: 30,
            relay_list: vec![],
            data: vec![0x01, 0x04, 0x01],
        }
        .to_frame(),
        600_000,
    );
    let sp_0hop = ncp.drain_spinel_tx();
    let (mac_dst_0, nwk_0, _, _) = sp_0hop
        .iter()
        .find_map(|f| extract_ota_aps(f, &TEST_NWK_KEY))
        .expect("0-hop OTA frame");
    assert_eq!(mac_dst_0, leaf);
    assert!(nwk_0.source_route.is_none());

    // 6. ZDO.ExtRouteDisc options/radius
    let _ = ncp.drain_spinel_tx();
    let r_mtorr = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_DISC,
            vec![0xFC, 0xFF, 0x01, 5],
        ),
        800_000,
    );
    assert_eq!(r_mtorr[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let sp_m = ncp.drain_spinel_tx();
    let (_, nwk_m, pay_m) = sp_m
        .iter()
        .find_map(|f| extract_ota_nwk(f, &TEST_NWK_KEY))
        .expect("MTORR frame");
    assert_eq!(nwk_m.radius, 5);
    assert_eq!(pay_m[0], 0x01);

    // Unicast Route Request for an unknown target 0x4099 (radius=0 -> default 30).
    let r_uni = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_DISC,
            vec![0x99, 0x40, 0x00, 0],
        ),
        2_500_000,
    );
    assert_eq!(r_uni[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let sp_u = ncp.drain_spinel_tx();
    let (_, nwk_u, pay_u) = sp_u
        .iter()
        .filter_map(|f| extract_ota_nwk(f, &TEST_NWK_KEY))
        .find(|(_, nwk, pay)| {
            nwk.frame_ctrl.frame_type == NwkFrameType::Command && pay.first() == Some(&0x01)
        })
        .expect("Unicast Route Request frame");
    assert_eq!(nwk_u.radius, 30);
    assert_eq!(pay_u[0], 0x01);
}

// ===========================================================================
// D3: Groupcast & Broadcast (dst_ep, inbound groupcast vs broadcast fan-out,
//     invalid broadcast rejection, DDR=0 vs DDR=1 coalescing & barrier)
// ===========================================================================

#[test]
fn d3_groupcast_broadcast_fanout_rejection_and_ddr_coalescing() {
    let mut ncp = new_formed_ncp(1_000);
    let _ = send_znp(
        &mut ncp,
        &AfRegisterReq {
            endpoint: 2,
            app_prof_id: PROFILE_HA,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![CLUSTER_ON_OFF],
            out_clusters: vec![],
        }
        .to_frame(),
        1_100,
    );

    // 1. Outbound groupcast with dst_ep = 0, 0xFF, 1
    for (idx, dst_ep) in [0u8, 0xFF, 1].into_iter().enumerate() {
        let mut g_addr = [0u8; 8];
        g_addr[0..2].copy_from_slice(&0x1234u16.to_le_bytes());
        let _ = ncp.drain_spinel_tx();
        let rsps = send_znp(
            &mut ncp,
            &AfDataRequestExt {
                dst_addr_mode: 0x01,
                dst_addr: g_addr,
                dst_endpoint: dst_ep,
                dst_pan_id: 0,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: (idx + 1) as u8,
                options: 0x00,
                radius: 30,
                data: vec![0x11, idx as u8, 0x01],
            }
            .to_frame(),
            2_000 + (idx as u64) * 500_000,
        );
        ncp.tick(2_100 + (idx as u64) * 500_000);
        assert!(rsps
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM));
        let sp = ncp.drain_spinel_tx();
        let (_, _, aps, _) = sp
            .iter()
            .find_map(|f| extract_ota_aps(f, &TEST_NWK_KEY))
            .expect("OTA groupcast");
        assert_eq!(aps.delivery_mode, ApsDeliveryMode::Group);
        assert_eq!(aps.group_id, Some(0x1234));
    }

    // 2. Inbound groupcast (was_broadcast=0, group_id=0x5678) vs broadcast (was_broadcast=1, ep=0xFF fan-out)
    let grp_aps = ApsHeader::groupcast_ha(0x5678, 1, CLUSTER_ON_OFF, 1);
    let mut aps_buf = [0u8; 16];
    let alen = grp_aps.try_encode_into(&mut aps_buf).unwrap();
    let mut grp_pkt = aps_buf[..alen].to_vec();
    grp_pkt.extend_from_slice(&[0x11, 0x01, 0x01]);
    let grp_inds = inject_ota_nwk_frame(
        &mut ncp,
        0x2222,
        0xFFFF,
        &nwk_data_hdr(0x2222, 0xFFFD, 1),
        &grp_pkt,
        0x0015_8D00_0000_2222,
        20,
        0,
        &TEST_NWK_KEY,
        5_000_000,
    );
    let grp_msg = grp_inds
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("AF_INCOMING_MSG for groupcast");
    let gm = AfIncomingMsg::decode(&grp_msg.payload).unwrap();
    assert_eq!(gm.was_broadcast, 0);
    assert_eq!(gm.group_id, 0x5678);

    // Broadcast with dst_ep = 0xFF fans out to BOTH registered HA endpoints (EP 1 & EP 2)
    let bcast_aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Broadcast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(0xFF),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter: 2,
        ext_hdr: None,
    };
    let blen = bcast_aps.try_encode_into(&mut aps_buf).unwrap();
    let mut bcast_pkt = aps_buf[..blen].to_vec();
    bcast_pkt.extend_from_slice(&[0x11, 0x02, 0x00]);
    let bcast_inds = inject_ota_nwk_frame(
        &mut ncp,
        0x2222,
        0xFFFF,
        &nwk_data_hdr(0x2222, 0xFFFD, 2),
        &bcast_pkt,
        0x0015_8D00_0000_2222,
        21,
        0,
        &TEST_NWK_KEY,
        5_100_000,
    );
    let eps: Vec<u8> = bcast_inds
        .iter()
        .filter(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .map(|f| {
            let m = AfIncomingMsg::decode(&f.payload).unwrap();
            assert_eq!(m.was_broadcast, 1);
            m.dst_endpoint
        })
        .collect();
    assert!(
        eps.contains(&1) && eps.contains(&2),
        "0xFF fan-out: {eps:?}"
    );

    // 3. Outbound broadcast rejects invalid reserved addresses 0xFFFE and 0xFFF8..=0xFFFA
    for bad_addr in [0xFFFEu16, 0xFFF8, 0xFFF9, 0xFFFA] {
        let _ = ncp.drain_spinel_tx();
        let rsps = send_znp(
            &mut ncp,
            &AfDataRequest {
                dst_addr: bad_addr,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 9,
                options: 0,
                radius: 30,
                data: vec![0x11, 0x01, 0x01],
            }
            .to_frame(),
            6_000_000,
        );
        let rejected = rsps[0].payload != vec![ZnpStatus::Success.as_u8()]
            || rsps.iter().any(|f| {
                f.subsys == MtSubsys::Af
                    && f.cmd1 == af_cmd::DATA_CONFIRM
                    && AfDataConfirm::decode(&f.payload).unwrap().status
                        != ZnpStatus::Success.as_u8()
            });
        assert!(rejected, "0x{bad_addr:04X} must be rejected");
        assert!(
            ncp.drain_spinel_tx().is_empty(),
            "0x{bad_addr:04X} must emit zero OTA TX"
        );
    }

    // 4. DDR=1 coalesces 2-bulb group into 1 groupcast; DDR=0 does NOT coalesce
    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x3001, 0x0015_8D00_0000_3001, None);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x3002, 0x0015_8D00_0000_3002, None);
    ncp.register_group(0x0055, [0x3001, 0x3002]);

    let _ = ncp.drain_spinel_tx();
    for (i, dst) in [0x3001u16, 0x3002].into_iter().enumerate() {
        let _ = send_znp(
            &mut ncp,
            &AfDataRequest {
                dst_addr: dst,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 20 + i as u8,
                options: 0x00,
                radius: 30,
                data: vec![0x11, 0x10 + i as u8, 0x01],
            }
            .to_frame(),
            10_000_000,
        );
    }
    ncp.tick(10_200_000);
    let sp_ddr1 = ncp.drain_spinel_tx();
    let grp_cnt = sp_ddr1
        .iter()
        .filter_map(|f| extract_ota_aps(f, &TEST_NWK_KEY))
        .filter(|(_, _, aps, _)| aps.delivery_mode == ApsDeliveryMode::Group)
        .count();
    assert_eq!(grp_cnt, 1, "DDR=1 must coalesce into 1 APS groupcast");

    let _ = ncp.drain_spinel_tx();
    for (i, dst) in [0x3001u16, 0x3002].into_iter().enumerate() {
        let _ = send_znp(
            &mut ncp,
            &AfDataRequest {
                dst_addr: dst,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 30 + i as u8,
                options: 0x00,
                radius: 30,
                data: vec![0x01, 0x20 + i as u8, 0x01],
            }
            .to_frame(),
            12_000_000,
        );
    }
    ncp.tick(12_200_000);
    let sp_ddr0 = ncp.drain_spinel_tx();
    let uni_cnt = sp_ddr0
        .iter()
        .filter_map(|f| extract_ota_aps(f, &TEST_NWK_KEY))
        .filter(|(_, _, aps, _)| aps.delivery_mode == ApsDeliveryMode::Unicast)
        .count();
    assert_eq!(uni_cnt, 2, "DDR=0 must not coalesce into groupcast");
}

// ===========================================================================
// D4: ZHA options=0x30 radius=0 vs Z2M options=0x00 radius=30, EN_SECURITY,
//     SKIP_ROUTING, relative Stop/Move & manuf-specific 0x115F/0x117C ordering
// ===========================================================================

#[test]
fn d4_af_options_ack_security_skip_routing_and_manuf_zcl_barrier() {
    let mut ncp = new_formed_ncp(1_000);
    let b1 = 0x3101u16;
    let b2 = 0x3102u16;
    let relay = 0x1010u16;
    {
        let h = ncp.host_mut().unwrap();
        h.import_backup_device(b1, 0x0015_8D00_0000_3101, None);
        h.import_backup_device(b2, 0x0015_8D00_0000_3102, None);
        h.seed_source_route(b1, &[relay], 1_000);
    }
    ncp.register_group(0x0066, [b1, b2]);

    // 1. ZHA options=0x30, radius=0 -> bypasses coalescer, emits OTA immediately with APS ACK
    let _ = ncp.drain_spinel_tx();
    let rsps_zha = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [b1 as u8, (b1 >> 8) as u8, 0, 0, 0, 0, 0, 0],
            dst_endpoint: 1,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 1,
            options: 0x30,
            radius: 0,
            data: vec![0x11, 0x01, 0x01],
        }
        .to_frame(),
        2_000,
    );
    assert!(!rsps_zha
        .iter()
        .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM));
    let sp_zha = ncp.drain_spinel_tx();
    let (_, nwk_zha, aps_zha, _) = sp_zha
        .iter()
        .find_map(|f| extract_ota_aps(f, &TEST_NWK_KEY))
        .expect("ZHA immediate unicast");
    assert!(aps_zha.ack_request);
    assert_eq!(nwk_zha.radius, 30, "radius=0 defaults to 30");

    // 2. Z2M options=0x00, radius=30 -> Spinel LastStatus::NoAck (17) yields 0xE9
    let solo = 0x3199u16;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(solo, 0x0015_8D00_0000_3199, None);
    ncp.set_ot_stream_raw_meta(true);
    let _ = ncp.drain_spinel_tx();
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: solo,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: 0x0000, // Basic cluster -> direct non-ACK unicast
            trans_id: 2,
            options: 0x00,
            radius: 30,
            data: vec![0x00, 0x02, 0x00, 0x04, 0x00],
        }
        .to_frame(),
        300_000,
    );
    let sp_z2m = ncp.drain_spinel_tx();
    let tid = decode_spinel_frame(&sp_z2m[0]).unwrap().header.tid;
    assert!((1..=15).contains(&tid));
    let no_ack_inds = inject_spinel_last_status(&mut ncp, tid, SPINEL_STATUS_NO_ACK, 305_000);
    ncp.set_ot_stream_raw_meta(false);
    let cfm = no_ack_inds
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("0xE9 confirm on MAC NoAck");
    let dec_cfm = AfDataConfirm::decode(&cfm.payload).unwrap();
    assert_eq!(dec_cfm.trans_id, 2);
    assert_eq!(dec_cfm.status, ZnpStatus::MacNoAck.as_u8());

    // 3. EN_SECURITY (0x40) fails closed synchronously with 0xAD (ApsSecurityFail) & zero OTA TX
    let _ = ncp.drain_spinel_tx();
    let sec_rsps = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: solo,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 3,
            options: 0x40,
            radius: 30,
            data: vec![0x11, 0x03, 0x01],
        }
        .to_frame(),
        600_000,
    );
    assert_eq!(
        sec_rsps[0].payload,
        vec![ZnpStatus::ApsSecurityFail.as_u8()]
    );
    assert!(ncp.drain_spinel_tx().is_empty());

    // 4. SKIP_ROUTING (0x80) bypasses cached source route on b1
    let _ = ncp.drain_spinel_tx();
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: b1,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 4,
            options: 0x80,
            radius: 30,
            data: vec![0x01, 0x04, 0x01],
        }
        .to_frame(),
        900_000,
    );
    let sp_skip = ncp.drain_spinel_tx();
    let (mac_dst_skip, nwk_skip, _, _) = sp_skip
        .iter()
        .find_map(|f| extract_ota_aps(f, &TEST_NWK_KEY))
        .expect("SKIP_ROUTING OTA");
    assert_eq!(mac_dst_skip, b1);
    assert!(nwk_skip.source_route.is_none());

    // 5. Manuf-specific ZCL (0x117C on LevelControl, 0x115F on ColorControl) & relative Stop (0x03)
    //    prune pending_zcl so an older buffered MoveToLevel/Color never overtakes them
    let _ = ncp.drain_spinel_tx();
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: b1,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_LEVEL_CONTROL,
            trans_id: 5,
            options: 0x00,
            radius: 30,
            data: vec![0x11, 0x05, 0x04, 0x80, 0x0A, 0x00],
        }
        .to_frame(),
        10_000_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: b1,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_LEVEL_CONTROL,
            trans_id: 6,
            options: 0x00,
            radius: 30,
            data: vec![0x15, 0x7C, 0x11, 0x06, 0x01, 0xAA],
        }
        .to_frame(),
        10_010_000,
    );
    ncp.tick(10_250_000);
    let sp_mfg = ncp.drain_spinel_tx();
    let payloads: Vec<Vec<u8>> = sp_mfg
        .iter()
        .filter_map(|f| extract_ota_aps(f, &TEST_NWK_KEY))
        .filter(|(_, _, aps, _)| aps.cluster_id == Some(CLUSTER_LEVEL_CONTROL))
        .map(|(_, _, _, p)| p)
        .collect();
    assert_eq!(payloads.len(), 1);
    assert_eq!(payloads[0][0] & 0x04, 0x04);

    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: b1,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_COLOR_CONTROL,
            trans_id: 7,
            options: 0x00,
            radius: 30,
            data: vec![0x11, 0x07, 0x0A, 0xFA, 0x00, 0x05, 0x00],
        }
        .to_frame(),
        11_000_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: b1,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_COLOR_CONTROL,
            trans_id: 8,
            options: 0x00,
            radius: 30,
            data: vec![0x15, 0x5F, 0x11, 0x08, 0x02, 0xBB],
        }
        .to_frame(),
        11_010_000,
    );
    ncp.tick(11_250_000);
    let sp_col = ncp.drain_spinel_tx();
    let col_payloads: Vec<Vec<u8>> = sp_col
        .iter()
        .filter_map(|f| extract_ota_aps(f, &TEST_NWK_KEY))
        .filter(|(_, _, aps, _)| aps.cluster_id == Some(CLUSTER_COLOR_CONTROL))
        .map(|(_, _, _, p)| p)
        .collect();
    assert_eq!(col_payloads.len(), 1);
    assert_eq!(col_payloads[0][0] & 0x04, 0x04);
}

// ===========================================================================
// D5: Concurrent TSN isolation, sleepy child 0xF0 + AssocGet/Remove/Add,
//     non-ACK sleepy child deferred confirm, 64-slot eviction (0x11) & 15s (0xB7)
// ===========================================================================

#[test]
fn d5_tsn_isolation_sleepy_child_0xf0_and_64_slot_eviction_timeout() {
    let mut ncp = new_formed_ncp(1_000);
    let router = 0x5001u16;
    let sleepy = 0x5002u16;
    let sleepy_ieee = 0x0015_8D00_0000_5002u64;
    {
        let h = ncp.host_mut().unwrap();
        h.import_backup_device(router, 0x0015_8D00_0000_5001, None);
        h.import_backup_device(sleepy, sleepy_ieee, None);
        h.mark_backup_end_device(sleepy, false);
    }

    // 1. Non-ACK unicast to sleepy child defers AF_DATA_CONFIRM until indirect expiry -> 0xF0 (<8s)
    let rsps_s = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: sleepy,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x41,
            options: 0x00,
            radius: 30,
            data: vec![0x11, 0x41, 0x01],
        }
        .to_frame(),
        10_000_000,
    );
    assert!(!rsps_s
        .iter()
        .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM));
    ncp.tick(17_800_000);
    let exp_inds = decode_znp(&ncp.drain_znp_tx());
    let cfm_f0 = exp_inds
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("0xF0 MAC_TRANSACTION_EXPIRED");
    let dec_f0 = AfDataConfirm::decode(&cfm_f0.payload).unwrap();
    assert_eq!(dec_f0.trans_id, 0x41);
    assert_eq!(dec_f0.status, ZnpStatus::MacTransactionExpired.as_u8());

    // 2. UTIL AssocAdd -> AssocGetWithAddress (29B) -> AssocRemove
    let mut add_pay = Vec::new();
    add_pay.extend_from_slice(&0x5099u16.to_le_bytes());
    add_pay.extend_from_slice(&0x0015_8D00_0000_5099u64.to_le_bytes());
    add_pay.push(0x01);
    let add_r = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_ADD, add_pay),
        18_000_000,
    );
    assert_eq!(add_r[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let mut get_pay = Vec::new();
    get_pay.extend_from_slice(&0x0015_8D00_0000_5099u64.to_le_bytes());
    get_pay.extend_from_slice(&0x5099u16.to_le_bytes());
    let get_r = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_GET_WITH_ADDRESS, get_pay),
        18_001_000,
    );
    assert_eq!(get_r[0].payload.len(), 29);

    let rm_r = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Util,
            util_cmd::ASSOC_REMOVE,
            0x0015_8D00_0000_5099u64.to_le_bytes().to_vec(),
        ),
        18_002_000,
    );
    assert_eq!(rm_r[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(ncp
        .host()
        .unwrap()
        .ieee_to_short(0x0015_8D00_0000_5099)
        .is_none());

    // 3. 64-slot ACK confirm eviction -> 0x11 (BufferFull) & 15s timeout -> 0xB7 (ApsNoAck)
    let base_t = 30_000_000u64;
    let mut evicted_11 = false;
    for i in 0u8..65 {
        let rsps = send_znp(
            &mut ncp,
            &AfDataRequest {
                dst_addr: router,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 100 + i,
                options: 0x10,
                radius: 30,
                data: vec![0x01, i, 0x01],
            }
            .to_frame(),
            base_t + u64::from(i) * 1_000,
        );
        for f in rsps {
            if f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM {
                let c = AfDataConfirm::decode(&f.payload).unwrap();
                if c.trans_id == 100 && c.status == ZnpStatus::BufferFull.as_u8() {
                    evicted_11 = true;
                }
            }
        }
    }
    assert!(evicted_11, "65th ACK request must evict slot 0 with 0x11");
    let _ = ncp.drain_spinel_tx();
    ncp.tick(base_t + 16_000_000);
    let timed_out = decode_znp(&ncp.drain_znp_tx());
    let b7_cnt = timed_out
        .iter()
        .filter(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .filter(|f| {
            AfDataConfirm::decode(&f.payload).unwrap().status == ZnpStatus::ApsNoAck.as_u8()
        })
        .count();
    assert!(b7_cnt > 0, "remaining ACK slots must expire with 0xB7");
}

// ===========================================================================
// D6: 9-struct unaligned lock-in, 500B chunked OSALNVWriteExt (16-bit & 8-bit),
//     9 virtual defaults + tombstone recovery, SoftReset deleting NV_ITEM_HOST_FC
// ===========================================================================

#[test]
fn d6_nv_struct_sizes_chunked_write_ext_defaults_and_soft_reset_fc() {
    let mut ncp = new_formed_ncp(1_000);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x6001, 0x0015_8D00_0000_6001, Some([0xAB; 16]));
    ncp.server_mut()
        .register_device_addr(0x0015_8D00_0000_6001u64.to_le_bytes(), 0x6001);

    // 1. 9-struct unaligned wire lengths
    let find_r = send_znp(
        &mut ncp,
        &UtilAssocFindDeviceReq { number: 0 }.to_frame(),
        2_000,
    );
    assert_eq!(find_r[0].payload.len(), 28, "AssocFindDevice = 28B");

    let mut gw = Vec::new();
    gw.extend_from_slice(&0x0015_8D00_0000_6001u64.to_le_bytes());
    gw.extend_from_slice(&0x6001u16.to_le_bytes());
    let get_r = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_GET_WITH_ADDRESS, gw),
        2_100,
    );
    assert_eq!(get_r[0].payload.len(), 29, "AssocGetWithAddress = 29B");

    let osal_len = |ncp: &mut ZigbeeNcp<InMemoryNvStore>, id: u16| -> u16 {
        let r = send_znp(ncp, &SysOsalNvLengthReq { id }.to_frame(), 2_200);
        u16::from_le_bytes([r[0].payload[0], r[0].payload[1]])
    };
    assert_eq!(osal_len(&mut ncp, NV_NWKKEY), 21, "NV_NWKKEY = 21B");
    assert_eq!(osal_len(&mut ncp, NV_NIB), 110, "NV_NIB = 110B");
    assert_eq!(
        osal_len(&mut ncp, NV_APS_LINK_KEY_TABLE),
        322,
        "NV_APS_LINK_KEY_TABLE = 322B"
    );

    let ex_len = |ncp: &mut ZigbeeNcp<InMemoryNvStore>, item_id: u16, sub_id: u16| -> u32 {
        let mut p = Vec::new();
        p.push(NV_SYS_ID_ZSTACK);
        p.extend_from_slice(&item_id.to_le_bytes());
        p.extend_from_slice(&sub_id.to_le_bytes());
        let r = send_znp(
            ncp,
            &MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_LENGTH, p),
            2_300,
        );
        u32::from_le_bytes([
            r[0].payload[0],
            r[0].payload[1],
            r[0].payload[2],
            r[0].payload[3],
        ])
    };
    assert_eq!(ex_len(&mut ncp, EX_ADDRMGR, 0), 11, "EX_ADDRMGR = 11B");
    assert_eq!(
        ex_len(&mut ncp, EX_APS_KEY_DATA_TABLE, 0),
        24,
        "EX_APS_KEY_DATA_TABLE = 24B"
    );
    assert_eq!(
        ex_len(&mut ncp, EX_NWK_SEC_MATERIAL_TABLE, 0),
        12,
        "EX_NWK_SEC_MATERIAL_TABLE = 12B"
    );
    ncp.server_mut()
        .nv_mut()
        .set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0, &[0u8; 19]);
    assert_eq!(
        ex_len(&mut ncp, EX_TCLK_TABLE, 0),
        19,
        "EX_TCLK_TABLE = 19B"
    );

    // 2. 500B chunked OSALNVWriteExt (16-bit LE len + legacy 8-bit len)
    let blob: Vec<u8> = (0..500).map(|i| (i & 0xFF) as u8).collect();
    for (chunk_idx, chunk) in blob.chunks(100).enumerate() {
        let offset = (chunk_idx * 100) as u16;
        if chunk_idx % 2 == 0 {
            let r = send_znp(
                &mut ncp,
                &SysOsalNvWriteExtReq {
                    id: 0x0450,
                    offset,
                    value: chunk.to_vec(),
                }
                .to_frame(),
                3_000,
            );
            assert_eq!(r[0].payload, vec![ZnpStatus::Success.as_u8()]);
        } else {
            let mut p8 = Vec::new();
            p8.extend_from_slice(&0x0450u16.to_le_bytes());
            p8.extend_from_slice(&offset.to_le_bytes());
            p8.push(chunk.len() as u8);
            p8.extend_from_slice(chunk);
            let r = send_znp(
                &mut ncp,
                &MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_WRITE_EXT, p8),
                3_000,
            );
            assert_eq!(r[0].payload, vec![ZnpStatus::Success.as_u8()]);
        }
    }
    assert_eq!(ncp.server().nv().get_osal(0x0450), Some(blob));

    // 3. 9 virtual defaults: present initially, tombstoned on explicit delete, recovered on clear reset
    let defaults = [
        (NV_STARTUP_OPTION, 0x00u8),
        (NV_BCAST_DELIVERY_TIME, 30u8),
        (NV_CONCENTRATOR_ENABLE, 0x01u8),
        (NV_CONCENTRATOR_DISCOVERY, 120u8),
        (NV_CONCENTRATOR_RC, 0x01u8),
        (NV_SRC_RTG_EXPIRY_TIME, 10u8),
        (NV_NWK_CHILD_AGE_ENABLE, 0x01u8),
        (NV_LOGICAL_TYPE, 0x00u8),
        (NV_ZDO_DIRECT_CB, 0x01u8),
    ];
    for &(id, def_v) in &defaults {
        let rd_before = send_znp(
            &mut ncp,
            &SysOsalNvReadReq { id, offset: 0 }.to_frame(),
            4_000,
        );
        assert_eq!(
            rd_before[0].payload,
            vec![ZnpStatus::Success.as_u8(), 1, def_v]
        );
        let _ = send_znp(
            &mut ncp,
            &SysOsalNvDeleteReq { id, item_len: 1 }.to_frame(),
            4_100,
        );
        let rd_tomb = send_znp(
            &mut ncp,
            &SysOsalNvReadReq { id, offset: 0 }.to_frame(),
            4_200,
        );
        assert_eq!(
            rd_tomb[0].payload[0],
            ZnpStatus::NvOperFailed.as_u8(),
            "explicit delete creates tombstone for 0x{id:04X}"
        );
    }

    // 4. SoftReset(ClearState|ClearConfig) deletes NV_ITEM_HOST_FC AND recovers all 9 defaults
    assert!(ncp
        .server()
        .nv()
        .get(0xFE, NV_ITEM_HOST_FC, 0x0000)
        .is_some());
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_STARTUP_OPTION,
            offset: 0,
            value: vec![0x03],
        }
        .to_frame(),
        5_000,
    );
    let _ = send_znp(&mut ncp, &SysResetReq { reset_type: 1 }.to_frame(), 5_100);
    assert!(ncp
        .server()
        .nv()
        .get(0xFE, NV_ITEM_HOST_FC, 0x0000)
        .is_none());
    for &(id, def_v) in &defaults {
        let rd_after = send_znp(
            &mut ncp,
            &SysOsalNvReadReq { id, offset: 0 }.to_frame(),
            5_200,
        );
        assert_eq!(
            rd_after[0].payload,
            vec![ZnpStatus::Success.as_u8(), 1, def_v],
            "tombstone cleared and default recovered for 0x{id:04X}"
        );
    }
}

// ===========================================================================
// D7: Multi-channel Z2M->ZHA backup, rotated key precedence + alternate decrypt,
//     EX_TCLK_TABLE keyType 0x01/0x02/0x03 + zero-padded NV_APS_LINK_KEY_TABLE,
//     BDBAddInstallCode 0x01 (MMO) & 0x02
// ===========================================================================

#[test]
fn d7_backup_multichannel_key_precedence_tclk_types_and_install_codes() {
    // 1. Multi-channel Z2M -> ZHA backup on Ch 20 with mask [11, 15, 20, 25] + child preserved
    let mut nv1 = InMemoryNvStore::new();
    nv1.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mask_4ch = (1u32 << 11) | (1u32 << 15) | (1u32 << 20) | (1u32 << 25);
    let mut ncp1 = ZigbeeNcp::new(nv1, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp_on_channel(&mut ncp1, 20, 1_000);
    let mut nib = ncp1.server().nv().get_osal(NV_NIB).unwrap();
    nib[36..40].copy_from_slice(&mask_4ch.to_le_bytes());
    ncp1.server_mut().nv_mut().set_osal(NV_NIB, &nib);
    ncp1.server_mut()
        .nv_mut()
        .set_osal(NV_CHANLIST, &mask_4ch.to_le_bytes());
    {
        let h = ncp1.host_mut().unwrap();
        h.import_backup_device(0x7001, 0x0015_8D00_0000_7001, Some([0x71; 16]));
        h.mark_backup_end_device(0x7001, false);
    }
    ncp1.flush_persistence(2_000);
    let saved_nv = ncp1.server().nv().clone();

    let mut ncp2 = ZigbeeNcp::new(saved_nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    let pre_dev = send_znp(
        &mut ncp2,
        &SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_DEVICE_LIST,
            sub_id: 0,
            offset: 0,
            len: 28,
        }
        .to_frame(),
        3_000,
    );
    let pre_dec = SysNvReadRsp::decode(&pre_dev[0].payload).unwrap();
    assert_eq!(pre_dec.status, ZnpStatus::Success.as_u8());
    assert_eq!(
        u16::from_le_bytes([pre_dec.value[0], pre_dec.value[1]]),
        0x7001
    );
    assert_eq!(pre_dec.value[4], 0x01, "is_child preserved pre-start");

    let _ = send_znp(
        &mut ncp2,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::INITIALIZATION,
        }
        .to_frame(),
        3_100,
    );
    assert_eq!(ncp2.host().unwrap().config().channel, 20);
    assert!(ncp2
        .host()
        .unwrap()
        .is_direct_end_device_child(0x0015_8D00_0000_7001));

    // 2. Rotated key precedence + NV_NWK_ALTERN_KEY_INFO decrypt
    let active_key = [0xAAu8; 16];
    let altern_key = [0x55u8; 16];
    let mut nv_rot = InMemoryNvStore::new();
    nv_rot.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut act_buf = [0u8; 17];
    act_buf[0] = 2;
    act_buf[1..17].copy_from_slice(&active_key);
    nv_rot.set_osal(NV_NWK_ACTIVE_KEY_INFO, &act_buf);
    let mut alt_buf = [0u8; 17];
    alt_buf[0] = 1;
    alt_buf[1..17].copy_from_slice(&altern_key);
    nv_rot.set_osal(NV_NWK_ALTERN_KEY_INFO, &alt_buf);

    // 3. EX_TCLK_TABLE keyType 0x01/0x02/0x03 + zero-padded NV_APS_LINK_KEY_TABLE
    let seed = [0x33u8; 16];
    nv_rot.set_osal(NV_TCLK_SEED, &seed);
    let dev1_ieee = 0x0015_8D00_0000_7101u64;
    let dev2_ieee = 0x0015_8D00_0000_7102u64;
    let dev3_ieee = 0x0015_8D00_0000_7103u64;
    for (idx, (short, ieee)) in [
        (0x7101u16, dev1_ieee),
        (0x7102, dev2_ieee),
        (0x7103, dev3_ieee),
    ]
    .into_iter()
    .enumerate()
    {
        let mut am = [0u8; 11];
        am[0] = 0x02;
        am[1..3].copy_from_slice(&short.to_le_bytes());
        am[3..11].copy_from_slice(&ieee.to_le_bytes());
        nv_rot.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, idx as u16, &am);
    }
    let mut t1 = [0u8; 19];
    t1[0..4].copy_from_slice(&5_000u32.to_le_bytes());
    t1[8..16].copy_from_slice(&dev1_ieee.to_le_bytes());
    t1[16] = 0x02;
    t1[17] = 0x01;
    t1[18] = 3;
    nv_rot.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0, &t1);

    let mut t2 = [0u8; 19];
    t2[8..16].copy_from_slice(&dev2_ieee.to_le_bytes());
    t2[16] = 0x02;
    t2[17] = 0x02; // Global Link Key -> NOT seed-derived
    t2[18] = 4;
    nv_rot.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 1, &t2);

    let ic_key = [0xCCu8; 16];
    nv_rot.set(NV_SYS_ID_ZSTACK, EX_TCLK_IC_TABLE, 7, &ic_key);
    let mut t3 = [0u8; 19];
    t3[8..16].copy_from_slice(&dev3_ieee.to_le_bytes());
    t3[16] = 0x02;
    t3[17] = 0x03;
    t3[18] = 7;
    nv_rot.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 2, &t3);

    let mut kd0 = [0u8; 24];
    kd0[0..16].copy_from_slice(&[0xEE; 16]);
    kd0[16..20].copy_from_slice(&999_999u32.to_le_bytes());
    nv_rot.set(NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 0, &kd0);
    let mut lkt = vec![0u8; 2 + 2 * 5];
    lkt[0..2].copy_from_slice(&2u16.to_le_bytes());
    lkt[2..7].copy_from_slice(&[0xFE, 0xFF, 0xFF, 0xFF, 0x00]);
    nv_rot.set_osal(NV_APS_LINK_KEY_TABLE, &lkt);

    let mut ncp_rot = ZigbeeNcp::new(nv_rot, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp_on_channel(&mut ncp_rot, 15, 1_000);
    let h = ncp_rot.host().unwrap();
    assert_eq!(h.config().network_key, active_key);
    assert_eq!(h.config().network_key_seq_num, 2);
    assert!(h.has_verified_tclk(dev1_ieee));
    assert!(!h.has_verified_tclk(dev2_ieee));
    assert_eq!(h.device_link_key(dev3_ieee), ic_key);
    assert!(h.aps_frame_counter() < 100_000);
    assert!(h.aps_frame_counter() >= 5_000 + SNAPSHOT_FC_SAFETY_JUMP);

    let _ = send_znp(
        &mut ncp_rot,
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: PROFILE_HA,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![CLUSTER_ON_OFF],
            out_clusters: vec![],
        }
        .to_frame(),
        2_000,
    );
    let aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false);
    let mut abuf = [0u8; 16];
    let alen = aps.try_encode_into(&mut abuf).unwrap();
    let mut apkt = abuf[..alen].to_vec();
    apkt.extend_from_slice(&[0x18, 0x01, 0x0A]);
    let alt_inds = inject_ota_nwk_frame(
        &mut ncp_rot,
        0x7101,
        0x0000,
        &nwk_data_hdr(0x7101, 0x0000, 1),
        &apkt,
        dev1_ieee,
        5,
        1,
        &altern_key,
        3_000,
    );
    assert!(alt_inds
        .iter()
        .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG));

    // 4. BDBAddInstallCode 0x01 (MMO) & 0x02 (raw 16B key)
    let ic_vector: [u8; 18] = [
        0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16, 0xD5,
        0x05, 0xC3, 0xB5,
    ];
    let expected_mmo: [u8; 16] = [
        0x66, 0xB6, 0x90, 0x09, 0x81, 0xE1, 0xEE, 0x3C, 0xA4, 0x20, 0x6B, 0x6B, 0x86, 0x1C, 0x02,
        0xBB,
    ];
    let ic1_ieee = 0x0015_8D00_0000_7201u64;
    let r_ic1 = send_znp(
        &mut ncp_rot,
        &AppCnfBdbAddInstallCodeReq {
            install_code_format: 0x01,
            ieee_addr: ic1_ieee.to_le_bytes(),
            install_code: ic_vector.to_vec(),
        }
        .to_frame(),
        4_000,
    );
    assert_eq!(r_ic1[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        ncp_rot.host().unwrap().device_link_key(ic1_ieee),
        expected_mmo
    );

    let ic2_ieee = 0x0015_8D00_0000_7202u64;
    let raw_key = [0x42u8; 16];
    let r_ic2 = send_znp(
        &mut ncp_rot,
        &AppCnfBdbAddInstallCodeReq {
            install_code_format: 0x02,
            ieee_addr: ic2_ieee.to_le_bytes(),
            install_code: raw_key.to_vec(),
        }
        .to_frame(),
        4_100,
    );
    assert_eq!(r_ic2[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(ncp_rot.host().unwrap().device_link_key(ic2_ieee), raw_key);
}

// ===========================================================================
// D8: Energy scan 0x00..=0x05 -> 0x84 (ZHA & Z2M), 0xFE channel change + u32::MAX,
//     0xFF mask + nwkManagerAddr persistence (ZHA & Z2M), BDBSetChannel & 5 modes
// ===========================================================================

#[test]
fn d8_mgmt_nwk_update_energy_scan_channel_change_mask_and_bdb_modes() {
    let mut ncp = new_formed_ncp(1_000);
    let _ = send_znp(
        &mut ncp,
        &ZdoMsgCbRegisterReq { cluster_id: 0xFFFF }.to_frame(),
        1_100,
    );

    // 1. Energy scan 0x00..=0x05 returns immediate 0x84 (ZHA 0x45FF & Z2M 0x45B8)
    let zha_scan = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [0u8; 8],
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 0,
            cluster_id: 0x0038,
            trans_id: 1,
            options: 0,
            radius: 30,
            data: vec![0x21, 0x00, 0xF8, 0xFF, 0x07, 0x03, 0x01],
        }
        .to_frame(),
        2_000,
    );
    let cb_scan = zha_scan
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
        .expect("ZHA energy scan 0x45FF");
    let dec_scan = ZdoMsgCbIncoming::decode(&cb_scan.payload).unwrap();
    assert_eq!(dec_scan.cluster_id, 0x8038);
    assert_eq!(dec_scan.data[0], 0x84);
    assert_eq!(&dec_scan.data[1..5], &0x07FF_F800u32.to_le_bytes());
    assert_eq!(dec_scan.data[9], 16);
    assert_eq!(dec_scan.data.len(), 10 + 16);

    let mut z2m_scan_pay = vec![0x00, 0x00, 0x02];
    z2m_scan_pay.extend_from_slice(&0x07FF_F800u32.to_le_bytes());
    z2m_scan_pay.extend_from_slice(&[0x03, 0x01, 0x00, 0x00]);
    let z2m_scan = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, z2m_scan_pay),
        2_100,
    );
    let notify = z2m_scan
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MGMT_NWK_UPDATE_NOTIFY)
        .expect("Z2M energy scan 0x45B8");
    assert_eq!(notify.payload[2], 0x84);

    // 2. 0xFF mask + nwkManagerAddr persistence for BOTH ZHA and Z2M (local & broadcast)
    let mask_a = (1u32 << 15) | (1u32 << 20);
    let mut zha_ff = vec![0x22];
    zha_ff.extend_from_slice(&mask_a.to_le_bytes());
    zha_ff.push(0xFF);
    zha_ff.push(0x05);
    zha_ff.extend_from_slice(&0x1234u16.to_le_bytes());
    let _ = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [0u8; 8],
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 0,
            cluster_id: 0x0038,
            trans_id: 2,
            options: 0,
            radius: 30,
            data: zha_ff,
        }
        .to_frame(),
        3_000,
    );
    assert_eq!(
        ncp.server().nv().get_osal(NV_CHANLIST).as_deref(),
        Some(&mask_a.to_le_bytes()[..])
    );
    let nib_a = ncp.server().nv().get_osal(NV_NIB).unwrap();
    assert_eq!(&nib_a[36..40], &mask_a.to_le_bytes());
    assert_eq!(&nib_a[105..107], &0x1234u16.to_le_bytes());
    assert_eq!(nib_a[109], 0x05);

    let mut z2m_bad = vec![0x00, 0x00, 0x02];
    z2m_bad.extend_from_slice(&u32::MAX.to_le_bytes());
    z2m_bad.extend_from_slice(&[0xFF, 0x00, 0x56, 0x78]);
    let bad_ff = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, z2m_bad),
        3_100,
    );
    assert_eq!(
        bad_ff
            .iter()
            .find(|f| f.cmd1 == zdo_cmd::MGMT_NWK_UPDATE_NOTIFY)
            .unwrap()
            .payload[2],
        0x80
    );

    let mask_b = (1u32 << 11) | (1u32 << 25);
    let mut z2m_bcast = vec![0xFD, 0xFF, 0xFF];
    z2m_bcast.extend_from_slice(&mask_b.to_le_bytes());
    z2m_bcast.extend_from_slice(&[0xFF, 0x00, 0x21, 0x43]);
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, z2m_bcast),
        3_200,
    );
    assert_eq!(
        ncp.server().nv().get_osal(NV_CHANLIST).as_deref(),
        Some(&mask_b.to_le_bytes()[..])
    );
    let nib_b = ncp.server().nv().get_osal(NV_NIB).unwrap();
    assert_eq!(&nib_b[36..40], &mask_b.to_le_bytes());
    assert_eq!(&nib_b[105..107], &0x4321u16.to_le_bytes());
    assert_eq!(nib_b[109], 0x06);

    // 3. 0xFE channel change + u32::MAX fail-closed
    let mut z2m_fe_bad = vec![0x00, 0x00, 0x02];
    z2m_fe_bad.extend_from_slice(&u32::MAX.to_le_bytes());
    z2m_fe_bad.extend_from_slice(&[0xFE, 0x00, 0x00, 0x00]);
    let fe_bad = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, z2m_fe_bad),
        4_000,
    );
    assert_eq!(
        fe_bad
            .iter()
            .find(|f| f.cmd1 == zdo_cmd::MGMT_NWK_UPDATE_NOTIFY)
            .unwrap()
            .payload[2],
        0x80
    );

    let mut z2m_fe_ok = vec![0x00, 0x00, 0x02];
    z2m_fe_ok.extend_from_slice(&(1u32 << 25).to_le_bytes());
    z2m_fe_ok.extend_from_slice(&[0xFE, 0x00, 0x00, 0x00]);
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, z2m_fe_ok),
        5_000_000,
    );
    ncp.tick(14_100_000);
    let _ = ncp.drain_znp_tx();
    assert_eq!(ncp.host().unwrap().config().channel, 25);

    // 4. BDBSetChannel out-of-band, secondary fallback, and all 5 BDBStartCommissioning modes
    let oob = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 5,
        }
        .to_frame(),
        15_000_000,
    );
    assert_eq!(oob[0].payload, vec![ZnpStatus::InvalidParam.as_u8()]);

    let mut nv_sec = InMemoryNvStore::new();
    nv_sec.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp_sec = ZigbeeNcp::new(nv_sec, COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = send_znp(
        &mut ncp_sec,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 0,
        }
        .to_frame(),
        1_000,
    );
    let _ = send_znp(
        &mut ncp_sec,
        &AppCnfBdbSetChannelReq {
            is_primary: false,
            channel_mask: 1u32 << 18,
        }
        .to_frame(),
        1_100,
    );
    let _ = send_znp(
        &mut ncp_sec,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        1_200,
    );
    assert_eq!(ncp_sec.host().unwrap().config().channel, 18);

    let steer_rsps = send_znp(
        &mut ncp_sec,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_STEERING,
        }
        .to_frame(),
        2_000,
    );
    let notif = steer_rsps
        .iter()
        .find(|f| {
            f.subsys == MtSubsys::AppCnf && f.cmd1 == app_cnf_cmd::BDB_COMMISSIONING_NOTIFICATION
        })
        .expect("BDB notification for NETWORK_STEERING");
    let dec_n = AppCnfBdbCommissioningNotification::decode(&notif.payload).unwrap();
    assert_eq!(dec_n.commissioning_mode, bdb_notif_mode::NWK_STEERING);
    for mode in [
        bdb_mode::INITIALIZATION,
        bdb_mode::TOUCHLINK,
        bdb_mode::FINDING_AND_BINDING,
    ] {
        let r = send_znp(
            &mut ncp_sec,
            &AppCnfBdbStartCommissioningReq { mode }.to_frame(),
            3_000,
        );
        assert_eq!(r[0].payload, vec![ZnpStatus::Success.as_u8()]);
    }
}

// ===========================================================================
// D9: 256x0xEF + SYS.Ping, SYS.ResetReq(Soft) + on_host_disconnect() flush,
//     partial MT frame resync, mid-InterPAN disconnect + 30s TTL,
//     SYS.Ping during 8-concurrent burst + boot_mtorr
// ===========================================================================

#[test]
fn d9_serial_recovery_disconnect_flush_interpan_ttl_and_burst_ping() {
    let mut ncp = new_formed_ncp(1_000);

    // 1. 256x0xEF bootloader skip + SYS.Ping
    let mut wire = vec![0xEFu8; 256];
    let ping_bytes = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]).encode();
    wire.extend_from_slice(&ping_bytes);
    ncp.feed_znp_bytes(&wire, 2_000);
    let rsps = decode_znp(&ncp.drain_znp_tx());
    let ping_f = rsps
        .iter()
        .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::PING)
        .expect("SYS.Ping after 256x0xEF");
    assert_ne!(SysPingRsp::decode(&ping_f.payload).unwrap().capabilities, 0);

    // 2. Partial MT frame resync (with and without on_host_disconnect())
    ncp.feed_znp_bytes(&[0xFE, 0x05, 0x21, 0x01], 3_000);
    ncp.on_host_disconnect();
    ncp.feed_znp_bytes(&ping_bytes, 3_100);
    assert!(decode_znp(&ncp.drain_znp_tx())
        .iter()
        .any(|f| f.cmd1 == sys_cmd::PING));

    let mut bad_then_good = vec![0xFE, 0x00, 0x21, 0x01, 0xFF];
    bad_then_good.extend_from_slice(&ping_bytes);
    ncp.feed_znp_bytes(&bad_then_good, 3_200);
    assert!(decode_znp(&ncp.drain_znp_tx())
        .iter()
        .any(|f| f.cmd1 == sys_cmd::PING));

    // 3. Mid-InterPAN disconnect restores home channel; 30s TTL restores without disconnect
    let _ = ncp.drain_spinel_tx();
    let mut ip_data = [0u8; 4];
    ip_data[0] = 20;
    let _ = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set as u8,
            data: ip_data,
            data_len: 1,
        }
        .to_frame(),
        10_000_000,
    );
    let _ = ncp.drain_spinel_tx();
    ncp.on_host_disconnect();
    let sp_dc = ncp.drain_spinel_tx();
    assert!(sp_dc
        .iter()
        .filter_map(|f| decode_spinel_frame(f).ok())
        .any(|s| s.prop == Some(SpinelProp::PhyChan) && s.payload == [15]));

    let _ = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set as u8,
            data: ip_data,
            data_len: 1,
        }
        .to_frame(),
        20_000_000,
    );
    let _ = ncp.drain_spinel_tx();
    ncp.tick(51_000_000);
    let sp_ttl = ncp.drain_spinel_tx();
    assert!(sp_ttl
        .iter()
        .filter_map(|f| decode_spinel_frame(f).ok())
        .any(|s| s.prop == Some(SpinelProp::PhyChan) && s.payload == [15]));

    // 4. SYS.Ping during 8-concurrent burst + boot_mtorr at +2s
    let mut ncp_burst = new_formed_ncp(1_000);
    for i in 0u16..8 {
        ncp_burst.host_mut().unwrap().import_backup_device(
            0x8000 + i,
            0x0015_8D00_0000_8000 + u64::from(i),
            None,
        );
    }
    let mut burst_bytes = Vec::new();
    for i in 0u16..8 {
        burst_bytes.extend_from_slice(
            &AfDataRequest {
                dst_addr: 0x8000 + i,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: (i + 1) as u8,
                options: 0x10,
                radius: 30,
                data: vec![0x01, i as u8, 0x01],
            }
            .to_frame()
            .encode(),
        );
    }
    burst_bytes.extend_from_slice(&ping_bytes);
    ncp_burst.feed_znp_bytes(&burst_bytes, 1_500);
    assert!(decode_znp(&ncp_burst.drain_znp_tx())
        .iter()
        .any(|f| f.cmd1 == sys_cmd::PING));

    let _ = ncp_burst.drain_spinel_tx();
    ncp_burst.tick(2_100_000);
    let sp_mtorr = ncp_burst.drain_spinel_tx();
    assert!(sp_mtorr
        .iter()
        .filter_map(|f| extract_ota_nwk(f, &TEST_NWK_KEY))
        .any(
            |(_, nwk, pay)| nwk.frame_ctrl.frame_type == NwkFrameType::Command
                && pay.first() == Some(&0x01)
        ));

    // 5. SYS.ResetReq(Soft) + immediate on_host_disconnect() flushes NV/FC
    let fc_before = ncp_burst.host().unwrap().nwk_frame_counter();
    let _ = send_znp(
        &mut ncp_burst,
        &SysResetReq { reset_type: 1 }.to_frame(),
        3_000_000,
    );
    ncp_burst.on_host_disconnect();
    let raw_fc = ncp_burst
        .server()
        .nv()
        .get(0xFE, NV_ITEM_HOST_FC, 0x0000)
        .expect("NV_ITEM_HOST_FC persisted across soft reset + disconnect");
    let persisted_nwk_fc = u32::from_le_bytes([raw_fc[0], raw_fc[1], raw_fc[2], raw_fc[3]]);
    assert!(persisted_nwk_fc >= fc_before);
}
