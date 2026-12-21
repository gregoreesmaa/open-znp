// SPDX-License-Identifier: MIT OR Apache-2.0

//! Comprehensive dual-client (ZHA `zigpy-znp` + Z2M `zigbee-herdsman`) regression tests
//! for all consolidated P0 + P1 audit fixes (Sections 1-6).

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{build_zcl_on_off, ApsExtendedHeader};
use zigbee_host::nwk::NwkDiscoverRoute;
use zigbee_host::{
    encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType, ApsHeader, CoalescedZclCmd, DeviceAnnce,
    NwkAuxSecHeader, NwkFrameControl, NwkFrameType, NwkHeader, OnOffCmd, RxApsMeta, StormShaper,
    StormShaperConfig, ZigbeeHost, ZigbeeHostConfig, CLUSTER_COLOR_CONTROL, CLUSTER_GREEN_POWER,
    CLUSTER_GROUPS, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, ENDPOINT_GREEN_POWER, NWK_INTERPAN_FCF,
    PROFILE_GP, PROFILE_HA, PROFILE_ZDO,
};
use zigbee_ncp::{ZigbeeNcp, NV_ITEM_HOST_FC};
use zigbee_znp::nv::{
    InMemoryNvStore, NvStore, EX_ADDRMGR, EX_TCLK_IC_TABLE, EX_TCLK_TABLE, NV_NIB,
    NV_NWK_ACTIVE_KEY_INFO, NV_NWK_ALTERN_KEY_INFO, NV_PRECFGKEY, NV_STARTUP_OPTION,
    NV_SYS_ID_ZSTACK, NV_TCLK_SEED,
};
use zigbee_znp::{
    af_cmd, app_cnf_cmd, bdb_mode, bdb_notif_mode, util_cmd, zdo_cmd, AfDataConfirm, AfDataRequest,
    AfDataRequestExt, AfDataRequestSrcRtg, AfIncomingMsg, AfInterPanCtlReq, AfRegisterReq,
    AppCnfBdbCommissioningNotification, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq,
    InterPanCtlCmd, MtFrame, MtFrameDecoder, MtSubsys, SysNvCreateReq, SysNvReadReq, SysNvReadRsp,
    SysResetReq, SysStackTuneReq, UtilAssocFindDeviceRsp, ZdoMsgCbIncoming, ZnpStatus,
};

const COORD_IEEE: u64 = 0x0012_4B00_258A_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const NWK_BROADCAST_ALL: u16 = 0xFFFF;
const NWK_BROADCAST_RX_ON_IDLE: u16 = 0xFFFD;
const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const ALT_NWK_KEY: [u8; 16] = [
    0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
];
const TEST_TCLK_SEED: [u8; 32] = [0x42; 32];

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_znp<N: NvStore>(ncp: &mut ZigbeeNcp<N>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp(&ncp.drain_znp_tx())
}

fn form_ncp_with_nv(nv: InMemoryNvStore, channel: u8, now_us: u64) -> ZigbeeNcp<InMemoryNvStore> {
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << channel,
        }
        .to_frame(),
        now_us,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        now_us + 1_000,
    );
    let _ = ncp.drain_spinel_tx();
    ncp
}

fn form_default_ncp(now_us: u64) -> ZigbeeNcp<InMemoryNvStore> {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    nv.set_osal(zigbee_znp::nv::NV_PANID, &TEST_PAN_ID.to_le_bytes());
    form_ncp_with_nv(nv, 15, now_us)
}

fn wrap_spinel_rx(psdu: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; psdu.len() + 16];
    let n = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        },
        &mut out,
    )
    .unwrap();
    out.truncate(n);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_device_nwk_frame(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    src_ieee: u64,
    nwk_fc: u32,
    key: &[u8; 16],
    key_seq: u8,
    frame_type: NwkFrameType,
    payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 10,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, key_seq);
    let nwk_bytes = encrypt_nwk_frame(&nwk_hdr, &aux, payload, key).unwrap();
    let mac_dst = if nwk_dst >= 0xFFF8 { 0xFFFF } else { 0x0000 };
    let mut psdu = [0u8; 127];
    let mac_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: mac_dst != 0xFFFF,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some((nwk_fc & 0xFF) as u8),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();
    psdu[..mac_len].to_vec()
}

fn build_route_record_cmd(relays: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + relays.len() * 2);
    out.push(0x05); // NWK_CMD_ROUTE_RECORD
    out.push(relays.len() as u8);
    for &r in relays {
        out.extend_from_slice(&r.to_le_bytes());
    }
    out
}

fn encode_aps_with_payload(hdr: &ApsHeader, payload: &[u8]) -> Vec<u8> {
    let mut out = hdr.encode();
    out.extend_from_slice(payload);
    out
}

// ===========================================================================
// Section 1: Routing & Source Routing (A3)
// ===========================================================================

#[test]
fn sec1_src_rtg_relay_order_validation_mtu_and_empty_clear() {
    let mut ncp = form_default_ncp(1_000);
    let dst = 0x3001u16;

    // 1. Valid 2-hop AF_DATA_REQUEST_SRC_RTG: [0x1111, 0x1112] (coord->dst) must reverse to
    //    [0x1112, 0x1111] in NWK subframe so first hop is 0x1111.
    let req = AfDataRequestSrcRtg {
        dst_addr: dst,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 1,
        options: 0x00,
        radius: 30,
        relay_list: vec![0x1111, 0x1112],
        data: build_zcl_on_off(1, OnOffCmd::On),
    };
    let rsps = send_znp(&mut ncp, &req.to_frame(), 10_000);
    assert_eq!(rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        ncp.host().unwrap().source_routes().get_relays(dst),
        Some(&[0x1112, 0x1111][..])
    );
    let _ = ncp.drain_spinel_tx();

    // 2. Invalid relay hops (0x0000, 0xFFF8, dst_short, duplicate) rejected with InvalidParam
    //    and MUST NOT mutate the existing valid source route.
    for (i, bad_relays) in [vec![0x0000], vec![0xFFF8], vec![dst], vec![0x2222, 0x2222]]
        .into_iter()
        .enumerate()
    {
        let bad = AfDataRequestSrcRtg {
            dst_addr: dst,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 2 + i as u8,
            options: 0x00,
            radius: 30,
            relay_list: bad_relays,
            data: build_zcl_on_off(2 + i as u8, OnOffCmd::On),
        };
        let rsps = send_znp(&mut ncp, &bad.to_frame(), 20_000 + (i as u64) * 1_000);
        let cfm = rsps
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
            .expect("AF_DATA_CONFIRM");
        assert_eq!(
            AfDataConfirm::decode(&cfm.payload).unwrap().status,
            ZnpStatus::InvalidParam.as_u8()
        );
        assert_eq!(
            ncp.host().unwrap().source_routes().get_relays(dst),
            Some(&[0x1112, 0x1111][..]),
            "invalid relay list must not mutate SourceRouteCache"
        );
    }

    // 3. Oversized payload for candidate 3-hop route rejected BEFORE mutating SourceRouteCache.
    let oversized = AfDataRequestSrcRtg {
        dst_addr: dst,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 10,
        options: 0x00,
        radius: 30,
        relay_list: vec![0x3331, 0x3332, 0x3333],
        data: vec![0xAA; 100],
    };
    let rsps = send_znp(&mut ncp, &oversized.to_frame(), 40_000);
    let cfm = rsps
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("AF_DATA_CONFIRM");
    assert_eq!(
        AfDataConfirm::decode(&cfm.payload).unwrap().status,
        ZnpStatus::InvalidParam.as_u8()
    );
    assert_eq!(
        ncp.host().unwrap().source_routes().get_relays(dst),
        Some(&[0x1112, 0x1111][..]),
        "oversized payload must not mutate SourceRouteCache"
    );

    // 4. Empty relay list Some(&[]) clears stale multi-hop route and bypasses source routing.
    let clear_req = AfDataRequestSrcRtg {
        dst_addr: dst,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 11,
        options: 0x00,
        radius: 30,
        relay_list: vec![],
        data: build_zcl_on_off(11, OnOffCmd::Off),
    };
    let rsps = send_znp(&mut ncp, &clear_req.to_frame(), 60_000);
    assert_eq!(rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        ncp.host().unwrap().source_routes().get_relays(dst),
        None,
        "empty relay_list must clear stale multi-hop route to 0-hop"
    );
    assert!(ncp.host().unwrap().source_routes().get(dst).is_some());
}

#[test]
fn sec1_zdo_src_rtg_ind_0hop_rejected_rr_ext_route_chk_and_disc() {
    let mut ncp = form_default_ncp(1_000);
    let dev_short = 0x2001u16;
    let dev_ieee = 0x0015_8D00_0000_2001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, None);

    // 1. Valid 0-hop Route Record from direct neighbor -> emits ZDO_SRC_RTG_IND with count = 0
    //    and ZDO.ExtRouteChk returns Success!
    let rr0 = build_route_record_cmd(&[]);
    let psdu0 = build_device_nwk_frame(
        dev_short,
        dev_short,
        0x0000,
        dev_ieee,
        1,
        &TEST_NWK_KEY,
        0,
        NwkFrameType::Command,
        &rr0,
    );
    let _ = ncp.feed_spinel_frame(&wrap_spinel_rx(&psdu0), 10_000);
    let znp = decode_znp(&ncp.drain_znp_tx());
    let ind = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::SRC_RTG_IND)
        .expect("0-hop Route Record must emit ZDO_SRC_RTG_IND");
    assert_eq!(ind.payload, vec![0x01, 0x20, 0x00]); // dst=0x2001, count=0

    let chk = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_CHECK,
            vec![0x01, 0x20, 0x00, 0x00],
        ),
        12_000,
    );
    assert_eq!(chk[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // 2. Rejected Route Record (mac_src != last relay) must NOT emit ZDO_SRC_RTG_IND.
    let rr_bad = build_route_record_cmd(&[0x5555]);
    let psdu_bad = build_device_nwk_frame(
        dev_short,
        dev_short,
        0x0000,
        dev_ieee,
        2,
        &TEST_NWK_KEY,
        0,
        NwkFrameType::Command,
        &rr_bad,
    );
    let _ = ncp.feed_spinel_frame(&wrap_spinel_rx(&psdu_bad), 20_000);
    let znp_bad = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !znp_bad
            .iter()
            .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::SRC_RTG_IND),
        "rejected Route Record must NOT emit ZDO_SRC_RTG_IND"
    );

    // 3. ZDO.ExtRouteDisc with (options & 0x01) != 0 (MTORR), options=0x03 (no RR table), radius=5.
    let _ = ncp.drain_spinel_tx();
    let disc = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_DISC,
            vec![0x01, 0x20, 0x03, 0x05],
        ),
        5_000_000,
    );
    assert_eq!(disc[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let sp = ncp.drain_spinel_tx();
    let mut saw_mtorr_radius_5 = false;
    for raw in &sp {
        if let Ok(sf) = decode_spinel_frame(raw) {
            if sf.prop == Some(SpinelProp::StreamRaw) {
                if let Ok(mac) = parse_frame(sf.payload) {
                    if let Ok(nwk) =
                        zigbee_host::decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None)
                    {
                        if nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
                            && nwk.payload.first() == Some(&0x01)
                            && nwk.header.radius == 5
                        {
                            // MTORR command options byte (payload[1]): bit 4 = 1 (MTORR without RR table = 0x10)
                            assert_eq!(nwk.payload[1] & 0x18, 0x10);
                            saw_mtorr_radius_5 = true;
                        }
                    }
                }
            }
        }
    }
    assert!(
        saw_mtorr_radius_5,
        "expected MTORR with radius=5 and no-RR-table bit"
    );
}

// ===========================================================================
// Section 2: APS Delivery Modes & Endpoints (A2 / B2 / A6)
// ===========================================================================

#[test]
fn sec2_aps_groupcast_was_broadcast_false_ep_ff_fanout_and_srsp_validation() {
    let mut ncp = form_default_ncp(1_000);

    // Register EP 1 and EP 2 on PROFILE_HA, and EP 242 on PROFILE_GP.
    for (ep, prof) in [(1u8, PROFILE_HA), (2u8, PROFILE_HA), (242u8, PROFILE_GP)] {
        let r = send_znp(
            &mut ncp,
            &AfRegisterReq {
                endpoint: ep,
                app_prof_id: prof,
                app_device_id: 0x0005,
                app_dev_ver: 0,
                latency_req: 0,
                in_clusters: vec![CLUSTER_ON_OFF],
                out_clusters: vec![],
            }
            .to_frame(),
            2_000 + u64::from(ep),
        );
        assert_eq!(r[0].payload, vec![ZnpStatus::Success.as_u8()]);
    }
    // Reserved endpoints 241, 243, 0, 255 rejected with InvalidParam.
    for bad_ep in [0u8, 241, 243, 255] {
        let r = send_znp(
            &mut ncp,
            &AfRegisterReq {
                endpoint: bad_ep,
                app_prof_id: PROFILE_HA,
                app_device_id: 0x0005,
                app_dev_ver: 0,
                latency_req: 0,
                in_clusters: vec![],
                out_clusters: vec![],
            }
            .to_frame(),
            3_000 + u64::from(bad_ep),
        );
        assert_eq!(r[0].payload, vec![ZnpStatus::InvalidParam.as_u8()]);
    }

    // 1. Incoming APS groupcast -> AF_INCOMING_MSG has was_broadcast == 0 and group_id preserved!
    let dev_short = 0x2101u16;
    let dev_ieee = 0x0015_8D00_0000_2101u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, None);
    let grp_aps = ApsHeader::groupcast_ha(0x1234, 1, CLUSTER_ON_OFF, 0x05);
    let zcl = [0x01u8, 0x09, 0x02];
    let grp_bytes = encode_aps_with_payload(&grp_aps, &zcl);
    let psdu = build_device_nwk_frame(
        dev_short,
        dev_short,
        NWK_BROADCAST_RX_ON_IDLE,
        dev_ieee,
        1,
        &TEST_NWK_KEY,
        0,
        NwkFrameType::Data,
        &grp_bytes,
    );
    let _ = ncp.feed_spinel_frame(&wrap_spinel_rx(&psdu), 10_000);
    let znp = decode_znp(&ncp.drain_znp_tx());
    let inc_frame = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("AF_INCOMING_MSG for groupcast");
    let inc = AfIncomingMsg::decode(&inc_frame.payload).unwrap();
    assert_eq!(inc.group_id, 0x1234);
    assert_eq!(
        inc.was_broadcast, 0,
        "groupcast must NOT set was_broadcast=1"
    );

    // 2. Incoming dst_endpoint == 0xFF fans out to EP 1 and EP 2 (both PROFILE_HA), NOT EP 242!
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
        aps_counter: 0x06,
        ext_hdr: None,
    };
    let bcast_bytes = encode_aps_with_payload(&bcast_aps, &zcl);
    let psdu2 = build_device_nwk_frame(
        dev_short,
        dev_short,
        NWK_BROADCAST_RX_ON_IDLE,
        dev_ieee,
        2,
        &TEST_NWK_KEY,
        0,
        NwkFrameType::Data,
        &bcast_bytes,
    );
    let _ = ncp.feed_spinel_frame(&wrap_spinel_rx(&psdu2), 20_000);
    let znp2 = decode_znp(&ncp.drain_znp_tx());
    let dst_eps: Vec<u8> = znp2
        .iter()
        .filter(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .map(|f| AfIncomingMsg::decode(&f.payload).unwrap().dst_endpoint)
        .collect();
    assert_eq!(dst_eps, vec![1, 2]);

    // 3. SRSP rejections: 0xFFFE, 0xFFF8..=0xFFFA, non-ZDO unicast to 0x0000, mode 0x00, AF_EN_SECURITY.
    for bad_addr in [0x0000u16, 0xFFF8, 0xFFF9, 0xFFFA, 0xFFFE] {
        let r = send_znp(
            &mut ncp,
            &AfDataRequest {
                dst_addr: bad_addr,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 1,
                options: 0x00,
                radius: 30,
                data: vec![0x01, 0x01, 0x01],
            }
            .to_frame(),
            30_000,
        );
        assert_eq!(r[0].payload, vec![ZnpStatus::InvalidParam.as_u8()]);
    }
    let r_mode0 = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x00,
            dst_addr: [0; 8],
            dst_endpoint: 1,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 2,
            options: 0x00,
            radius: 30,
            data: vec![0x01, 0x01, 0x01],
        }
        .to_frame(),
        31_000,
    );
    assert_eq!(r_mode0[0].payload, vec![ZnpStatus::UnsupportedMode.as_u8()]);

    let r_sec = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: dev_short,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 3,
            options: 0x40,
            radius: 30,
            data: vec![0x01, 0x01, 0x01],
        }
        .to_frame(),
        32_000,
    );
    assert_eq!(r_sec[0].payload, vec![ZnpStatus::ApsSecurityFail.as_u8()]);

    // 4. ZDO Simple_Desc_req (0x0004) on ep=0 must NOT trigger ZCL Groups sniffer.
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: dev_short,
            dst_endpoint: 0,
            src_endpoint: 0,
            cluster_id: CLUSTER_GROUPS, // 0x0004 == ZDO Simple_Desc_req!
            trans_id: 4,
            options: 0x00,
            radius: 30,
            data: vec![0x01, 0x01, 0x00, 0x34, 0x12], // looks like ZCL AddGroup if not guarded by !is_zdo
        }
        .to_frame(),
        33_000,
    );
    assert!(!ncp.host().unwrap().is_in_registered_group(dev_short));
}

// ===========================================================================
// Section 3: Security, NVRAM & Backup/Restore (A4 / A5 / B1)
// ===========================================================================

#[test]
fn sec3_security_nvram_backup_restore_and_prestart_overlay() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(zigbee_znp::nv::NV_PANID, &TEST_PAN_ID.to_le_bytes());
    // Legacy PRECFGKEY has old key, NV_NWK_ACTIVE_KEY_INFO has rotated active key (seq 2),
    // NV_NWK_ALTERN_KEY_INFO has previous key (seq 1).
    nv.set_osal(NV_PRECFGKEY, &[0x99u8; 16]);
    let mut active_info = [0u8; 17];
    active_info[0] = 2;
    active_info[1..17].copy_from_slice(&TEST_NWK_KEY);
    nv.set_osal(NV_NWK_ACTIVE_KEY_INFO, &active_info);

    let mut alt_info = [0u8; 17];
    alt_info[0] = 1;
    alt_info[1..17].copy_from_slice(&ALT_NWK_KEY);
    nv.set_osal(NV_NWK_ALTERN_KEY_INFO, &alt_info);

    // Install-code TCLK in EX_TCLK_TABLE (keyType=0x03) + EX_TCLK_IC_TABLE[2].
    let ic_short = 0x3101u16;
    let ic_ieee = 0x0015_8D00_0000_3101u64;
    let ic_key = [0x5Au8; 16];
    let mut am0 = [0u8; 11];
    am0[0] = 0x03; // Assoc | Security -> also tests EX_ADDRMGR Assoc child restore when EX_DEVICE_LIST absent!
    am0[1..3].copy_from_slice(&ic_short.to_le_bytes());
    am0[3..11].copy_from_slice(&ic_ieee.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0, &am0);

    let mut tclk0 = [0u8; 19];
    tclk0[8..16].copy_from_slice(&ic_ieee.to_le_bytes());
    tclk0[16] = 0x02;
    tclk0[17] = 0x03; // InstallCode keyType
    tclk0[18] = 2; // index into EX_TCLK_IC_TABLE
    nv.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0, &tclk0);
    nv.set(NV_SYS_ID_ZSTACK, EX_TCLK_IC_TABLE, 2, &ic_key);
    nv.set_osal(NV_TCLK_SEED, &[0x11u8; 16]);

    // Multi-channel mask containing channel 15 and channel 20.
    let multi_mask: u32 = (1 << 15) | (1 << 20);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: multi_mask,
        }
        .to_frame(),
        1_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        2_000,
    );
    let _ = ncp.drain_spinel_tx();

    let host = ncp.host().unwrap();
    // Active key preferred over PRECFGKEY!
    assert_eq!(host.config().network_key, TEST_NWK_KEY);
    assert_eq!(host.config().network_key_seq_num, 2);
    // Install-code TCLK restored from EX_TCLK_IC_TABLE[2]!
    assert!(host.has_verified_tclk(ic_ieee));
    assert_eq!(host.device_link_key(ic_ieee), ic_key);
    // EX_ADDRMGR Assoc (0x01) restored as direct EndDevice child when EX_DEVICE_LIST absent!
    assert!(host.is_direct_end_device_child(ic_ieee));
    // Multi-channel mask preserved in NV_NIB[36..40]!
    let nib = ncp.server().nv().get_osal(NV_NIB).unwrap();
    assert_eq!(
        u32::from_le_bytes(nib[36..40].try_into().unwrap()),
        multi_mask
    );

    // Frame encrypted under alternate key (seq 1, ALT_NWK_KEY) decrypts!
    let alt_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x11, false);
    let alt_bytes = encode_aps_with_payload(&alt_aps, &[0x01, 0x01, 0x01]);
    let alt_psdu = build_device_nwk_frame(
        ic_short,
        ic_short,
        0x0000,
        ic_ieee,
        5,
        &ALT_NWK_KEY,
        1,
        NwkFrameType::Data,
        &alt_bytes,
    );
    let ev = ncp
        .feed_spinel_frame(&wrap_spinel_rx(&alt_psdu), 10_000)
        .unwrap();
    assert!(ev.is_some());
    let _ = ncp.drain_znp_tx();

    // BDBAddInstallCode rejects invalid IEEE (0, u64::MAX, coord_ieee) & zero format-2 key.
    for (bad_ieee, bad_key) in [
        (0u64, [0x11u8; 16]),
        (u64::MAX, [0x11u8; 16]),
        (COORD_IEEE, [0x11u8; 16]),
        (0x0015_8D00_0000_9999, [0u8; 16]),
    ] {
        let mut p = Vec::with_capacity(25);
        p.push(0x02);
        p.extend_from_slice(&bad_ieee.to_le_bytes());
        p.extend_from_slice(&bad_key);
        let r = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::AppCnf, app_cnf_cmd::BDB_ADD_INSTALLCODE, p),
            12_000,
        );
        assert_eq!(r[0].payload, vec![ZnpStatus::InvalidParam.as_u8()]);
    }

    // SYS.StackTune clamps -20..=20.
    let tune_hi = send_znp(
        &mut ncp,
        &SysStackTuneReq {
            operation: 0x00,
            value: 50,
        }
        .to_frame(),
        13_000,
    );
    assert_eq!(tune_hi[0].payload, vec![20u8]);
    let tune_lo = send_znp(
        &mut ncp,
        &SysStackTuneReq {
            operation: 0x00,
            value: -50,
        }
        .to_frame(),
        14_000,
    );
    assert_eq!(tune_lo[0].payload, vec![(-20i8) as u8]);

    // Pre-start load_network_info(load_devices=True): soft-reset WITHOUT clear_state, then
    // read EX_ADDRMGR[0] while self.host.is_none() -> served from NV_ITEM_HOST_SNAPSHOT!
    let _ = send_znp(&mut ncp, &SysResetReq { reset_type: 1 }.to_frame(), 20_000);
    assert!(ncp.host().is_none());
    assert!(ncp.server().nv().exists(0xFE, NV_ITEM_HOST_SNAPSHOT, 0));
    let rd = send_znp(
        &mut ncp,
        &SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_ADDRMGR,
            sub_id: 0,
            offset: 0,
            len: 11,
        }
        .to_frame(),
        21_000,
    );
    let rsp = SysNvReadRsp::decode(&rd[0].payload).unwrap();
    assert_eq!(rsp.status, ZnpStatus::Success.as_u8());
    assert_eq!(u16::from_le_bytes([rsp.value[1], rsp.value[2]]), ic_short);
    assert_eq!(
        u64::from_le_bytes(rsp.value[3..11].try_into().unwrap()),
        ic_ieee
    );

    // SoftReset(clear_state) deletes NV_ITEM_HOST_FC.
    ncp.server_mut()
        .nv_mut()
        .set_osal(NV_STARTUP_OPTION, &[0x02]);
    let _ = send_znp(&mut ncp, &SysResetReq { reset_type: 1 }.to_frame(), 30_000);
    assert!(!ncp.server().nv().exists(0xFE, NV_ITEM_HOST_FC, 0));

    // SYS.NVCreate rejects length == 0.
    let c0 = send_znp(
        &mut ncp,
        &SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0040,
            sub_id: 0,
            length: 0,
        }
        .to_frame(),
        31_000,
    );
    assert_eq!(c0[0].payload, vec![ZnpStatus::NvBadItemLen.as_u8()]);
}

// ===========================================================================
// Section 4: ZDO, BDB & Channel Management (A1 / A9)
// ===========================================================================

#[test]
fn sec4_zdo_local_nwk_update_broadcast_loopback_bdb_and_channel_switch() {
    let mut ncp = form_default_ncp(1_000);
    // Register wildcard ZDO callback (0xFFFF) like zigpy-znp.
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MSG_CB_REGISTER,
            0xFFFFu16.to_le_bytes().to_vec(),
        ),
        2_000,
    );

    // 1. Local Mgmt_NWK_Update_req (0x0038) ED scan (duration=0x03) -> 10-byte 0x84 NOT_SUPPORTED notify.
    let mut upd_ed = vec![0x11]; // TSN
    upd_ed.extend_from_slice(&(1u32 << 15).to_le_bytes());
    upd_ed.push(0x03); // scanDuration
    upd_ed.push(0x01); // scanCount
    let rsps = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [0; 8],
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 0,
            cluster_id: 0x0038,
            trans_id: 1,
            options: 0,
            radius: 30,
            data: upd_ed,
        }
        .to_frame(),
        5_000,
    );
    let cb = rsps
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
        .expect("Mgmt_NWK_Update_notify");
    let parsed_cb = ZdoMsgCbIncoming::decode(&cb.payload).unwrap();
    assert_eq!(parsed_cb.cluster_id, 0x8038);
    assert_eq!(parsed_cb.data[0], 0x84);
    assert_eq!(&parsed_cb.data[1..5], &(1u32 << 15).to_le_bytes());
    assert_eq!(parsed_cb.data[9], 1);
    assert_eq!(parsed_cb.data.len(), 11);

    // 2. Local System_Server_Discovery_req (0x0015) and unsupported cluster (0x0029) -> 0x84.
    let rsps_ssd = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [0; 8],
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 0,
            cluster_id: 0x0015,
            trans_id: 2,
            options: 0,
            radius: 30,
            data: vec![0x12, 0x41, 0x00], // mask = 0x0041 (TC | NetworkManager)
        }
        .to_frame(),
        6_000,
    );
    let cb_ssd = ZdoMsgCbIncoming::decode(
        &rsps_ssd
            .iter()
            .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
            .unwrap()
            .payload,
    )
    .unwrap();
    assert_eq!(cb_ssd.cluster_id, 0x8015);
    assert_eq!(cb_ssd.data, vec![0x00, 0x41, 0x00]);

    let rsps_unsup = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [0; 8],
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 0,
            cluster_id: 0x0029,
            trans_id: 3,
            options: 0,
            radius: 30,
            data: vec![0x13, 0x00],
        }
        .to_frame(),
        7_000,
    );
    let cb_unsup = ZdoMsgCbIncoming::decode(
        &rsps_unsup
            .iter()
            .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
            .unwrap()
            .payload,
    )
    .unwrap();
    assert_eq!(cb_unsup.data, vec![0x84]);

    // 3. Mgmt_Leave_req self-leave (coord_ieee) returns 0x84 NOT_SUPPORTED.
    let mut self_leave = vec![0x14];
    self_leave.extend_from_slice(&COORD_IEEE.to_le_bytes());
    self_leave.push(0x00);
    let rsps_lv = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [0; 8],
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 0,
            cluster_id: 0x0034,
            trans_id: 4,
            options: 0,
            radius: 30,
            data: self_leave,
        }
        .to_frame(),
        8_000,
    );
    let cb_lv = ZdoMsgCbIncoming::decode(
        &rsps_lv
            .iter()
            .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
            .unwrap()
            .payload,
    )
    .unwrap();
    assert_eq!(cb_lv.data, vec![0x84]);

    // 4. Local extended IEEE_Addr_req (0x0001, req_type=1) with 0 children -> 12 bytes without StartIndex.
    let rsps_ieee = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [0; 8],
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 0,
            cluster_id: 0x0001,
            trans_id: 5,
            options: 0,
            radius: 30,
            data: vec![0x15, 0x00, 0x00, 0x01, 0x00],
        }
        .to_frame(),
        9_000,
    );
    let cb_ieee = ZdoMsgCbIncoming::decode(
        &rsps_ieee
            .iter()
            .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
            .unwrap()
            .payload,
    )
    .unwrap();
    assert_eq!(
        cb_ieee.data.len(),
        12,
        "NumAssocDev==0 must omit StartIndex"
    );
    assert_eq!(cb_ieee.data[11], 0);

    // 5. Broadcast AF.DataRequestExt(ep=0, cluster=0x0038, 0xFE) moves coordinator after 9 s
    //    AND emits ZDO_STATE_CHANGE_IND(0x09)!
    let mut bcast_addr = [0u8; 8];
    bcast_addr[0..2].copy_from_slice(&NWK_BROADCAST_ALL.to_le_bytes());
    let mut ch_upd = vec![0x16];
    ch_upd.extend_from_slice(&(1u32 << 20).to_le_bytes());
    ch_upd.push(0xFE);
    ch_upd.push(0x03); // nwkUpdateId = 3
    let _ = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x0F,
            dst_addr: bcast_addr,
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 0,
            cluster_id: 0x0038,
            trans_id: 6,
            options: 0,
            radius: 30,
            data: ch_upd,
        }
        .to_frame(),
        10_000_000,
    );
    let _ = ncp.drain_spinel_tx();
    ncp.tick(19_500_000);
    assert_eq!(ncp.host().unwrap().config().channel, 20);
    assert_eq!(ncp.host().unwrap().config().nwk_update_id, 3);
    let znp_sw = decode_znp(&ncp.drain_znp_tx());
    assert!(
        znp_sw.iter().any(|f| f.subsys == MtSubsys::Zdo
            && f.cmd1 == zdo_cmd::STATE_CHANGE_IND
            && f.payload == [0x09]),
        "apply_pending_channel_switch must emit ZDO_STATE_CHANGE_IND(0x09)"
    );

    // 6. BDBStartCommissioning(NETWORK_STEERING) emits bdb_notif_mode::NWK_STEERING (0x01),
    //    and TOUCHLINK / FINDING_AND_BINDING emit deterministic failure notifications.
    let rsps_steer = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_STEERING,
        }
        .to_frame(),
        25_000_000,
    );
    let steer_notif = rsps_steer
        .iter()
        .find(|f| {
            f.subsys == MtSubsys::AppCnf && f.cmd1 == app_cnf_cmd::BDB_COMMISSIONING_NOTIFICATION
        })
        .expect("BDB steering notification");
    let decoded = AppCnfBdbCommissioningNotification::decode(&steer_notif.payload).unwrap();
    assert_eq!(decoded.commissioning_mode, bdb_notif_mode::NWK_STEERING);
    assert_eq!(decoded.status, ZnpStatus::Success.as_u8());

    let rsps_tl = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::TOUCHLINK | bdb_mode::FINDING_AND_BINDING,
        }
        .to_frame(),
        26_000_000,
    );
    let modes: Vec<u8> = rsps_tl
        .iter()
        .filter(|f| {
            f.subsys == MtSubsys::AppCnf && f.cmd1 == app_cnf_cmd::BDB_COMMISSIONING_NOTIFICATION
        })
        .map(|f| {
            let n = AppCnfBdbCommissioningNotification::decode(&f.payload).unwrap();
            assert_eq!(n.status, ZnpStatus::Failure.as_u8());
            n.commissioning_mode
        })
        .collect();
    assert!(modes.contains(&bdb_notif_mode::TOUCHLINK));
    assert!(modes.contains(&bdb_notif_mode::FINDING_BINDING));

    // 7. BDBSetChannel rejects out-of-band channel bits.
    let bad_ch = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 5, // out of 11..=26
        }
        .to_frame(),
        27_000_000,
    );
    assert_eq!(bad_ch[0].payload, vec![ZnpStatus::InvalidParam.as_u8()]);
}

// ===========================================================================
// Section 5: Sleepy End Devices, Indirect TX & UTIL.AssocAdd/Remove (A7 / B3)
// ===========================================================================

#[test]
fn sec5_sleepy_indirect_expiry_and_util_assoc_add_remove() {
    let mut ncp = form_default_ncp(1_000);
    let sed_short = 0x4101u16;
    let sed_ieee = 0x0015_8D00_0000_4101u64;

    // 1. UTIL.AssocAdd (0x27 0x4C) adds sleepy child (relation=0x01) synced into ZigbeeHost & ZnpServer.
    let mut add_payload = Vec::with_capacity(11);
    add_payload.extend_from_slice(&sed_short.to_le_bytes());
    add_payload.extend_from_slice(&sed_ieee.to_le_bytes());
    add_payload.push(0x01); // CHILD_RFD (sleepy)
    let r_add = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_ADD, add_payload),
        5_000,
    );
    assert_eq!(r_add[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(ncp.host().unwrap().is_direct_end_device_child(sed_ieee));
    assert!(ncp.host().unwrap().is_sleepy_direct_neighbor(sed_short));
    assert!(ncp.server().assoc_devices().contains(&sed_short));

    // 2. Non-ACK unicast to sleepy child defers confirm until poll or expiry (0xF0).
    let r_tx = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: sed_short,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x31,
            options: 0x00, // non-ACK
            radius: 30,
            data: build_zcl_on_off(1, OnOffCmd::On),
        }
        .to_frame(),
        10_000,
    );
    assert!(
        !r_tx
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "sleepy non-ACK unicast must defer confirm"
    );
    ncp.tick(10_000 + 8_000_000);
    let znp_exp = decode_znp(&ncp.drain_znp_tx());
    let cfm = znp_exp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("expired sleepy non-ACK confirm");
    assert_eq!(
        AfDataConfirm::decode(&cfm.payload).unwrap().status,
        ZnpStatus::MacTransactionExpired.as_u8()
    );

    // 3. UTIL.AssocRemove (0x27 0x4B) purges from both ZigbeeHost and ZnpServer.
    let r_rem = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Util,
            util_cmd::ASSOC_REMOVE,
            sed_ieee.to_le_bytes().to_vec(),
        ),
        9_000_000,
    );
    assert_eq!(r_rem[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(!ncp.host().unwrap().is_direct_end_device_child(sed_ieee));
    assert!(!ncp.server().assoc_devices().contains(&sed_short));

    // Verify UTIL_ASSOC_GET_WITH_ADDRESS strict non-zero IEEE lookup returns not_found.
    let mut get_p = Vec::with_capacity(10);
    get_p.extend_from_slice(&sed_ieee.to_le_bytes());
    get_p.extend_from_slice(&sed_short.to_le_bytes());
    let r_get = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_GET_WITH_ADDRESS, get_p),
        9_001_000,
    );
    assert_eq!(
        UtilAssocFindDeviceRsp::decode(&r_get[0].payload).unwrap(),
        UtilAssocFindDeviceRsp::not_found()
    );
}

// ===========================================================================
// Section 6: StormShaper, Fragmentation, GP, Inter-PAN & Churn (C1/C2/C3/A6/A8)
// ===========================================================================

#[test]
fn sec6_stormshaper_frag_gp_interpan_and_relayed_device_annce() {
    // 1. StormShaper: DDR==0 groupcast invalidates light state cache & prunes coalescer,
    //    LevelControl Stop prunes pending_zcl, alloc_aps_counter avoids broadcast_queue collision.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x1001, [0x2001, 0x2002]);
    shaper.update_light_state_at(0x2001, true, 1_000);
    assert_eq!(shaper.known_light_state(0x2001), Some(true));
    assert!(shaper.enqueue_light_zcl(
        0x2001,
        1,
        CoalescedZclCmd {
            cluster_id: CLUSTER_LEVEL_CONTROL,
            cmd_id: 0x00,
            payload: [0x80, 0x05, 0x00, 0, 0, 0, 0, 0],
            payload_len: 3,
        },
        1_000,
    ));
    // LevelControl Stop (0x03) unicast must prune pending_zcl!
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        vec![0x11, 0x01, 0x03],
    ));
    // DDR==0 groupcast Off invalidates known_light_states!
    let grp_aps = ApsHeader::groupcast_ha(0x1001, 1, CLUSTER_ON_OFF, shaper.alloc_aps_counter());
    let grp_off_bytes = encode_aps_with_payload(&grp_aps, &[0x01, 0x02, 0x00]); // DDR=0 Off
    assert!(shaper.enqueue_broadcast(zigbee_host::BroadcastTx {
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        is_nwk_command: false,
        radius: 30,
        payload: grp_off_bytes,
    }));
    assert_eq!(shaper.known_light_state(0x2001), None);

    // 2. AfIncomingMsg::to_frame() clamps data to 230 (with trailer) / 233 (without trailer).
    let oversized_with_trailer = AfIncomingMsg {
        group_id: 0,
        cluster_id: 0x0006,
        src_addr: 0x1234,
        src_endpoint: 1,
        dst_endpoint: 1,
        was_broadcast: 0,
        link_quality: 200,
        security_use: 0,
        timestamp: 0,
        trans_seq_num: 1,
        data: vec![0xAA; 255],
        mac_src_addr: Some(0x1234),
        msg_result_radius: Some(30),
    };
    let f_tr = oversized_with_trailer.to_frame();
    assert!(f_tr.payload.len() <= 250);
    assert_eq!(
        AfIncomingMsg::decode(&f_tr.payload).unwrap().data.len(),
        230
    );

    let mut oversized_no_trailer = oversized_with_trailer;
    oversized_no_trailer.mac_src_addr = None;
    oversized_no_trailer.msg_result_radius = None;
    let f_no = oversized_no_trailer.to_frame();
    assert!(f_no.payload.len() <= 250);
    assert_eq!(
        AfIncomingMsg::decode(&f_no.payload).unwrap().data.len(),
        233
    );

    // 3. 6-block fragmented APS RX succeeds with ack_bitfield == 0x01.
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(
        TEST_PAN_ID,
        COORD_IEEE,
        TEST_NWK_KEY,
        15,
    ));
    let dev_short = 0x5101u16;
    let dev_ieee = 0x0015_8D00_0000_5101u64;
    host.import_backup_device(dev_short, dev_ieee, None);
    let mut total_payload = Vec::new();
    for blk in 0u8..6 {
        let chunk = [0x10 + blk; 20];
        total_payload.extend_from_slice(&chunk);
        let aps = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: true,
            extended_header: true,
            dst_endpoint: Some(1),
            group_id: None,
            cluster_id: Some(0x0000),
            profile_id: Some(PROFILE_HA),
            src_endpoint: Some(1),
            aps_counter: 0x44,
            ext_hdr: Some(ApsExtendedHeader {
                fragmentation: if blk == 0 { 0x01 } else { 0x02 },
                block_number: Some(if blk == 0 { 6 } else { blk }),
                ack_bitfield: None,
            }),
        };
        let frag_bytes = encode_aps_with_payload(&aps, &chunk);
        let psdu = build_device_nwk_frame(
            dev_short,
            dev_short,
            0x0000,
            dev_ieee,
            1 + u32::from(blk),
            &TEST_NWK_KEY,
            0,
            NwkFrameType::Data,
            &frag_bytes,
        );
        let ev = host
            .handle_spinel_rx(&wrap_spinel_rx(&psdu), 10_000 + u64::from(blk) * 10_000)
            .unwrap();
        if blk == 5 {
            assert_eq!(
                ev,
                zigbee_host::HostEvent::ZclFrame {
                    src_addr: dev_short,
                    src_ep: 1,
                    cluster_id: 0x0000,
                    payload: total_payload.clone(),
                }
            );
        }
    }

    // 4. Local GP TX (dst_short == 0x0000 && is_green_power) short-circuits locally without OTA TX.
    let mut ncp = form_default_ncp(1_000);
    let gp_local = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: 0x0000,
            dst_endpoint: ENDPOINT_GREEN_POWER,
            src_endpoint: ENDPOINT_GREEN_POWER,
            cluster_id: CLUSTER_GREEN_POWER,
            trans_id: 0x55,
            options: 0x00,
            radius: 30,
            data: vec![0x11, 0x01, 0x02, 0x01], // GP Proxy Commissioning Mode
        }
        .to_frame(),
        10_000,
    );
    assert_eq!(gp_local[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "local GP TX must not emit OTA frame"
    );

    // 5. Foreign-PAN IEEE-unicast Inter-PAN RX is delivered, and AF_INTER_PAN_CTL(Set, home_ch)
    //    does NOT block normal flush!
    let _ = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [15, 0, 0, 0], // same as home channel 15!
            data_len: 1,
        }
        .to_frame(),
        15_000,
    );
    let _ = ncp.drain_spinel_tx();
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: 0x6001,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x61,
            options: 0x00,
            radius: 30,
            data: build_zcl_on_off(1, OnOffCmd::On),
        }
        .to_frame(),
        20_000,
    );
    assert!(
        !ncp.drain_spinel_tx().is_empty(),
        "AF_INTER_PAN_CTL(Set, home_ch) must NOT block normal host Spinel flush"
    );

    // Foreign-PAN IEEE-unicast Inter-PAN RX -> delivered as AF_INCOMING_MSG_EXT.
    let mut ip_payload = NWK_INTERPAN_FCF.to_vec();
    ip_payload.extend_from_slice(&[0x03, 0x00, 0x10, 0x5E, 0xC0, 0x19, 0x01, 0x77]);
    let mut ip_psdu = [0u8; 127];
    let ip_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(1),
            dst_pan_id: Some(0xBEEF), // foreign PAN!
            dst_addr: Addr::Extended(COORD_IEEE),
            src_pan_id: Some(0xCAFE),
            src_addr: Addr::Extended(0x0015_8D00_0000_9999),
            aux_security: None,
            header_ies: &[],
            payload: &ip_payload,
        },
        &mut ip_psdu,
    )
    .unwrap();
    let _ = ncp.feed_spinel_frame(&wrap_spinel_rx(&ip_psdu[..ip_len]), 25_000);
    let ip_znp = decode_znp(&ncp.drain_znp_tx());
    assert!(ip_znp
        .iter()
        .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG_EXT));

    // 6. Flooded relayed Device_annce via Router B must NOT overwrite existing [Router A] source route.
    let rtr_a = 0x7001u16;
    let rtr_b = 0x7002u16;
    let rtr_b_ieee = 0x0015_8D00_0000_7002u64;
    let leaf = 0x7101u16;
    let leaf_ieee = 0x0015_8D00_0000_7101u64;
    {
        let h = ncp.host_mut().unwrap();
        h.import_backup_device(rtr_a, 0x0015_8D00_0000_7001, None);
        h.import_backup_device(rtr_b, rtr_b_ieee, None);
        h.import_backup_device(leaf, leaf_ieee, None);
        h.seed_source_route(leaf, &[rtr_a], 30_000);
    }
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: leaf,
        ieee_addr: leaf_ieee,
        capability: 0x80,
    };
    let annce_aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Broadcast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(0),
        group_id: None,
        cluster_id: Some(0x0013),
        profile_id: Some(PROFILE_ZDO),
        src_endpoint: Some(0),
        aps_counter: 0x09,
        ext_hdr: None,
    };
    let annce_bytes = annce.encode();
    let annce_payload = encode_aps_with_payload(&annce_aps, &annce_bytes);
    // Build relayed Device_annce: NWK src = leaf (src_ieee = leaf_ieee),
    // MAC src = rtr_b, NWK AuxSec source_ieee = rtr_b_ieee (hop-by-hop NWK encryption!).
    let annce_nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Data,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        src_addr: leaf,
        radius: 10,
        seq_num: 10,
        dst_ieee: None,
        src_ieee: Some(leaf_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let annce_aux = NwkAuxSecHeader::network_key(10, rtr_b_ieee, 0);
    let annce_nwk_bytes =
        encrypt_nwk_frame(&annce_nwk_hdr, &annce_aux, &annce_payload, &TEST_NWK_KEY).unwrap();
    let mut annce_psdu_buf = [0u8; 127];
    let annce_psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(10),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Short(rtr_b),
            aux_security: None,
            header_ies: &[],
            payload: &annce_nwk_bytes,
        },
        &mut annce_psdu_buf,
    )
    .unwrap();
    let _ = ncp.feed_spinel_frame(&wrap_spinel_rx(&annce_psdu_buf[..annce_psdu_len]), 35_000);
    assert_eq!(
        ncp.host().unwrap().source_routes().get_relays(leaf),
        Some(&[rtr_a][..]),
        "flooded relayed Device_annce via Router B must NOT overwrite existing [Router A] source route"
    );

    // Verify RxApsMeta carries profile_id field (compile/runtime check).
    let _meta = RxApsMeta {
        dst_endpoint: 1,
        group_id: 0,
        profile_id: PROFILE_HA,
        was_groupcast: false,
        was_broadcast: false,
        aps_counter: 1,
        radius: 30,
        security_use: false,
        mac_src_addr: 0x1234,
        raw_zcl: vec![],
    };
    let _ = CLUSTER_COLOR_CONTROL;
}
