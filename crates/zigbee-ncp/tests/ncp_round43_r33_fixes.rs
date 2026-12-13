//! Targeted regression tests for Round 33 consolidated audit fixes in `zigbee-ncp` / `zigbee-znp`
//! (`LL5-1`, `LL5-2`, `LL5-3`, `LL9-1`/`LL10-3`/`LL11-4`/`LL11-5`, RSSI-derived LQI,
//! `LL9-2`/`LL10-1`, `LL9-3`/`LL10-7`, `LL9-4`, `LL10-2`, `LL10-4`, `LL10-6`, `LL11-2`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, encode_uint21, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{build_zcl_on_off, OnOffCmd, CLUSTER_ON_OFF};
use zigbee_host::nwk::{
    build_link_status_cmd, decrypt_nwk_frame, parse_route_request_cmd, LinkStatusEntry,
    NwkDiscoverRoute, NwkFrameType, NWK_BROADCAST_ROUTERS, NWK_CMD_ROUTE_REQUEST,
};
use zigbee_host::{encrypt_nwk_frame, NwkAuxSecHeader, NwkFrameControl, NwkHeader};
use zigbee_ncp::{rssi_to_zigbee_lqi, ZigbeeNcp};
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, util_cmd, zdo_cmd, AfDataConfirm, AfDataRequestExt, AfRegisterReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys,
    SysOsalNvWriteReq, SysStackTuneReq, UtilAssocFindDeviceReq, UtilAssocFindDeviceRsp, ZnpStatus,
    NV_CHANLIST, NV_EXTENDED_PAN_ID, NV_PANID, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_4333_0001;
const TEST_TCLK_SEED: [u8; 32] = [0x43; 32];
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x43,
];

fn decode_znp_frames(raws: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raws {
        out.extend(dec.feed(raw));
    }
    out
}

fn boot_and_form(ncp: &mut ZigbeeNcp<InMemoryNvStore>) {
    let writes = [
        (NV_PANID, TEST_PAN_ID.to_le_bytes().to_vec()),
        (NV_EXTENDED_PAN_ID, COORD_IEEE.to_le_bytes().to_vec()),
        (NV_CHANLIST, (1u32 << 15).to_le_bytes().to_vec()),
        (NV_PRECFGKEY, TEST_NWK_KEY.to_vec()),
    ];
    for (id, value) in writes {
        let req = SysOsalNvWriteReq {
            id,
            offset: 0,
            value,
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), 1_000);
    }
    let reg = AfRegisterReq {
        endpoint: 1,
        app_prof_id: 0x0104,
        app_device_id: 0x0005,
        app_dev_ver: 0,
        latency_req: 0,
        in_clusters: vec![],
        out_clusters: vec![],
    };
    ncp.feed_znp_bytes(&reg.to_frame().encode(), 2_000);
    let form = AppCnfBdbStartCommissioningReq {
        mode: bdb_mode::NETWORK_FORMATION,
    };
    ncp.feed_znp_bytes(&form.to_frame().encode(), 3_000);
    ncp.tick(10_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

fn encode_last_status(tid: u8, status: u32) -> Vec<u8> {
    let mut payload = [0u8; 6];
    let n = encode_uint21(status, &mut payload).unwrap();
    // OpenThread StreamRaw TX-done PROP_LAST_STATUS carries `i(status)b(framePending)D(ackFrame)`
    // (>= 3 bytes), distinguishing it from 1-byte control PROP_LAST_STATUS replies (MM1-4).
    payload[n] = 0;
    payload[n + 1] = 0;
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, tid),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &payload[..n + 2],
    };
    let mut buf = [0u8; 16];
    let len = encode_spinel_frame(&sp, &mut buf).unwrap();
    buf[..len].to_vec()
}

/// RSSI-derived LQI linear mapping (-90 dBm -> 0, -45 dBm -> 255, invalid -> raw_lqi).
#[test]
fn rssi_derived_lqi_mapping_and_fallback() {
    assert_eq!(rssi_to_zigbee_lqi(-90, 255), 0);
    assert_eq!(rssi_to_zigbee_lqi(-100, 255), 0);
    assert_eq!(rssi_to_zigbee_lqi(-45, 10), 255);
    assert_eq!(rssi_to_zigbee_lqi(-30, 10), 255);
    assert_eq!(rssi_to_zigbee_lqi(-68, 255), 125);
    assert_eq!(rssi_to_zigbee_lqi(-50, 255), 227);
    assert_eq!(rssi_to_zigbee_lqi(i8::MIN, 177), 177);
    assert_eq!(rssi_to_zigbee_lqi(127, 144), 144);
}

/// LL9-1 / LL10-3 / LL11-5: Real RCP mode (`use_ot_stream_raw_meta = true`) preserves Spinel
/// TID, defers `AF_DATA_CONFIRM` until matching `PROP_LAST_STATUS` arrives (mapping OK/NO_ACK/CCA),
/// and times out to `MacChannelAccessFailure (0xE1)` if status is lost.
#[test]
fn ll9_1_ll10_3_ll11_5_spinel_tid_and_real_mac_confirm_af_data_confirm() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(true);
    boot_and_form(&mut ncp);

    let mut dst_addr = [0u8; 8];
    dst_addr[0..2].copy_from_slice(&0x1234u16.to_le_bytes());

    // 1. Non-APS-ACK unicast: AF_DATA_CONFIRM MUST be deferred until PROP_LAST_STATUS arrives.
    let req1 = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr,
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 11,
        options: 0x00, // no APS ACK request
        radius: 30,
        data: build_zcl_on_off(11, OnOffCmd::On),
    };
    ncp.feed_znp_bytes(&req1.to_frame().encode(), 50_000);
    let znp1 = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        !znp1
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "LL9-1: AF_DATA_CONFIRM must NOT be synthesized before Spinel PROP_LAST_STATUS"
    );
    let spinel1 = ncp.drain_spinel_tx();
    let sp1 = spinel1
        .iter()
        .filter_map(|r| decode_spinel_frame(r).ok())
        .filter(|s| s.prop == Some(SpinelProp::StreamRaw))
        .last()
        .expect("missing StreamRaw TX");
    assert!((1..=15).contains(&sp1.header.tid));

    // Feed SPINEL_STATUS_NO_ACK (17) -> AF_DATA_CONFIRM(MacNoAck = 0xE9)!
    let status_no_ack = encode_last_status(sp1.header.tid, 17);
    ncp.feed_spinel_frame(&status_no_ack, 60_000).unwrap();
    let znp2 = decode_znp_frames(&ncp.drain_znp_tx());
    let cfm = znp2
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("missing AF_DATA_CONFIRM");
    let cfm = AfDataConfirm::decode(&cfm.payload).unwrap();
    assert_eq!(cfm.trans_id, 11);
    assert_eq!(cfm.status, ZnpStatus::MacNoAck.as_u8());

    // 2. OO10-1 / UU2-2 (`05-3474-23` §2.2.8.4.4): APS-ACK-requested unicast must NOT fast-fail
    // on the first SPINEL_STATUS_NO_ACK (17); StormShaper completes `apscMaxFrameRetries` retries
    // before resolving with `ApsNoAck`.
    let req2 = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr,
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 12,
        options: 0x10, // AF_OPT_ACK_REQUEST
        radius: 30,
        data: build_zcl_on_off(12, OnOffCmd::Off),
    };
    ncp.feed_znp_bytes(&req2.to_frame().encode(), 100_000);
    let _ = ncp.drain_znp_tx();
    let spinel2 = ncp.drain_spinel_tx();
    let sp2 = spinel2
        .iter()
        .filter_map(|r| decode_spinel_frame(r).ok())
        .filter(|s| s.prop == Some(SpinelProp::StreamRaw))
        .last()
        .expect("missing StreamRaw TX");
    ncp.feed_spinel_frame(&encode_last_status(sp2.header.tid, 17), 110_000)
        .unwrap();
    let znp3 = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        !znp3
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "OO10-1/UU2-2: AF_ACK_REQUEST unicast must not fast-fail on first MAC NO_ACK"
    );

    // 3. Lost PROP_LAST_STATUS times out after 2 s -> MacChannelAccessFailure (0xE1).
    let req3 = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr,
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 13,
        options: 0x00,
        radius: 30,
        data: build_zcl_on_off(13, OnOffCmd::Toggle),
    };
    ncp.feed_znp_bytes(&req3.to_frame().encode(), 200_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    ncp.tick(2_300_000);
    let znp4 = decode_znp_frames(&ncp.drain_znp_tx());
    let cfm3 = znp4
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("lost Spinel status must time out cleanly");
    let cfm3 = AfDataConfirm::decode(&cfm3.payload).unwrap();
    assert_eq!(cfm3.trans_id, 13);
    assert_eq!(cfm3.status, ZnpStatus::MacChannelAccessFailure.as_u8());
}

/// LL9-2 / LL10-1: `AF_EN_SECURITY (0x40)` fails closed with `ApsSecurityFail (0xAD)` instead of
/// silently downgrading to plaintext.
#[test]
fn ll9_2_ll10_1_af_en_security_fails_closed() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);

    let mut dst_addr = [0u8; 8];
    dst_addr[0..2].copy_from_slice(&0x2222u16.to_le_bytes());
    let req = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr,
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 21,
        options: 0x40, // AF_EN_SECURITY
        radius: 30,
        data: build_zcl_on_off(21, OnOffCmd::On),
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), 50_000);
    let znp = decode_znp_frames(&ncp.drain_znp_tx());
    let cfm = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("missing AF_DATA_CONFIRM");
    let cfm = AfDataConfirm::decode(&cfm.payload).unwrap();
    assert_eq!(cfm.status, ZnpStatus::ApsSecurityFail.as_u8());
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "AF_EN_SECURITY rejection must not emit plaintext RF frame"
    );
}

/// LL9-4, LL10-2, LL10-4, LL10-6, LL11-2 (`ZDO_EXT_ROUTE_CHECK`), LL9-3 (`UTIL_ASSOC_FIND_DEVICE`).
#[test]
fn ll9_3_ll9_4_ll10_2_ll10_4_ll10_6_ll11_2_ncp_protocol_fidelity() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);

    // LL9-4: SpinelProp::PhyTxPower PropValueIs updates ZnpServer's cached TX power.
    let clamped_dbm: i8 = 10;
    let pwr_sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::PhyTxPower),
        payload: &[clamped_dbm as u8],
    };
    let mut buf = [0u8; 16];
    let len = encode_spinel_frame(&pwr_sp, &mut buf).unwrap();
    ncp.feed_spinel_frame(&buf[..len], 10_000).unwrap();
    assert_eq!(ncp.server().tx_power(), 10);

    // LL10-2: ZDO_EXT_ROUTE_DISC with unicast dst_addr < 0xFFF8 originates a real unicast NWK
    // Route Request (0x01) targeting dst_addr (not MTORR!).
    let target: u16 = 0x4567;
    let mut disc_payload = Vec::new();
    disc_payload.extend_from_slice(&target.to_le_bytes());
    disc_payload.push(0x00); // options
    disc_payload.push(15); // radius
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_ROUTE_DISC, disc_payload).encode(),
        20_000,
    );
    let _ = ncp.drain_znp_tx();
    let spinel = ncp.drain_spinel_tx();
    let rreq = spinel
        .iter()
        .filter_map(|r| decode_spinel_frame(r).ok())
        .filter(|s| s.prop == Some(SpinelProp::StreamRaw))
        .filter_map(|s| parse_frame(s.payload).ok().map(|m| m.payload.to_vec()))
        .filter_map(|p| decrypt_nwk_frame(&p, &TEST_NWK_KEY, None).ok())
        .find(|d| {
            d.header.frame_ctrl.frame_type == NwkFrameType::Command
                && d.header.dst_addr == NWK_BROADCAST_ROUTERS
                && d.payload.first() == Some(&NWK_CMD_ROUTE_REQUEST)
        })
        .expect("LL10-2: missing NWK Route Request");
    let parsed_rreq = parse_route_request_cmd(&rreq.payload).unwrap();
    assert_eq!(parsed_rreq.dst_addr, target);
    assert_eq!(
        parsed_rreq.options & 0x18,
        0,
        "must be unicast RREQ, not MTORR"
    );
    assert_eq!(rreq.header.radius, 15);

    // LL10-4: MT_GP_DATA_REQ returns BufferFull (0x11).
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::DATA_REQ, vec![0x01, 0x02]).encode(),
        30_000,
    );
    let gp_rsp = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(gp_rsp[0].payload, vec![ZnpStatus::BufferFull.as_u8()]);

    // LL10-6: SYS_STACK_TUNE op 0x01 query (value > 1) returns 1 (RxOnWhenIdle = true).
    ncp.feed_znp_bytes(
        &SysStackTuneReq {
            operation: 0x01,
            value: 0x7F,
        }
        .to_frame()
        .encode(),
        40_000,
    );
    let tune_rsp = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(tune_rsp[0].payload, vec![1u8]);

    // LL11-2 + LL9-3: Seed asymmetric router (outgoing_cost == 0) via Link Status, verify
    // ZDO_EXT_ROUTE_CHECK rejects it, then upgrade to bidirectional (outgoing_cost == 1) and
    // verify ZDO_EXT_ROUTE_CHECK succeeds + UTIL_ASSOC_FIND_DEVICE returns live telemetry.
    let rtr_short = 0x3360u16;
    let rtr_ieee = 0x0015_8D00_3360_0001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(rtr_short, rtr_ieee, Some([0x55; 16]));
    ncp.server_mut()
        .register_device_addr(rtr_ieee.to_le_bytes(), rtr_short);

    let send_ls = |ncp: &mut ZigbeeNcp<InMemoryNvStore>, include_coord: bool, fc: u32, ts: u64| {
        let entries = if include_coord {
            vec![LinkStatusEntry {
                neighbor_addr: 0x0000,
                incoming_cost: 1,
                outgoing_cost: 1,
            }]
        } else {
            vec![]
        };
        let ls = build_link_status_cmd(&entries, true, true);
        let mut fcf = NwkFrameControl::command_secured();
        fcf.src_ieee = true;
        fcf.discover_route = NwkDiscoverRoute::Suppress;
        let hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: NWK_BROADCAST_ROUTERS,
            src_addr: rtr_short,
            radius: 1,
            seq_num: fc as u8,
            dst_ieee: None,
            src_ieee: Some(rtr_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(fc, rtr_ieee, 0);
        let nwk = encrypt_nwk_frame(&hdr, &aux, &ls, &TEST_NWK_KEY).unwrap();
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let plen = build_frame(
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
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(fc as u8),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(0xFFFF),
                src_pan_id: None,
                src_addr: Addr::Short(rtr_short),
                aux_security: None,
                header_ies: &[],
                payload: &nwk,
            },
            &mut psdu,
        )
        .unwrap();
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..plen],
        };
        let mut sbuf = [0u8; 256];
        let slen = encode_spinel_frame(&sp, &mut sbuf).unwrap();
        ncp.feed_spinel_frame(&sbuf[..slen], ts).unwrap();
    };

    // Asymmetric Link Status (outgoing_cost == 0): ZDO_EXT_ROUTE_CHECK must return Failure!
    send_ls(&mut ncp, false, 7, 50_000);
    let _ = ncp.drain_znp_tx();
    ncp.feed_znp_bytes(
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_CHECK,
            rtr_short.to_le_bytes().to_vec(),
        )
        .encode(),
        55_000,
    );
    let rc1 = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(
        rc1[0].payload,
        vec![ZnpStatus::Failure.as_u8()],
        "LL11-2: ZDO_EXT_ROUTE_CHECK must require outgoing_cost > 0"
    );

    // Bidirectional Link Status (outgoing_cost == 1): ZDO_EXT_ROUTE_CHECK succeeds + UTIL_ASSOC has live telemetry!
    send_ls(&mut ncp, true, 42, 60_000);
    let _ = ncp.drain_znp_tx();
    ncp.feed_znp_bytes(
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_CHECK,
            rtr_short.to_le_bytes().to_vec(),
        )
        .encode(),
        65_000,
    );
    let rc2 = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(rc2[0].payload, vec![ZnpStatus::Success.as_u8()]);

    ncp.feed_znp_bytes(
        &UtilAssocFindDeviceReq { number: 0 }.to_frame().encode(),
        70_000,
    );
    let assoc_frames = decode_znp_frames(&ncp.drain_znp_tx());
    let assoc_f = assoc_frames
        .iter()
        .find(|f| f.subsys == MtSubsys::Util && f.cmd1 == util_cmd::ASSOC_FIND_DEVICE)
        .expect("missing UTIL_ASSOC_FIND_DEVICE SRSP");
    let assoc = UtilAssocFindDeviceRsp::decode(&assoc_f.payload).unwrap();
    assert_eq!(assoc.short_addr, rtr_short);
    assert_eq!(assoc.tx_cost, 1, "LL9-3: live tx_cost must be populated");
    assert_eq!(
        assoc.in_frm_cntr, 42,
        "LL9-3: live in_frm_cntr must be populated"
    );
}
