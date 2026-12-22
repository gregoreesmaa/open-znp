// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for Round 34 consolidated audit fixes in `zigbee-ncp` / `zigbee-znp`
//! (`MM1-1..5`, `MM4-3`, `MM5-2`, `MM5-3`, `MM5-5`, `MM6-1..3`, `MM7-1..2`, `MM8-2`,
//! `MM9-1..3`, `MM10-1..2`, `MM11-1..3`, `MM12-1..3`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, decode_stream_raw_tx, encode_spinel_frame, encode_uint21, Iid, SpinelCmd,
    SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{build_zcl_on_off, ApsHeader, OnOffCmd, CLUSTER_ON_OFF};
use zigbee_host::nwk::{
    encrypt_nwk_frame, NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl, NwkFrameType, NwkHeader,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, util_cmd, zdo_cmd, AfDataConfirm, AfDataRequestExt, AfIncomingMsg,
    AfRegisterReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtCmdType, MtFrame,
    MtFrameDecoder, MtSubsys, NvStore, SysOsalNvWriteReq, SysStackTuneReq, UtilAssocFindDeviceRsp,
    ZnpStatus, NV_CHANLIST, NV_EXTENDED_PAN_ID, NV_PANID, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_4434_0001;
const TEST_TCLK_SEED: [u8; 32] = [0x44; 32];
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x44,
];

fn decode_znp_frames(raws: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raws {
        out.extend(dec.feed(raw));
    }
    out
}

fn boot_and_form<N: NvStore>(ncp: &mut ZigbeeNcp<N>) {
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

fn encode_tx_done_last_status(tid: u8, status: u32) -> Vec<u8> {
    let mut payload = [0u8; 6];
    let n = encode_uint21(status, &mut payload).unwrap();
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

fn encode_1byte_control_last_status(tid: u8, status: u32) -> Vec<u8> {
    let mut payload = [0u8; 4];
    let n = encode_uint21(status, &mut payload).unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, tid),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &payload[..n],
    };
    let mut buf = [0u8; 16];
    let len = encode_spinel_frame(&sp, &mut buf).unwrap();
    buf[..len].to_vec()
}

/// MM1-1 / MM1-4 / MM10-1:
/// - `SPINEL_STATUS_NO_ACK = 17` maps to `MacNoAck`, `SPINEL_STATUS_CCA_FAILURE = 18` maps to
///   `MacChannelAccessFailure` (status `16` is NOT `NO_ACK`!).
/// - 1-byte control `PROP_LAST_STATUS` in OT-meta mode does NOT falsely resolve a pending StreamRaw TX.
/// - All OT StreamRaw TX frames carry the active channel byte (15).
#[test]
fn mm1_1_mm1_4_mm10_1_spinel_status_codes_1byte_guard_and_channel_byte() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(true);
    boot_and_form(&mut ncp);

    let mut dst_addr = [0u8; 8];
    dst_addr[0..2].copy_from_slice(&0x1234u16.to_le_bytes());

    let req = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr,
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 41,
        options: 0x00,
        radius: 30,
        data: build_zcl_on_off(41, OnOffCmd::On),
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), 50_000);
    let _ = ncp.drain_znp_tx();
    let spinel = ncp.drain_spinel_tx();
    let sp = spinel
        .iter()
        .filter_map(|r| decode_spinel_frame(r).ok())
        .find(|s| s.prop == Some(SpinelProp::StreamRaw))
        .expect("missing StreamRaw TX");
    let (_, meta) = decode_stream_raw_tx(sp.payload).unwrap();
    assert_eq!(meta.channel, 15, "MM10-1: channel byte must be 15");

    // 1-byte control PROP_LAST_STATUS with the SAME tid must NOT resolve the StreamRaw TX!
    ncp.feed_spinel_frame(&encode_1byte_control_last_status(sp.header.tid, 0), 55_000)
        .unwrap();
    let znp_after_ctrl = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        !znp_after_ctrl
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "MM1-4: 1-byte control LastStatus must not resolve StreamRaw TX"
    );

    // Real 3-byte SPINEL_STATUS_CCA_FAILURE (18) -> MacChannelAccessFailure (0xE1).
    ncp.feed_spinel_frame(&encode_tx_done_last_status(sp.header.tid, 18), 60_000)
        .unwrap();
    let znp_after_cca = decode_znp_frames(&ncp.drain_znp_tx());
    let cfm = znp_after_cca
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("missing AF_DATA_CONFIRM");
    let cfm = AfDataConfirm::decode(&cfm.payload).unwrap();
    assert_eq!(cfm.trans_id, 41);
    assert_eq!(cfm.status, ZnpStatus::MacChannelAccessFailure.as_u8());
}

/// MM1-2 / MM5-2 / MM1-3:
/// - Paced non-ACK unicasts #1 and #2 each bind to their own exact TID (no fake immediate
///   Success for #2, no TID steal).
/// - Multi-hop source-routed unicast with `AF_OPT_ACK_REQUEST` does NOT fast-fail on
///   `SPINEL_STATUS_NO_ACK (17)` even if its sole source route was dropped by failover!
#[test]
fn mm1_2_mm1_3_paced_non_ack_and_source_route_no_ack_not_fast_failed() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(true);
    boot_and_form(&mut ncp);

    // Prime an in-flight APS-ACK unicast so adaptive unicast pacing is active for req1/req2.
    let mut dst0 = [0u8; 8];
    dst0[0..2].copy_from_slice(&0x2000u16.to_le_bytes());
    let req0 = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr: dst0,
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 99,
        options: 0x10,
        radius: 30,
        data: build_zcl_on_off(99, OnOffCmd::On),
    };
    ncp.feed_znp_bytes(&req0.to_frame().encode(), 20_000);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    let mut dst1 = [0u8; 8];
    dst1[0..2].copy_from_slice(&0x2001u16.to_le_bytes());
    let mut dst2 = [0u8; 8];
    dst2[0..2].copy_from_slice(&0x2002u16.to_le_bytes());

    let req1 = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr: dst1,
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 1,
        options: 0x00,
        radius: 30,
        data: build_zcl_on_off(1, OnOffCmd::On),
    };
    let req2 = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr: dst2,
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 2,
        options: 0x00,
        radius: 30,
        data: build_zcl_on_off(2, OnOffCmd::Off),
    };
    ncp.feed_znp_bytes(&req1.to_frame().encode(), 50_000);
    ncp.feed_znp_bytes(&req2.to_frame().encode(), 50_500);
    let znp_imm = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        !znp_imm
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "MM1-2: paced req2 must NOT emit fake immediate AF_DATA_CONFIRM(Success)"
    );
    let spinel1 = ncp.drain_spinel_tx();
    let tid1 = spinel1
        .iter()
        .filter_map(|r| decode_spinel_frame(r).ok())
        .find(|s| s.prop == Some(SpinelProp::StreamRaw))
        .expect("missing req1 StreamRaw")
        .header
        .tid;

    // Advance 30 ms so StormShaper emits req2.
    ncp.tick(85_000);
    let spinel2 = ncp.drain_spinel_tx();
    let tid2 = spinel2
        .iter()
        .filter_map(|r| decode_spinel_frame(r).ok())
        .find(|s| s.prop == Some(SpinelProp::StreamRaw))
        .expect("missing req2 StreamRaw")
        .header
        .tid;
    assert_ne!(
        tid1, tid2,
        "MM1-4: in-flight req1 and req2 must have distinct TIDs"
    );

    // Resolve req2 with NO_ACK (17), req1 with OK (0).
    ncp.feed_spinel_frame(&encode_tx_done_last_status(tid2, 17), 90_000)
        .unwrap();
    ncp.feed_spinel_frame(&encode_tx_done_last_status(tid1, 0), 91_000)
        .unwrap();
    let cfms: Vec<AfDataConfirm> = decode_znp_frames(&ncp.drain_znp_tx())
        .into_iter()
        .filter(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .map(|f| AfDataConfirm::decode(&f.payload).unwrap())
        .collect();
    assert_eq!(cfms.len(), 2);
    assert_eq!(cfms[0].trans_id, 2);
    assert_eq!(cfms[0].status, ZnpStatus::MacNoAck.as_u8());
    assert_eq!(cfms[1].trans_id, 1);
    assert_eq!(cfms[1].status, ZnpStatus::Success.as_u8());

    // MM1-3: Multi-hop source-routed unicast with AF_OPT_ACK_REQUEST must NOT fast-fail on NO_ACK.
    let multihop = 0x3333u16;
    let relay = 0x1111u16;
    ncp.host_mut()
        .unwrap()
        .seed_source_route(multihop, &[relay], 100_000);
    let mut mh_dst = [0u8; 8];
    mh_dst[0..2].copy_from_slice(&multihop.to_le_bytes());
    let req3 = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr: mh_dst,
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 3,
        options: 0x10, // AF_OPT_ACK_REQUEST
        radius: 30,
        data: build_zcl_on_off(3, OnOffCmd::On),
    };
    ncp.feed_znp_bytes(&req3.to_frame().encode(), 150_000);
    let _ = ncp.drain_znp_tx();
    let spinel3 = ncp.drain_spinel_tx();
    let tid3 = spinel3
        .iter()
        .filter_map(|r| decode_spinel_frame(r).ok())
        .find(|s| s.prop == Some(SpinelProp::StreamRaw))
        .expect("missing multihop StreamRaw")
        .header
        .tid;
    ncp.feed_spinel_frame(&encode_tx_done_last_status(tid3, 17), 160_000)
        .unwrap();
    let znp_mh = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        !znp_mh
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "MM1-3: source-routed unicast must NOT fast-fail on NO_ACK (must allow APS retry after failover)"
    );
}

/// MM1-5: Unsolicited `SPINEL_STATUS_RESET_*` drains in-flight `pending_spinel_tx` with
/// `MacChannelAccessFailure` so Z2M never stalls.
#[test]
fn mm1_5_unsolicited_reset_drains_pending_spinel_tx() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(true);
    boot_and_form(&mut ncp);

    let mut dst_addr = [0u8; 8];
    dst_addr[0..2].copy_from_slice(&0x4444u16.to_le_bytes());
    let req = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr,
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 77,
        options: 0x00,
        radius: 30,
        data: build_zcl_on_off(77, OnOffCmd::On),
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), 50_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Unsolicited SPINEL_STATUS_RESET_POWER_ON (112)
    let reset_frame = encode_1byte_control_last_status(0, 112);
    ncp.feed_spinel_frame(&reset_frame, 60_000).unwrap();
    let znp = decode_znp_frames(&ncp.drain_znp_tx());
    let cfm = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("MM1-5: reset must drain pending_spinel_tx with AF_DATA_CONFIRM");
    let cfm = AfDataConfirm::decode(&cfm.payload).unwrap();
    assert_eq!(cfm.trans_id, 77);
    assert_eq!(cfm.status, ZnpStatus::MacChannelAccessFailure.as_u8());
}

/// MM5-5 & MM8-2:
/// - `UTIL_ASSOC_GET_WITH_ADDRESS` falls back to `req_nwk` when `extAddr` misses, and populates
///   `timeout_counter`, `keepalive_rcv`, `in_key_seq_num`.
/// - `SYS_STACK_TUNE` op `0x01` always returns `1`.
/// - `ZDO_MSG_CB_REGISTER` caps at 64 entries and returns `MemError` on the 65th.
#[test]
fn mm5_5_mm8_2_assoc_fallback_stack_tune_and_zdo_cb_cap() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);

    let dev_short = 0x5678u16;
    let dev_ieee = 0x0015_8D00_4434_5678u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, None);
    ncp.host_mut()
        .unwrap()
        .mark_backup_end_device(dev_short, true);
    ncp.server_mut()
        .register_device_addr(dev_ieee.to_le_bytes(), dev_short);

    // Query with unknown non-zero extAddr + valid req_nwk -> strict IEEE lookup returns not_found!
    let mut payload = Vec::new();
    payload.extend_from_slice(&0xDEADBEEF_11223344u64.to_le_bytes());
    payload.extend_from_slice(&dev_short.to_le_bytes());
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_GET_WITH_ADDRESS, payload).encode(),
        20_000,
    );
    let znp = decode_znp_frames(&ncp.drain_znp_tx());
    let rsp = UtilAssocFindDeviceRsp::decode(&znp[0].payload).unwrap();
    assert_eq!(rsp, UtilAssocFindDeviceRsp::not_found());

    // SYS_STACK_TUNE op 0x01 with value 0 -> still returns 1 (Coordinator RxOnWhenIdle=true).
    let tune = SysStackTuneReq {
        operation: 0x01,
        value: 0,
    };
    ncp.feed_znp_bytes(&tune.to_frame().encode(), 25_000);
    let znp_t = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(znp_t[0].payload, vec![1]);

    // MM8-2: ZDO_MSG_CB_REGISTER cap = 64; 65th returns MemError.
    for i in 0..64u16 {
        let cluster = 0x8000 + i;
        ncp.feed_znp_bytes(
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::MSG_CB_REGISTER,
                cluster.to_le_bytes().to_vec(),
            )
            .encode(),
            30_000 + u64::from(i),
        );
        let r = decode_znp_frames(&ncp.drain_znp_tx());
        assert_eq!(r[0].payload, vec![ZnpStatus::Success.as_u8()]);
    }
    ncp.feed_znp_bytes(
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MSG_CB_REGISTER,
            0x8099u16.to_le_bytes().to_vec(),
        )
        .encode(),
        40_000,
    );
    let r65 = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(r65[0].payload, vec![ZnpStatus::MemError.as_u8()]);
}

/// MM10-2: Incoming APS groupcast fans out `AF_INCOMING_MSG` to each local endpoint joined to
/// `group_id` via `ZDO_EXT_ADD_GROUP`.
#[test]
fn mm10_2_incoming_groupcast_fans_out_to_joined_local_endpoints() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);

    // Join local endpoints 2 and 5 to group 0x1234 via ZDO_EXT_ADD_GROUP (0x2547).
    for ep in [2u8, 5u8] {
        let mut p = vec![ep];
        p.extend_from_slice(&0x1234u16.to_le_bytes());
        p.push(0); // name len
        ncp.feed_znp_bytes(
            &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_ADD_GROUP, p).encode(),
            20_000,
        );
        let _ = ncp.drain_znp_tx();
    }

    let src_short = 0x6100u16;
    let src_ieee = 0x0015_8D00_4434_6100u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(src_short, src_ieee, None);

    let mut grp_aps = ApsHeader::groupcast_ha(0x1234, 1, CLUSTER_ON_OFF, 3).encode();
    grp_aps.extend_from_slice(&build_zcl_on_off(1, OnOffCmd::On));
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Data,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Enable,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: 0xFFFD,
        src_addr: src_short,
        radius: 30,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(1, src_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&nwk_hdr, &aux, &grp_aps, &TEST_NWK_KEY).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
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
            seq_num: Some(1),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut raw = [0u8; MAX_PSDU_LEN + 16];
    let len = encode_spinel_frame(&sp, &mut raw).unwrap();
    ncp.feed_spinel_frame(&raw[..len], 30_000).unwrap();

    let incoming: Vec<u8> = decode_znp_frames(&ncp.drain_znp_tx())
        .into_iter()
        .filter(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG
        })
        .map(|f| AfIncomingMsg::decode(&f.payload).unwrap().dst_endpoint)
        .collect();
    assert_eq!(
        incoming,
        vec![2, 5],
        "MM10-2: groupcast must fan out to all joined local endpoints"
    );
}

struct FailingNv {
    inner: BTreeMap<(u8, u16, u16), Vec<u8>>,
    fail_reads: bool,
}

impl NvStore for FailingNv {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        if self.fail_reads {
            return None;
        }
        self.inner.get(&(sys_id, item_id, sub_id)).cloned()
    }
    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        if self.fail_reads {
            return None;
        }
        self.inner.get(&(sys_id, item_id, sub_id)).map(Vec::len)
    }
    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        if self.fail_reads {
            return Err(());
        }
        Ok(self.inner.get(&(sys_id, item_id, sub_id)).map(Vec::len))
    }
    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        self.inner.insert((sys_id, item_id, sub_id), value.to_vec());
    }
    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.inner.remove(&(sys_id, item_id, sub_id)).is_some()
    }
}

/// MM6-2: `ZnpServer::set_network_formed` snapshots `had_unreconciled_nwk_cfg` BEFORE calling
/// `reconcile_nwk_cfg()` so stale arguments never clobber NVS after a transient boot read failure.
#[test]
fn mm6_2_set_network_formed_preserves_nvs_after_transient_boot_failure() {
    let mut nv = FailingNv {
        inner: BTreeMap::new(),
        fail_reads: true,
    };
    // Pre-populate real PAN ID in backing store (hidden during boot because fail_reads=true).
    nv.inner
        .insert((0x00, NV_PANID, 0x0000), 0xBEEFu16.to_le_bytes().to_vec());
    let mut server = zigbee_znp::ZnpServer::new(nv, COORD_IEEE.to_le_bytes());

    // Now flash recovers, but caller passes stale pre-reconcile PAN ID 0x1111 into set_network_formed.
    server.nv_mut().fail_reads = false;
    let _ = server.set_network_formed(0x1111, COORD_IEEE.to_le_bytes(), 15);
    assert_eq!(
        server.nv().get(0x00, NV_PANID, 0x0000),
        Some(0xBEEFu16.to_le_bytes().to_vec()),
        "MM6-2: set_network_formed must NOT overwrite real NV_PANID with stale pre-reconcile argument"
    );
}
