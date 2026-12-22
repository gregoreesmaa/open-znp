// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression tests for NCP reliability/routing `zigbee-ncp` reliability & performance fixes:
//! - `ZigbeeNcp::next_wakeup_us()` and `zigbee_ncp_next_wakeup_us` C-ABI
//! - `handle_spinel_tx_status` mapping `SPINEL_STATUS_BUSY (12)` to `MacChannelAccessFailure`
//! - `handle_spinel_tx_status` accelerating `InFlightUnicast` retries on `CCA_FAILURE`/`DROPPED`/`BUSY` (35 ms) and `NO_ACK` (40 ms)
//! - `handle_spinel_tx_status` immediately flushing next queued unicast
//! - `ZDO_EXT_ROUTE_DISC` short-circuiting for known symmetric 1-hop neighbors and fresh source routes

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, decode_stream_raw_rx, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsHeader, DeviceAnnce, NwkAuxSecHeader,
    NwkFrameControl, NwkFrameType, NwkHeader,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::commands::{
    af_cmd, app_cnf_cmd, zdo_cmd, AfDataConfirm, AfDataRequestExt, AfRegisterReq,
    AppCnfBdbStartCommissioningReq,
};
use zigbee_znp::nv::{NV_OSAL_SUB_ID, NV_PRECFGKEY, NV_SYS_ID_OSAL};
use zigbee_znp::{
    InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore, ZnpStatus,
};

const COORD_IEEE: u64 = 0x0012_4B00_24A0_5555;
const TEST_NWK_KEY: [u8; 16] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
];
const TEST_TCLK_SEED: [u8; 32] = [0x42; 32];

fn decode_znp(raw: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for chunk in raw {
        out.extend(dec.feed(chunk));
    }
    out
}

fn formed_ncp(ot_meta: bool) -> ZigbeeNcp<InMemoryNvStore> {
    let mut nv = InMemoryNvStore::new();
    nv.set(NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(ot_meta);

    let ch_mask = (1u32 << 15).to_le_bytes();
    let set_ch = MtFrame::sreq(
        MtSubsys::AppCnf,
        app_cnf_cmd::BDB_SET_CHANNEL,
        vec![1, ch_mask[0], ch_mask[1], ch_mask[2], ch_mask[3]],
    );
    ncp.feed_znp_bytes(&set_ch.encode(), 1_000);
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq { mode: 0x04 }
            .to_frame()
            .encode(),
        2_000,
    );
    let reg = AfRegisterReq {
        endpoint: 1,
        app_prof_id: 0x0104,
        app_device_id: 0x0000,
        app_dev_ver: 0,
        latency_req: 0,
        in_clusters: vec![0x0006],
        out_clusters: vec![0x0006],
    };
    ncp.feed_znp_bytes(&reg.to_frame().encode(), 3_000);
    // Flush initial Link Status + boot MTORR (300 ms) and clear broadcast pacing window.
    ncp.tick(350_000);
    ncp.tick(1_000_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    ncp
}

fn encode_last_status(tid: u8, status: u8) -> Vec<u8> {
    let mut buf = [0u8; 16];
    let payload: &[u8] = if status == 0 { &[0, 0, 0] } else { &[status] };
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, tid),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload,
    };
    let n = encode_spinel_frame(&sp, &mut buf).unwrap();
    buf[..n].to_vec()
}

fn send_af_unicast(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    dst: u16,
    trans_id: u8,
    options: u8,
    now_us: u64,
) -> Option<u8> {
    let mut dst_addr = [0u8; 8];
    dst_addr[0..2].copy_from_slice(&dst.to_le_bytes());
    let req = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr,
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: 0x0006,
        trans_id,
        options,
        radius: 30,
        data: vec![0x01, trans_id, 0x01],
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), now_us);
    let _ = ncp.drain_znp_tx();
    ncp.drain_spinel_tx()
        .iter()
        .filter_map(|raw| decode_spinel_frame(raw).ok())
        .find(|sp| sp.prop == Some(SpinelProp::StreamRaw) && sp.header.tid != 0)
        .map(|sp| sp.header.tid)
}

#[test]
fn spinel_tx_status_accelerates_cca_and_no_ack_retries_and_exposes_next_wakeup() {
    let mut ncp = formed_ncp(true);
    let t0 = 2_000_000u64;
    // Before sending a unicast, no imminent wakeup (< +750 ms) is scheduled.
    assert!(
        ncp.next_wakeup_us(t0).is_none_or(|w| w > t0 + 750_000),
        "unexpected imminent wakeup before unicast: {:?}",
        ncp.next_wakeup_us(t0)
    );

    // 1. Send an APS-ACK unicast (options = 0x10) -> initial TX at t0.
    let tid1 = send_af_unicast(&mut ncp, 0x2201, 1, 0x10, t0)
        .expect("initial APS-ACK unicast must emit tracked StreamRaw");

    // Default APS ACK timeout is 750 ms -> wakeup at t0 + 750_000.
    let initial_wake = ncp
        .next_wakeup_us(t0 + 1_000)
        .expect("in-flight unicast must schedule wakeup");
    assert!(
        initial_wake >= t0 + 700_000,
        "expected default ~750 ms wakeup, got {initial_wake}"
    );

    // 2. Feed SPINEL_STATUS_CCA_FAILURE (18) at t0 + 5_000 -> retry accelerated to +35 ms!
    ncp.feed_spinel_frame(&encode_last_status(tid1, 18), t0 + 5_000)
        .unwrap();
    let cca_wake = ncp
        .next_wakeup_us(t0 + 5_000)
        .expect("accelerated CCA retry must schedule wakeup");
    assert_eq!(
        cca_wake,
        t0 + 5_000 + 35_000,
        "CCA_FAILURE must accelerate in-flight retry to +35 ms"
    );

    // Tick at t0 + 40_000 emits the accelerated retry with a tracked TID.
    ncp.tick(t0 + 40_000);
    let tid2 = ncp
        .drain_spinel_tx()
        .iter()
        .filter_map(|raw| decode_spinel_frame(raw).ok())
        .find(|sp| sp.prop == Some(SpinelProp::StreamRaw) && sp.header.tid != 0)
        .expect("accelerated CCA retry must emit at +35 ms")
        .header
        .tid;

    // 3. Feed SPINEL_STATUS_NO_ACK (17) at t0 + 45_000 -> retry accelerated to +40 ms!
    ncp.feed_spinel_frame(&encode_last_status(tid2, 17), t0 + 45_000)
        .unwrap();
    let no_ack_wake = ncp
        .next_wakeup_us(t0 + 45_000)
        .expect("accelerated NO_ACK retry must schedule wakeup");
    assert_eq!(
        no_ack_wake,
        t0 + 45_000 + 40_000,
        "NO_ACK must accelerate in-flight retry to +40 ms"
    );

    ncp.tick(t0 + 85_000);
    let saw_no_ack_retry = ncp
        .drain_spinel_tx()
        .iter()
        .filter_map(|raw| decode_spinel_frame(raw).ok())
        .any(|sp| sp.prop == Some(SpinelProp::StreamRaw) && sp.header.tid != 0);
    assert!(
        saw_no_ack_retry,
        "accelerated NO_ACK retry must emit at +40 ms"
    );
}

#[test]
fn spinel_status_busy_maps_to_mac_channel_access_failure_on_non_ack_unicast() {
    let mut ncp = formed_ncp(true);
    let tid = send_af_unicast(&mut ncp, 0x2202, 7, 0x00, 400_000)
        .expect("non-ACK unicast must emit tracked StreamRaw");

    // SPINEL_STATUS_BUSY (12) must map to ZnpStatus::MacChannelAccessFailure (0xE1), not Failure (0x01).
    ncp.feed_spinel_frame(&encode_last_status(tid, 12), 405_000)
        .unwrap();
    let znp = decode_znp(&ncp.drain_znp_tx());
    let cfm = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .map(|f| AfDataConfirm::decode(&f.payload).unwrap())
        .expect("expected AF_DATA_CONFIRM on SPINEL_STATUS_BUSY");
    assert_eq!(cfm.trans_id, 7);
    assert_eq!(cfm.status, ZnpStatus::MacChannelAccessFailure.as_u8());
}

#[test]
fn zdo_ext_route_disc_short_circuits_for_symmetric_neighbor_and_fresh_source_route() {
    let mut ncp = formed_ncp(false);
    let pan_id = ncp.host().unwrap().config().pan_id;

    // 1. Seed a symmetric 1-hop router neighbor 0x3301 via Device_annce (with Permit-Join open).
    let nb_addr = 0x3301u16;
    let nb_ieee = 0x0015_8D00_0000_3301u64;
    let pj = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::MGMT_PERMIT_JOIN_REQ,
        vec![0x02, 0x00, 0x00, 60, 0x00],
    );
    ncp.feed_znp_bytes(&pj.encode(), 395_000);
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: nb_addr,
        ieee_addr: nb_ieee,
        capability: 0x8E,
    };
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, 0x0013, 1, false).encode();
    aps.extend_from_slice(&annce.encode());
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0xFFFD,
        src_addr: nb_addr,
        radius: 30,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(nb_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(1, nb_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&nwk_hdr, &aux, &aps, &TEST_NWK_KEY).unwrap();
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
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(1),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Short(nb_addr),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();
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
    ncp.feed_spinel_frame(&sp_buf[..sp_len], 400_000).unwrap();
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // ZDO_EXT_ROUTE_DISC for 0x3301 with options=0x00 must emit SRSP(Success) + ZDO_SRC_RTG_IND(0 relays)
    // and ZERO OTA Route Request frames!
    let disc_nb = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::EXT_ROUTE_DISC,
        vec![0x01, 0x33, 0x00, 30],
    );
    ncp.feed_znp_bytes(&disc_nb.encode(), 410_000);
    let znp_nb = decode_znp(&ncp.drain_znp_tx());
    assert!(
        znp_nb.iter().any(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::EXT_ROUTE_DISC
                && f.payload == [ZnpStatus::Success.as_u8()]
        }),
        "expected Success SRSP for symmetric neighbor"
    );
    let ind_nb = znp_nb
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::SRC_RTG_IND
        })
        .expect("expected immediate ZDO_SRC_RTG_IND for symmetric 1-hop neighbor");
    assert_eq!(ind_nb.payload, vec![0x01, 0x33, 0x00]);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "must NOT flood OTA RREQ when symmetric 1-hop neighbor is already known"
    );

    // 2. Seed a fresh 2-hop source route for 0x4402 via [0x3301].
    ncp.host_mut()
        .unwrap()
        .seed_source_route(0x4402, &[nb_addr], 415_000);
    let disc_sr = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::EXT_ROUTE_DISC,
        vec![0x02, 0x44, 0x00, 30],
    );
    ncp.feed_znp_bytes(&disc_sr.encode(), 420_000);
    let znp_sr = decode_znp(&ncp.drain_znp_tx());
    let ind_sr = znp_sr
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::SRC_RTG_IND
        })
        .expect("expected immediate ZDO_SRC_RTG_IND for fresh source route");
    assert_eq!(ind_sr.payload, vec![0x02, 0x44, 0x01, 0x01, 0x33]);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "must NOT flood OTA RREQ when fresh source route is already known"
    );

    // 3. Unknown target 0x5599 still floods an OTA Route Request (0x01).
    let disc_unk = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::EXT_ROUTE_DISC,
        vec![0x99, 0x55, 0x00, 30],
    );
    ncp.feed_znp_bytes(&disc_unk.encode(), 2_000_000);
    let _ = ncp.drain_znp_tx();
    let sp_unk = ncp.drain_spinel_tx();
    let saw_rreq = sp_unk.iter().any(|raw| {
        let Ok(sp) = decode_spinel_frame(raw) else {
            return false;
        };
        if sp.prop != Some(SpinelProp::StreamRaw) {
            return false;
        }
        let psdu = decode_stream_raw_rx(sp.payload)
            .map(|(p, _)| p)
            .unwrap_or(sp.payload);
        let Ok(mac) = parse_frame(psdu) else {
            return false;
        };
        let Ok(nwk) = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)) else {
            return false;
        };
        nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
            && nwk.payload.first() == Some(&0x01)
    });
    assert!(
        saw_rreq,
        "unknown target must still flood OTA Route Request"
    );
}
