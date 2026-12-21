// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for Round 36 + Unknown-Unknowns consolidated fixes in
//! `zigbee-ncp` and `zigbee-znp` (`UU2-1`, `OO6-1`, `OO6-2`, `OO6-3`, `UU3-5`,
//! `OO10-1`/`UU2-2`, `OO9-2`, `UU2-3`, `UU3-1`, `UU3-3`, `OO5-1`, `OO7-1`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, encode_stream_raw_rx, encode_uint21, Iid, SpinelCmd,
    SpinelFrame, SpinelHeader, SpinelProp, StreamRawRxMeta,
};
use zigbee_host::aps_zcl::{build_zcl_on_off, OnOffCmd, CLUSTER_ON_OFF};
use zigbee_host::SNAPSHOT_FC_SAFETY_JUMP;
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, app_cnf_cmd, bdb_mode, zdo_cmd, AfDataRequestExt, AfIncomingMsg, AfRegisterReq,
    AppCnfBdbSetChannelReq, AppCnfBdbSetTcRequireKeyExchangeReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysOsalNvWriteReq,
    ZdoMgmtPermitJoinReq, ZnpServer, ZnpStatus, NV_CHANLIST, NV_EXTENDED_PAN_ID, NV_NIB, NV_NWKKEY,
    NV_NWK_ACTIVE_KEY_INFO, NV_OSAL_SUB_ID, NV_PANID, NV_PRECFGKEY, NV_SYS_ID_OSAL,
};

const COORD_IEEE: u64 = 0x0012_4B00_4636_0001;
const TEST_TCLK_SEED: [u8; 32] = [0x46; 32];
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x46,
];
const NV_SYS_ID_INTERNAL: u8 = 0xFE;
const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;
const NV_ITEM_HOST_FC: u16 = 0x0002;
const ENDPOINT_GREEN_POWER: u8 = 242;
const CLUSTER_GREEN_POWER: u16 = 0x0021;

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

fn encode_last_status(tid: u8, status: u32) -> Vec<u8> {
    let mut payload = [0u8; 6];
    let slen = encode_uint21(status, &mut payload).unwrap();
    payload[slen] = 0;
    payload[slen + 1] = 0;
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, tid),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &payload[..slen + 2],
    };
    let mut out = vec![0u8; 16];
    let len = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(len);
    out
}

/// Fault-injectable NvStore for OO6-1, OO6-2, and UU3-5.
#[derive(Clone)]
struct FaultyNvStore {
    inner: BTreeMap<(u8, u16, u16), Vec<u8>>,
    fail_reads_for: Option<(u8, u16)>,
    fail_writes_for: Option<(u8, u16)>,
}

impl FaultyNvStore {
    fn new() -> Self {
        Self {
            inner: BTreeMap::new(),
            fail_reads_for: None,
            fail_writes_for: None,
        }
    }
}

impl NvStore for FaultyNvStore {
    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.try_len(sys_id, item_id, sub_id).ok().flatten()
    }

    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        if self.fail_reads_for == Some((sys_id, item_id)) {
            return Err(());
        }
        Ok(self.inner.get(&(sys_id, item_id, sub_id)).map(Vec::len))
    }

    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        if self.fail_reads_for == Some((sys_id, item_id)) {
            return None;
        }
        self.inner.get(&(sys_id, item_id, sub_id)).cloned()
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        if self.fail_reads_for == Some((sys_id, item_id)) {
            return None;
        }
        let val = self.inner.get(&(sys_id, item_id, sub_id))?;
        let n = val.len().min(out.len());
        out[..n].copy_from_slice(&val[..n]);
        Some(n)
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        let _ = self.try_set(sys_id, item_id, sub_id, value);
    }

    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        if self.fail_writes_for == Some((sys_id, item_id)) {
            return false;
        }
        self.inner.insert((sys_id, item_id, sub_id), value.to_vec());
        true
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.inner.remove(&(sys_id, item_id, sub_id)).is_some()
    }
}

// =========================================================================
// UU2-1 / S2 HIGH-2: ZnpServer defaults tc_require_key_exchange = true
// (allow_rejoins_with_well_known_key = false) while preserving explicit
// APP_CNF_BDB_SET_TC_REQUIRE_KEY_EXCHANGE / APP_CNF_SET_ALLOWREJOIN_TC_POLICY overrides.
// =========================================================================

#[test]
fn uu2_1_tc_require_key_exchange_defaults_true_and_preserves_override() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);
    assert!(ncp.host().unwrap().tc_require_key_exchange());
    assert!(!ncp.host().unwrap().allow_rejoins_with_well_known_key());

    let relax_req = AppCnfBdbSetTcRequireKeyExchangeReq {
        require_key_exchange: false,
    };
    ncp.feed_znp_bytes(&relax_req.to_frame().encode(), 15_000);
    let allow_rejoin_req =
        zigbee_znp::commands::AppCnfSetAllowRejoinTcPolicyReq { allow_rejoin: true };
    ncp.feed_znp_bytes(&allow_rejoin_req.to_frame().encode(), 17_000);
    assert!(!ncp.host().unwrap().tc_require_key_exchange());
    assert!(ncp.host().unwrap().allow_rejoins_with_well_known_key());

    let req = AppCnfBdbSetTcRequireKeyExchangeReq {
        require_key_exchange: true,
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), 20_000);
    assert!(ncp.host().unwrap().tc_require_key_exchange());
    assert!(ncp.host().unwrap().allow_rejoins_with_well_known_key());

    let rejoin_req = zigbee_znp::commands::AppCnfSetAllowRejoinTcPolicyReq {
        allow_rejoin: false,
    };
    ncp.feed_znp_bytes(&rejoin_req.to_frame().encode(), 25_000);
    assert!(!ncp.host().unwrap().allow_rejoins_with_well_known_key());
}

// =========================================================================
// OO6-1: Snapshot read I/O error arms `snapshot_fc_needs_reconcile` and
// reconciles snapshot NWK/APS FCs (+ SNAPSHOT_FC_SAFETY_JUMP) fail-closed
// once NVS recovers.
// =========================================================================

#[test]
fn oo6_1_snapshot_io_err_reconciles_snapshot_fcs_fail_closed() {
    let mut nv = FaultyNvStore::new();
    {
        let mut ncp = ZigbeeNcp::new(nv.clone(), COORD_IEEE, Some(TEST_TCLK_SEED));
        boot_and_form(&mut ncp);
        ncp.host_mut().unwrap().raise_nwk_frame_counter(50_000);
        ncp.host_mut().unwrap().raise_aps_frame_counter(40_000);
        ncp.flush_persistence(50_000);
        nv = ncp.server().nv().clone();
    }
    // Simulate a legacy/migrated NVS where NV_ITEM_HOST_FC is absent and only
    // NV_ITEM_HOST_SNAPSHOT holds the high FCs, AND reading NV_ITEM_HOST_SNAPSHOT
    // transiently fails during boot.
    nv.delete(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0);
    nv.delete(
        zigbee_znp::NV_SYS_ID_ZSTACK,
        zigbee_znp::EX_NWK_SEC_MATERIAL_TABLE,
        0,
    );
    nv.delete(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID);
    nv.fail_reads_for = Some((NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT));

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    let form = AppCnfBdbStartCommissioningReq {
        mode: bdb_mode::NETWORK_FORMATION,
    };
    ncp.feed_znp_bytes(&form.to_frame().encode(), 100_000);
    // While snapshot read fails, FC reconciliation must stay blocked (not persist low FC=1).
    ncp.flush_persistence(200_000);
    assert!(
        ncp.server()
            .nv()
            .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0)
            .is_none(),
        "OO6-1: NV_ITEM_HOST_FC must not be overwritten while snapshot_fc_needs_reconcile is blocked"
    );

    // Clear the transient snapshot read fault and advance past backoff (> 5 s).
    ncp.server_mut().nv_mut().fail_reads_for = None;
    ncp.flush_persistence(6_000_000);
    assert!(
        ncp.host().unwrap().nwk_frame_counter() >= 50_000 + SNAPSHOT_FC_SAFETY_JUMP,
        "OO6-1: reconciled NWK FC must include snapshot outgoing_nwk_fc + safety jump"
    );
    assert!(
        ncp.host().unwrap().aps_frame_counter() >= 40_000 + SNAPSHOT_FC_SAFETY_JUMP,
        "OO6-1: reconciled APS FC must include snapshot outgoing_aps_fc + safety jump"
    );
}

// =========================================================================
// OO6-2: NV_NIB / NV_NWKKEY read I/O error blocks snapshot overwrite.
// =========================================================================

#[test]
fn oo6_2_nib_io_err_blocks_snapshot_write() {
    let mut nv = FaultyNvStore::new();
    nv.set(
        NV_SYS_ID_OSAL,
        NV_PANID,
        NV_OSAL_SUB_ID,
        &TEST_PAN_ID.to_le_bytes(),
    );
    nv.set(
        NV_SYS_ID_OSAL,
        NV_EXTENDED_PAN_ID,
        NV_OSAL_SUB_ID,
        &COORD_IEEE.to_le_bytes(),
    );
    nv.set(
        NV_SYS_ID_OSAL,
        NV_CHANLIST,
        NV_OSAL_SUB_ID,
        &(1u32 << 15).to_le_bytes(),
    );
    nv.set(NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID, &TEST_NWK_KEY);
    nv.fail_reads_for = Some((NV_SYS_ID_OSAL, NV_NIB));

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    let form = AppCnfBdbStartCommissioningReq {
        mode: bdb_mode::NETWORK_FORMATION,
    };
    ncp.feed_znp_bytes(&form.to_frame().encode(), 10_000);
    ncp.flush_persistence(20_000);
    assert!(
        ncp.server()
            .nv()
            .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, 0)
            .is_none(),
        "OO6-2: NV_NIB read I/O error must block snapshot writes"
    );
}

// =========================================================================
// OO6-3 & UU3-5: set_network_formed never materializes all-zero key;
// APP_CNF_BDB_SET_CHANNEL gates RAM mutation & SRSP on NV write success.
// =========================================================================

#[test]
fn oo6_3_and_uu3_5_no_zero_key_and_channel_nv_gating() {
    let mut server = ZnpServer::new(FaultyNvStore::new(), COORD_IEEE.to_le_bytes());
    // Delete the ZnpServer::new alignment pre-seed so we directly verify `set_network_formed`
    // refuses to write `[0u8; 16]` into NV_NWK_ACTIVE_KEY_INFO / NV_NWK_ALTERN_KEY_INFO / NV_NWKKEY.
    server.nv_mut().delete_osal(NV_NWKKEY);
    let _ = server.set_network_formed(TEST_PAN_ID, COORD_IEEE.to_le_bytes(), 15);
    assert!(
        server.nv().get_osal(NV_NWK_ACTIVE_KEY_INFO).is_none(),
        "OO6-3: set_network_formed must never materialize [0u8; 16] into NV_NWK_ACTIVE_KEY_INFO"
    );
    assert!(
        server.nv().get_osal(NV_NWKKEY).is_none(),
        "OO6-3: set_network_formed must never materialize [0u8; 16] into NV_NWKKEY"
    );

    // UU3-5: Inject write failure on NV_CHANLIST -> APP_CNF_BDB_SET_CHANNEL must return
    // NvOperFailed and leave primary_channel_mask / channel unchanged.
    server.nv_mut().fail_writes_for = Some((NV_SYS_ID_OSAL, NV_CHANLIST));
    let before_ch = server.channel();
    let before_mask = server.primary_channel_mask();
    let req = AppCnfBdbSetChannelReq {
        is_primary: true,
        channel_mask: 1u32 << 20,
    }
    .to_frame();
    let mut rsps = Vec::new();
    server.handle_frame_ref_with(req.as_ref(), |r| rsps.push(r.payload.to_vec()), |_| {});
    assert_eq!(rsps[0], vec![ZnpStatus::NvOperFailed.as_u8()]);
    assert_eq!(server.channel(), before_ch);
    assert_eq!(server.primary_channel_mask(), before_mask);
}

// =========================================================================
// OO10-1 / UU2-2: AF_ACK_REQUEST survives first MAC NO_ACK and retries
// through StormShaper (05-3474-23 §2.2.8.4.4).
// =========================================================================

#[test]
fn oo10_1_uu2_2_af_ack_request_survives_first_mac_no_ack_and_retries() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);
    ncp.host_mut().unwrap().set_periodic_link_status(false);
    let dst = 0x2345u16;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dst, 0x0015_8D00_2345_0001, None);

    let mut dst_addr = [0u8; 8];
    dst_addr[0..2].copy_from_slice(&dst.to_le_bytes());
    let req = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr,
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 42,
        options: 0x10, // AF_OPT_ACK_REQUEST
        radius: 30,
        data: build_zcl_on_off(42, OnOffCmd::On),
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), 50_000);
    let _ = ncp.drain_znp_tx();
    let sp1 = ncp
        .drain_spinel_tx()
        .into_iter()
        .filter_map(|r| decode_spinel_frame(&r).ok().map(|f| (f.header.tid, f.prop)))
        .find(|&(_, prop)| prop == Some(SpinelProp::StreamRaw))
        .expect("initial StreamRaw TX");

    // First attempt gets SPINEL_STATUS_NO_ACK (17): must NOT immediately fail AF_DATA_CONFIRM!
    ncp.feed_spinel_frame(&encode_last_status(sp1.0, 17), 60_000)
        .unwrap();
    let znp_after_1 = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        !znp_after_1
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "OO10-1/UU2-2: AF_ACK_REQUEST must not fast-fail on first MAC NO_ACK"
    );

    // Advance past retry interval (1.6 s -> 2.0 s) and verify StormShaper emits a retry frame.
    ncp.tick(2_000_000);
    let retries = ncp.drain_spinel_tx();
    assert!(
        retries.iter().any(|r| {
            decode_spinel_frame(r)
                .ok()
                .is_some_and(|f| f.prop == Some(SpinelProp::StreamRaw))
        }),
        "OO10-1/UU2-2: StormShaper must retransmit AF_ACK_REQUEST after first MAC NO_ACK"
    );
}

// =========================================================================
// OO9-2: Green Power RX RSSI distinguishes valid 0 dBm from missing/sentinel
// (bare PSDU / i8::MIN / 127 -> 0xFF).
// =========================================================================

fn make_gp_spinel(src_id: u32, mac_seq: u8, rssi_meta: Option<i8>) -> Vec<u8> {
    // Unsecured Green Power Data frame (AppID=0, SrcId, CmdId=0x22 Toggle).
    let mut gp_payload = Vec::new();
    gp_payload.push(0x0C); // NWK FCF: Data (0), version 3 (0x0C), no ext FCF
    gp_payload.extend_from_slice(&src_id.to_le_bytes());
    gp_payload.push(0x22); // GP Toggle command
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
                src_addr_mode: AddrMode::None,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &gp_payload,
        },
        &mut psdu,
    )
    .unwrap();
    let mut raw_buf = [0u8; 256];
    let payload_slice: &[u8] = if let Some(rssi) = rssi_meta {
        let meta = StreamRawRxMeta {
            rssi,
            noise_floor: -95,
            flags: 0,
            channel: 15,
            lqi: 255,
            timestamp_us: 0,
            rx_error: 0,
            ack_frame_counter: 0,
            ack_key_id: 0,
        };
        let mlen = encode_stream_raw_rx(&psdu[..psdu_len], &meta, &mut raw_buf).unwrap();
        &raw_buf[..mlen]
    } else {
        &psdu[..psdu_len]
    };
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: payload_slice,
    };
    let mut out = vec![0u8; 300];
    let len = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(len);
    out
}

#[test]
fn oo9_2_gp_rx_rssi_zero_dbm_vs_missing_0xff() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);

    // 1. Valid 0 dBm RSSI -> gpp_distance != 0xFF (6-bit RSSI = (0 + 110) / 2 = 55 = 0x37).
    ncp.feed_spinel_frame(&make_gp_spinel(0x1122_3344, 1, Some(0)), 50_000)
        .unwrap();
    let znp1 = decode_znp_frames(&ncp.drain_znp_tx());
    let af1 = znp1
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("GP Notification for 0 dBm");
    let inc1 = AfIncomingMsg::decode(&af1.payload).unwrap();
    assert_eq!(inc1.dst_endpoint, ENDPOINT_GREEN_POWER);
    assert_eq!(inc1.cluster_id, CLUSTER_GREEN_POWER);
    let gpp_dist_0dbm = *inc1.data.last().unwrap();
    assert_ne!(
        gpp_dist_0dbm, 0xFF,
        "OO9-2: 0 dBm must encode as valid RSSI"
    );
    assert_eq!(gpp_dist_0dbm & 0x3F, 55);

    // 2. Bare PSDU (no metadata) -> gpp_distance == 0xFF.
    ncp.feed_spinel_frame(&make_gp_spinel(0x1122_3345, 2, None), 60_000)
        .unwrap();
    let znp2 = decode_znp_frames(&ncp.drain_znp_tx());
    let af2 = znp2
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("GP Notification for bare PSDU");
    let inc2 = AfIncomingMsg::decode(&af2.payload).unwrap();
    assert_eq!(*inc2.data.last().unwrap(), 0xFF);

    // 3. Sentinel RSSI 127 -> gpp_distance == 0xFF.
    ncp.feed_spinel_frame(&make_gp_spinel(0x1122_3346, 3, Some(127)), 70_000)
        .unwrap();
    let znp3 = decode_znp_frames(&ncp.drain_znp_tx());
    let af3 = znp3
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("GP Notification for sentinel RSSI 127");
    let inc3 = AfIncomingMsg::decode(&af3.payload).unwrap();
    assert_eq!(*inc3.data.last().unwrap(), 0xFF);
}

// =========================================================================
// UU2-3: Local ZDO_MGMT_LEAVE_REQ(dst=0x0000, !rejoin) purges coordinator
// state and queues indirect NWK Leave with poll alias for sleepy child.
// =========================================================================

#[test]
fn uu2_3_local_mgmt_leave_purges_state_and_queues_sleepy_poll_alias() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);
    let sed_short = 0x3344u16;
    let sed_ieee = 0x0015_8D00_3344_0001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(sed_short, sed_ieee, None);
    assert!(ncp
        .host_mut()
        .unwrap()
        .mark_backup_end_device(sed_short, false));
    ncp.register_group(0x4601, [sed_short]);

    let mut payload = Vec::with_capacity(11);
    payload.extend_from_slice(&0x0000u16.to_le_bytes()); // local coordinator
    payload.extend_from_slice(&sed_ieee.to_le_bytes());
    payload.push(0x00); // rejoin = 0, remove_children = 0
    let req = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LEAVE_REQ, payload);
    ncp.feed_znp_bytes(&req.encode(), 50_000);
    let znp = decode_znp_frames(&ncp.drain_znp_tx());
    let rsp = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MGMT_LEAVE_RSP)
        .expect("MGMT_LEAVE_RSP");
    assert_eq!(rsp.payload, vec![0x00, 0x00, ZnpStatus::Success.as_u8()]);

    assert!(
        ncp.host().unwrap().short_to_ieee(sed_short).is_none(),
        "UU2-3: local Mgmt_Leave_req(!rejoin) must purge host short_to_ieee"
    );
    assert!(
        !ncp.host().unwrap().is_in_registered_group(sed_short),
        "UU2-3: local Mgmt_Leave_req(!rejoin) must remove device from groups"
    );
    assert_eq!(
        ncp.host().unwrap().indirect_tx_len(sed_ieee),
        1,
        "UU2-3: sleepy direct child must keep indirect NWK Leave queued for polling"
    );
}

// =========================================================================
// UU3-1, UU3-3, OO5-1, OO7-1: Atomic Mgmt_NWK_Update_req, Steering/PermitJoin
// failure on missing host/full queue, ZDO_BIND_REQ addr mode validation, and
// GP commissioning window without 180 s clamp.
// =========================================================================

#[test]
fn uu3_1_uu3_3_oo5_1_oo7_1_zdo_atomic_and_gp_window() {
    // UU3-3: Before network formation (`host.is_none()`), StartNetworkSteering and PermitJoin
    // must emit Failure and NO ZDO_PERMIT_JOIN_IND.
    let mut unformed = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let steer = AppCnfBdbStartCommissioningReq {
        mode: bdb_mode::NETWORK_STEERING,
    };
    unformed.feed_znp_bytes(&steer.to_frame().encode(), 10_000);
    let znp_s = decode_znp_frames(&unformed.drain_znp_tx());
    assert!(
        !znp_s
            .iter()
            .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND),
        "UU3-3: unformed StartNetworkSteering must not emit ZDO_PERMIT_JOIN_IND"
    );
    let bdb_notif = znp_s
        .iter()
        .find(|f| {
            f.subsys == MtSubsys::AppCnf && f.cmd1 == app_cnf_cmd::BDB_COMMISSIONING_NOTIFICATION
        })
        .expect("BDB_COMMISSIONING_NOTIFICATION");
    assert_eq!(bdb_notif.payload[0], ZnpStatus::Failure.as_u8());

    let pj = ZdoMgmtPermitJoinReq {
        addr_mode: 0x0F,
        dst_addr: 0xFFFC,
        duration: 60,
        tc_significance: 1,
    };
    unformed.feed_znp_bytes(&pj.to_frame().encode(), 20_000);
    let znp_p = decode_znp_frames(&unformed.drain_znp_tx());
    assert!(
        !znp_p
            .iter()
            .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND),
        "UU3-3: unformed PermitJoin must not emit ZDO_PERMIT_JOIN_IND"
    );
    let pj_rsp = znp_p
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MGMT_PERMIT_JOIN_RSP)
        .expect("MGMT_PERMIT_JOIN_RSP");
    assert_eq!(pj_rsp.payload[2], ZnpStatus::Failure.as_u8());

    // OO5-1: ZDO_BIND_REQ with invalid dst_addr_mode (0x02) must return InvalidParam.
    let mut bad_bind = vec![0u8; 16];
    bad_bind[13] = 0x02; // neither 0x01 (group) nor 0x03 (IEEE)
    let bind_req = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::BIND_REQ, bad_bind);
    unformed.feed_znp_bytes(&bind_req.encode(), 30_000);
    let znp_b = decode_znp_frames(&unformed.drain_znp_tx());
    let bind_srsp = znp_b
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::BIND_REQ)
        .expect("BIND_REQ SRSP");
    assert_eq!(bind_srsp.payload, vec![ZnpStatus::InvalidParam.as_u8()]);

    // UU3-1: Saturate StormShaper broadcast queue, then send broadcast Mgmt_NWK_Update_req(0xFE).
    // `nwk_update_id` must NOT advance when OTA broadcast enqueue fails!
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);
    let initial_update_id = ncp.host().unwrap().config().nwk_update_id;
    // Enable interpan mode so `flush_host_spinel_into` does not drain broadcasts while we saturate.
    let _ = ncp.server_mut();
    for _ in 0..32 {
        let _ = ncp
            .host_mut()
            .unwrap()
            .enqueue_aps_broadcast(0xFFFC, 30, vec![0x00; 8]);
    }
    let mut upd_req = Vec::with_capacity(11);
    upd_req.extend_from_slice(&0xFFFCu16.to_le_bytes()); // DstAddr broadcast
    upd_req.push(0xFF); // DstAddrMode broadcast
    upd_req.extend_from_slice(&(1u32 << 20).to_le_bytes()); // ChannelMask = ch 20
    upd_req.push(0xFE); // ScanDuration = channel change
    upd_req.push(0x00);
    upd_req.extend_from_slice(&0x0000u16.to_le_bytes());
    let zdo_upd = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, upd_req);
    ncp.feed_znp_bytes(&zdo_upd.encode(), 40_000);
    assert_eq!(
        ncp.host().unwrap().config().nwk_update_id,
        initial_update_id,
        "UU3-1: Mgmt_NWK_Update_req must not bump nwk_update_id when OTA enqueue fails"
    );

    // OO7-1: GP Proxy Commissioning Mode with sink-supplied window_secs = 300 s must stay active at +250 s.
    let zcl_comm = vec![
        0x09, // Cluster-specific, server-to-client
        0x01, // TSN
        0x02, // GP Proxy Commissioning Mode
        0x03, // action=enter | window_present
        0x2C, 0x01, // 300 s LE
    ];
    let mut af_req = Vec::new();
    af_req.extend_from_slice(&0x0000u16.to_le_bytes());
    af_req.push(ENDPOINT_GREEN_POWER);
    af_req.push(ENDPOINT_GREEN_POWER);
    af_req.extend_from_slice(&CLUSTER_GREEN_POWER.to_le_bytes());
    af_req.push(0x01);
    af_req.push(0x00);
    af_req.push(0x1E);
    af_req.push(zcl_comm.len() as u8);
    af_req.extend_from_slice(&zcl_comm);
    let af_frame = MtFrame::new(MtCmdType::Sreq, MtSubsys::Af, af_cmd::DATA_REQUEST, af_req);
    ncp.feed_znp_bytes(&af_frame.encode(), 1_000_000);
    let _ = ncp.drain_znp_tx();

    // Unsecured GP Commissioning command (cmd 0xE0) at +250 s must still be forwarded!
    let mut gp_comm_payload = Vec::new();
    gp_comm_payload.push(0x0C);
    gp_comm_payload.extend_from_slice(&0x5566_7788u32.to_le_bytes());
    gp_comm_payload.push(0xE0);
    gp_comm_payload.push(0x02);
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let plen = build_frame(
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
                src_addr_mode: AddrMode::None,
            },
            seq_num: Some(7),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &gp_comm_payload,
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
    let mut sp_buf = vec![0u8; 256];
    let sp_len = encode_spinel_frame(&sp, &mut sp_buf).unwrap();
    ncp.feed_spinel_frame(&sp_buf[..sp_len], 1_000_000 + 250_000_000)
        .unwrap();
    let znp_gp = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        znp_gp
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "OO7-1: sink-supplied 300 s GP commissioning window must remain active at +250 s"
    );
}
