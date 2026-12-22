// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for Round 35 consolidated audit fixes in `zigbee-ncp` / `zigbee-znp`
//! (`NN1-1`/`NN9-1`/`NN11-1`, `NN1-2`/`NN5-1`/`NN11-2`/`NN12-1`, `NN5-2`, `NN6-1`, `NN6-2`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, decode_stream_raw_tx, encode_spinel_frame, encode_uint21, Iid, SpinelCmd,
    SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{build_zcl_on_off, ApsHeader, OnOffCmd, CLUSTER_ON_OFF};
use zigbee_host::nwk::{
    encrypt_nwk_frame, NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl, NwkFrameType, NwkHeader,
    NWK_BROADCAST_RX_ON_IDLE,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, AfDataConfirm, AfDataRequestExt, AfIncomingMsg, AfRegisterReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SysOsalNvWriteReq, ZdoExtAddGroupReq, ZnpServer, ZnpStatus, EX_TCLK_TABLE, NV_CHANLIST,
    NV_EXTENDED_PAN_ID, NV_PANID, NV_PRECFGKEY, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK,
};

const COORD_IEEE: u64 = 0x0012_4B00_4535_0001;
const TEST_TCLK_SEED: [u8; 32] = [0x45; 32];
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x45,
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

fn build_spinel_last_status(tid: u8, status: u32) -> Vec<u8> {
    let mut payload = [0u8; 6];
    let slen = encode_uint21(status, &mut payload).unwrap();
    // OpenThread TX-done PROP_LAST_STATUS carries `i` (status) + `b` (frame_pending) + `D` (ack).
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

/// Fault-injectable NvStore for testing `NN6-1` and `NN6-2`.
struct FaultyNvStore {
    inner: BTreeMap<(u8, u16, u16), Vec<u8>>,
    fail_reads_for: Option<(u8, u16)>,
}

impl FaultyNvStore {
    fn new() -> Self {
        Self {
            inner: BTreeMap::new(),
            fail_reads_for: None,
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

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        self.inner.insert((sys_id, item_id, sub_id), value.to_vec());
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.inner.remove(&(sys_id, item_id, sub_id)).is_some()
    }
}

/// NN1-1 / NN9-1 / NN11-1: Fire-and-forget Spinel TX stamps `TID = 0`, tracked TX uses
/// non-zero TIDs `1..=15`, and when 15 tracked frames are in flight, a 16th tracked
/// `StormShaper` frame waits for a free TID instead of evicting an in-flight entry.
#[test]
fn nn1_1_untracked_spinel_tx_stamps_tid_0_and_15_tid_cap_pauses_shaper() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(true);
    boot_and_form(&mut ncp);

    // 1. Untracked MTORR broadcast (`SpinelTxMeta::Broadcast { aps_counter: None }`) stamps TID = 0.
    assert!(ncp.host_mut().unwrap().enqueue_mtorr(true));
    ncp.tick(20_000);
    let mtorr_frames = ncp.drain_spinel_tx();
    let mtorr_sp = mtorr_frames
        .iter()
        .filter_map(|raw| decode_spinel_frame(raw).ok())
        .find(|sp| sp.prop == Some(SpinelProp::StreamRaw))
        .expect("missing MTORR StreamRaw");
    assert_eq!(
        mtorr_sp.header.tid, 0,
        "NN1-1: untracked broadcast must stamp TID = 0"
    );

    // 2. Send 15 tracked non-ACK unicasts to distinct destinations spaced by pacing interval.
    //    First 14 emit with distinct TIDs 1..=14 (Gate 1-1 reserves >= 2 free TIDs for a 2-frame
    //    StormShaper tick, so `pending_spinel_tx.len() <= 13` pauses at 14 in flight); 15th must
    //    pause in StormShaper until one TID is freed by PROP_LAST_STATUS!
    let mut emitted_tids = Vec::new();
    let mut now = 100_000u64;
    for i in 0..15u16 {
        let dst = 0x3001 + i;
        let mut dst_addr = [0u8; 8];
        dst_addr[0..2].copy_from_slice(&dst.to_le_bytes());
        let req = AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr,
            dst_endpoint: 1,
            dst_pan_id: 0x0000,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: (i + 1) as u8,
            options: 0x00, // non-ACK unicast
            radius: 30,
            data: build_zcl_on_off((i + 1) as u8, OnOffCmd::On),
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), now);
        now += 30_000;
        ncp.tick(now);
        for raw in ncp.drain_spinel_tx() {
            if let Ok(sp) = decode_spinel_frame(&raw) {
                if sp.prop == Some(SpinelProp::StreamRaw) {
                    let (psdu, _) = decode_stream_raw_tx(sp.payload).unwrap();
                    let mac = parse_frame(psdu).unwrap();
                    if matches!(mac.prefix.dst_addr, Addr::Short(a) if (0x3001..=0x3010).contains(&a))
                    {
                        emitted_tids.push((mac.prefix.dst_addr, sp.header.tid));
                    }
                }
            }
        }
    }
    assert_eq!(
        emitted_tids.len(),
        14,
        "NN1-1 / Gate 1-1: 15th tracked StormShaper frame must wait while 14 TIDs are in flight"
    );
    let mut tids_only: Vec<u8> = emitted_tids.iter().map(|&(_, t)| t).collect();
    tids_only.sort_unstable();
    tids_only.dedup();
    assert_eq!(tids_only.len(), 14);
    assert!(tids_only.iter().all(|&t| (1..=15).contains(&t)));
    // No premature failure confirms evicted!
    let early_confirms: Vec<AfDataConfirm> = decode_znp_frames(&ncp.drain_znp_tx())
        .iter()
        .filter(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .filter_map(|f| AfDataConfirm::decode(&f.payload).ok())
        .collect();
    assert!(early_confirms.is_empty());

    // Free one TID -> pending_spinel_tx drops from 14 to 13 (<= 13), so 15th frame now emits!
    let freed_tid = emitted_tids[0].1;
    let _ = ncp.feed_spinel_frame(&build_spinel_last_status(freed_tid, 0), now + 10_000);
    ncp.tick(now + 40_000);
    let resumed: Vec<u8> = ncp
        .drain_spinel_tx()
        .iter()
        .filter_map(|raw| decode_spinel_frame(raw).ok())
        .filter(|sp| sp.prop == Some(SpinelProp::StreamRaw))
        .map(|sp| sp.header.tid)
        .collect();
    assert_eq!(
        resumed.len(),
        1,
        "NN1-1 / Gate 1-1: 15th tracked frame must resume once pending_spinel_tx drops to 13, got {resumed:?}"
    );
    assert!(
        (1..=15).contains(&resumed[0]),
        "NN1-1: resumed tracked frame must use a non-zero TID 1..=15, got {resumed:?}"
    );
}

/// NN1-2 / NN5-1 / NN11-2 / NN12-1: Superseded non-ACK unicast resolves `AF_DATA_CONFIRM(Success)`
/// immediately instead of hanging until timeout.
#[test]
fn nn1_2_superseded_non_ack_unicast_resolves_af_data_confirm_immediately() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(true);
    boot_and_form(&mut ncp);

    let dst = 0x3101u16;
    let mut dst_addr = [0u8; 8];
    dst_addr[0..2].copy_from_slice(&dst.to_le_bytes());

    // Enqueue a filler unicast so the pacing window is active and the next two unicasts queue.
    let mut filler_addr = [0u8; 8];
    filler_addr[0..2].copy_from_slice(&0x3100u16.to_le_bytes());
    let req0 = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr: filler_addr,
        dst_endpoint: 1,
        dst_pan_id: 0x0000,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 1,
        options: 0x10,
        radius: 30,
        data: build_zcl_on_off(1, OnOffCmd::On),
    };
    ncp.feed_znp_bytes(&req0.to_frame().encode(), 50_000);

    // Send two non-ACK On/Off unicasts to `dst` within the same pacing slot (disable_default_rsp=1 -> 0x11).
    let req1 = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr,
        dst_endpoint: 1,
        dst_pan_id: 0x0000,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 10,
        options: 0x00,
        radius: 30,
        data: vec![0x11, 10, 0x01],
    };
    let req2 = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr,
        dst_endpoint: 1,
        dst_pan_id: 0x0000,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 11,
        options: 0x00,
        radius: 30,
        data: vec![0x11, 11, 0x00],
    };
    ncp.feed_znp_bytes(&req1.to_frame().encode(), 50_500);
    ncp.feed_znp_bytes(&req2.to_frame().encode(), 51_000);
    ncp.tick(51_500);

    let confirms: Vec<AfDataConfirm> = decode_znp_frames(&ncp.drain_znp_tx())
        .iter()
        .filter(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .filter_map(|f| AfDataConfirm::decode(&f.payload).ok())
        .collect();
    assert!(
        confirms
            .iter()
            .any(|c| c.trans_id == 10 && c.status == ZnpStatus::Success.as_u8()),
        "NN1-2: superseded non-ACK unicast trans_id=10 must immediately emit AF_DATA_CONFIRM(Success), got {confirms:?}"
    );
}

/// NN5-2: Incoming APS groupcast matching multiple registered local endpoints emits one
/// `AF_INCOMING_MSG` per endpoint via the zero-alloc stack `[u8; 64]` path.
#[test]
fn nn5_2_emit_af_incoming_groupcast_multi_endpoint_zero_alloc() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);

    // Register second endpoint (ep 2) and add both ep 1 and ep 2 to group 0x1234.
    let reg2 = AfRegisterReq {
        endpoint: 2,
        app_prof_id: 0x0104,
        app_device_id: 0x0005,
        app_dev_ver: 0,
        latency_req: 0,
        in_clusters: vec![],
        out_clusters: vec![],
    };
    ncp.feed_znp_bytes(&reg2.to_frame().encode(), 20_000);
    for ep in [1u8, 2u8] {
        let add = ZdoExtAddGroupReq {
            endpoint: ep,
            group_id: 0x1234,
            group_name: Vec::new(),
        };
        ncp.feed_znp_bytes(&add.to_frame().encode(), 21_000 + u64::from(ep));
    }
    let _ = ncp.drain_znp_tx();

    // Inject an incoming groupcast ZCL frame to group 0x1234.
    let src_short = 0x4101u16;
    let src_ieee = 0x0015_8D00_4505_4101u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(src_short, src_ieee, None);
    let mut aps = ApsHeader::groupcast_ha(0x1234, 1, CLUSTER_ON_OFF, 7).encode();
    aps.extend_from_slice(&build_zcl_on_off(7, OnOffCmd::On));
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Data,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: false,
            end_device_initiator: false,
        },
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        src_addr: src_short,
        radius: 5,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(1, src_ieee, 0);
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
    let mut sp_bytes = vec![0u8; psdu_len + 16];
    let sp_len = encode_spinel_frame(&sp, &mut sp_bytes).unwrap();
    sp_bytes.truncate(sp_len);
    let _ = ncp.feed_spinel_frame(&sp_bytes, 30_000);

    let incoming_eps: Vec<u8> = decode_znp_frames(&ncp.drain_znp_tx())
        .iter()
        .filter(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .filter_map(|f| AfIncomingMsg::decode(&f.payload).ok())
        .map(|m| m.dst_endpoint)
        .collect();
    assert_eq!(incoming_eps, vec![1, 2]);
}

/// NN6-1: Transient I/O error on `EX_TCLK_TABLE` during backup restore keeps
/// `aps_backup_fc_needs_reconcile = true`, blocks immediate FC persist, and reconciles
/// `backup_max_aps_fc` once NV recovers.
#[test]
fn nn6_1_backup_tclk_io_error_reconciles_aps_fc_before_persisting() {
    let mut store = FaultyNvStore::new();
    // Seed a Z-Stack EX_TCLK_TABLE entry with txFrmCntr = 50_000 (TI layout: [0..4]=txFrmCntr, [8..16]=extAddr).
    let mut tclk_entry = [0u8; 19];
    tclk_entry[0..4].copy_from_slice(&50_000u32.to_le_bytes());
    tclk_entry[8..16].copy_from_slice(&0x0015_8D00_4506_0001u64.to_le_bytes());
    store.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0, &tclk_entry);
    // Inject read failure on EX_TCLK_TABLE during FormNetwork.
    store.fail_reads_for = Some((NV_SYS_ID_ZSTACK, EX_TCLK_TABLE));

    let mut ncp = ZigbeeNcp::new(store, COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);

    // Because EX_TCLK_TABLE failed, aps_frame_counter is still low and persistence was deferred.
    assert!(ncp.host().unwrap().aps_frame_counter() < 50_000);

    // Clear the transient NV fault and flush persistence after backoff -> must re-scan
    // EX_TCLK_TABLE and raise aps_frame_counter above 50_000 + 1024!
    ncp.server_mut().nv_mut().fail_reads_for = None;
    ncp.flush_persistence(20_000_000);
    assert!(
        ncp.host().unwrap().aps_frame_counter() >= 51_024,
        "NN6-1: reconciled APS FC must exceed backup_max_aps_fc + 1024, got {}",
        ncp.host().unwrap().aps_frame_counter()
    );
}

/// NN6-2: `ZnpServer::set_network_formed` must NOT call `reconcile_nwk_cfg()` when
/// `nwk_cfg_needs_reconcile` is `true`, preventing caller defaults from overwriting NV.
#[test]
fn nn6_2_set_network_formed_preserves_nwk_cfg_needs_reconcile() {
    let mut store = FaultyNvStore::new();
    store.set(NV_SYS_ID_OSAL, NV_PANID, 0, &0xBEEFu16.to_le_bytes());
    store.fail_reads_for = Some((NV_SYS_ID_OSAL, NV_PANID));

    let mut srv = ZnpServer::new(store, COORD_IEEE.to_le_bytes());
    // NV recovers right before set_network_formed is called with stale caller PAN 0x1234.
    srv.nv_mut().fail_reads_for = None;
    let _ = srv.set_network_formed(0x1234, COORD_IEEE.to_le_bytes(), 15);

    // Persisted NV_PANID must still be 0xBEEF (not overwritten with 0x1234)!
    let persisted = srv.nv().get_osal(NV_PANID).unwrap();
    assert_eq!(persisted, 0xBEEFu16.to_le_bytes());

    // Subsequent reconcile_nwk_cfg() must still see dirty state and restore 0xBEEF into RAM!
    assert!(srv.reconcile_nwk_cfg());
    assert_eq!(
        srv.pan_id(),
        0xBEEF,
        "NN6-2: nwk_cfg_needs_reconcile must remain dirty so reconcile_nwk_cfg restores 0xBEEF"
    );
}

/// Gate 1-1: `pending_spinel_tx.len() <= 13` guarantees a 2-frame `StormShaper` tick (1 tracked
/// broadcast + 1 tracked unicast) never wraps/evicts a TID, and once all 15 TIDs are occupied,
/// Inter-PAN `AF_DATA_REQUEST_EXT` returns `BufferFull` without pushing a Spinel frame or
/// evicting an in-flight intra-PAN TID.
#[test]
fn gate_1_1_two_frame_shaper_tick_and_interpan_respect_15_tid_cap() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(true);
    boot_and_form(&mut ncp);

    // Fill 12 tracked unicasts + 1 tracked broadcast (13 TIDs total), leaving both
    // the unicast and broadcast pacing windows active at `now`.
    let mut now = 100_000u64;
    let mut tids = Vec::new();
    for i in 0..12u16 {
        if i > 0 {
            now += 26_000;
        }
        let dst = 0x3201 + i;
        let mut dst_addr = [0u8; 8];
        dst_addr[0..2].copy_from_slice(&dst.to_le_bytes());
        let req = AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr,
            dst_endpoint: 1,
            dst_pan_id: 0x0000,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: (i + 1) as u8,
            options: if i == 11 { 0x10 } else { 0x00 },
            radius: 30,
            data: build_zcl_on_off((i + 1) as u8, OnOffCmd::On),
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), now);
        ncp.tick(now + 10);
        for raw in ncp.drain_spinel_tx() {
            if let Ok(sp) = decode_spinel_frame(&raw) {
                if sp.prop == Some(SpinelProp::StreamRaw) && sp.header.tid != 0 {
                    tids.push(sp.header.tid);
                }
            }
        }
    }
    let mut grp_addr = [0u8; 8];
    grp_addr[0..2].copy_from_slice(&0x1234u16.to_le_bytes());
    let bcast_seed = AfDataRequestExt {
        dst_addr_mode: 0x01, // groupcast
        dst_addr: grp_addr,
        dst_endpoint: 1,
        dst_pan_id: 0x0000,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 39,
        options: 0x00,
        radius: 30,
        data: build_zcl_on_off(39, OnOffCmd::On),
    };
    ncp.feed_znp_bytes(&bcast_seed.to_frame().encode(), now + 50);
    for raw in ncp.drain_spinel_tx() {
        if let Ok(sp) = decode_spinel_frame(&raw) {
            if sp.prop == Some(SpinelProp::StreamRaw) && sp.header.tid != 0 {
                tids.push(sp.header.tid);
            }
        }
    }
    assert_eq!(tids.len(), 13);
    let _ = ncp.drain_znp_tx();

    // Enqueue 1 tracked broadcast (distinct group 0x1235) + 1 tracked unicast inside the active
    // pacing window so both queue in StormShaper, then advance past both pacing intervals so a
    // single StormShaper tick emits BOTH frames and occupies TIDs 14 & 15 without any eviction!
    let mut grp_addr2 = [0u8; 8];
    grp_addr2[0..2].copy_from_slice(&0x1235u16.to_le_bytes());
    let bcast_req = AfDataRequestExt {
        dst_addr_mode: 0x01, // groupcast
        dst_addr: grp_addr2,
        dst_endpoint: 1,
        dst_pan_id: 0x0000,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 40,
        options: 0x00,
        radius: 30,
        data: build_zcl_on_off(40, OnOffCmd::On),
    };
    let mut uni_addr = [0u8; 8];
    uni_addr[0..2].copy_from_slice(&0x3299u16.to_le_bytes());
    let uni_req = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr: uni_addr,
        dst_endpoint: 1,
        dst_pan_id: 0x0000,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 41,
        options: 0x00,
        radius: 30,
        data: build_zcl_on_off(41, OnOffCmd::On),
    };
    ncp.feed_znp_bytes(&bcast_req.to_frame().encode(), now + 100);
    ncp.feed_znp_bytes(&uni_req.to_frame().encode(), now + 200);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "Gate 1-1 setup: both frames must queue inside the active pacing window"
    );
    // Advance past both unicast (20 ms) and broadcast (550 ms) pacing intervals, staying below
    // both the 750 ms APS ACK retry timeout and the 2 s pending_spinel_tx timeout.
    now += 600_000;
    ncp.tick(now);
    for raw in ncp.drain_spinel_tx() {
        if let Ok(sp) = decode_spinel_frame(&raw) {
            if sp.prop == Some(SpinelProp::StreamRaw) && sp.header.tid != 0 {
                tids.push(sp.header.tid);
            }
        }
    }
    tids.sort_unstable();
    assert_eq!(
        tids,
        (1u8..=15).collect::<Vec<u8>>(),
        "Gate 1-1: 2-frame StormShaper tick must cleanly occupy TIDs 14 & 15 with zero wrap"
    );
    let evicted: Vec<AfDataConfirm> = decode_znp_frames(&ncp.drain_znp_tx())
        .iter()
        .filter(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .filter_map(|f| AfDataConfirm::decode(&f.payload).ok())
        .collect();
    assert!(
        evicted.is_empty(),
        "Gate 1-1: no in-flight TID may be evicted when 15 TIDs fill, got {evicted:?}"
    );

    // With all 15 TIDs occupied, an Inter-PAN TX must return BufferFull and emit 0 Spinel frames.
    let mut interpan_dst = [0u8; 8];
    interpan_dst[0..2].copy_from_slice(&0xFFFFu16.to_le_bytes());
    let interpan_req = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr: interpan_dst,
        dst_endpoint: 0xFE, // Inter-PAN
        dst_pan_id: 0xFFFF,
        src_endpoint: 1,
        cluster_id: 0x1000, // Touchlink
        trans_id: 99,
        options: 0x00,
        radius: 1,
        data: vec![0x11, 0x01, 0x00, 0x01, 0x02, 0x03, 0x04, 0x02, 0x33],
    };
    ncp.feed_znp_bytes(&interpan_req.to_frame().encode(), now + 1_000);
    let znp_out = decode_znp_frames(&ncp.drain_znp_tx());
    let confirms_after: Vec<AfDataConfirm> = znp_out
        .iter()
        .filter(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .filter_map(|f| AfDataConfirm::decode(&f.payload).ok())
        .collect();
    assert_eq!(
        confirms_after,
        vec![AfDataConfirm {
            status: ZnpStatus::BufferFull.as_u8(),
            endpoint: 1,
            trans_id: 99,
        }],
        "Gate 1-1: Inter-PAN TX must return AF_DATA_CONFIRM(BufferFull) without evicting any in-flight TID"
    );
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "Gate 1-1: rejected Inter-PAN TX must not push a Spinel frame"
    );
}
