// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for Round 37 consolidated fixes in `zigbee-ncp` and `zigbee-znp`
//! (`PP6-1`, `PP6-2`, `PP11-1`, `PP9-1`, `PP9-2`, `PP9-3`, `PP5-1`, `PP12-2`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, encode_uint21, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{build_zcl_on_off, OnOffCmd, CLUSTER_ON_OFF};
use zigbee_host::{encode_snapshot, CoordinatorSnapshot, SNAPSHOT_FC_SAFETY_JUMP};
use zigbee_ncp::{ZigbeeNcp, NV_ITEM_HOST_FC};
use zigbee_znp::{
    af_cmd, app_cnf_cmd, zdo_cmd, AfDataRequest, AfDeleteReq, AfRegisterReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys,
    NvStore, SysOsalNvWriteReq, ZdoExtAddGroupReq, ZdoExtFindGroupReq, ZnpStatus, NV_CHANLIST,
    NV_EXTENDED_PAN_ID, NV_NWK_ACTIVE_KEY_INFO, NV_OSAL_SUB_ID, NV_PANID, NV_PRECFGKEY,
    NV_SYS_ID_OSAL,
};

const COORD_IEEE: u64 = 0x0012_4B00_4737_0001;
const TEST_TCLK_SEED: [u8; 32] = [0x47; 32];
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x47,
];
const NV_SYS_ID_INTERNAL: u8 = 0xFE;
const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;

fn decode_znp_frames(raws: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raws {
        out.extend(dec.feed(raw));
    }
    out
}

fn boot_and_form<N: NvStore>(ncp: &mut ZigbeeNcp<N>, pan_id: u16, nwk_key: [u8; 16]) {
    let writes = [
        (NV_PANID, pan_id.to_le_bytes().to_vec()),
        (NV_EXTENDED_PAN_ID, COORD_IEEE.to_le_bytes().to_vec()),
        (NV_CHANLIST, (1u32 << 15).to_le_bytes().to_vec()),
        (NV_PRECFGKEY, nwk_key.to_vec()),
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
        mode: zigbee_znp::bdb_mode::NETWORK_FORMATION,
    };
    ncp.feed_znp_bytes(&form.to_frame().encode(), 3_000);
    ncp.tick(10_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

struct FaultNvStore {
    inner: BTreeMap<(u8, u16, u16), Vec<u8>>,
    fail_try_len: Option<(u8, u16, u16)>,
}

impl FaultNvStore {
    fn new() -> Self {
        Self {
            inner: BTreeMap::new(),
            fail_try_len: None,
        }
    }
}

impl NvStore for FaultNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.inner.get(&(sys_id, item_id, sub_id)).cloned()
    }
    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        let v = self.inner.get(&(sys_id, item_id, sub_id))?;
        let n = v.len().min(out.len());
        out[..n].copy_from_slice(&v[..n]);
        Some(v.len())
    }
    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        self.inner.insert((sys_id, item_id, sub_id), value.to_vec());
    }
    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.inner.remove(&(sys_id, item_id, sub_id)).is_some()
    }
    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.inner.get(&(sys_id, item_id, sub_id)).map(Vec::len)
    }
    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        if self.fail_try_len == Some((sys_id, item_id, sub_id)) {
            return Err(());
        }
        Ok(self.len(sys_id, item_id, sub_id))
    }
}

/// PP6-1: Even when PAN ID / EPID / network key changed (skipping full device restore),
/// `handle_form_network` raises APS FC (same `coord_ieee`) and NWK FC (when `network_key` matches).
#[test]
fn pp6_1_snapshot_fc_preserved_across_pan_or_key_change() {
    let mut nv = InMemoryNvStore::new();
    let snap = CoordinatorSnapshot {
        pan_id: TEST_PAN_ID,
        extended_pan_id: COORD_IEEE,
        ext_addr: COORD_IEEE,
        channel: 15,
        nwk_update_id: 0,
        network_key: TEST_NWK_KEY,
        tc_link_key: zigbee_host::ZIGBEE_ALLIANCE_09_KEY,
        network_key_seq_num: 0,
        outgoing_nwk_fc: 20_000,
        outgoing_aps_fc: 30_000,
        devices: vec![],
        gp_keys: vec![],
        gp_replay: vec![],
        source_routes: vec![],
    };
    nv.set(
        NV_SYS_ID_INTERNAL,
        NV_ITEM_HOST_SNAPSHOT,
        0,
        &encode_snapshot(&snap),
    );

    // 1. Different PAN ID, SAME network key -> BOTH NWK FC and APS FC raised by +SNAPSHOT_FC_SAFETY_JUMP.
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp, TEST_PAN_ID + 1, TEST_NWK_KEY);
    let host = ncp.host().unwrap();
    assert!(
        host.nwk_frame_counter() >= 20_000 + SNAPSHOT_FC_SAFETY_JUMP,
        "PP6-1: NWK FC must be raised when same coord_ieee & network_key across PAN change"
    );
    assert!(
        host.aps_frame_counter() >= 30_000 + SNAPSHOT_FC_SAFETY_JUMP,
        "PP6-1: APS FC must be raised when same coord_ieee across PAN change"
    );

    // 2. Different network key -> APS FC still raised, NWK FC NOT raised from mismatched key.
    let mut nv2 = InMemoryNvStore::new();
    nv2.set(
        NV_SYS_ID_INTERNAL,
        NV_ITEM_HOST_SNAPSHOT,
        0,
        &encode_snapshot(&snap),
    );
    let mut ncp2 = ZigbeeNcp::new(nv2, COORD_IEEE, Some(TEST_TCLK_SEED));
    let other_key = [0xEEu8; 16];
    boot_and_form(&mut ncp2, TEST_PAN_ID, other_key);
    let host2 = ncp2.host().unwrap();
    assert!(
        host2.aps_frame_counter() >= 30_000 + SNAPSHOT_FC_SAFETY_JUMP,
        "PP6-1: APS FC must be raised across network key change for same coord_ieee"
    );
    assert!(
        host2.nwk_frame_counter() < 20_000,
        "PP6-1: NWK FC must NOT inherit old key's counter when network key changed"
    );
}

/// PP6-2: When `snapshot_write_blocked` is true (e.g., `NV_ITEM_HOST_SNAPSHOT` read I/O error),
/// `handle_form_network` must NOT overwrite `NV_NWK_ACTIVE_KEY_INFO` with a fallback key.
#[test]
fn pp6_2_active_key_info_not_written_when_snapshot_write_blocked() {
    let mut nv = FaultNvStore::new();
    nv.fail_try_len = Some((NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, 0));

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    // Boot WITHOUT writing NV_PRECFGKEY or NV_NWK_ACTIVE_KEY_INFO.
    let form = AppCnfBdbStartCommissioningReq {
        mode: zigbee_znp::bdb_mode::NETWORK_FORMATION,
    };
    ncp.feed_znp_bytes(&form.to_frame().encode(), 3_000);
    ncp.tick(10_000);
    assert!(
        ncp.server()
            .nv()
            .get(NV_SYS_ID_OSAL, NV_NWK_ACTIVE_KEY_INFO, NV_OSAL_SUB_ID)
            .is_none(),
        "PP6-2: NV_NWK_ACTIVE_KEY_INFO must not be written when snapshot_write_blocked is set"
    );
    let _ = (NV_ITEM_HOST_FC, app_cnf_cmd::BDB_START_COMMISSIONING);
}

/// PP11-1 & PP9-3 & PP12-2:
/// - Control Spinel frames emitted with `use_ot_stream_raw_meta == true` stamp `TID = 0`.
/// - 1-byte `LastStatus` TX error completions (`status != 0`) resolve tracked `pending_spinel_tx`.
/// - `on_host_disconnect` clears `af_confirm` without releasing active radio TIDs.
/// - Sleepy non-ACK unicasts defer `AF_DATA_CONFIRM` until Spinel TX status arrives.
#[test]
fn pp11_1_pp9_3_pp12_2_spinel_tid_and_sleepy_non_ack_confirm() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(true);

    // Capture boot control frames (PhyChan, Mac154PanId, etc.) and verify TID == 0 on ALL of them.
    let writes = [
        (NV_PANID, TEST_PAN_ID.to_le_bytes().to_vec()),
        (NV_EXTENDED_PAN_ID, COORD_IEEE.to_le_bytes().to_vec()),
        (NV_CHANLIST, (1u32 << 15).to_le_bytes().to_vec()),
        (NV_PRECFGKEY, TEST_NWK_KEY.to_vec()),
    ];
    for (id, value) in writes {
        ncp.feed_znp_bytes(
            &SysOsalNvWriteReq {
                id,
                offset: 0,
                value,
            }
            .to_frame()
            .encode(),
            1_000,
        );
    }
    ncp.feed_znp_bytes(
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![],
            out_clusters: vec![],
        }
        .to_frame()
        .encode(),
        2_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: zigbee_znp::bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        3_000,
    );
    let init_spinel = ncp.drain_spinel_tx();
    assert!(!init_spinel.is_empty());
    for raw in &init_spinel {
        let sp = decode_spinel_frame(raw).unwrap();
        assert_eq!(
            sp.header.tid, 0,
            "PP11-1: non-StreamRaw control frame prop {:?} must stamp TID=0",
            sp.prop
        );
    }
    let _ = ncp.drain_znp_tx();
    ncp.tick(10_000);
    let _ = ncp.drain_spinel_tx();

    // Register a non-sleepy target and send a non-ACK unicast -> tracked TID 1..=15.
    let dst = 0x2201u16;
    let dst_ieee = 0x0015_8D00_2201_0001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dst, dst_ieee, None);
    let req = AfDataRequest {
        dst_addr: dst,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 0x42,
        options: 0x00, // non-ACK
        radius: 30,
        data: build_zcl_on_off(1, OnOffCmd::On),
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), 50_000);
    ncp.tick(50_000);
    let tx_frames = ncp.drain_spinel_tx();
    let tid1 = tx_frames
        .iter()
        .map(|f| decode_spinel_frame(f).unwrap().header.tid)
        .find(|&t| t != 0)
        .expect("PP11-1: tracked non-ACK unicast must have non-zero TID");
    let _ = ncp.drain_znp_tx();

    // PP11-1: Feed a 1-byte `LastStatus` TX error (`SPINEL_STATUS_NO_ACK = 17`, payload len == 1).
    let mut err_payload = [0u8; 4];
    let elen = encode_uint21(17, &mut err_payload).unwrap();
    assert_eq!(elen, 1);
    let mut err_frame = vec![0u8; 16];
    let n = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, tid1),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::LastStatus),
            payload: &err_payload[..elen],
        },
        &mut err_frame,
    )
    .unwrap();
    err_frame.truncate(n);
    ncp.feed_spinel_frame(&err_frame, 60_000).unwrap();
    let confirms = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        confirms.iter().any(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
                && f.payload == [ZnpStatus::MacNoAck.as_u8(), 1, 0x42]
        }),
        "PP11-1: 1-byte LastStatus error must resolve AF_DATA_CONFIRM with MacNoAck"
    );

    // PP9-3: Send another unicast, disconnect host, then send another -> TID must NOT collide with active `tid2`!
    let req2 = AfDataRequest {
        trans_id: 0x43,
        ..req.clone()
    };
    ncp.feed_znp_bytes(&req2.to_frame().encode(), 100_000);
    ncp.tick(100_000);
    let tx2 = ncp.drain_spinel_tx();
    let tid2 = tx2
        .iter()
        .map(|f| decode_spinel_frame(f).unwrap().header.tid)
        .find(|&t| t != 0)
        .expect("tracked tid2");

    ncp.on_host_disconnect();

    let req3 = AfDataRequest {
        trans_id: 0x44,
        ..req.clone()
    };
    ncp.feed_znp_bytes(&req3.to_frame().encode(), 150_000);
    ncp.tick(150_000);
    let tx3 = ncp.drain_spinel_tx();
    let tid3 = tx3
        .iter()
        .map(|f| decode_spinel_frame(f).unwrap().header.tid)
        .find(|&t| t != 0)
        .expect("tracked tid3");
    assert_ne!(
        tid3, tid2,
        "PP9-3: on_host_disconnect must keep active radio TID reserved until MG24 reply or timeout"
    );

    // PP12-2: Sleepy direct child non-ACK unicast defers AF_DATA_CONFIRM instead of emitting
    // immediate synthetic Success, and resolves truthfully via CanceledTxConfirm (Success when
    // queued to indirect_tx_queue, Failure if canceled before transmission).
    let sleepy_short = 0x2202u16;
    let sleepy_ieee = 0x0015_8D00_2202_0001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(sleepy_short, sleepy_ieee, None);
    assert!(ncp
        .host_mut()
        .unwrap()
        .mark_backup_end_device(sleepy_short, false));
    let _ = ncp.drain_znp_tx();
    // 1st sleepy non-ACK unicast at t=200_000 -> immediately paced into indirect_tx_queue -> Success.
    let req_sleepy_1 = AfDataRequest {
        dst_addr: sleepy_short,
        trans_id: 0x51,
        cluster_id: 0x0008,
        data: vec![0x01, 1, 0x00],
        ..req.clone()
    };
    ncp.feed_znp_bytes(&req_sleepy_1.to_frame().encode(), 200_000);
    let _ = ncp.drain_znp_tx();
    // 2nd sleepy non-ACK unicast 1 ms later (within 20 ms unicast pacing) -> stays queued in
    // StormShaper, so AF_DATA_CONFIRM MUST NOT be emitted yet!
    let req_sleepy_2 = AfDataRequest {
        dst_addr: sleepy_short,
        trans_id: 0x52,
        cluster_id: 0x0008,
        data: vec![0x01, 2, 0x00],
        ..req
    };
    ncp.feed_znp_bytes(&req_sleepy_2.to_frame().encode(), 201_000);
    let znp_mid = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        !znp_mid.iter().any(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
                && f.payload.len() == 3
                && f.payload[2] == 0x52
        }),
        "PP12-2: paced sleepy non-ACK unicast must not emit premature synthetic AF_DATA_CONFIRM(Success)"
    );
    // Advance past 20 ms pacing -> now queued to indirect_tx_queue; confirm remains deferred until
    // the sleepy child polls or the entry expires after MAC_TRANSACTION_PERSISTENCE_TIME_US (7.68 s).
    ncp.tick(230_000);
    let znp_queued = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        !znp_queued
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "sleepy non-ACK unicast must defer AF_DATA_CONFIRM until child polls or expires"
    );
    // Advance past 7.68 s -> expires with MacTransactionExpired (0xF0).
    ncp.tick(230_000 + 8_000_000);
    let znp_done = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        znp_done.iter().any(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
                && f.payload == [ZnpStatus::MacTransactionExpired.as_u8(), 1, 0x52]
        }),
        "expired sleepy non-ACK unicast must resolve with MacTransactionExpired (0xF0)"
    );
}

/// PP9-2: `AF_DELETE` cleans up `self.groups` entries bound to the deleted endpoint.
#[test]
fn pp9_2_af_delete_cleans_endpoint_groups() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp, TEST_PAN_ID, TEST_NWK_KEY);

    let add_grp = ZdoExtAddGroupReq {
        endpoint: 1,
        group_id: 0x1234,
        group_name: b"Living".to_vec(),
    };
    ncp.feed_znp_bytes(&add_grp.to_frame().encode(), 20_000);
    let _ = ncp.drain_znp_tx();

    // Verify group exists before AF_DELETE.
    let find_req = ZdoExtFindGroupReq {
        endpoint: 1,
        group_id: 0x1234,
    };
    ncp.feed_znp_bytes(&find_req.to_frame().encode(), 21_000);
    let found_before = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(found_before.iter().any(|f| {
        f.subsys == MtSubsys::Zdo
            && f.cmd1 == zdo_cmd::EXT_FIND_GROUP
            && f.payload.first() == Some(&ZnpStatus::Success.as_u8())
    }));

    // Delete endpoint 1.
    ncp.feed_znp_bytes(&AfDeleteReq { endpoint: 1 }.to_frame().encode(), 22_000);
    let _ = ncp.drain_znp_tx();

    // Group for endpoint 1 must now be gone!
    ncp.feed_znp_bytes(&find_req.to_frame().encode(), 23_000);
    let found_after = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        found_after.iter().any(|f| {
            f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::EXT_FIND_GROUP
                && f.payload.first() != Some(&ZnpStatus::Success.as_u8())
        }),
        "PP9-2: AF_DELETE must remove all groups registered on the deleted endpoint"
    );
}

/// PP5-1: Local coordinator `ZDO_IEEE_ADDR_REQ` and `ZDO_MGMT_LQI_REQ` sort neighbors ascending.
#[test]
fn pp5_1_local_zdo_addr_and_mgmt_lqi_rsp_sorted_ascending() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp, TEST_PAN_ID, TEST_NWK_KEY);

    let unsorted = [0x5500u16, 0x1100, 0x9900, 0x0400, 0x3300, 0x2200];
    {
        let host = ncp.host_mut().unwrap();
        for &s in &unsorted {
            let ieee = 0x0015_8D00_8800_0000u64 | u64::from(s);
            host.import_backup_device(s, ieee, None);
            assert!(host.mark_backup_end_device(s, false));
        }
    }
    let mut expected = unsorted.to_vec();
    expected.sort_unstable();

    // 1. Local ZDO_IEEE_ADDR_REQ(short=0x0000, req_type=1, start_index=0)
    let mut addr_payload = Vec::new();
    addr_payload.extend_from_slice(&0x0000u16.to_le_bytes());
    addr_payload.push(0x01);
    addr_payload.push(0x00);
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::IEEE_ADDR_REQ, addr_payload).encode(),
        30_000,
    );
    let rsp_frames = decode_znp_frames(&ncp.drain_znp_tx());
    let addr_rsp = rsp_frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP
        })
        .expect("local ZDO_IEEE_ADDR_RSP");
    let count = usize::from(addr_rsp.payload[12]);
    assert_eq!(count, 6);
    let mut seen_addr = Vec::new();
    for i in 0..count {
        let off = 13 + i * 2;
        seen_addr.push(u16::from_le_bytes([
            addr_rsp.payload[off],
            addr_rsp.payload[off + 1],
        ]));
    }
    assert_eq!(seen_addr, expected);

    // 2. Local ZDO_MGMT_LQI_REQ across pages 0 and 3.
    let mut seen_lqi = Vec::new();
    for start_index in [0u8, 3u8] {
        let mut p = Vec::new();
        p.extend_from_slice(&0x0000u16.to_le_bytes());
        p.push(start_index);
        ncp.feed_znp_bytes(
            &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LQI_REQ, p).encode(),
            40_000 + u64::from(start_index) * 1_000,
        );
        let frames = decode_znp_frames(&ncp.drain_znp_tx());
        let lqi_rsp = frames
            .iter()
            .find(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Zdo
                    && f.cmd1 == zdo_cmd::MGMT_LQI_RSP
            })
            .expect("local ZDO_MGMT_LQI_RSP");
        // [src(2), status(1), total(1), start_index(1), count(1), entries(count * 22)]
        // Each 22-byte entry: [ext_pan(8), ext_addr(8), nwk_addr(2), ...]
        let cnt = usize::from(lqi_rsp.payload[5]);
        assert_eq!(cnt, 3);
        for i in 0..cnt {
            let off = 6 + i * 22 + 16;
            seen_lqi.push(u16::from_le_bytes([
                lqi_rsp.payload[off],
                lqi_rsp.payload[off + 1],
            ]));
        }
    }
    assert_eq!(seen_lqi, expected);
}
