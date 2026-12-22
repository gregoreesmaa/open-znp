// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hard Spec Suite 6:
//! 1. `SWRA198` `SRSP`-Before-`AREQ` Wire Ordering & Chunked Live NV Overlay Monitor
//!    (`SWRA198` §2.1, §3.2, §3.8, §3.12, §3.13).
//! 2. ZDO Pagination Under Table Churn & OTA <-> TI MT Wire-Format Translation
//!    (`05-3474-23` §2.4.3–§2.4.4, `SWRA198` §3.12).
//! 3. 4-Way Address, Group & Source-Route Table-Mirror Invariant Checker
//!    (`05-3474-23` §2.4.3.1.11 / §3.6.1.10.5 / §3.6.3.5, `SWRA198` §3.10 & §3.12).

use std::collections::{BTreeMap, BTreeSet};

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, encode_uint21, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp,
};
use zigbee_host::{
    build_leave_cmd, encrypt_nwk_frame, ApsDeliveryMode, ApsHeader, LeaveCmd, NwkAuxSecHeader,
    NwkFrameControl, NwkHeader, CLUSTER_GROUPS, CLUSTER_ON_OFF, NWK_CMD_ROUTE_RECORD, PROFILE_HA,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{
    EX_ADDRMGR, EX_APS_KEY_DATA_TABLE, EX_DEVICE_LIST, EX_NWK_SEC_MATERIAL_TABLE, EX_TCLK_TABLE,
    NV_APS_LINK_KEY_TABLE, NV_NIB, NV_OSAL_SUB_ID, NV_PRECFGKEY, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK,
};
use zigbee_znp::{
    af_cmd, bdb_mode, rpc_err, sys_cmd, util_cmd, zdo_cmd, AfDataConfirm, AfDataRequest,
    AfDataRequestExt, AfDataRequestSrcRtg, AfIncomingMsg, AfRegisterReq, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys,
    SysNvKeyReq, SysNvReadReq, SysNvReadRsp, SysOsalNvLengthReq, SysOsalNvReadExtReq,
    SysOsalNvReadReq, SysOsalNvWriteReq, SysResetReq, UtilAddrMgrExtAddrLookupReq,
    UtilAssocFindDeviceRsp, ZdoExtAddGroupReq, ZdoMgmtPermitJoinReq, ZdoMsgCbIncoming,
    ZdoMsgCbRegisterReq, ZdoStartupFromAppReq, ZnpStatus, SOF,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];
const SPINEL_STATUS_NO_ACK: u32 = 17;

// ===========================================================================
// Low-level ZNP & Spinel Wire Helpers
// ===========================================================================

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
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    ncp
}

fn wrap_nwk_as_spinel(
    pan_id: u16,
    mac_src_short: u16,
    nwk_hdr: &NwkHeader,
    aux: &NwkAuxSecHeader,
    nwk_payload: &[u8],
    mac_seq: u8,
) -> Vec<u8> {
    let enc_nwk = encrypt_nwk_frame(nwk_hdr, aux, nwk_payload, &TEST_NWK_KEY).unwrap();
    let mac_builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: true,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Short,
        },
        seq_num: Some(mac_seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(mac_src_short),
        aux_security: None,
        header_ies: &[],
        payload: &enc_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();

    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut raw = vec![0u8; psdu_len + 16];
    let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(sp_len);
    raw
}

fn build_device_annce_spinel(
    pan_id: u16,
    short_addr: u16,
    ieee: u64,
    capability: u8,
    frame_counter: u32,
) -> Vec<u8> {
    let mut annce = vec![frame_counter as u8]; // TSN
    annce.extend_from_slice(&short_addr.to_le_bytes());
    annce.extend_from_slice(&ieee.to_le_bytes());
    annce.push(capability);

    let mut aps = ApsHeader::zdo(
        ApsDeliveryMode::Broadcast,
        0x0013,
        frame_counter as u8,
        false,
    )
    .encode();
    aps.extend_from_slice(&annce);

    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0xFFFD,
        src_addr: short_addr,
        radius: 10,
        seq_num: frame_counter as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, ieee, 0);
    wrap_nwk_as_spinel(
        pan_id,
        short_addr,
        &nwk_hdr,
        &aux,
        &aps,
        frame_counter as u8,
    )
}

fn build_route_record_spinel(
    pan_id: u16,
    src_short: u16,
    mac_src_short: u16,
    mac_src_ieee: u64,
    relays: &[u16],
    frame_counter: u32,
) -> Vec<u8> {
    let mut cmd = Vec::with_capacity(2 + relays.len() * 2);
    cmd.push(NWK_CMD_ROUTE_RECORD);
    cmd.push(relays.len() as u8);
    for &r in relays {
        cmd.extend_from_slice(&r.to_le_bytes());
    }
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::command_secured(),
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 10,
        seq_num: frame_counter as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, mac_src_ieee, 0);
    wrap_nwk_as_spinel(
        pan_id,
        mac_src_short,
        &nwk_hdr,
        &aux,
        &cmd,
        frame_counter as u8,
    )
}

fn build_nwk_leave_spinel(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    rejoin: bool,
    remove_children: bool,
    frame_counter: u32,
) -> Vec<u8> {
    let cmd = build_leave_cmd(&LeaveCmd {
        remove_children,
        request: false,
        rejoin,
    });
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::command_secured(),
        dst_addr: 0xFFFD,
        src_addr: src_short,
        radius: 1,
        seq_num: frame_counter as u8,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, src_ieee, 0);
    wrap_nwk_as_spinel(pan_id, src_short, &nwk_hdr, &aux, &cmd, frame_counter as u8)
}

#[allow(clippy::too_many_arguments)]
fn build_groupcast_zcl_spinel(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    group_id: u16,
    src_ep: u8,
    cluster_id: u16,
    zcl_payload: &[u8],
    frame_counter: u32,
) -> Vec<u8> {
    let mut aps =
        ApsHeader::groupcast_ha(group_id, src_ep, cluster_id, frame_counter as u8).encode();
    aps.extend_from_slice(zcl_payload);

    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0xFFFD,
        src_addr: src_short,
        radius: 10,
        seq_num: frame_counter as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, src_ieee, 0);
    wrap_nwk_as_spinel(pan_id, src_short, &nwk_hdr, &aux, &aps, frame_counter as u8)
}

fn build_spinel_last_status(tid: u8, status: u32) -> Vec<u8> {
    let mut payload = [0u8; 8];
    let n = encode_uint21(status, &mut payload).unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, tid),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &payload[..n],
    };
    let mut raw = vec![0u8; 16];
    let len = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(len);
    raw
}

fn inject_remote_zdo(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    src_short: u16,
    src_ieee: u64,
    cluster_id: u16,
    zdo_payload: &[u8],
    frame_counter: u32,
    now_us: u64,
) -> Vec<MtFrame> {
    let pan_id = ncp.server().pan_id();
    let mut aps = ApsHeader::zdo(
        ApsDeliveryMode::Unicast,
        cluster_id,
        frame_counter as u8,
        false,
    )
    .encode();
    aps.extend_from_slice(zdo_payload);

    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 10,
        seq_num: frame_counter as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, src_ieee, 0);
    let raw = wrap_nwk_as_spinel(pan_id, src_short, &nwk_hdr, &aux, &aps, frame_counter as u8);
    ncp.feed_spinel_frame(&raw, now_us).unwrap();
    decode_znp(&ncp.drain_znp_tx())
}

// ===========================================================================
// Reusable Monitor 1: SWRA198 SRSP-Before-AREQ Wire Ordering Monitor
// ===========================================================================

#[derive(Clone, Copy, Debug)]
enum WireSliceMode {
    Fixed(usize),
    PrngRandom,
    Coalesced,
}

struct ZnpWireOrderingMonitor {
    sreq_count: usize,
    srsp_count: usize,
    areq_count: usize,
    rpc_err_count: usize,
    rng_state: u64,
}

impl ZnpWireOrderingMonitor {
    fn new(seed: u64) -> Self {
        Self {
            sreq_count: 0,
            srsp_count: 0,
            areq_count: 0,
            rpc_err_count: 0,
            rng_state: seed,
        }
    }

    fn next_rand_chunk(&mut self, max_len: usize) -> usize {
        // Deterministic xorshift64*
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        let v = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        ((v as usize) % max_len.max(1)) + 1
    }

    /// Build a corrupted-FCS frame containing embedded `0xFE` SOF bytes inside its payload
    /// so the decoder must reject the bad FCS and resync cleanly on the next valid SOF.
    fn make_corrupted_frame_with_embedded_sof() -> Vec<u8> {
        let mut bad = MtFrame::sreq(
            MtSubsys::Sys,
            sys_cmd::PING,
            vec![SOF, 0x00, 0x21, 0x01, SOF, 0xAA, 0xBB],
        )
        .encode();
        // Corrupt FCS byte
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        // Prepend stray garbage including embedded 0xFE bytes
        let mut wire = vec![0x00, 0x55, SOF, 0xFF, 0x00];
        wire.extend_from_slice(&bad);
        wire
    }

    /// Feed a single SREQ (optionally preceded by corrupted garbage + embedded 0xFE, and
    /// optionally interleaved with a mid-stream Spinel RX frame) sliced according to `mode`,
    /// asserting strict `SWRA198` `SRSP(subsys, cmd1)` BEFORE any triggered `AREQ`.
    fn send_sreq_checked(
        &mut self,
        ncp: &mut ZigbeeNcp<InMemoryNvStore>,
        req: &MtFrame,
        mode: WireSliceMode,
        inject_corrupt_prefix: bool,
        midstream_spinel: Option<&[u8]>,
        now_us: u64,
    ) -> (MtFrame, Vec<MtFrame>) {
        assert_eq!(
            req.cmd_type,
            MtCmdType::Sreq,
            "send_sreq_checked expects SREQ"
        );
        self.sreq_count += 1;

        let mut wire = Vec::new();
        if inject_corrupt_prefix {
            wire.extend_from_slice(&Self::make_corrupted_frame_with_embedded_sof());
        }
        wire.extend_from_slice(&req.encode());

        let mut emitted: Vec<MtFrame> = Vec::new();
        let mut spinel_injected = false;
        let mut offset = 0usize;
        let midpoint = wire.len() / 2;

        while offset < wire.len() {
            let chunk_len = match mode {
                WireSliceMode::Fixed(n) => n.min(wire.len() - offset),
                WireSliceMode::PrngRandom => self.next_rand_chunk(19).min(wire.len() - offset),
                WireSliceMode::Coalesced => wire.len() - offset,
            };
            ncp.feed_znp_bytes(&wire[offset..offset + chunk_len], now_us);
            emitted.extend(decode_znp(&ncp.drain_znp_tx()));
            offset += chunk_len;

            if !spinel_injected && offset >= midpoint && offset < wire.len() {
                if let Some(sp) = midstream_spinel {
                    let _ = ncp.feed_spinel_frame(sp, now_us + 10);
                    // Drain any AREQs produced by the mid-stream Spinel RX BEFORE the SREQ
                    // completes -- those AREQs were triggered by Spinel, not by the SREQ.
                    let sp_areqs = decode_znp(&ncp.drain_znp_tx());
                    for f in sp_areqs {
                        assert_eq!(
                            f.cmd_type,
                            MtCmdType::Areq,
                            "mid-stream Spinel RX must only emit AREQ, got {f:?}"
                        );
                        self.areq_count += 1;
                    }
                    spinel_injected = true;
                }
            }
        }

        // Strict SWRA198 §2.1 wire-order check:
        // The VERY FIRST frame emitted in response to this SREQ MUST be its matching SRSP
        // (or MT_RPC_ERR 0x60 0x00), strictly BEFORE any triggered AREQ!
        assert!(
            !emitted.is_empty(),
            "SREQ ({:?}, 0x{:02X}) produced zero response frames (mode={mode:?})",
            req.subsys,
            req.cmd1
        );
        let first = emitted.remove(0);
        if first.cmd_type == MtCmdType::Srsp
            && first.subsys == MtSubsys::RpcError
            && first.cmd1 == 0x00
        {
            self.rpc_err_count += 1;
        } else {
            assert_eq!(
                first.cmd_type,
                MtCmdType::Srsp,
                "SWRA198 violation: AREQ ({:?}, 0x{:02X}) arrived BEFORE SRSP for SREQ ({:?}, 0x{:02X})!",
                first.subsys,
                first.cmd1,
                req.subsys,
                req.cmd1
            );
            assert_eq!(
                first.subsys, req.subsys,
                "SRSP subsys mismatch: expected {:?}, got {:?}",
                req.subsys, first.subsys
            );
            assert_eq!(
                first.cmd1, req.cmd1,
                "SRSP cmd1 mismatch: expected 0x{:02X}, got 0x{:02X}",
                req.cmd1, first.cmd1
            );
            self.srsp_count += 1;
        }

        for f in &emitted {
            assert_eq!(
                f.cmd_type,
                MtCmdType::Areq,
                "unexpected second SRSP ({:?}, 0x{:02X}) after SREQ ({:?}, 0x{:02X})",
                f.subsys,
                f.cmd1,
                req.subsys,
                req.cmd1
            );
            self.areq_count += 1;
        }

        (first, emitted)
    }

    /// Feed a coalesced burst of multiple SREQs in a single `feed_znp_bytes` call and assert
    /// that each SREQ's SRSP appears in exact FIFO order and strictly before any AREQ
    /// triggered by that SREQ.
    fn send_coalesced_burst_checked(
        &mut self,
        ncp: &mut ZigbeeNcp<InMemoryNvStore>,
        reqs: &[MtFrame],
        now_us: u64,
    ) -> Vec<(MtFrame, Vec<MtFrame>)> {
        let mut wire = Vec::new();
        for req in reqs {
            assert_eq!(req.cmd_type, MtCmdType::Sreq);
            self.sreq_count += 1;
            wire.extend_from_slice(&req.encode());
        }
        ncp.feed_znp_bytes(&wire, now_us);
        let all = decode_znp(&ncp.drain_znp_tx());

        let mut results: Vec<(MtFrame, Vec<MtFrame>)> = Vec::with_capacity(reqs.len());
        let mut idx = 0usize;
        for (req_i, req) in reqs.iter().enumerate() {
            assert!(
                idx < all.len(),
                "coalesced burst missing SRSP for req #{req_i} ({:?}, 0x{:02X})",
                req.subsys,
                req.cmd1
            );
            let srsp = all[idx].clone();
            assert_eq!(
                srsp.cmd_type,
                MtCmdType::Srsp,
                "SWRA198 violation in coalesced burst at req #{req_i}: expected SRSP({:?}, 0x{:02X}), got {:?}",
                req.subsys,
                req.cmd1,
                srsp
            );
            assert_eq!(srsp.subsys, req.subsys);
            assert_eq!(srsp.cmd1, req.cmd1);
            self.srsp_count += 1;
            idx += 1;

            let mut areqs = Vec::new();
            while idx < all.len() && all[idx].cmd_type == MtCmdType::Areq {
                areqs.push(all[idx].clone());
                self.areq_count += 1;
                idx += 1;
            }
            results.push((srsp, areqs));
        }
        assert_eq!(
            idx,
            all.len(),
            "coalesced burst left {} unexpected trailing frames",
            all.len() - idx
        );
        results
    }
}

// ===========================================================================
// Reusable Monitor 2: Chunked Live NV Overlay Oracle
// ===========================================================================

struct LiveNvOverlayOracle;

impl LiveNvOverlayOracle {
    fn read_nv_len(
        ncp: &mut ZigbeeNcp<InMemoryNvStore>,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        now_us: u64,
    ) -> u32 {
        let req = SysNvKeyReq {
            sys_id,
            item_id,
            sub_id,
        }
        .to_frame(sys_cmd::NV_LENGTH);
        let rsp = send_znp(ncp, &req, now_us);
        assert_eq!(rsp.len(), 1);
        assert_eq!(rsp[0].cmd_type, MtCmdType::Srsp);
        assert_eq!(rsp[0].subsys, MtSubsys::Sys);
        assert_eq!(rsp[0].cmd1, sys_cmd::NV_LENGTH);
        assert_eq!(rsp[0].payload.len(), 4);
        u32::from_le_bytes([
            rsp[0].payload[0],
            rsp[0].payload[1],
            rsp[0].payload[2],
            rsp[0].payload[3],
        ])
    }

    fn read_nv_full(
        ncp: &mut ZigbeeNcp<InMemoryNvStore>,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        total_len: u8,
        now_us: u64,
    ) -> SysNvReadRsp {
        let req = SysNvReadReq {
            sys_id,
            item_id,
            sub_id,
            offset: 0,
            len: total_len,
        }
        .to_frame();
        let rsp = send_znp(ncp, &req, now_us);
        assert_eq!(rsp.len(), 1);
        SysNvReadRsp::decode(&rsp[0].payload).unwrap()
    }

    fn read_nv_chunked(
        ncp: &mut ZigbeeNcp<InMemoryNvStore>,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        total_len: usize,
        chunk_size: u8,
        now_us: u64,
    ) -> Vec<u8> {
        let mut acc = Vec::with_capacity(total_len);
        let mut offset = 0usize;
        while offset < total_len {
            let ask = usize::from(chunk_size).min(total_len - offset) as u8;
            let req = SysNvReadReq {
                sys_id,
                item_id,
                sub_id,
                offset: offset as u16,
                len: ask,
            }
            .to_frame();
            let rsp = send_znp(ncp, &req, now_us);
            assert_eq!(rsp.len(), 1);
            let parsed = SysNvReadRsp::decode(&rsp[0].payload).unwrap();
            assert_eq!(
                parsed.status,
                ZnpStatus::Success.as_u8(),
                "chunked NV_READ failed at sys={sys_id} item=0x{item_id:04X} sub={sub_id} off={offset}"
            );
            assert_eq!(parsed.value.len(), usize::from(ask));
            acc.extend_from_slice(&parsed.value);
            offset += usize::from(ask);
        }
        acc
    }

    /// Assert that full read AND chunked reads across `chunk_sizes` match `expected` byte-for-byte,
    /// plus verify `offset == len` -> 0 bytes Success and `offset == len + 1` -> InvalidParam.
    fn assert_nv_matches_all_chunks(
        ncp: &mut ZigbeeNcp<InMemoryNvStore>,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        expected: &[u8],
        chunk_sizes: &[u8],
        now_us: u64,
    ) {
        let reported_len = Self::read_nv_len(ncp, sys_id, item_id, sub_id, now_us);
        assert_eq!(
            reported_len as usize,
            expected.len(),
            "NV_LENGTH mismatch for ({sys_id}, 0x{item_id:04X}, {sub_id})"
        );
        let full = Self::read_nv_full(ncp, sys_id, item_id, sub_id, expected.len() as u8, now_us);
        assert_eq!(full.status, ZnpStatus::Success.as_u8());
        assert_eq!(
            full.value.as_slice(),
            expected,
            "full NV_READ mismatch for ({sys_id}, 0x{item_id:04X}, {sub_id})"
        );
        for &cs in chunk_sizes {
            let chunked =
                Self::read_nv_chunked(ncp, sys_id, item_id, sub_id, expected.len(), cs, now_us);
            assert_eq!(
                chunked.as_slice(),
                expected,
                "chunked(step={cs}) NV_READ mismatch for ({sys_id}, 0x{item_id:04X}, {sub_id})"
            );
        }
        // Boundary: offset == len -> Success with 0 bytes
        let at_end = send_znp(
            ncp,
            &SysNvReadReq {
                sys_id,
                item_id,
                sub_id,
                offset: expected.len() as u16,
                len: 4,
            }
            .to_frame(),
            now_us,
        );
        let at_end_rsp = SysNvReadRsp::decode(&at_end[0].payload).unwrap();
        assert_eq!(at_end_rsp.status, ZnpStatus::Success.as_u8());
        assert!(at_end_rsp.value.is_empty());

        // Boundary: offset > len -> InvalidParam
        let past_end = send_znp(
            ncp,
            &SysNvReadReq {
                sys_id,
                item_id,
                sub_id,
                offset: (expected.len() + 1) as u16,
                len: 4,
            }
            .to_frame(),
            now_us,
        );
        let past_end_rsp = SysNvReadRsp::decode(&past_end[0].payload).unwrap();
        assert_eq!(
            past_end_rsp.status,
            ZnpStatus::InvalidParam.as_u8(),
            "expected InvalidParam for out-of-bounds offset on ({sys_id}, 0x{item_id:04X}, {sub_id})"
        );
    }
}

// ===========================================================================
// Reusable Monitor 3: 4-Way Address, Group & Source-Route Invariant Checker
// ===========================================================================

struct TableMirrorInvariantChecker {
    /// All device IEEE addresses ever observed in this scenario (active or purged).
    tracked_ieees: BTreeSet<u64>,
    /// Ground-truth EP1 group members: group_id -> set of short addresses.
    ep1_groups: BTreeMap<u16, BTreeSet<u16>>,
    /// Ground-truth non-EP1 group members: group_id -> set of (short, ep).
    non_ep1_groups: BTreeMap<u16, BTreeSet<(u16, u8)>>,
}

impl TableMirrorInvariantChecker {
    fn new() -> Self {
        Self {
            tracked_ieees: BTreeSet::new(),
            ep1_groups: BTreeMap::new(),
            non_ep1_groups: BTreeMap::new(),
        }
    }

    fn track_ieee(&mut self, ieee: u64) {
        self.tracked_ieees.insert(ieee);
    }

    fn record_add_group(&mut self, group_id: u16, short_addr: u16, dst_ep: u8) {
        if dst_ep == 1 {
            self.ep1_groups
                .entry(group_id)
                .or_default()
                .insert(short_addr);
        } else {
            self.non_ep1_groups
                .entry(group_id)
                .or_default()
                .insert((short_addr, dst_ep));
        }
    }

    fn record_remove_short_from_all_groups(&mut self, short_addr: u16) {
        for members in self.ep1_groups.values_mut() {
            members.remove(&short_addr);
        }
        self.ep1_groups.retain(|_, m| !m.is_empty());
        for members in self.non_ep1_groups.values_mut() {
            members.retain(|&(s, _)| s != short_addr);
        }
        self.non_ep1_groups.retain(|_, m| !m.is_empty());
    }

    fn lookup_short_via_util(ncp: &mut ZigbeeNcp<InMemoryNvStore>, ieee: u64, now_us: u64) -> u16 {
        let req = UtilAddrMgrExtAddrLookupReq {
            ext_addr: ieee.to_le_bytes(),
        }
        .to_frame();
        let rsp = send_znp(ncp, &req, now_us);
        assert_eq!(rsp.len(), 1);
        assert_eq!(rsp[0].cmd_type, MtCmdType::Srsp);
        assert_eq!(rsp[0].subsys, MtSubsys::Util);
        assert_eq!(rsp[0].cmd1, util_cmd::ADDRMGR_EXT_ADDR_LOOKUP);
        assert_eq!(rsp[0].payload.len(), 2);
        u16::from_le_bytes([rsp[0].payload[0], rsp[0].payload[1]])
    }

    /// Assert all 4-way table-mirror invariants at step `label`:
    /// (1) `host.short_to_ieee` / `ieee_to_short` == `UTIL_ADDRMGR_EXT_ADDR_LOOKUP` AND
    ///     `server.assoc_devices()` has zero stale/unmapped short addresses.
    /// (2) `StormShaper::groups` (`host.is_in_registered_group(short)`) ==
    ///     `ep1_groups \ tainted_by_non_ep1` for every known short address.
    /// (3) Incoming groupcast `AF_INCOMING_MSG` fan-out matches `ZnpServer::groups()` endpoints
    ///     exactly (when `groupcast_probe` is provided).
    fn assert_all(
        &self,
        ncp: &mut ZigbeeNcp<InMemoryNvStore>,
        label: &str,
        groupcast_probe: Option<(u16, u64, u16, u32)>,
        now_us: u64,
    ) {
        // (1) Address table parity: host <-> UTIL_ADDRMGR_EXT_ADDR_LOOKUP <-> ZnpServer::assoc_devices
        for &ieee in &self.tracked_ieees {
            let host_short = ncp.host().and_then(|h| h.ieee_to_short(ieee));
            let util_short = Self::lookup_short_via_util(ncp, ieee, now_us);
            match host_short {
                Some(s) => {
                    assert_eq!(
                        util_short, s,
                        "[{label}] UTIL_ADDRMGR_EXT_ADDR_LOOKUP(0x{ieee:016X}) = 0x{util_short:04X}, expected host short 0x{s:04X}"
                    );
                    assert_eq!(
                        ncp.host().unwrap().short_to_ieee(s),
                        Some(ieee),
                        "[{label}] host.short_to_ieee(0x{s:04X}) reverse mismatch"
                    );
                }
                None => {
                    assert_eq!(
                        util_short, 0xFFFE,
                        "[{label}] UTIL_ADDRMGR_EXT_ADDR_LOOKUP(0x{ieee:016X}) expected 0xFFFE (absent), got 0x{util_short:04X}"
                    );
                }
            }
        }
        if let Some(host) = ncp.host() {
            for &assoc_short in ncp.server().assoc_devices() {
                assert!(
                    host.short_to_ieee(assoc_short).is_some(),
                    "[{label}] ZnpServer::assoc_devices contains stale unmapped short 0x{assoc_short:04X}"
                );
            }
        }

        // (2) StormShaper::groups == ep1_groups \ tainted_groups
        if let Some(host) = ncp.host() {
            let mut expected_in_shaper: BTreeSet<u16> = BTreeSet::new();
            for (&gid, ep1_members) in &self.ep1_groups {
                let tainted = self.non_ep1_groups.get(&gid).is_some_and(|non_ep1| {
                    non_ep1
                        .iter()
                        .any(|&(m, _)| host.short_to_ieee(m).is_some())
                });
                if !tainted {
                    for &m in ep1_members {
                        if host.short_to_ieee(m).is_some() {
                            expected_in_shaper.insert(m);
                        }
                    }
                }
            }

            // Collect all candidate short addresses currently mapped in host or referenced in groups
            let mut candidates: BTreeSet<u16> = BTreeSet::new();
            for &ieee in &self.tracked_ieees {
                if let Some(s) = host.ieee_to_short(ieee) {
                    candidates.insert(s);
                }
            }
            for members in self.ep1_groups.values() {
                candidates.extend(members.iter().copied());
            }
            for members in self.non_ep1_groups.values() {
                candidates.extend(members.iter().map(|&(s, _)| s));
            }

            for s in candidates {
                let actual = host.is_in_registered_group(s);
                let expected = expected_in_shaper.contains(&s);
                assert_eq!(
                    actual, expected,
                    "[{label}] StormShaper group membership mismatch for short 0x{s:04X}: actual={actual}, expected={expected}"
                );
            }
        }

        // (4) Incoming groupcast AF_INCOMING_MSG fan-out == ZnpServer::groups() endpoints
        if let Some((sender_short, sender_ieee, group_id, fc)) = groupcast_probe {
            let mut expected_eps: Vec<u8> = Vec::new();
            for &(ep, gid, _) in ncp.server().groups() {
                if gid == group_id && !expected_eps.contains(&ep) {
                    expected_eps.push(ep);
                }
            }
            if expected_eps.is_empty() {
                expected_eps.push(1);
            }

            let pan_id = ncp.server().pan_id();
            // ZCL On/Off Toggle command: frame_ctrl=0x01, seq=0x55, cmd=0x02
            let zcl = [0x01, 0x55, 0x02];
            let sp = build_groupcast_zcl_spinel(
                pan_id,
                sender_short,
                sender_ieee,
                group_id,
                1,
                CLUSTER_ON_OFF,
                &zcl,
                fc,
            );
            ncp.feed_spinel_frame(&sp, now_us + 5).unwrap();
            let frames = decode_znp(&ncp.drain_znp_tx());
            let _ = ncp.drain_spinel_tx();

            let actual_eps: Vec<u8> = frames
                .iter()
                .filter(|f| {
                    f.cmd_type == MtCmdType::Areq
                        && f.subsys == MtSubsys::Af
                        && f.cmd1 == af_cmd::INCOMING_MSG
                })
                .map(|f| {
                    let msg = AfIncomingMsg::decode(&f.payload).unwrap();
                    assert_eq!(msg.group_id, group_id);
                    assert_eq!(msg.cluster_id, CLUSTER_ON_OFF);
                    assert_eq!(msg.src_addr, sender_short);
                    assert_eq!(msg.data, zcl);
                    msg.dst_endpoint
                })
                .collect();

            assert_eq!(
                actual_eps, expected_eps,
                "[{label}] groupcast AF_INCOMING_MSG fan-out endpoints mismatch for group 0x{group_id:04X}"
            );
        }
    }
}

// ===========================================================================
// AREA 1 TESTS: SWRA198 SRSP-Before-AREQ Wire Ordering & Chunked Live NV Overlay
// ===========================================================================

#[test]
fn wire_monitor_herdsman_full_lifecycle_all_slicing_boundaries_with_fcs_corruption_and_midstream_spinel(
) {
    let modes = [
        WireSliceMode::Fixed(1),
        WireSliceMode::Fixed(2),
        WireSliceMode::Fixed(7),
        WireSliceMode::PrngRandom,
        WireSliceMode::Coalesced,
    ];

    for (mode_idx, mode) in modes.iter().copied().enumerate() {
        let mut monitor = ZnpWireOrderingMonitor::new(0x1337_0000 + mode_idx as u64);
        let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
        let mut now_us = 10_000u64;

        // 1. Boot sequence: SYS_PING, SYS_VERSION, UTIL_GET_DEVICE_INFO, NV_PRECFGKEY
        let (ping_srsp, ping_areqs) = monitor.send_sreq_checked(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]),
            mode,
            true,
            None,
            now_us,
        );
        assert_eq!(ping_srsp.payload.len(), 2);
        assert!(ping_areqs.is_empty());
        now_us += 1_000;

        let (ver_srsp, _) = monitor.send_sreq_checked(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![]),
            mode,
            true,
            None,
            now_us,
        );
        assert!(ver_srsp.payload.len() >= 5);
        now_us += 1_000;

        let (nv_key_srsp, _) = monitor.send_sreq_checked(
            &mut ncp,
            &SysOsalNvWriteReq {
                id: NV_PRECFGKEY,
                offset: 0,
                value: TEST_NWK_KEY.to_vec(),
            }
            .to_frame(),
            mode,
            false,
            None,
            now_us,
        );
        assert_eq!(nv_key_srsp.payload, vec![ZnpStatus::Success.as_u8()]);
        now_us += 1_000;

        // 2. AF_REGISTER endpoints 1, 11, 242
        for (ep, profile) in [(1u8, PROFILE_HA), (11u8, PROFILE_HA), (242u8, 0xA1E0)] {
            let (reg_srsp, reg_areqs) = monitor.send_sreq_checked(
                &mut ncp,
                &AfRegisterReq {
                    endpoint: ep,
                    app_prof_id: profile,
                    app_device_id: 0x0005,
                    app_dev_ver: 0,
                    latency_req: 0,
                    in_clusters: vec![CLUSTER_ON_OFF, CLUSTER_GROUPS],
                    out_clusters: vec![CLUSTER_ON_OFF],
                }
                .to_frame(),
                mode,
                true,
                None,
                now_us,
            );
            assert_eq!(reg_srsp.payload, vec![ZnpStatus::Success.as_u8()]);
            assert!(reg_areqs.is_empty());
            now_us += 1_000;
        }

        // 3. Channel + ZDO_STARTUP_FROM_APP -> SRSP MUST precede ZDO_STATE_CHANGE_IND AREQ
        let (ch_srsp, _) = monitor.send_sreq_checked(
            &mut ncp,
            &AppCnfBdbSetChannelReq {
                is_primary: true,
                channel_mask: 1u32 << 15,
            }
            .to_frame(),
            mode,
            true,
            None,
            now_us,
        );
        assert_eq!(ch_srsp.payload, vec![ZnpStatus::Success.as_u8()]);
        now_us += 1_000;

        let (startup_srsp, startup_areqs) = monitor.send_sreq_checked(
            &mut ncp,
            &ZdoStartupFromAppReq { start_delay: 100 }.to_frame(),
            mode,
            true,
            None,
            now_us,
        );
        assert!(
            matches!(startup_srsp.payload.as_slice(), [0x00] | [0x01]),
            "unexpected STARTUP_FROM_APP status: {:?}",
            startup_srsp.payload
        );
        assert!(
            startup_areqs
                .iter()
                .any(|f| { f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::STATE_CHANGE_IND }),
            "expected ZDO_STATE_CHANGE_IND AREQ after STARTUP_FROM_APP SRSP (mode={mode:?})"
        );
        let _ = ncp.drain_spinel_tx();
        now_us += 10_000;

        // Seed live router + direct sleepy SED so backup NV exports are non-trivial
        let dev_router_short = 0x2201u16;
        let dev_router_ieee = 0x0015_8D00_AAAA_2201u64;
        let dev_sed_short = 0x2202u16;
        let dev_sed_ieee = 0x0015_8D00_AAAA_2202u64;
        {
            let host = ncp.host_mut().unwrap();
            host.import_backup_device(dev_router_short, dev_router_ieee, Some([0x33; 16]));
            host.import_backup_device(dev_sed_short, dev_sed_ieee, Some([0x44; 16]));
            assert!(host.mark_backup_end_device(dev_sed_short, false));
        }

        // Mid-stream Spinel RX frame (Device_annce from router) injected between ZNP byte slices!
        let pan_id = ncp.server().pan_id();
        let mid_sp = build_device_annce_spinel(pan_id, dev_router_short, dev_router_ieee, 0x8E, 1);

        // 4. Backup export reads with chunked offsets:
        //    NV_NIB, EX_NWK_SEC_MATERIAL_TABLE, EX_ADDRMGR, EX_TCLK_TABLE, EX_DEVICE_LIST
        let (nib_srsp, _) = monitor.send_sreq_checked(
            &mut ncp,
            &SysOsalNvReadReq {
                id: NV_NIB,
                offset: 0,
            }
            .to_frame(),
            mode,
            true,
            Some(&mid_sp),
            now_us,
        );
        let nib_rsp = SysNvReadRsp::decode(&nib_srsp.payload).unwrap();
        assert_eq!(nib_rsp.status, ZnpStatus::Success.as_u8());
        assert!(!nib_rsp.value.is_empty());
        now_us += 1_000;

        for (item_id, sub_id, expected_len) in [
            (EX_NWK_SEC_MATERIAL_TABLE, 0u16, 12usize),
            (EX_ADDRMGR, 0u16, 11usize),
            (EX_TCLK_TABLE, 0u16, 19usize),
            (EX_DEVICE_LIST, 0u16, UtilAssocFindDeviceRsp::WIRE_LEN),
        ] {
            let mut off = 0u16;
            while usize::from(off) < expected_len {
                let ask = (expected_len - usize::from(off)).min(5) as u8;
                let (srsp, areqs) = monitor.send_sreq_checked(
                    &mut ncp,
                    &SysNvReadReq {
                        sys_id: NV_SYS_ID_ZSTACK,
                        item_id,
                        sub_id,
                        offset: off,
                        len: ask,
                    }
                    .to_frame(),
                    mode,
                    off == 0,
                    None,
                    now_us,
                );
                assert!(areqs.is_empty());
                let parsed = SysNvReadRsp::decode(&srsp.payload).unwrap();
                assert_eq!(parsed.status, ZnpStatus::Success.as_u8());
                assert_eq!(parsed.value.len(), usize::from(ask));
                off += u16::from(ask);
                now_us += 500;
            }
        }

        // 5. MGMT_PERMIT_JOIN_REQ -> SRSP strictly before ZDO_PERMIT_JOIN_IND & MGMT_PERMIT_JOIN_RSP
        let (pj_srsp, pj_areqs) = monitor.send_sreq_checked(
            &mut ncp,
            &ZdoMgmtPermitJoinReq {
                addr_mode: 0x0F,
                dst_addr: 0xFFFC,
                duration: 60,
                tc_significance: 0x00,
            }
            .to_frame(),
            mode,
            true,
            None,
            now_us,
        );
        assert_eq!(pj_srsp.payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(
            pj_areqs
                .iter()
                .any(|f| { f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND }),
            "expected ZDO_PERMIT_JOIN_IND AREQ after MGMT_PERMIT_JOIN_REQ SRSP"
        );
        now_us += 1_000;

        // 6. AF_DATA_REQUEST, AF_DATA_REQUEST_EXT, AF_DATA_REQUEST_SRC_RTG burst
        let af_reqs = vec![
            AfDataRequest {
                dst_addr: dev_router_short,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 0x11,
                options: 0x00,
                radius: 30,
                data: vec![0x01, 0x11, 0x01],
            }
            .to_frame(),
            AfDataRequestExt {
                dst_addr_mode: 0x02,
                dst_addr: {
                    let mut b = [0u8; 8];
                    b[..2].copy_from_slice(&dev_router_short.to_le_bytes());
                    b
                },
                dst_endpoint: 1,
                dst_pan_id: 0,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 0x12,
                options: 0x00,
                radius: 30,
                data: vec![0x01, 0x12, 0x00],
            }
            .to_frame(),
            AfDataRequestSrcRtg {
                dst_addr: dev_router_short,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 0x13,
                options: 0x00,
                radius: 30,
                relay_list: vec![],
                data: vec![0x01, 0x13, 0x02],
            }
            .to_frame(),
        ];

        match mode {
            WireSliceMode::Coalesced => {
                let burst_res = monitor.send_coalesced_burst_checked(&mut ncp, &af_reqs, now_us);
                for (i, (srsp, areqs)) in burst_res.iter().enumerate() {
                    assert_eq!(srsp.payload, vec![ZnpStatus::Success.as_u8()]);
                    assert!(
                        areqs.iter().any(|f| {
                            f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM
                        }),
                        "coalesced AF burst req #{i} missing AF_DATA_CONFIRM AREQ"
                    );
                }
            }
            _ => {
                for req in &af_reqs {
                    let (srsp, areqs) =
                        monitor.send_sreq_checked(&mut ncp, req, mode, true, None, now_us);
                    assert_eq!(srsp.payload, vec![ZnpStatus::Success.as_u8()]);
                    assert!(
                        areqs.iter().any(|f| {
                            f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM
                        }),
                        "AF_DATA_REQUEST* missing AF_DATA_CONFIRM AREQ"
                    );
                    now_us += 1_000;
                }
            }
        }
        now_us += 1_000;

        // 7. SYS_RESET_REQ (AREQ) -> SYS_RESET_IND (AREQ)
        let reset_wire = SysResetReq { reset_type: 0x01 }.to_frame().encode();
        ncp.feed_znp_bytes(&reset_wire, now_us);
        let reset_out = decode_znp(&ncp.drain_znp_tx());
        assert!(
            reset_out.iter().any(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Sys
                    && f.cmd1 == sys_cmd::RESET_IND
            }),
            "expected SYS_RESET_IND after SYS_RESET_REQ (mode={mode:?})"
        );
        assert!(monitor.sreq_count >= 15);
        assert_eq!(monitor.srsp_count, monitor.sreq_count);
    }
}

#[test]
fn wire_monitor_unknown_subsys_and_cmd1_mt_rpc_err_recovery() {
    let mut ncp = form_test_network();
    let mut monitor = ZnpWireOrderingMonitor::new(0x9999);
    let mut now_us = 20_000u64;

    // Unsupported subsystems: MAC (0x02), NWK (0x03), DEBUG (0x08)
    for subsys in [MtSubsys::Mac, MtSubsys::Nwk, MtSubsys::Unknown(0x08)] {
        let req = MtFrame::sreq(subsys, 0x01, vec![0xAA]);
        let (srsp, areqs) =
            monitor.send_sreq_checked(&mut ncp, &req, WireSliceMode::Fixed(2), true, None, now_us);
        assert!(areqs.is_empty());
        assert_eq!(srsp.cmd_type, MtCmdType::Srsp);
        assert_eq!(srsp.subsys, MtSubsys::RpcError);
        assert_eq!(srsp.cmd1, 0x00);
        assert_eq!(srsp.payload.len(), 3);
        assert_eq!(srsp.payload[0], rpc_err::SUBSYSTEM_NOT_SUPPORTED);
        assert_eq!(srsp.payload[1], req.cmd0());
        assert_eq!(srsp.payload[2], req.cmd1);
        now_us += 1_000;
    }

    // Unsupported cmd1 on valid subsystems
    for (subsys, bad_cmd1) in [
        (MtSubsys::Sys, 0x77u8),
        (MtSubsys::Af, 0x77u8),
        (MtSubsys::Zdo, 0x77u8),
        (MtSubsys::Util, 0x77u8),
        (MtSubsys::AppCnf, 0x77u8),
    ] {
        let req = MtFrame::sreq(subsys, bad_cmd1, vec![]);
        let (srsp, areqs) =
            monitor.send_sreq_checked(&mut ncp, &req, WireSliceMode::Fixed(1), true, None, now_us);
        assert!(areqs.is_empty());
        assert_eq!(srsp.subsys, MtSubsys::RpcError);
        assert_eq!(srsp.cmd1, 0x00);
        assert_eq!(srsp.payload.len(), 3);
        assert_eq!(srsp.payload[0], rpc_err::COMMAND_ID_NOT_SUPPORTED);
        assert_eq!(srsp.payload[1], req.cmd0());
        assert_eq!(srsp.payload[2], bad_cmd1);
        now_us += 1_000;
    }

    // Immediate recovery: SYS_PING succeeds cleanly right after RPC errors + corrupted FCS
    let (ping_srsp, ping_areqs) = monitor.send_sreq_checked(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]),
        WireSliceMode::Fixed(1),
        true,
        None,
        now_us,
    );
    assert_eq!(ping_srsp.subsys, MtSubsys::Sys);
    assert_eq!(ping_srsp.cmd1, sys_cmd::PING);
    assert_eq!(ping_srsp.payload.len(), 2);
    assert!(ping_areqs.is_empty());
    assert_eq!(monitor.rpc_err_count, 8);
}

#[test]
fn chunked_live_nv_overlay_exact_ground_truth_agreement() {
    let mut ncp = form_test_network();
    let mut now_us = 20_000u64;

    // Populate diverse devices: router, sleepy SED, rx-on SED, all with unique TCLKs
    let devices = [
        (0x3101u16, 0x0015_8D00_CAFE_0001u64, Some([0xA1; 16]), None),
        (
            0x3102u16,
            0x0015_8D00_CAFE_0002u64,
            Some([0xB2; 16]),
            Some(false),
        ), // sleepy SED
        (
            0x3103u16,
            0x0015_8D00_CAFE_0003u64,
            Some([0xC3; 16]),
            Some(true),
        ), // rx-on SED
    ];
    {
        let host = ncp.host_mut().unwrap();
        for &(short, ieee, key, sed_rx_on) in &devices {
            host.import_backup_device(short, ieee, key);
            if let Some(rx_on) = sed_rx_on {
                assert!(host.mark_backup_end_device(short, rx_on));
            }
        }
        // Advance outgoing NWK & APS frame counters so live overlays diverge from cold NV
        for _ in 0..7 {
            let _ = host.enqueue_aps_broadcast(0xFFFD, 10, vec![0x00, 0x01, 0x02]);
        }
        let _ = host.next_aps_frame_counter();
        let _ = host.next_aps_frame_counter();
    }
    ncp.tick(now_us);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    now_us += 5_000;

    // 1. EX_NWK_SEC_MATERIAL_TABLE live NWK FC overlay across chunk boundaries 1, 2, 3, 5
    let live_nwk_fc = ncp.host().unwrap().nwk_frame_counter();
    let sec_full = LiveNvOverlayOracle::read_nv_full(
        &mut ncp,
        NV_SYS_ID_ZSTACK,
        EX_NWK_SEC_MATERIAL_TABLE,
        0,
        12,
        now_us,
    );
    assert_eq!(sec_full.status, ZnpStatus::Success.as_u8());
    assert_eq!(sec_full.value.len(), 12);
    let exported_fc = u32::from_le_bytes([
        sec_full.value[0],
        sec_full.value[1],
        sec_full.value[2],
        sec_full.value[3],
    ]);
    assert!(
        exported_fc >= live_nwk_fc,
        "EX_NWK_SEC_MATERIAL_TABLE FC {exported_fc} lagged behind live host FC {live_nwk_fc}"
    );
    LiveNvOverlayOracle::assert_nv_matches_all_chunks(
        &mut ncp,
        NV_SYS_ID_ZSTACK,
        EX_NWK_SEC_MATERIAL_TABLE,
        0,
        &sec_full.value,
        &[1, 2, 3, 5],
        now_us,
    );

    // 2. EX_ADDRMGR: compare every exported slot byte-for-byte against host.export_device_entry_at
    let dev_count = ncp.host_mut().unwrap().export_device_count();
    assert_eq!(dev_count, devices.len());
    for idx in 0..dev_count {
        let (short_addr, ext_addr, has_link_key) = {
            let h = ncp.host_mut().unwrap();
            let (s, e, lk) = h.export_device_entry_at(idx).unwrap();
            (s, e, lk.is_some())
        };
        let is_child = ncp.host().unwrap().is_direct_end_device_child(ext_addr);
        let mut expected = [0u8; 11];
        let mut user_type = 0u8;
        if short_addr != 0 && short_addr < 0xFFF8 && (is_child || !has_link_key) {
            user_type |= 0x01; // ADDRMGR_USER_ASSOC
        }
        if has_link_key {
            user_type |= 0x02; // ADDRMGR_USER_SECURITY
        }
        expected[0] = user_type;
        expected[1..3].copy_from_slice(&short_addr.to_le_bytes());
        expected[3..11].copy_from_slice(&ext_addr.to_le_bytes());
        LiveNvOverlayOracle::assert_nv_matches_all_chunks(
            &mut ncp,
            NV_SYS_ID_ZSTACK,
            EX_ADDRMGR,
            idx as u16,
            &expected,
            &[1, 3, 7],
            now_us,
        );
    }
    // Empty slot < 64 returns 11 zero bytes
    LiveNvOverlayOracle::assert_nv_matches_all_chunks(
        &mut ncp,
        NV_SYS_ID_ZSTACK,
        EX_ADDRMGR,
        dev_count as u16,
        &[0u8; 11],
        &[1, 4],
        now_us,
    );
    // Slot >= 64 returns length 0 and NvOperFailed
    assert_eq!(
        LiveNvOverlayOracle::read_nv_len(&mut ncp, NV_SYS_ID_ZSTACK, EX_ADDRMGR, 64, now_us),
        0
    );

    // 3. EX_TCLK_TABLE: slots < 64 return 19 bytes; slot 64 returns 0
    LiveNvOverlayOracle::assert_nv_matches_all_chunks(
        &mut ncp,
        NV_SYS_ID_ZSTACK,
        EX_TCLK_TABLE,
        0,
        &[0u8; 19],
        &[1, 5, 7],
        now_us,
    );
    assert_eq!(
        LiveNvOverlayOracle::read_nv_len(&mut ncp, NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 64, now_us),
        0
    );

    // 4. EX_DEVICE_LIST: compare every direct SED slot against host.export_direct_end_device_entry
    for sed_idx in 0..2usize {
        let (short_addr, addr_idx, rx_on_when_idle) = ncp
            .host_mut()
            .unwrap()
            .export_direct_end_device_entry(sed_idx)
            .expect("expected direct SED export entry");
        let expected_rec = UtilAssocFindDeviceRsp {
            short_addr,
            addr_idx,
            node_relation: if rx_on_when_idle { 0x02 } else { 0x01 },
            dev_status: 0,
            assoc_cnt: 0,
            age: 0,
            tx_counter: 0,
            tx_cost: 1,
            rx_lqi: ncp
                .host()
                .unwrap()
                .neighbors()
                .get(short_addr)
                .map_or(255, |n| n.lqi),
            in_key_seq_num: ncp.host().unwrap().config().network_key_seq_num,
            in_frm_cntr: 0,
            tx_failure: 0,
            end_dev_cfg: 0,
            device_timeout: 0,
            timeout_counter: 0,
            keepalive_rcv: 0,
        }
        .to_payload();
        LiveNvOverlayOracle::assert_nv_matches_all_chunks(
            &mut ncp,
            NV_SYS_ID_ZSTACK,
            EX_DEVICE_LIST,
            sed_idx as u16,
            &expected_rec,
            &[1, 4, 7],
            now_us,
        );
    }
    // Past last SED -> length 0
    assert_eq!(
        LiveNvOverlayOracle::read_nv_len(&mut ncp, NV_SYS_ID_ZSTACK, EX_DEVICE_LIST, 2, now_us),
        0
    );

    // 5. EX_APS_KEY_DATA_TABLE & NV_APS_LINK_KEY_TABLE
    let aps_fc = ncp.host().unwrap().aps_frame_counter();
    for idx in 0..dev_count {
        let lk = *ncp.host_mut().unwrap().export_link_key_at(idx).unwrap();
        let mut expected = [0u8; 24];
        expected[0..16].copy_from_slice(&lk);
        expected[16..20].copy_from_slice(&aps_fc.to_le_bytes());
        LiveNvOverlayOracle::assert_nv_matches_all_chunks(
            &mut ncp,
            NV_SYS_ID_ZSTACK,
            EX_APS_KEY_DATA_TABLE,
            idx as u16,
            &expected,
            &[1, 5, 11],
            now_us,
        );
    }

    // NV_APS_LINK_KEY_TABLE via OSAL_NV_LENGTH + OSAL_NV_READ_EXT chunked vs NV_READ
    let osal_len_rsp = send_znp(
        &mut ncp,
        &SysOsalNvLengthReq {
            id: NV_APS_LINK_KEY_TABLE,
        }
        .to_frame(),
        now_us,
    );
    let tbl_len =
        u16::from_le_bytes([osal_len_rsp[0].payload[0], osal_len_rsp[0].payload[1]]) as usize;
    assert!(tbl_len >= 2 + 64 * 5);

    let mut reassembled_ext = Vec::with_capacity(tbl_len);
    let mut off = 0usize;
    while off < tbl_len {
        let r = send_znp(
            &mut ncp,
            &SysOsalNvReadExtReq {
                id: NV_APS_LINK_KEY_TABLE,
                offset: off as u16,
            }
            .to_frame(),
            now_us,
        );
        let parsed = SysNvReadRsp::decode(&r[0].payload).unwrap();
        assert_eq!(parsed.status, ZnpStatus::Success.as_u8());
        assert!(!parsed.value.is_empty());
        reassembled_ext.extend_from_slice(&parsed.value);
        off += parsed.value.len();
    }
    assert_eq!(reassembled_ext.len(), tbl_len);

    // Compare against SYS_NV_READ(NV_SYS_ID_OSAL, NV_APS_LINK_KEY_TABLE, 0) chunked at 37 bytes
    let reassembled_nv = LiveNvOverlayOracle::read_nv_chunked(
        &mut ncp,
        NV_SYS_ID_OSAL,
        NV_APS_LINK_KEY_TABLE,
        NV_OSAL_SUB_ID,
        tbl_len,
        37,
        now_us,
    );
    assert_eq!(reassembled_nv, reassembled_ext);
}

// ===========================================================================
// AREA 2 TESTS: ZDO Pagination Under Churn & OTA <-> TI MT Wire Translation
// ===========================================================================

fn walk_mgmt_lqi(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    expected_total: usize,
    now_us: u64,
) -> Vec<u16> {
    let mut collected = Vec::new();
    let mut start_index = 0u8;
    loop {
        let req = MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MGMT_LQI_REQ,
            vec![0x00, 0x00, start_index],
        );
        let rsp = send_znp(ncp, &req, now_us);
        assert!(ncp.drain_spinel_tx().is_empty());
        let areq = rsp
            .iter()
            .find(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Zdo
                    && f.cmd1 == zdo_cmd::MGMT_LQI_RSP
            })
            .expect("expected local ZDO_MGMT_LQI_RSP");
        assert_eq!(&areq.payload[0..2], &0x0000u16.to_le_bytes());
        assert_eq!(areq.payload[2], ZnpStatus::Success.as_u8());
        let total = usize::from(areq.payload[3]);
        assert_eq!(total, expected_total, "Mgmt_Lqi total mismatch");
        assert_eq!(
            areq.payload[4], start_index,
            "Mgmt_Lqi start_index echo mismatch"
        );
        let count = usize::from(areq.payload[5]);
        assert_eq!(areq.payload.len(), 6 + count * 22);
        for i in 0..count {
            let base = 6 + i * 22;
            let short = u16::from_le_bytes([areq.payload[base + 16], areq.payload[base + 17]]);
            collected.push(short);
        }
        if count == 0 || usize::from(start_index) + count >= total {
            break;
        }
        start_index = start_index.checked_add(count as u8).unwrap();
    }

    // Boundary probes: total, total + 1, 255
    for probe in [
        expected_total as u8,
        (expected_total + 1).min(255) as u8,
        255u8,
    ] {
        let req = MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MGMT_LQI_REQ,
            vec![0x00, 0x00, probe],
        );
        let rsp = send_znp(ncp, &req, now_us);
        let areq = rsp
            .iter()
            .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::MGMT_LQI_RSP)
            .unwrap();
        assert_eq!(areq.payload[3] as usize, expected_total);
        assert_eq!(areq.payload[4], probe);
        assert_eq!(
            areq.payload[5], 0,
            "Mgmt_Lqi boundary probe {probe} must return 0 entries"
        );
        assert_eq!(areq.payload.len(), 6);
    }
    collected
}

fn walk_mgmt_rtg(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    expected_total: usize,
    now_us: u64,
) -> Vec<u16> {
    let mut collected = Vec::new();
    let mut start_index = 0u8;
    loop {
        let req = MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MGMT_RTG_REQ,
            vec![0x00, 0x00, start_index],
        );
        let rsp = send_znp(ncp, &req, now_us);
        assert!(ncp.drain_spinel_tx().is_empty());
        let areq = rsp
            .iter()
            .find(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Zdo
                    && f.cmd1 == zdo_cmd::MGMT_RTG_RSP
            })
            .expect("expected local ZDO_MGMT_RTG_RSP");
        assert_eq!(&areq.payload[0..2], &0x0000u16.to_le_bytes());
        assert_eq!(areq.payload[2], ZnpStatus::Success.as_u8());
        let total = usize::from(areq.payload[3]);
        assert_eq!(total, expected_total, "Mgmt_Rtg total mismatch");
        assert_eq!(
            areq.payload[4], start_index,
            "Mgmt_Rtg start_index echo mismatch"
        );
        let count = usize::from(areq.payload[5]);
        assert_eq!(areq.payload.len(), 6 + count * 5);
        for i in 0..count {
            let base = 6 + i * 5;
            let dst = u16::from_le_bytes([areq.payload[base], areq.payload[base + 1]]);
            collected.push(dst);
        }
        if count == 0 || usize::from(start_index) + count >= total {
            break;
        }
        start_index = start_index.checked_add(count as u8).unwrap();
    }

    for probe in [
        expected_total as u8,
        (expected_total + 1).min(255) as u8,
        255u8,
    ] {
        let req = MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MGMT_RTG_REQ,
            vec![0x00, 0x00, probe],
        );
        let rsp = send_znp(ncp, &req, now_us);
        let areq = rsp
            .iter()
            .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::MGMT_RTG_RSP)
            .unwrap();
        assert_eq!(areq.payload[3] as usize, expected_total);
        assert_eq!(areq.payload[4], probe);
        assert_eq!(
            areq.payload[5], 0,
            "Mgmt_Rtg boundary probe {probe} must return 0 entries"
        );
        assert_eq!(areq.payload.len(), 6);
    }
    collected
}

fn walk_extended_addr_rsp(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    use_nwk_addr_req: bool,
    expected_total: usize,
    now_us: u64,
) -> Vec<u16> {
    let mut collected = Vec::new();
    let mut start_index = 0u8;
    let rsp_cmd1 = if use_nwk_addr_req {
        zdo_cmd::NWK_ADDR_RSP
    } else {
        zdo_cmd::IEEE_ADDR_RSP
    };
    loop {
        let req = if use_nwk_addr_req {
            let mut p = COORD_IEEE.to_le_bytes().to_vec();
            p.push(0x01); // Extended
            p.push(start_index);
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::NWK_ADDR_REQ, p)
        } else {
            MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::IEEE_ADDR_REQ,
                vec![0x00, 0x00, 0x01, start_index],
            )
        };
        let rsp = send_znp(ncp, &req, now_us);
        assert!(ncp.drain_spinel_tx().is_empty());
        let areq = rsp
            .iter()
            .find(|f| {
                f.cmd_type == MtCmdType::Areq && f.subsys == MtSubsys::Zdo && f.cmd1 == rsp_cmd1
            })
            .expect("expected local NWK/IEEE_ADDR_RSP");
        assert!(areq.payload.len() >= 13);
        assert_eq!(areq.payload[0], ZnpStatus::Success.as_u8());
        assert_eq!(&areq.payload[1..9], &COORD_IEEE.to_le_bytes());
        assert_eq!(&areq.payload[9..11], &0x0000u16.to_le_bytes());
        assert_eq!(areq.payload[11], start_index);
        let count = usize::from(areq.payload[12]);
        assert_eq!(areq.payload.len(), 13 + count * 2);
        for i in 0..count {
            let base = 13 + i * 2;
            collected.push(u16::from_le_bytes([
                areq.payload[base],
                areq.payload[base + 1],
            ]));
        }
        if count == 0 {
            break;
        }
        start_index = start_index.checked_add(count as u8).unwrap();
    }

    for probe in [
        expected_total as u8,
        (expected_total + 1).min(255) as u8,
        255u8,
    ] {
        let req = if use_nwk_addr_req {
            let mut p = COORD_IEEE.to_le_bytes().to_vec();
            p.push(0x01);
            p.push(probe);
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::NWK_ADDR_REQ, p)
        } else {
            MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::IEEE_ADDR_REQ,
                vec![0x00, 0x00, 0x01, probe],
            )
        };
        let rsp = send_znp(ncp, &req, now_us);
        let areq = rsp
            .iter()
            .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == rsp_cmd1)
            .unwrap();
        assert_eq!(areq.payload[11], probe);
        assert_eq!(
            areq.payload[12], 0,
            "addr rsp boundary probe {probe} must return 0"
        );
        assert_eq!(areq.payload.len(), 13);
    }
    collected
}

#[test]
fn zdo_pagination_exhaustive_table_sizes_zero_to_64() {
    for &n in &[0usize, 1, 2, 3, 7, 15, 64] {
        let mut ncp = form_test_network();
        let mut expected_sorted: Vec<u16> = Vec::with_capacity(n);

        // Insert in scrambled reverse order to expose any unsorted hash iteration!
        {
            let host = ncp.host_mut().unwrap();
            for i in 0..n {
                let scrambled_idx = n - 1 - i;
                let short = 0x2000u16 + (scrambled_idx as u16) * 7 + 1;
                let ieee = 0x0015_8D00_5500_0000u64 | u64::from(short);
                host.import_backup_device(short, ieee, None);
                assert!(host.mark_backup_end_device(short, i % 2 == 0));
                host.seed_source_route(short, &[0x1001], 10_000 + i as u64);
                expected_sorted.push(short);
            }
        }
        expected_sorted.sort_unstable();

        // 1. Mgmt_Lqi (page size 3)
        let lqi_union = walk_mgmt_lqi(&mut ncp, n, 20_000);
        assert_eq!(
            lqi_union, expected_sorted,
            "Mgmt_Lqi pagination union != exact sorted table for N={n}"
        );

        // 2. Extended NWK_addr_req (page size 35)
        let nwk_union = walk_extended_addr_rsp(&mut ncp, true, n, 21_000);
        assert_eq!(
            nwk_union, expected_sorted,
            "Extended NWK_addr_rsp pagination union != exact sorted table for N={n}"
        );

        // 3. Extended IEEE_addr_req (page size 35)
        let ieee_union = walk_extended_addr_rsp(&mut ncp, false, n, 22_000);
        assert_eq!(
            ieee_union, expected_sorted,
            "Extended IEEE_addr_rsp pagination union != exact sorted table for N={n}"
        );

        // 4. Mgmt_Rtg (page size 15)
        let rtg_union = walk_mgmt_rtg(&mut ncp, n, 23_000);
        assert_eq!(
            rtg_union, expected_sorted,
            "Mgmt_Rtg pagination union != exact sorted table for N={n}"
        );
    }
}

#[test]
fn zdo_pagination_under_mid_walk_table_churn() {
    let mut ncp = form_test_network();
    // Populate 20 children + routes: 0x3000, 0x3002, ..., 0x3026
    let mut initial: Vec<u16> = (0..20u16).map(|i| 0x3000 + i * 2).collect();
    {
        let host = ncp.host_mut().unwrap();
        for (idx, &short) in initial.iter().rev().enumerate() {
            let ieee = 0x0015_8D00_6600_0000u64 | u64::from(short);
            host.import_backup_device(short, ieee, None);
            assert!(host.mark_backup_end_device(short, false));
            host.seed_source_route(short, &[0x1111], 10_000 + idx as u64);
        }
    }

    // Read page 0 of Mgmt_Lqi (entries 0..3: 0x3000, 0x3002, 0x3004)
    let page0 = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LQI_REQ, vec![0x00, 0x00, 0]),
        20_000,
    );
    let areq0 = page0
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::MGMT_LQI_RSP)
        .unwrap();
    assert_eq!(areq0.payload[5], 3);
    let p0_shorts: Vec<u16> = (0..3)
        .map(|i| {
            u16::from_le_bytes([
                areq0.payload[6 + i * 22 + 16],
                areq0.payload[6 + i * 22 + 17],
            ])
        })
        .collect();
    assert_eq!(p0_shorts, vec![0x3000, 0x3002, 0x3004]);

    // Mid-walk churn: insert a new high entry 0x4000 (above cursor) and remove 0x3026 (at end)
    {
        let host = ncp.host_mut().unwrap();
        host.import_backup_device(0x4000, 0x0015_8D00_6600_4000, None);
        assert!(host.mark_backup_end_device(0x4000, false));
        host.seed_source_route(0x4000, &[0x1111], 25_000);
        host.purge_device_state(0x3026, 0x0015_8D00_6600_3026);
    }
    initial.retain(|&s| s != 0x3026);
    initial.push(0x4000);
    initial.sort_unstable();

    // Continue Mgmt_Lqi from StartIndex = 3 to end: zero duplicates and exact tail match!
    let mut seen = p0_shorts.clone();
    let mut start_index = 3u8;
    loop {
        let rsp = send_znp(
            &mut ncp,
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::MGMT_LQI_REQ,
                vec![0x00, 0x00, start_index],
            ),
            30_000,
        );
        let areq = rsp
            .iter()
            .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::MGMT_LQI_RSP)
            .unwrap();
        let count = usize::from(areq.payload[5]);
        assert_eq!(areq.payload.len(), 6 + count * 22);
        for i in 0..count {
            let short =
                u16::from_le_bytes([areq.payload[6 + i * 22 + 16], areq.payload[6 + i * 22 + 17]]);
            assert!(
                !seen.contains(&short),
                "Mgmt_Lqi mid-walk churn produced duplicate 0x{short:04X}"
            );
            seen.push(short);
        }
        if count == 0 {
            break;
        }
        start_index += count as u8;
    }
    assert_eq!(seen, initial);
}

#[test]
fn zdo_remote_0x80xx_all_clusters_wire_format_and_cb_filter_parity() {
    let mut ncp = form_test_network();
    let src_short = 0x3456u16;
    let src_ieee = 0x0015_8D00_0234_5678u64;
    let mut fc = 1u32;
    let mut now_us = 10_000u64;

    // Every mapped remote 0x80xx cluster -> (expected MT cmd1, SWRA198 minimum wire length)
    let all_clusters: &[(u16, u8, usize)] = &[
        (0x8000, zdo_cmd::NWK_ADDR_RSP, 13),
        (0x8001, zdo_cmd::IEEE_ADDR_RSP, 13),
        (0x8002, zdo_cmd::NODE_DESC_RSP, 18),
        (0x8003, zdo_cmd::POWER_DESC_RSP, 7),
        (0x8004, zdo_cmd::SIMPLE_DESC_RSP, 6),
        (0x8005, zdo_cmd::ACTIVE_EP_RSP, 6),
        (0x8006, zdo_cmd::MATCH_DESC_RSP, 6),
        (0x8010, zdo_cmd::COMPLEX_DESC_RSP, 6),
        (0x8011, zdo_cmd::USER_DESC_RSP, 6),
        (0x8014, zdo_cmd::USER_DESC_CONF, 5),
        (0x8015, zdo_cmd::SERVER_DISC_RSP, 5),
        (0x8020, zdo_cmd::END_DEVICE_BIND_RSP, 3),
        (0x8021, zdo_cmd::BIND_RSP, 3),
        (0x8022, zdo_cmd::UNBIND_RSP, 3),
        (0x8030, zdo_cmd::MGMT_NWK_DISC_RSP, 6),
        (0x8031, zdo_cmd::MGMT_LQI_RSP, 6),
        (0x8032, zdo_cmd::MGMT_RTG_RSP, 6),
        (0x8033, zdo_cmd::MGMT_BIND_RSP, 6),
        (0x8034, zdo_cmd::MGMT_LEAVE_RSP, 3),
        (0x8035, zdo_cmd::MGMT_DIRECT_JOIN_RSP, 3),
        (0x8036, zdo_cmd::MGMT_PERMIT_JOIN_RSP, 3),
        (0x8038, zdo_cmd::MGMT_NWK_UPDATE_NOTIFY, 12),
    ];

    for &(cluster_id, expected_cmd1, min_len) in all_clusters {
        let is_addr_rsp = matches!(cluster_id, 0x8000 | 0x8001);

        // Case A: Truncated 2-byte OTA payload [TSN, Status=0x82] -> zero-padded to SWRA198 min_len
        let trunc_ota = [0x41u8, 0x82];
        let frames = inject_remote_zdo(
            &mut ncp, src_short, src_ieee, cluster_id, &trunc_ota, fc, now_us,
        );
        fc += 1;
        now_us += 1_000;
        let typed = frames
            .iter()
            .find(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Zdo
                    && f.cmd1 == expected_cmd1
            })
            .unwrap_or_else(|| {
                panic!("missing typed AREQ 0x{expected_cmd1:02X} for cluster 0x{cluster_id:04X}")
            });
        assert_eq!(
            typed.payload.len(),
            min_len,
            "truncated cluster 0x{cluster_id:04X} must pad to SWRA198 min_len {min_len}"
        );
        if is_addr_rsp {
            assert_eq!(typed.payload[0], 0x82);
            assert!(typed.payload[1..].iter().all(|&b| b == 0));
        } else {
            assert_eq!(&typed.payload[0..2], &src_short.to_le_bytes());
            assert_eq!(typed.payload[2], 0x82);
            assert!(typed.payload[3..].iter().all(|&b| b == 0));
        }
        // Unregistered callback -> no ZDO_MSG_CB_INCOMING
        assert!(!frames.iter().any(|f| f.cmd1 == zdo_cmd::MSG_CB_INCOMING));

        // Case B: Minimal valid + Max-size payload
        let max_body_len = if is_addr_rsp { 13 + 2 * 4 } else { 40 };
        let mut ota = Vec::with_capacity(1 + max_body_len);
        ota.push(0x77); // TSN
        if is_addr_rsp {
            ota.push(0x00); // Status
            ota.extend_from_slice(&src_ieee.to_le_bytes());
            ota.extend_from_slice(&src_short.to_le_bytes());
            ota.push(0x09); // OTA byte 11: NumAssocDev (deliberately > 4 entries present -> must clamp to 4!)
            ota.push(0x03); // OTA byte 12: StartIndex
            for k in 0..4u16 {
                ota.extend_from_slice(&(0x5000 + k).to_le_bytes());
            }
        } else {
            for b in 0..max_body_len {
                ota.push((b as u8).wrapping_mul(3).wrapping_add(1));
            }
        }

        let frames = inject_remote_zdo(&mut ncp, src_short, src_ieee, cluster_id, &ota, fc, now_us);
        fc += 1;
        now_us += 1_000;
        let typed = frames
            .iter()
            .find(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Zdo
                    && f.cmd1 == expected_cmd1
            })
            .unwrap();

        if is_addr_rsp {
            assert_eq!(typed.payload.len(), 13 + 8);
            assert_eq!(typed.payload[0], 0x00);
            assert_eq!(&typed.payload[1..9], &src_ieee.to_le_bytes());
            assert_eq!(&typed.payload[9..11], &src_short.to_le_bytes());
            assert_eq!(typed.payload[11], 0x03, "MT byte 11 must be StartIndex");
            assert_eq!(
                typed.payload[12], 0x04,
                "MT byte 12 NumAssocDev must clamp to available 4 entries"
            );
            assert_eq!(&typed.payload[13..21], &ota[14..22]);
        } else {
            assert_eq!(&typed.payload[0..2], &src_short.to_le_bytes());
            let mut expected = ota[1..].to_vec();
            let total = typed.payload.len();
            match expected_cmd1 {
                zdo_cmd::MGMT_NWK_DISC_RSP => {
                    expected[3] = expected[3].min(((total - 6) / 12) as u8);
                }
                zdo_cmd::MGMT_LQI_RSP => {
                    expected[3] = expected[3].min(((total - 6) / 22) as u8);
                }
                zdo_cmd::MGMT_RTG_RSP => {
                    expected[3] = expected[3].min(((total - 6) / 5) as u8);
                }
                zdo_cmd::MGMT_BIND_RSP => {
                    expected[3] = 0;
                }
                _ => {}
            }
            assert_eq!(&typed.payload[2..], expected.as_slice());
        }
    }

    // Specific ZDO_MSG_CB_REGISTER(0x8005) -> emits 0x45FF ONLY for 0x8005, not 0x8004
    let _ = send_znp(
        &mut ncp,
        &ZdoMsgCbRegisterReq { cluster_id: 0x8005 }.to_frame(),
        now_us,
    );
    now_us += 1_000;

    let f_hit = inject_remote_zdo(
        &mut ncp,
        src_short,
        src_ieee,
        0x8005,
        &[0x99, 0x00, 0x56, 0x34, 0x01, 0x01],
        fc,
        now_us,
    );
    fc += 1;
    now_us += 1_000;
    let cb_hit = f_hit
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
        .expect("expected ZDO_MSG_CB_INCOMING for registered 0x8005");
    let decoded_cb = ZdoMsgCbIncoming::decode(&cb_hit.payload).unwrap();
    assert_eq!(decoded_cb.src_addr, src_short);
    assert_eq!(decoded_cb.cluster_id, 0x8005);
    assert_eq!(decoded_cb.seq_num, 0x99);
    assert_eq!(decoded_cb.data, vec![0x00, 0x56, 0x34, 0x01, 0x01]);

    let f_miss = inject_remote_zdo(
        &mut ncp,
        src_short,
        src_ieee,
        0x8004,
        &[0x9A, 0x00],
        fc,
        now_us,
    );
    fc += 1;
    now_us += 1_000;
    assert!(!f_miss.iter().any(|f| f.cmd1 == zdo_cmd::MSG_CB_INCOMING));

    // Remove 0x8005 -> stops emitting 0x45FF
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MSG_CB_REMOVE,
            0x8005u16.to_le_bytes().to_vec(),
        ),
        now_us,
    );
    now_us += 1_000;
    let f_after_rm = inject_remote_zdo(
        &mut ncp,
        src_short,
        src_ieee,
        0x8005,
        &[0x9B, 0x00],
        fc,
        now_us,
    );
    fc += 1;
    now_us += 1_000;
    assert!(!f_after_rm
        .iter()
        .any(|f| f.cmd1 == zdo_cmd::MSG_CB_INCOMING));

    // Wildcard 0xFFFF -> emits 0x45FF for BOTH mapped (0x8021) AND unmapped (0x8039) clusters
    let _ = send_znp(
        &mut ncp,
        &ZdoMsgCbRegisterReq { cluster_id: 0xFFFF }.to_frame(),
        now_us,
    );
    now_us += 1_000;
    for cl in [0x8021u16, 0x8039u16] {
        let frames = inject_remote_zdo(
            &mut ncp,
            src_short,
            src_ieee,
            cl,
            &[0xAB, 0x00, 0xEE],
            fc,
            now_us,
        );
        fc += 1;
        now_us += 1_000;
        let cb = frames
            .iter()
            .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
            .unwrap_or_else(|| {
                panic!("wildcard 0xFFFF must emit ZDO_MSG_CB_INCOMING for 0x{cl:04X}")
            });
        let parsed = ZdoMsgCbIncoming::decode(&cb.payload).unwrap();
        assert_eq!(parsed.cluster_id, cl);
        assert_eq!(parsed.seq_num, 0xAB);
        assert_eq!(parsed.data, vec![0x00, 0xEE]);
    }
}

// ===========================================================================
// AREA 3 TESTS: 4-Way Address, Group & Source-Route Table-Mirror Invariant Checker
// ===========================================================================

#[test]
fn four_way_table_mirror_multi_device_churn_lifecycle() {
    let mut ncp = form_test_network();
    let mut checker = TableMirrorInvariantChecker::new();
    let mut now_us = 20_000u64;

    let dev_a_old = 0x4101u16;
    let dev_a_new = 0x4199u16;
    let dev_a_ieee = 0x0015_8D00_7777_000Au64;

    let dev_b_short = 0x4102u16;
    let dev_b_ieee = 0x0015_8D00_7777_000Bu64;

    let dev_c_short = 0x4103u16;
    let dev_c_ieee = 0x0015_8D00_7777_000Cu64;

    checker.track_ieee(dev_a_ieee);
    checker.track_ieee(dev_b_ieee);
    checker.track_ieee(dev_c_ieee);

    let mut fc_a = 1u32;
    let mut fc_b = 1u32;
    let mut fc_c = 1u32;

    // Register local coordinator endpoints 1 and 11, and join local coordinator groups:
    // Group 0x1001 on BOTH EP 1 and EP 11; Group 0x1002 on EP 1 only.
    for ep in [1u8, 11u8] {
        let _ = send_znp(
            &mut ncp,
            &AfRegisterReq {
                endpoint: ep,
                app_prof_id: PROFILE_HA,
                app_device_id: 0x0005,
                app_dev_ver: 0,
                latency_req: 0,
                in_clusters: vec![CLUSTER_ON_OFF, CLUSTER_GROUPS],
                out_clusters: vec![CLUSTER_ON_OFF],
            }
            .to_frame(),
            now_us,
        );
    }
    for (ep, gid) in [(1u8, 0x1001u16), (11u8, 0x1001u16), (1u8, 0x1002u16)] {
        let _ = send_znp(
            &mut ncp,
            &ZdoExtAddGroupReq {
                endpoint: ep,
                group_id: gid,
                group_name: vec![],
            }
            .to_frame(),
            now_us,
        );
    }
    now_us += 1_000;

    // STEP 1: Join devices A, B, C via Device_annce
    let pan_id = ncp.server().pan_id();
    for (short, ieee, fc) in [
        (dev_a_old, dev_a_ieee, &mut fc_a),
        (dev_b_short, dev_b_ieee, &mut fc_b),
        (dev_c_short, dev_c_ieee, &mut fc_c),
    ] {
        ncp.host_mut()
            .unwrap()
            .import_backup_device(short, ieee, None);
        let sp = build_device_annce_spinel(pan_id, short, ieee, 0x8E, *fc);
        *fc += 1;
        ncp.feed_spinel_frame(&sp, now_us).unwrap();
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        now_us += 1_000;
    }
    checker.assert_all(
        &mut ncp,
        "after-join",
        Some((dev_b_short, dev_b_ieee, 0x1001, fc_b)),
        now_us,
    );
    fc_b += 1;
    now_us += 1_000;

    // STEP 2: ZCL AddGroup on EP1 (clean) & EP11 (taints group 0x1001)
    // ZCL AddGroup payload: [frame_ctrl=0x01, seq, cmd_id=0x00, group_id_lo, group_id_hi, name_len=0]
    let send_add_group =
        |ncp: &mut ZigbeeNcp<InMemoryNvStore>, dst: u16, dst_ep: u8, gid: u16, tid: u8, ts: u64| {
            let g = gid.to_le_bytes();
            let _ = send_znp(
                ncp,
                &AfDataRequest {
                    dst_addr: dst,
                    dst_endpoint: dst_ep,
                    src_endpoint: 1,
                    cluster_id: CLUSTER_GROUPS,
                    trans_id: tid,
                    options: 0x00,
                    radius: 30,
                    data: vec![0x01, tid, 0x00, g[0], g[1], 0x00],
                }
                .to_frame(),
                ts,
            );
            let _ = ncp.drain_spinel_tx();
        };

    // Add A to 0x1002 EP1 (clean group)
    send_add_group(&mut ncp, dev_a_old, 1, 0x1002, 0x20, now_us);
    checker.record_add_group(0x1002, dev_a_old, 1);
    checker.assert_all(
        &mut ncp,
        "after-addgroup-A-0x1002-ep1",
        Some((dev_b_short, dev_b_ieee, 0x1002, fc_b)),
        now_us,
    );
    fc_b += 1;
    now_us += 1_000;

    // Add A to 0x1001 EP1 (clean so far)
    send_add_group(&mut ncp, dev_a_old, 1, 0x1001, 0x21, now_us);
    checker.record_add_group(0x1001, dev_a_old, 1);
    checker.assert_all(&mut ncp, "after-addgroup-A-0x1001-ep1", None, now_us);
    now_us += 1_000;

    // Add B to 0x1001 EP11 -> taints group 0x1001 in StormShaper!
    // B must NOT be in StormShaper, A remains in StormShaper via clean group 0x1002.
    send_add_group(&mut ncp, dev_b_short, 11, 0x1001, 0x22, now_us);
    checker.record_add_group(0x1001, dev_b_short, 11);
    checker.assert_all(
        &mut ncp,
        "after-addgroup-B-0x1001-ep11-taint",
        Some((dev_c_short, dev_c_ieee, 0x1001, fc_c)),
        now_us,
    );
    fc_c += 1;
    now_us += 1_000;

    // STEP 3: Route Record (0x05) for A via relay C (primary) + backup via [B, C]
    let rr_backup = build_route_record_spinel(
        pan_id,
        dev_a_old,
        dev_c_short,
        dev_c_ieee,
        &[dev_b_short, dev_c_short],
        fc_c,
    );
    fc_c += 1;
    ncp.feed_spinel_frame(&rr_backup, now_us).unwrap();
    let _ = ncp.drain_znp_tx();
    now_us += 1_000;

    let rr_primary = build_route_record_spinel(
        pan_id,
        dev_a_old,
        dev_c_short,
        dev_c_ieee,
        &[dev_c_short],
        fc_c,
    );
    ncp.feed_spinel_frame(&rr_primary, now_us).unwrap();
    let rr_znp = decode_znp(&ncp.drain_znp_tx());
    assert!(
        rr_znp.iter().any(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::SRC_RTG_IND
        }),
        "Route Record must emit ZDO_SRC_RTG_IND"
    );
    assert_eq!(
        ncp.host().unwrap().source_routes().get_relays(dev_a_old),
        Some(&[dev_c_short][..])
    );
    checker.assert_all(&mut ncp, "after-route-record", None, now_us);
    now_us += 1_000;

    // STEP 4: AF_DATA_REQUEST_SRC_RTG + NO_ACK failover (1st NO_ACK promotes healthy backup [B, C])
    ncp.set_ot_stream_raw_meta(true);
    for attempt in 0..1u8 {
        let req_frame = if attempt == 0 {
            AfDataRequestSrcRtg {
                dst_addr: dev_a_old,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 0x30 + attempt,
                options: 0x00,
                radius: 30,
                relay_list: vec![dev_c_short],
                data: vec![0x01, 0x30 + attempt, 0x01],
            }
            .to_frame()
        } else {
            AfDataRequest {
                dst_addr: dev_a_old,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 0x30 + attempt,
                options: 0x00,
                radius: 30,
                data: vec![0x01, 0x30 + attempt, 0x01],
            }
            .to_frame()
        };
        let _ = send_znp(&mut ncp, &req_frame, now_us);
        let spinel_frames = ncp.drain_spinel_tx();
        for raw in &spinel_frames {
            if let Ok(sp) = decode_spinel_frame(raw) {
                if sp.prop == Some(SpinelProp::StreamRaw) && sp.header.tid != 0 {
                    let no_ack = build_spinel_last_status(sp.header.tid, SPINEL_STATUS_NO_ACK);
                    ncp.feed_spinel_frame(&no_ack, now_us + 50_000).unwrap();
                }
            }
        }
        let _ = ncp.drain_znp_tx();
        now_us += 200_000;
    }
    ncp.set_ot_stream_raw_meta(false);
    // After 2+ consecutive NO_ACK strikes, primary route [C] should fail over to backup [B, C]
    assert_eq!(
        ncp.host().unwrap().source_routes().get_relays(dev_a_old),
        Some(&[dev_b_short, dev_c_short][..]),
        "NO_ACK failover should promote backup source route [B, C]"
    );
    checker.assert_all(&mut ncp, "after-src-rtg-no-ack-failover", None, now_us);
    now_us += 1_000;

    // STEP 5: TC Rejoin of A with NEW short address dev_a_new + Device_annce
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_a_new, dev_a_ieee, None);
    let annce_new = build_device_annce_spinel(pan_id, dev_a_new, dev_a_ieee, 0x8E, fc_a);
    fc_a += 1;
    ncp.feed_spinel_frame(&annce_new, now_us).unwrap();
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    // Stale old short dev_a_old is pruned from groups on address reassignment
    checker.record_remove_short_from_all_groups(dev_a_old);
    assert_eq!(
        ncp.host().unwrap().ieee_to_short(dev_a_ieee),
        Some(dev_a_new)
    );
    assert_eq!(ncp.host().unwrap().short_to_ieee(dev_a_old), None);
    checker.assert_all(&mut ncp, "after-tc-rejoin-new-short", None, now_us);
    now_us += 1_000;

    // STEP 6a: Re-add dev_a_new to clean group 0x1002, queue an in-flight unicast with
    // AF_ACK_REQUEST (0x10), then trigger Leave(rejoin=true):
    // MUST preserve group membership while purging queued unicasts & emitting AF_DATA_CONFIRM!
    send_add_group(&mut ncp, dev_a_new, 1, 0x1002, 0x40, now_us);
    checker.record_add_group(0x1002, dev_a_new, 1);
    checker.assert_all(&mut ncp, "before-leave-rejoin-true", None, now_us);
    now_us += 1_000;

    // Queue unicast AF_DATA_REQUEST with AF_ACK_REQUEST (0x10) so it stays in-flight/queued
    let ack_rsp = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: dev_a_new,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x55,
            options: 0x10, // AF_ACK_REQUEST
            radius: 30,
            data: vec![0x01, 0x55, 0x01],
        }
        .to_frame(),
        now_us,
    );
    assert_eq!(
        ack_rsp.len(),
        1,
        "AF_ACK_REQUEST must defer AF_DATA_CONFIRM"
    );
    let _ = ncp.drain_spinel_tx();
    now_us += 50_000;

    // Inject OTA NWK Leave(rejoin=true) from dev_a_new
    let leave_rejoin_sp = build_nwk_leave_spinel(pan_id, dev_a_new, dev_a_ieee, true, false, fc_a);
    ncp.feed_spinel_frame(&leave_rejoin_sp, now_us).unwrap();
    let leave_rejoin_znp = decode_znp(&ncp.drain_znp_tx());
    let _ = ncp.drain_spinel_tx();

    // Spec invariant: rejoin=true preserves groups...
    assert!(
        ncp.host().unwrap().is_in_registered_group(dev_a_new),
        "Leave(rejoin=true) MUST preserve group membership in StormShaper"
    );
    // ...while purging queued/in-flight unicasts and emitting AF_DATA_CONFIRM!
    let canceled_confirm = leave_rejoin_znp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
        })
        .map(|f| AfDataConfirm::decode(&f.payload).unwrap());
    assert!(
        canceled_confirm.is_some_and(|c| c.trans_id == 0x55),
        "Leave(rejoin=true) MUST purge queued/in-flight unicast and emit AF_DATA_CONFIRM(trans_id=0x55); got {leave_rejoin_znp:?}"
    );
    checker.assert_all(&mut ncp, "after-leave-rejoin-true", None, now_us);
    now_us += 1_000;

    // STEP 6b: Mgmt_Leave(rejoin=false) -> purges ALL 4 tables!
    // Seed a source route for dev_a_new first so we verify route purge too
    ncp.host_mut()
        .unwrap()
        .seed_source_route(dev_a_new, &[dev_c_short], now_us);
    let mut mgmt_leave_payload = vec![0x00, 0x00]; // DstAddr = coordinator
    mgmt_leave_payload.extend_from_slice(&dev_a_ieee.to_le_bytes());
    mgmt_leave_payload.push(0x00); // rejoin=false, remove_children=false
    let leave_false_rsp = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LEAVE_REQ, mgmt_leave_payload),
        now_us,
    );
    assert!(leave_false_rsp.iter().any(|f| {
        f.cmd_type == MtCmdType::Areq
            && f.subsys == MtSubsys::Zdo
            && f.cmd1 == zdo_cmd::MGMT_LEAVE_RSP
            && f.payload == vec![0x00, 0x00, 0x00]
    }));
    let _ = ncp.drain_spinel_tx();
    checker.record_remove_short_from_all_groups(dev_a_new);

    // Assert ALL 4 tables purged for dev_a_new / dev_a_ieee
    assert_eq!(ncp.host().unwrap().ieee_to_short(dev_a_ieee), None);
    assert_eq!(ncp.host().unwrap().short_to_ieee(dev_a_new), None);
    assert_eq!(
        ncp.host().unwrap().source_routes().get_relays(dev_a_new),
        None
    );
    assert!(!ncp.host().unwrap().is_in_registered_group(dev_a_new));
    assert!(!ncp.server().assoc_devices().contains(&dev_a_new));
    checker.assert_all(&mut ncp, "after-leave-rejoin-false", None, now_us);
    now_us += 1_000;

    // STEP 7: SYS_RESET_REQ + restore
    ncp.flush_persistence(now_us);
    let _ = send_znp(
        &mut ncp,
        &SysResetReq { reset_type: 0x01 }.to_frame(),
        now_us,
    );
    now_us += 10_000;
    let _ = send_znp(
        &mut ncp,
        &ZdoStartupFromAppReq { start_delay: 100 }.to_frame(),
        now_us,
    );
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    now_us += 10_000;

    // After soft reset + restore, B and C remain mapped consistently, A stays purged,
    // and group/address/fan-out invariants hold!
    assert_eq!(ncp.host().unwrap().ieee_to_short(dev_a_ieee), None);
    assert_eq!(
        ncp.host().unwrap().ieee_to_short(dev_b_ieee),
        Some(dev_b_short)
    );
    assert_eq!(
        ncp.host().unwrap().ieee_to_short(dev_c_ieee),
        Some(dev_c_short)
    );
    checker.assert_all(
        &mut ncp,
        "after-sys-reset-and-restore",
        Some((dev_b_short, dev_b_ieee, 0x1001, fc_b + 10)),
        now_us,
    );
}

#[test]
fn four_way_table_mirror_leave_rejoin_false_and_sys_reset_restore() {
    let mut ncp = form_test_network();
    let mut checker = TableMirrorInvariantChecker::new();
    let mut now_us = 20_000u64;

    let dev_a_short = 0x5101u16;
    let dev_a_ieee = 0x0015_8D00_8888_000Au64;
    let dev_b_short = 0x5102u16;
    let dev_b_ieee = 0x0015_8D00_8888_000Bu64;
    let dev_c_short = 0x5103u16;
    let dev_c_ieee = 0x0015_8D00_8888_000Cu64;

    checker.track_ieee(dev_a_ieee);
    checker.track_ieee(dev_b_ieee);
    checker.track_ieee(dev_c_ieee);

    // Register local EP 1 and EP 11, join local group 0x2001 on both EPs
    for ep in [1u8, 11u8] {
        let _ = send_znp(
            &mut ncp,
            &AfRegisterReq {
                endpoint: ep,
                app_prof_id: PROFILE_HA,
                app_device_id: 0x0005,
                app_dev_ver: 0,
                latency_req: 0,
                in_clusters: vec![CLUSTER_ON_OFF, CLUSTER_GROUPS],
                out_clusters: vec![CLUSTER_ON_OFF],
            }
            .to_frame(),
            now_us,
        );
        let _ = send_znp(
            &mut ncp,
            &ZdoExtAddGroupReq {
                endpoint: ep,
                group_id: 0x2001,
                group_name: vec![],
            }
            .to_frame(),
            now_us,
        );
    }

    let pan_id = ncp.server().pan_id();
    for (short, ieee) in [
        (dev_a_short, dev_a_ieee),
        (dev_b_short, dev_b_ieee),
        (dev_c_short, dev_c_ieee),
    ] {
        ncp.host_mut()
            .unwrap()
            .import_backup_device(short, ieee, None);
        let sp = build_device_annce_spinel(pan_id, short, ieee, 0x8E, 1);
        ncp.feed_spinel_frame(&sp, now_us).unwrap();
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        now_us += 1_000;
    }

    // Add A to clean EP1 group 0x2002 and seed a source route via C
    let g = 0x2002u16.to_le_bytes();
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: dev_a_short,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_GROUPS,
            trans_id: 0x01,
            options: 0x00,
            radius: 30,
            data: vec![0x01, 0x01, 0x00, g[0], g[1], 0x00],
        }
        .to_frame(),
        now_us,
    );
    let _ = ncp.drain_spinel_tx();
    checker.record_add_group(0x2002, dev_a_short, 1);
    ncp.host_mut()
        .unwrap()
        .seed_source_route(dev_a_short, &[dev_c_short], now_us);
    checker.assert_all(
        &mut ncp,
        "before-mgmt-leave-false",
        Some((dev_b_short, dev_b_ieee, 0x2001, 2)),
        now_us,
    );
    now_us += 1_000;

    // Mgmt_Leave(rejoin=false) -> purges all 4 tables
    let mut mgmt_leave = vec![0x00, 0x00];
    mgmt_leave.extend_from_slice(&dev_a_ieee.to_le_bytes());
    mgmt_leave.push(0x00);
    let rsp = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LEAVE_REQ, mgmt_leave),
        now_us,
    );
    assert!(rsp.iter().any(|f| {
        f.cmd_type == MtCmdType::Areq
            && f.subsys == MtSubsys::Zdo
            && f.cmd1 == zdo_cmd::MGMT_LEAVE_RSP
            && f.payload == vec![0x00, 0x00, 0x00]
    }));
    let _ = ncp.drain_spinel_tx();
    checker.record_remove_short_from_all_groups(dev_a_short);

    assert_eq!(ncp.host().unwrap().ieee_to_short(dev_a_ieee), None);
    assert_eq!(ncp.host().unwrap().short_to_ieee(dev_a_short), None);
    assert_eq!(
        ncp.host().unwrap().source_routes().get_relays(dev_a_short),
        None
    );
    assert!(!ncp.host().unwrap().is_in_registered_group(dev_a_short));
    assert!(!ncp.server().assoc_devices().contains(&dev_a_short));
    checker.assert_all(&mut ncp, "after-mgmt-leave-false", None, now_us);
    now_us += 1_000;

    // SYS_RESET_REQ + STARTUP_FROM_APP restore
    ncp.flush_persistence(now_us);
    let _ = send_znp(
        &mut ncp,
        &SysResetReq { reset_type: 0x01 }.to_frame(),
        now_us,
    );
    now_us += 10_000;
    let _ = send_znp(
        &mut ncp,
        &ZdoStartupFromAppReq { start_delay: 100 }.to_frame(),
        now_us,
    );
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    now_us += 10_000;

    assert_eq!(ncp.host().unwrap().ieee_to_short(dev_a_ieee), None);
    assert_eq!(
        ncp.host().unwrap().ieee_to_short(dev_b_ieee),
        Some(dev_b_short)
    );
    assert_eq!(
        ncp.host().unwrap().ieee_to_short(dev_c_ieee),
        Some(dev_c_short)
    );
    checker.assert_all(
        &mut ncp,
        "after-sys-reset-and-restore",
        Some((dev_b_short, dev_b_ieee, 0x2001, 20)),
        now_us,
    );
}
