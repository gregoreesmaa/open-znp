// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deep clause-by-clause conformance tests for TI Z-Stack Monitor and Test API
//! (`SWRA198` Rev 1.19, §§2–3) against `zigbee-znp`.
//!
//! Covers:
//! - §2.1–§2.2: MT RPC transport framing (SOF/LEN/CMD0/CMD1/FCS, all CmdTypes,
//!   all 32 subsystems, `MT_RPC_ERR` status codes, streaming resync).
//! - §3.8: `MT_SYS` (reset/startup options, ping, version, extaddr, tx power,
//!   stack tune, legacy OSAL NV & extended `SYS_NV_*` CRUD, aliasing, fault paths).
//! - §3.2: `MT_AF` (`AF_REGISTER`, `AF_DELETE`, `AF_DATA_REQUEST`,
//!   `AF_DATA_REQUEST_EXT`, `AF_DATA_REQUEST_SRC_RTG`, `AF_INTER_PAN_CTL`,
//!   confirm/incoming codecs).
//! - §3.12: `MT_ZDO` (every SREQ/SRSP/AREQ, local & remote queries, `BIND`/`UNBIND`
//!   all addr modes, `MGMT_*`, group table 0..=65, callback table 0..=65, `EXT_*`).
//! - §3.10 `MT_UTIL`, §3.13 `MT_APP_CNF`, §3.9 `MT_SAPI`, §3.14 `MT_GP`.

use std::collections::BTreeSet;

use zigbee_znp::commands::build_rpc_error;
use zigbee_znp::{
    af_cmd, app_cnf_cmd, bdb_mode, bdb_notif_mode, compute_fcs, gp_cmd, mt_cap, pack_key, rpc_err,
    sapi_cmd, sys_cmd, util_cmd, zdo_cmd, AfDataConfirm, AfDataRequest, AfDataRequestExt,
    AfDataRequestSrcRtg, AfDeleteReq, AfIncomingMsg, AfIncomingMsgExt, AfInterPanCtlReq,
    AfRegisterReq, AppCnfBdbAddInstallCodeReq, AppCnfBdbCommissioningNotification,
    AppCnfBdbSetChannelReq, AppCnfBdbSetJoinUsesInstallCodeKeyReq,
    AppCnfBdbSetTcRequireKeyExchangeReq, AppCnfBdbStartCommissioningReq, AssocDeviceTelemetry,
    CodecError, FrameError, GpDataIndRef, InMemoryNvStore, InterPanCtlCmd, MtCmdType, MtFrame,
    MtFrameDecoder, MtSubsys, NvStore, SapiReadConfigurationReq, SapiReadConfigurationRsp,
    SapiWriteConfigurationReq, SysGetExtAddrRsp, SysNvCreateReq, SysNvKeyReq, SysNvReadReq,
    SysNvReadRsp, SysNvUpdateReq, SysNvWriteReq, SysOsalNvDeleteReq, SysOsalNvItemInitReq,
    SysOsalNvLengthReq, SysOsalNvReadExtReq, SysOsalNvReadReq, SysOsalNvWriteExtReq,
    SysOsalNvWriteReq, SysPingRsp, SysResetInd, SysResetReq, SysSetExtAddrReq, SysSetTxPowerReq,
    SysStackTuneReq, SysVersionRsp, UtilAddrMgrExtAddrLookupReq, UtilAssocFindDeviceReq,
    UtilAssocFindDeviceRsp, UtilGetDeviceInfoRsp, UtilGetNvInfoRsp, UtilLedControlReq,
    ZdoDeviceState, ZdoEndDeviceAnnceInd, ZdoExtAddGroupReq, ZdoExtFindGroupRsp, ZdoExtNwkInfoRsp,
    ZdoExtRemoveGroupReq, ZdoLeaveInd, ZdoMgmtPermitJoinReq, ZdoMgmtPermitJoinRsp,
    ZdoMsgCbIncoming, ZdoMsgCbRegisterReq, ZdoPermitJoinInd, ZdoSrcRtgInd, ZdoStartupFromAppReq,
    ZdoStateChangeInd, ZdoTcDevInd, ZnpAction, ZnpOutput, ZnpServer, ZnpStatus, EX_ADDRMGR,
    EX_APS_KEY_DATA_TABLE, EX_BINDING_TABLE, EX_DEVICE_LIST, EX_LEGACY_ZNP,
    EX_NWK_SEC_MATERIAL_TABLE, EX_TCLK_IC_TABLE, EX_TCLK_TABLE, MAX_FRAME_LEN, MAX_PAYLOAD_LEN,
    MIN_FRAME_LEN, NV_APS_LINK_KEY_TABLE, NV_BDBNODEISONANETWORK, NV_CHANLIST, NV_EXTADDR,
    NV_EXTENDED_PAN_ID, NV_NIB, NV_NWKKEY, NV_NWK_ACTIVE_KEY_INFO, NV_NWK_ALTERN_KEY_INFO,
    NV_PANID, NV_PRECFGKEY, NV_SECURITY_LEVEL, NV_STARTUP_OPTION, NV_SYS_ID_ZSTACK,
    NV_ZNP_HAS_CONFIGURED_ZSTACK1, NV_ZNP_HAS_CONFIGURED_ZSTACK3, SOF,
};

const COORD_IEEE: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

fn new_server() -> ZnpServer<InMemoryNvStore> {
    ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE)
}

fn wire_dispatch<N: NvStore>(server: &mut ZnpServer<N>, frame: MtFrame) -> ZnpOutput {
    let encoded = frame.try_encode().expect("valid frame must encode");
    let mut dec = MtFrameDecoder::new();
    let decoded = dec.feed(&encoded);
    assert_eq!(decoded.len(), 1, "expected exactly one decoded frame");
    assert_eq!(decoded[0], frame);
    server.handle_frame(&decoded[0])
}

fn raw_wire_frame(len: u8, cmd0: u8, cmd1: u8, payload: &[u8]) -> Vec<u8> {
    let fcs = compute_fcs(len, cmd0, cmd1, payload);
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(SOF);
    out.push(len);
    out.push(cmd0);
    out.push(cmd1);
    out.extend_from_slice(payload);
    out.push(fcs);
    out
}

fn crc16_x25(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            if (crc & 0x0001) != 0 {
                crc = (crc >> 1) ^ 0x8408;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn register_endpoint<N: NvStore>(
    server: &mut ZnpServer<N>,
    endpoint: u8,
    profile: u16,
    in_clusters: Vec<u16>,
    out_clusters: Vec<u16>,
) -> u8 {
    let out = wire_dispatch(
        server,
        AfRegisterReq {
            endpoint,
            app_prof_id: profile,
            app_device_id: 0x0005,
            app_dev_ver: 0x01,
            latency_req: 0x00,
            in_clusters,
            out_clusters,
        }
        .to_frame(),
    );
    assert_eq!(out.responses.len(), 1);
    out.responses[0].payload[0]
}

/// Fault-injectable [`NvStore`] wrapper for testing NV I/O error handling paths.
#[derive(Clone, Default)]
struct FaultyNvStore {
    inner: InMemoryNvStore,
    fail_try_len: bool,
    fail_get: bool,
    fail_try_set: bool,
    fail_delete: bool,
    fail_keys: BTreeSet<u64>,
}

impl FaultyNvStore {
    fn new() -> Self {
        Self::default()
    }

    fn key_faulted(&self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.fail_keys.is_empty() || self.fail_keys.contains(&pack_key(sys_id, item_id, sub_id))
    }
}

impl NvStore for FaultyNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        if self.fail_get && self.key_faulted(sys_id, item_id, sub_id) {
            return None;
        }
        self.inner.get(sys_id, item_id, sub_id)
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        if self.fail_get && self.key_faulted(sys_id, item_id, sub_id) {
            return None;
        }
        self.inner.get_into(sys_id, item_id, sub_id, out)
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        self.inner.set(sys_id, item_id, sub_id, value);
    }

    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        if self.fail_try_set && self.key_faulted(sys_id, item_id, sub_id) {
            return false;
        }
        self.inner.try_set(sys_id, item_id, sub_id, value)
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        if self.fail_delete && self.key_faulted(sys_id, item_id, sub_id) {
            return false;
        }
        self.inner.delete(sys_id, item_id, sub_id)
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        if self.fail_try_len && self.key_faulted(sys_id, item_id, sub_id) {
            return None;
        }
        self.inner.len(sys_id, item_id, sub_id)
    }

    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        if self.fail_try_len && self.key_faulted(sys_id, item_id, sub_id) {
            return Err(());
        }
        self.inner.try_len(sys_id, item_id, sub_id)
    }
}

// ===========================================================================
// SECTION 1: MT RPC TRANSPORT (SWRA198 §2.1–§2.2)
// ===========================================================================

#[test]
fn swra198_2_1_1_sof_len_cmd0_cmd1_fcs_wire_layout_and_xor_zero_check() {
    let payload = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFE, 0xFF];
    let frame = MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, payload.clone());
    let wire = frame.try_encode().unwrap();

    assert_eq!(wire.len(), MIN_FRAME_LEN + payload.len());
    assert_eq!(wire[0], SOF);
    assert_eq!(wire[1], payload.len() as u8);
    assert_eq!(wire[2], MtCmdType::Sreq.as_u8() | MtSubsys::Af.as_u8());
    assert_eq!(wire[3], af_cmd::DATA_REQUEST);
    assert_eq!(&wire[4..4 + payload.len()], payload.as_slice());

    // SWRA198 §2.1.1: XOR from LEN through FCS inclusive must equal 0.
    let xor_all = wire[1..].iter().fold(0u8, |acc, &b| acc ^ b);
    assert_eq!(xor_all, 0);
}

#[test]
fn swra198_2_1_2_cmd_type_bits_7_5_all_eight_3bit_encodings() {
    assert_eq!(MtCmdType::from_cmd0(0x00), Some(MtCmdType::Poll));
    assert_eq!(MtCmdType::from_cmd0(0x20), Some(MtCmdType::Sreq));
    assert_eq!(MtCmdType::from_cmd0(0x40), Some(MtCmdType::Areq));
    assert_eq!(MtCmdType::from_cmd0(0x60), Some(MtCmdType::Srsp));

    // SWRA198 §2.1.2: types 4..=7 are reserved (0x80, 0xA0, 0xC0, 0xE0).
    for reserved_type in [0x80u8, 0xA0, 0xC0, 0xE0] {
        for subsys in 0u8..=31 {
            let cmd0 = reserved_type | subsys;
            assert_eq!(MtCmdType::from_cmd0(cmd0), None);
            let mut dec = MtFrameDecoder::new();
            let bad = raw_wire_frame(0, cmd0, 0x01, &[]);
            assert!(dec.feed(&bad).is_empty());
            assert!(dec.resync_count() >= 1);
        }
    }
}

#[test]
fn swra198_2_1_2_all_32_subsystems_0_to_31_roundtrip_and_dispatch() {
    let mut server = new_server();
    let supported = [0x01u8, 0x04, 0x05, 0x06, 0x07, 0x0F, 0x15];

    for raw in 0u8..=31 {
        let subsys = MtSubsys::from_u8(raw);
        assert_eq!(subsys.as_u8(), raw);
        assert_eq!(MtSubsys::from_cmd0(0x20 | raw), subsys);

        let frame = MtFrame::sreq(subsys, 0xFD, vec![]);
        let wire = frame.try_encode().unwrap();
        let mut dec = MtFrameDecoder::new();
        assert_eq!(dec.feed(&wire), vec![frame.clone()]);

        if !supported.contains(&raw) {
            // Unsupported SREQ subsystem must emit RpcError(SUBSYSTEM_NOT_SUPPORTED).
            let out = server.handle_frame(&frame);
            assert_eq!(out.responses.len(), 1);
            assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
            assert_eq!(out.responses[0].subsys, MtSubsys::RpcError);
            assert_eq!(out.responses[0].cmd1, 0x00);
            assert_eq!(
                out.responses[0].payload,
                vec![rpc_err::SUBSYSTEM_NOT_SUPPORTED, 0x20 | raw, 0xFD]
            );

            // Unsupported AREQ/POLL/SRSP must emit no SRSP.
            for ty in [MtCmdType::Poll, MtCmdType::Areq, MtCmdType::Srsp] {
                let non_sreq = MtFrame::new(ty, subsys, 0xFD, vec![]);
                let out_non = server.handle_frame(&non_sreq);
                assert!(out_non.responses.is_empty());
                assert!(out_non.actions.is_empty());
            }
        }
    }
}

#[test]
fn swra198_2_1_2_poll_frame_zero_len_subsys_0_cmd1_0_wire_roundtrip() {
    // SWRA198 §2.1.2: POLL has subsys=0, id=0, len=0.
    let wire = [SOF, 0x00, 0x00, 0x00, 0x00];
    let mut dec = MtFrameDecoder::new();
    let frames = dec.feed(&wire);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].cmd_type, MtCmdType::Poll);
    assert_eq!(frames[0].subsys, MtSubsys::RpcError);
    assert_eq!(frames[0].cmd1, 0x00);
    assert!(frames[0].payload.is_empty());

    let mut server = new_server();
    let out = server.handle_frame(&frames[0]);
    assert!(out.responses.is_empty());
    assert!(out.actions.is_empty());
}

#[test]
fn swra198_2_1_2_payload_length_boundaries_0_1_249_250_and_251_to_255_reject() {
    for len in [0usize, 1, 2, 127, 128, 249, MAX_PAYLOAD_LEN] {
        let payload: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(7)).collect();
        let frame = MtFrame::areq(MtSubsys::Af, af_cmd::INCOMING_MSG, payload);
        let wire = frame.try_encode().unwrap();
        assert_eq!(wire.len(), MIN_FRAME_LEN + len);
        let mut dec = MtFrameDecoder::new();
        assert_eq!(dec.feed(&wire), vec![frame]);
        assert_eq!(dec.bad_fcs_count(), 0);
        assert_eq!(dec.resync_count(), 0);
    }

    for invalid_len in 251usize..=255 {
        let frame = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![0xAA; invalid_len]);
        assert_eq!(
            frame.try_encode(),
            Err(FrameError::PayloadTooLong(invalid_len))
        );
        let mut buf = [0u8; 300];
        assert_eq!(
            frame.encode_into(&mut buf),
            Err(FrameError::PayloadTooLong(invalid_len))
        );

        let wire = raw_wire_frame(invalid_len as u8, 0x21, 0x01, &vec![0x00; invalid_len]);
        let mut dec = MtFrameDecoder::new();
        assert!(dec.feed(&wire).is_empty());
        assert!(dec.resync_count() >= 1);
    }
}

#[test]
fn swra198_2_1_2_infallible_encode_clamps_payload_above_250_with_valid_fcs() {
    let payload: Vec<u8> = (0..260u16).map(|i| (i & 0xFF) as u8).collect();
    let frame = MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, payload.clone());
    let wire = frame.encode();
    assert_eq!(wire.len(), MAX_FRAME_LEN);
    assert_eq!(wire[1], MAX_PAYLOAD_LEN as u8);

    let mut dec = MtFrameDecoder::new();
    let decoded = dec.feed(&wire);
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].payload, payload[..MAX_PAYLOAD_LEN]);
}

#[test]
fn swra198_2_1_2_encode_into_exact_and_minus_one_buffer_lengths() {
    for len in [0usize, 1, 16, MAX_PAYLOAD_LEN] {
        let frame = MtFrame::srsp(MtSubsys::Sys, sys_cmd::VERSION, vec![0x5A; len]);
        let req = frame.encoded_len();
        assert_eq!(req, MIN_FRAME_LEN + len);

        let mut short = vec![0u8; req - 1];
        assert_eq!(
            frame.encode_into(&mut short),
            Err(FrameError::BufferTooSmall {
                required: req,
                available: req - 1
            })
        );

        let mut exact = vec![0u8; req];
        assert_eq!(frame.encode_into(&mut exact), Ok(req));
        assert_eq!(exact, frame.try_encode().unwrap());

        let mut extra = vec![0xCC; req + 5];
        assert_eq!(frame.encode_into(&mut extra), Ok(req));
        assert_eq!(&extra[..req], exact.as_slice());
        assert_eq!(&extra[req..], &[0xCC; 5]);
    }
}

#[test]
fn swra198_2_1_1_fcs_corruption_every_byte_position_rejected() {
    let frame = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::EXT_NWK_INFO,
        vec![0x11, 0x22, 0x33, 0x44],
    );
    let valid = frame.try_encode().unwrap();

    // Flip every single bit of every byte from LEN (index 1) through FCS (last index).
    for pos in 1..valid.len() {
        for bit in 0..8u8 {
            let mut corrupted = valid.clone();
            corrupted[pos] ^= 1 << bit;
            // Ensure LEN stays <= 250 if we flipped LEN; if >250 it's rejected on LEN.
            let mut dec = MtFrameDecoder::new();
            let got = dec.feed(&corrupted);
            assert!(
                got.is_empty(),
                "corrupted byte {pos} bit {bit} unexpectedly decoded"
            );
            // Flipping LEN to a larger valid value (<= 250) leaves the decoder waiting for
            // more payload bytes; all other flips immediately trigger resync/bad-FCS.
            if pos != 1 || corrupted[1] > MAX_PAYLOAD_LEN as u8 || corrupted[1] <= valid[1] {
                assert!(dec.resync_count() >= 1, "pos={pos} bit={bit}");
            }
        }
    }
}

#[test]
fn swra198_2_1_1_resync_embedded_sof_in_cmd0_reserved_type_and_bad_fcs() {
    let good = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]);
    let good_wire = good.try_encode().unwrap();

    // Case 1: SOF followed by LEN=5, then reserved CMD0 = 0xFE (which is itself SOF!).
    // Replay must treat 0xFE as the start of `good`.
    let mut stream1 = vec![SOF, 0x05];
    stream1.extend_from_slice(&good_wire);
    let mut dec1 = MtFrameDecoder::new();
    assert_eq!(dec1.feed(&stream1), vec![good.clone()]);
    assert!(dec1.resync_count() >= 1);

    // Case 2: Valid header claiming LEN=6, payload embeds `good_wire` (5 B) + 1 byte,
    // followed by a bad FCS byte -> resync replay recovers `good`.
    let mut stream2 = vec![SOF, 0x06, 0x21, 0x02];
    stream2.extend_from_slice(&good_wire);
    stream2.push(0x00);
    let bad_fcs = compute_fcs(0x06, 0x21, 0x02, &stream2[4..10]) ^ 0xFF;
    stream2.push(bad_fcs);
    let mut dec2 = MtFrameDecoder::new();
    assert_eq!(dec2.feed(&stream2), vec![good]);
    assert_eq!(dec2.bad_fcs_count(), 1);
}

#[test]
fn swra198_2_1_1_streaming_decoder_all_chunk_sizes_and_zero_len_chunks() {
    let expected = vec![
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]),
        MtFrame::srsp(
            MtSubsys::Sys,
            sys_cmd::VERSION,
            vec![2, 1, 2, 7, 1, 1, 2, 3, 4],
        ),
        MtFrame::areq(MtSubsys::Af, af_cmd::INCOMING_MSG, vec![0xFE; 64]),
        MtFrame::sreq(MtSubsys::Util, util_cmd::GET_DEVICE_INFO, vec![]),
    ];
    let mut wire = Vec::new();
    for f in &expected {
        wire.extend_from_slice(&f.try_encode().unwrap());
    }

    for chunk_size in [1usize, 2, 3, 5, 7, 17, 64, 255, 1024] {
        let mut dec = MtFrameDecoder::new();
        let mut got = Vec::new();
        assert!(dec.feed(&[]).is_empty());
        for chunk in wire.chunks(chunk_size) {
            got.extend(dec.feed(chunk));
            assert!(dec.feed(&[]).is_empty());
        }
        assert_eq!(got, expected, "mismatch for chunk_size={chunk_size}");
        assert_eq!(dec.bad_fcs_count(), 0);
        assert_eq!(dec.resync_count(), 0);
    }
}

#[test]
fn swra198_2_1_2_rpc_err_all_four_status_codes_and_build_rpc_error() {
    assert_eq!(rpc_err::SUBSYSTEM_NOT_SUPPORTED, 0x01);
    assert_eq!(rpc_err::COMMAND_ID_NOT_SUPPORTED, 0x02);
    assert_eq!(rpc_err::INVALID_PARAMETER, 0x03);
    assert_eq!(rpc_err::INVALID_LENGTH, 0x04);

    for code in [
        rpc_err::SUBSYSTEM_NOT_SUPPORTED,
        rpc_err::COMMAND_ID_NOT_SUPPORTED,
        rpc_err::INVALID_PARAMETER,
        rpc_err::INVALID_LENGTH,
    ] {
        let f = build_rpc_error(code, 0x24, 0x99);
        assert_eq!(f.cmd_type, MtCmdType::Srsp);
        assert_eq!(f.subsys, MtSubsys::RpcError);
        assert_eq!(f.cmd1, 0x00);
        assert_eq!(f.payload, vec![code, 0x24, 0x99]);
        let wire = f.try_encode().unwrap();
        let mut dec = MtFrameDecoder::new();
        assert_eq!(dec.feed(&wire), vec![f]);
    }
}

#[test]
fn swra198_2_1_2_rpc_err_unsupported_cmd1_across_every_supported_subsystem() {
    let mut server = new_server();
    let subsystems = [
        MtSubsys::Sys,
        MtSubsys::Af,
        MtSubsys::Zdo,
        MtSubsys::Sapi,
        MtSubsys::Util,
        MtSubsys::AppCnf,
        #[cfg(feature = "green-power")]
        MtSubsys::Gp,
    ];
    for subsys in subsystems {
        let sreq = MtFrame::sreq(subsys, 0xFE, vec![0x01, 0x02]);
        let out = wire_dispatch(&mut server, sreq.clone());
        assert_eq!(out.responses.len(), 1);
        assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
        assert_eq!(out.responses[0].subsys, MtSubsys::RpcError);
        assert_eq!(
            out.responses[0].payload,
            vec![rpc_err::COMMAND_ID_NOT_SUPPORTED, sreq.cmd0(), 0xFE]
        );
        assert!(out.actions.is_empty());

        // AREQ with unknown cmd1 must not emit an SRSP.
        let areq = MtFrame::areq(subsys, 0xFE, vec![0x01]);
        let out_areq = wire_dispatch(&mut server, areq);
        assert!(out_areq.responses.is_empty());
        assert!(out_areq.actions.is_empty());
    }
}

#[test]
fn swra198_2_2_spec_example_sys_ping_req_and_rsp_exact_bytes() {
    // SWRA198 §2.2 exact examples:
    // SYS_PING SREQ: 0xFE 0x00 0x21 0x01 0x20
    // SYS_PING SRSP: 0xFE 0x02 0x61 0x01 0x11 0x00 0x73
    let req = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]);
    assert_eq!(
        req.try_encode().unwrap(),
        vec![0xFE, 0x00, 0x21, 0x01, 0x20]
    );

    let rsp = SysPingRsp {
        capabilities: 0x0011,
    }
    .to_frame();
    assert_eq!(
        rsp.try_encode().unwrap(),
        vec![0xFE, 0x02, 0x61, 0x01, 0x11, 0x00, 0x73]
    );
    assert_eq!(compute_fcs(0x02, 0x61, 0x01, &[0x11, 0x00]), 0x73);
}

#[test]
fn swra198_2_1_1_decoder_reset_mid_header_mid_payload_mid_fcs() {
    let partial_src = MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, vec![1, 2, 3, 4])
        .try_encode()
        .unwrap();
    let follow = MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![]);
    let follow_wire = follow.try_encode().unwrap();

    for cut in 1..partial_src.len() {
        let mut dec = MtFrameDecoder::new();
        assert!(dec.feed(&partial_src[..cut]).is_empty());
        dec.reset();
        assert_eq!(dec.feed(&follow_wire), vec![follow.clone()]);
        assert_eq!(dec.bad_fcs_count(), 0);
    }
}

// ===========================================================================
// SECTION 2: MT_SYS (SWRA198 §3.8)
// ===========================================================================

#[test]
fn swra198_3_8_1_1_sys_reset_req_hard_soft_empty_payload_and_reason_byte() {
    let mut server = new_server();
    assert_eq!(register_endpoint(&mut server, 1, 0x0104, vec![], vec![]), 0);
    let _ = wire_dispatch(
        &mut server,
        ZdoMsgCbRegisterReq { cluster_id: 0x8005 }.to_frame(),
    );
    let _ = wire_dispatch(
        &mut server,
        AppCnfBdbSetTcRequireKeyExchangeReq {
            require_key_exchange: true,
        }
        .to_frame(),
    );
    let _ = wire_dispatch(
        &mut server,
        AppCnfBdbSetJoinUsesInstallCodeKeyReq {
            join_uses_install_code_key: true,
        }
        .to_frame(),
    );
    let _ = server.set_network_formed(0x2222, COORD_IEEE, 20);

    // Hard reset (0x00) -> reason 0x00, clears volatile state.
    let out = wire_dispatch(&mut server, SysResetReq { reset_type: 0x00 }.to_frame());
    assert_eq!(out.responses.len(), 1);
    assert_eq!(out.responses[0].cmd_type, MtCmdType::Areq);
    assert_eq!(out.responses[0].subsys, MtSubsys::Sys);
    assert_eq!(out.responses[0].cmd1, sys_cmd::RESET_IND);
    let ind = SysResetInd::decode(&out.responses[0].payload).unwrap();
    assert_eq!(ind.reason, 0x00);
    assert_eq!(ind.transportrev, 2);
    assert_eq!(ind.product, 1);
    assert_eq!(
        out.actions,
        vec![ZnpAction::SoftReset {
            reset_type: 0x00,
            clear_config: false,
            clear_state: false,
        }]
    );
    assert!(server.endpoints().is_empty());
    assert!(server.zdo_callbacks().is_empty());
    assert!(server.tc_require_key_exchange());
    assert!(!server.join_uses_install_code_key());
    assert_eq!(server.device_state(), ZdoDeviceState::Hold);

    // Soft reset (0x01) -> reason 0x01.
    let out = wire_dispatch(&mut server, SysResetReq { reset_type: 0x01 }.to_frame());
    let ind = SysResetInd::decode(&out.responses[0].payload).unwrap();
    assert_eq!(ind.reason, 0x01);

    // Empty payload defaults to soft reset (0x01).
    let out = wire_dispatch(
        &mut server,
        MtFrame::areq(MtSubsys::Sys, sys_cmd::RESET_REQ, vec![]),
    );
    let ind = SysResetInd::decode(&out.responses[0].payload).unwrap();
    assert_eq!(ind.reason, 0x01);
    assert_eq!(
        out.actions,
        vec![ZnpAction::SoftReset {
            reset_type: 0x01,
            clear_config: false,
            clear_state: false,
        }]
    );
    assert_eq!(SysResetReq::decode(&[]), Err(CodecError::Truncated));
    assert_eq!(SysResetInd::decode(&[0; 5]), Err(CodecError::Truncated));
}

#[test]
fn swra198_3_8_1_1_sys_reset_req_startup_option_bits_0_1_both_and_high_bits() {
    // Bit 0 (0x01) = clear config only; Bit 1 (0x02) = clear state only; 0x03 = both; 0xFC = neither.
    let cases = [
        (0x00u8, false, false),
        (0x01, true, false),
        (0x02, false, true),
        (0x03, true, true),
        (0xFC, false, false),
    ];
    for (opt, expect_cfg, expect_state) in cases {
        let mut server = new_server();
        server.nv_mut().set_osal(NV_STARTUP_OPTION, &[opt]);
        server.nv_mut().set_osal(NV_PANID, &0x4455u16.to_le_bytes());
        server.nv_mut().set_osal(NV_PRECFGKEY, &[0x77; 16]);
        server
            .nv_mut()
            .set_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK3, &[0x55]);
        server
            .nv_mut()
            .set_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK1, &[0x55]);
        server.nv_mut().set_osal(NV_BDBNODEISONANETWORK, &[0x01]);
        server
            .nv_mut()
            .set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0, &[0xAA; 19]);
        server
            .nv_mut()
            .set(NV_SYS_ID_ZSTACK, EX_BINDING_TABLE, 1, &[0xBB; 14]);
        server
            .nv_mut()
            .set(NV_SYS_ID_ZSTACK, EX_DEVICE_LIST, 2, &[0xCC; 12]);
        server
            .nv_mut()
            .set(NV_SYS_ID_ZSTACK, EX_TCLK_IC_TABLE, 3, &[0xDD; 16]);
        server.register_device_addr([0x99; 8], 0x1234);

        let out = wire_dispatch(&mut server, SysResetReq { reset_type: 1 }.to_frame());
        assert_eq!(
            out.actions,
            vec![ZnpAction::SoftReset {
                reset_type: 1,
                clear_config: expect_cfg,
                clear_state: expect_state,
            }]
        );

        if expect_cfg || expect_state {
            assert_eq!(server.nv().get_osal(NV_STARTUP_OPTION), Some(vec![0x00]));
            assert_eq!(server.nv().get_osal(NV_BDBNODEISONANETWORK), None);
            assert_eq!(server.nv().get_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK3), None);
            assert_eq!(server.nv().get_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK1), None);
            assert_eq!(server.nv().get_osal(NV_NWKKEY), Some(vec![0u8; 21]));
        } else {
            assert_eq!(
                server.nv().get_osal(NV_BDBNODEISONANETWORK),
                Some(vec![0x01])
            );
        }

        if expect_cfg {
            assert_eq!(server.nv().get_osal(NV_PRECFGKEY), None);
            assert_eq!(server.nv().get_osal(NV_PANID), None);
        } else {
            assert_eq!(server.nv().get_osal(NV_PRECFGKEY), Some(vec![0x77; 16]));
            assert_eq!(
                server.nv().get_osal(NV_PANID),
                Some(0x4455u16.to_le_bytes().to_vec())
            );
        }

        if expect_state {
            assert!(server.assoc_devices().is_empty());
            assert_eq!(server.nv().get(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0), None);
            assert_eq!(server.nv().get(NV_SYS_ID_ZSTACK, EX_BINDING_TABLE, 1), None);
            assert_eq!(server.nv().get(NV_SYS_ID_ZSTACK, EX_DEVICE_LIST, 2), None);
            assert_eq!(server.nv().get(NV_SYS_ID_ZSTACK, EX_TCLK_IC_TABLE, 3), None);
        } else {
            assert_eq!(server.assoc_devices(), &[0x1234]);
            assert!(server
                .nv()
                .get(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0)
                .is_some());
        }
    }
}

#[test]
fn swra198_3_8_1_2_sys_ping_capabilities_bitmask_and_codec_truncation() {
    let mut server = new_server();
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]),
    );
    assert_eq!(out.responses.len(), 1);
    assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
    assert_eq!(out.responses[0].subsys, MtSubsys::Sys);
    assert_eq!(out.responses[0].cmd1, sys_cmd::PING);
    assert_eq!(out.responses[0].payload.len(), 2);

    let rsp = SysPingRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.capabilities, mt_cap::DEFAULT);
    assert_ne!(rsp.capabilities & mt_cap::SYS, 0);
    assert_ne!(rsp.capabilities & mt_cap::AF, 0);
    assert_ne!(rsp.capabilities & mt_cap::ZDO, 0);
    assert_ne!(rsp.capabilities & mt_cap::SAPI, 0);
    assert_ne!(rsp.capabilities & mt_cap::UTIL, 0);
    #[cfg(feature = "green-power")]
    assert_ne!(rsp.capabilities & mt_cap::GP, 0);
    #[cfg(not(feature = "green-power"))]
    assert_eq!(rsp.capabilities & mt_cap::GP, 0);
    assert_ne!(rsp.capabilities & mt_cap::APP_CNF, 0);

    assert_eq!(SysPingRsp::decode(&[]), Err(CodecError::Truncated));
    assert_eq!(SysPingRsp::decode(&[0x01]), Err(CodecError::Truncated));
}

#[test]
fn swra198_3_8_1_3_sys_version_5byte_and_9byte_variants_and_truncation() {
    let mut server = new_server();
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![]),
    );
    assert_eq!(out.responses[0].payload.len(), 9);
    let ver = SysVersionRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(ver, SysVersionRsp::zstack_3x0_default());

    // 5-byte variant (no revision)
    let short_ver = SysVersionRsp {
        transportrev: 2,
        product: 0,
        majorrel: 2,
        minorrel: 6,
        maintrel: 3,
        revision: None,
    };
    server.set_version(short_ver);
    let out5 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![]),
    );
    assert_eq!(out5.responses[0].payload.len(), 5);
    assert_eq!(
        SysVersionRsp::decode(&out5.responses[0].payload).unwrap(),
        short_ver
    );

    // Truncated 0..=4 bytes rejected; 6..=8 bytes accepted with revision=None.
    for len in 0..=4 {
        assert_eq!(
            SysVersionRsp::decode(&vec![0u8; len]),
            Err(CodecError::Truncated)
        );
    }
    for len in 5..=8 {
        assert_eq!(
            SysVersionRsp::decode(&vec![1u8; len]).unwrap().revision,
            None
        );
    }
}

#[test]
fn swra198_3_8_1_4_sys_set_extaddr_and_3_8_1_5_get_extaddr_boundaries() {
    let mut server = new_server();

    // Truncated 0..=7 bytes -> InvalidParam.
    for len in 0..=7 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::SET_EXTADDR, vec![0xAA; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert_eq!(server.ieee_addr(), COORD_IEEE);
    }

    // Valid 8-byte IEEE address.
    let new_ieee = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18];
    let out = wire_dispatch(
        &mut server,
        SysSetExtAddrReq { ext_addr: new_ieee }.to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.ieee_addr(), new_ieee);
    assert_eq!(server.nv().get_osal(NV_EXTADDR), Some(new_ieee.to_vec()));

    // SYS_GET_EXTADDR returns the updated 8-byte IEEE.
    let get_out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::GET_EXTADDR, vec![]),
    );
    let rsp = SysGetExtAddrRsp::decode(&get_out.responses[0].payload).unwrap();
    assert_eq!(rsp.ext_addr, new_ieee);
    assert_eq!(
        SysGetExtAddrRsp::decode(&[0; 7]),
        Err(CodecError::Truncated)
    );
}

#[test]
fn swra198_3_8_1_4_sys_set_extaddr_nv_write_failure_returns_nv_oper_failed() {
    let mut server = ZnpServer::new(FaultyNvStore::new(), COORD_IEEE);
    server.nv_mut().fail_try_set = true;

    let attempted = [0x99; 8];
    let out = wire_dispatch(
        &mut server,
        SysSetExtAddrReq {
            ext_addr: attempted,
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );
    assert_eq!(server.ieee_addr(), COORD_IEEE);
}

#[test]
fn swra198_3_8_1_10_sys_osal_nv_item_init_length_boundaries_and_statuses() {
    let mut server = new_server();

    // Payload len 0..=4 -> InvalidParam.
    for len in 0..=4 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_ITEM_INIT, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Declared init_len exceeds remaining payload -> InvalidParam.
    let bad_init = MtFrame::sreq(
        MtSubsys::Sys,
        sys_cmd::OSAL_NV_ITEM_INIT,
        vec![0x10, 0x04, 0x04, 0x00, 0x05, 0xAA, 0xBB],
    );
    let out = wire_dispatch(&mut server, bad_init);
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    // Fresh item with init_data shorter than item_len -> NvItemUninit (0x09) + zero-padded tail.
    let out = wire_dispatch(
        &mut server,
        SysOsalNvItemInitReq {
            id: 0x0401,
            item_len: 8,
            init_data: vec![0xDE, 0xAD],
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvItemUninit.as_u8()]
    );
    assert_eq!(
        server.nv().get_osal(0x0401),
        Some(vec![0xDE, 0xAD, 0, 0, 0, 0, 0, 0])
    );

    // Calling OSAL_NV_ITEM_INIT on an already-existing item returns Success (0x00) without overwriting.
    let out2 = wire_dispatch(
        &mut server,
        SysOsalNvItemInitReq {
            id: 0x0401,
            item_len: 8,
            init_data: vec![0xFF; 8],
        }
        .to_frame(),
    );
    assert_eq!(out2.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        server.nv().get_osal(0x0401),
        Some(vec![0xDE, 0xAD, 0, 0, 0, 0, 0, 0])
    );

    // Boundary lengths: 0, 256 (stack path), 257 (heap path), 4096 (max), 4097 (rejected).
    for (idx, len) in [
        (0x0410u16, 0u16),
        (0x0411, 256),
        (0x0412, 257),
        (0x0413, 4096),
    ] {
        let out = wire_dispatch(
            &mut server,
            SysOsalNvItemInitReq {
                id: idx,
                item_len: len,
                init_data: vec![],
            }
            .to_frame(),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::NvItemUninit.as_u8()]
        );
        assert_eq!(server.nv().len_osal(idx), Some(usize::from(len)));
    }

    let over = wire_dispatch(
        &mut server,
        SysOsalNvItemInitReq {
            id: 0x0414,
            item_len: 4097,
            init_data: vec![],
        }
        .to_frame(),
    );
    assert_eq!(
        over.responses[0].payload,
        vec![ZnpStatus::NvBadItemLen.as_u8()]
    );
    assert_eq!(server.nv().len_osal(0x0414), None);
}

#[test]
fn swra198_3_8_1_8_sys_osal_nv_read_boundaries_offset_and_248_cap() {
    let mut server = new_server();

    // Truncated 0..=2 bytes -> [InvalidParam, 0].
    for len in 0..=2 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_READ, vec![0; len]),
        );
        let rsp = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(rsp.status, ZnpStatus::InvalidParam.as_u8());
        assert!(rsp.value.is_empty());
    }

    // Missing item -> [NvOperFailed, 0].
    let miss = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: 0x0455,
            offset: 0,
        }
        .to_frame(),
    );
    let rsp = SysNvReadRsp::decode(&miss.responses[0].payload).unwrap();
    assert_eq!(rsp.status, ZnpStatus::NvOperFailed.as_u8());

    // 300-byte item: offset=0 clamps to 248 bytes; offset=255 returns 45 bytes.
    let big: Vec<u8> = (0..300u16).map(|i| (i & 0xFF) as u8).collect();
    server.nv_mut().set_osal(0x0456, &big);

    let r0 = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: 0x0456,
            offset: 0,
        }
        .to_frame(),
    );
    let rsp0 = SysNvReadRsp::decode(&r0.responses[0].payload).unwrap();
    assert_eq!(rsp0.status, ZnpStatus::Success.as_u8());
    assert_eq!(rsp0.value.len(), 248);
    assert_eq!(rsp0.value, big[..248]);

    let r255 = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: 0x0456,
            offset: 255,
        }
        .to_frame(),
    );
    let rsp255 = SysNvReadRsp::decode(&r255.responses[0].payload).unwrap();
    assert_eq!(rsp255.status, ZnpStatus::Success.as_u8());
    assert_eq!(rsp255.value, big[255..]);

    // Small 4-byte item: offset == 4 returns Success + empty; offset == 5 returns InvalidParam.
    server.nv_mut().set_osal(0x0457, &[1, 2, 3, 4]);
    let eq = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: 0x0457,
            offset: 4,
        }
        .to_frame(),
    );
    let rsp_eq = SysNvReadRsp::decode(&eq.responses[0].payload).unwrap();
    assert_eq!(rsp_eq.status, ZnpStatus::Success.as_u8());
    assert!(rsp_eq.value.is_empty());

    let gt = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: 0x0457,
            offset: 5,
        }
        .to_frame(),
    );
    let rsp_gt = SysNvReadRsp::decode(&gt.responses[0].payload).unwrap();
    assert_eq!(rsp_gt.status, ZnpStatus::InvalidParam.as_u8());
}

#[test]
fn swra198_3_8_1_9_sys_osal_nv_write_boundaries_and_partial_offset() {
    let mut server = new_server();

    // Truncated 0..=3 bytes -> InvalidParam.
    for len in 0..=3 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_WRITE, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Declared len > remaining payload -> InvalidParam.
    let bad = MtFrame::sreq(
        MtSubsys::Sys,
        sys_cmd::OSAL_NV_WRITE,
        vec![0x60, 0x04, 0x00, 0x04, 0xAA, 0xBB],
    );
    assert_eq!(
        wire_dispatch(&mut server, bad).responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    // Partial offset write & extension.
    assert_eq!(
        wire_dispatch(
            &mut server,
            SysOsalNvWriteReq {
                id: 0x0460,
                offset: 0,
                value: vec![1, 2, 3, 4],
            }
            .to_frame()
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(
        wire_dispatch(
            &mut server,
            SysOsalNvWriteReq {
                id: 0x0460,
                offset: 2,
                value: vec![0xAA, 0xBB, 0xCC],
            }
            .to_frame()
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(
        server.nv().get_osal(0x0460),
        Some(vec![1, 2, 0xAA, 0xBB, 0xCC])
    );

    // Writing NV_PANID / NV_CHANLIST / NV_EXTENDED_PAN_ID syncs server state.
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: 0x3456u16.to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(server.pan_id(), 0x3456);
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_CHANLIST,
            offset: 0,
            value: (1u32 << 20).to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(server.channel(), 20);
    let ext_pan = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_EXTENDED_PAN_ID,
            offset: 0,
            value: ext_pan.to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(server.extended_pan_id(), ext_pan);
}

#[test]
fn swra198_3_8_1_11_sys_osal_nv_delete_exists_uninit_bad_len_and_virtual() {
    let mut server = new_server();

    // Truncated 0..=3 bytes -> InvalidParam.
    for len in 0..=3 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_DELETE, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Missing item -> NvItemUninit (0x09).
    let out = wire_dispatch(
        &mut server,
        SysOsalNvDeleteReq {
            id: 0x0470,
            item_len: 4,
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvItemUninit.as_u8()]
    );

    // Existing item: wrong len -> NvBadItemLen (0x0C); exact len -> Success.
    server.nv_mut().set_osal(0x0470, &[1, 2, 3, 4]);
    for wrong_len in [0u16, 3, 5] {
        let out = wire_dispatch(
            &mut server,
            SysOsalNvDeleteReq {
                id: 0x0470,
                item_len: wrong_len,
            }
            .to_frame(),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::NvBadItemLen.as_u8()]
        );
    }
    let ok = wire_dispatch(
        &mut server,
        SysOsalNvDeleteReq {
            id: 0x0470,
            item_len: 4,
        }
        .to_frame(),
    );
    assert_eq!(ok.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.nv().len_osal(0x0470), None);

    // Virtual default NV_APS_LINK_KEY_TABLE (322 B): wrong len -> NvBadItemLen, exact -> Success, second -> NvItemUninit.
    let v_bad = wire_dispatch(
        &mut server,
        SysOsalNvDeleteReq {
            id: NV_APS_LINK_KEY_TABLE,
            item_len: 321,
        }
        .to_frame(),
    );
    assert_eq!(
        v_bad.responses[0].payload,
        vec![ZnpStatus::NvBadItemLen.as_u8()]
    );

    let v_ok = wire_dispatch(
        &mut server,
        SysOsalNvDeleteReq {
            id: NV_APS_LINK_KEY_TABLE,
            item_len: 322,
        }
        .to_frame(),
    );
    assert_eq!(v_ok.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let v_again = wire_dispatch(
        &mut server,
        SysOsalNvDeleteReq {
            id: NV_APS_LINK_KEY_TABLE,
            item_len: 322,
        }
        .to_frame(),
    );
    assert_eq!(
        v_again.responses[0].payload,
        vec![ZnpStatus::NvItemUninit.as_u8()]
    );
}

#[test]
fn swra198_3_8_1_12_sys_osal_nv_length_existing_missing_virtual_and_truncated() {
    let mut server = new_server();

    // Truncated 0, 1 bytes -> 0u16.
    for len in [0usize, 1] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_LENGTH, vec![0; len]),
        );
        assert_eq!(out.responses[0].payload, 0u16.to_le_bytes());
    }

    // Missing -> 0u16.
    let miss = wire_dispatch(&mut server, SysOsalNvLengthReq { id: 0x0480 }.to_frame());
    assert_eq!(miss.responses[0].payload, 0u16.to_le_bytes());

    // Virtual default NV_APS_LINK_KEY_TABLE -> 322u16.
    let virt = wire_dispatch(
        &mut server,
        SysOsalNvLengthReq {
            id: NV_APS_LINK_KEY_TABLE,
        }
        .to_frame(),
    );
    assert_eq!(virt.responses[0].payload, 322u16.to_le_bytes());

    // Seeded NV_EXTADDR -> 8u16; NV_NWKKEY -> 21u16.
    let ext = wire_dispatch(
        &mut server,
        SysOsalNvLengthReq { id: NV_EXTADDR }.to_frame(),
    );
    assert_eq!(ext.responses[0].payload, 8u16.to_le_bytes());
    let nwk = wire_dispatch(&mut server, SysOsalNvLengthReq { id: NV_NWKKEY }.to_frame());
    assert_eq!(nwk.responses[0].payload, 21u16.to_le_bytes());
}

#[test]
fn swra198_3_8_1_osal_nv_read_ext_and_write_ext_16bit_offsets_and_4096_boundary() {
    let mut server = new_server();

    // Truncated READ_EXT (0..=3) and WRITE_EXT (0..=4).
    for len in 0..=3 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_READ_EXT, vec![0; len]),
        );
        let rsp = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(rsp.status, ZnpStatus::InvalidParam.as_u8());
    }
    for len in 0..=4 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_WRITE_EXT, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Write up to exact 4096-byte boundary using 16-bit offset.
    let w_ok = wire_dispatch(
        &mut server,
        SysOsalNvWriteExtReq {
            id: 0x0490,
            offset: 4092,
            value: vec![0xDE, 0xAD, 0xBE, 0xEF],
        }
        .to_frame(),
    );
    assert_eq!(w_ok.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.nv().len_osal(0x0490), Some(4096));

    // Read back at offset 4092 (slow path >= 257).
    let r_ok = wire_dispatch(
        &mut server,
        SysOsalNvReadExtReq {
            id: 0x0490,
            offset: 4092,
        }
        .to_frame(),
    );
    let rsp = SysNvReadRsp::decode(&r_ok.responses[0].payload).unwrap();
    assert_eq!(rsp.status, ZnpStatus::Success.as_u8());
    assert_eq!(rsp.value, vec![0xDE, 0xAD, 0xBE, 0xEF]);

    // 4097-byte boundary -> NvBadItemLen.
    let w_over = wire_dispatch(
        &mut server,
        SysOsalNvWriteExtReq {
            id: 0x0490,
            offset: 4096,
            value: vec![0x01],
        }
        .to_frame(),
    );
    assert_eq!(
        w_over.responses[0].payload,
        vec![ZnpStatus::NvBadItemLen.as_u8()]
    );

    // Extreme u16 offset 65535 + 2 bytes -> NvBadItemLen.
    let w_huge = wire_dispatch(
        &mut server,
        SysOsalNvWriteExtReq {
            id: 0x0490,
            offset: u16::MAX,
            value: vec![0x01, 0x02],
        }
        .to_frame(),
    );
    assert_eq!(
        w_huge.responses[0].payload,
        vec![ZnpStatus::NvBadItemLen.as_u8()]
    );
}

#[test]
fn swra198_3_8_1_21_sys_set_tx_power_all_i8_boundaries_and_truncation() {
    let mut server = new_server();
    let empty = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::SET_TX_POWER, vec![]),
    );
    assert_eq!(
        empty.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    assert!(empty.actions.is_empty());

    for dbm in [i8::MIN, -20, -1, 0, 5, 20, i8::MAX] {
        let clamped = dbm.clamp(-20, 20);
        let out = wire_dispatch(&mut server, SysSetTxPowerReq { tx_power: dbm }.to_frame());
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(out.actions, vec![ZnpAction::SetTxPower { dbm: clamped }]);
        assert_eq!(server.tx_power(), clamped);
    }
}

#[test]
fn swra198_3_8_1_sys_stack_tune_op00_op01_op02_and_empty_payload() {
    let mut server = new_server();

    // Op 0x00 (STK_TX_PWR): updates tx_power, emits SetTxPower action, echoes value.
    let out0 = wire_dispatch(
        &mut server,
        SysStackTuneReq {
            operation: 0x00,
            value: 19,
        }
        .to_frame(),
    );
    assert_eq!(out0.responses[0].payload, vec![19u8]);
    assert_eq!(out0.actions, vec![ZnpAction::SetTxPower { dbm: 19 }]);
    assert_eq!(server.tx_power(), 19);

    // Op 0x01 (RxOnWhenIdle): Coordinator always reports 1 even when requesting 0; no action.
    let out1 = wire_dispatch(
        &mut server,
        SysStackTuneReq {
            operation: 0x01,
            value: 0,
        }
        .to_frame(),
    );
    assert_eq!(out1.responses[0].payload, vec![1u8]);
    assert!(out1.actions.is_empty());
    assert_eq!(server.tx_power(), 19);

    // Unknown op 0x02: echoes value, does not mutate tx_power, no action.
    let out2 = wire_dispatch(
        &mut server,
        SysStackTuneReq {
            operation: 0x02,
            value: -5,
        }
        .to_frame(),
    );
    assert_eq!(out2.responses[0].payload, vec![(-5i8) as u8]);
    assert!(out2.actions.is_empty());
    assert_eq!(server.tx_power(), 19);

    // Truncated (0 or 1 byte) returns current tx_power without panicking.
    for len in [0usize, 1] {
        let trunc = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::STACK_TUNE, vec![0; len]),
        );
        assert_eq!(trunc.responses[0].payload, vec![19u8]);
        assert!(trunc.actions.is_empty());
    }
}

#[test]
fn swra198_3_8_1_27_sys_nv_create_boundaries_duplicate_oversize_and_fault() {
    let mut server = ZnpServer::new(FaultyNvStore::new(), COORD_IEEE);

    // Truncated 0..=8 bytes -> InvalidParam.
    for len in 0..=8 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_CREATE, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Length 0 must be rejected with NvBadItemLen.
    let zero_out = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0020,
            sub_id: 1,
            length: 0,
        }
        .to_frame(),
    );
    assert_eq!(
        zero_out.responses[0].payload,
        vec![ZnpStatus::NvBadItemLen.as_u8()]
    );

    // Valid lengths: 1, 256 (static zeros), 257 (heap zeros), 4096 (max).
    for (sub_id, len) in [(2u16, 1u32), (3, 256), (4, 257), (5, 4096)] {
        let out = wire_dispatch(
            &mut server,
            SysNvCreateReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: 0x0020,
                sub_id,
                length: len,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(
            server.nv().get(NV_SYS_ID_ZSTACK, 0x0020, sub_id),
            Some(vec![0u8; len as usize])
        );
    }

    // Duplicate create -> NvOperFailed.
    let dup = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0020,
            sub_id: 2,
            length: 1,
        }
        .to_frame(),
    );
    assert_eq!(
        dup.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );

    // Oversize 4097 and u32::MAX -> NvBadItemLen.
    for bad_len in [4097u32, u32::MAX] {
        let over = wire_dispatch(
            &mut server,
            SysNvCreateReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: 0x0020,
                sub_id: 99,
                length: bad_len,
            }
            .to_frame(),
        );
        assert_eq!(
            over.responses[0].payload,
            vec![ZnpStatus::NvBadItemLen.as_u8()]
        );
    }

    // Fault injection: try_len error and try_set error both return NvOperFailed.
    server.nv_mut().fail_try_len = true;
    let f1 = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0020,
            sub_id: 100,
            length: 16,
        }
        .to_frame(),
    );
    assert_eq!(
        f1.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );
    server.nv_mut().fail_try_len = false;

    server.nv_mut().fail_try_set = true;
    let f2 = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0020,
            sub_id: 100,
            length: 16,
        }
        .to_frame(),
    );
    assert_eq!(
        f2.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );
}

#[test]
fn swra198_3_8_1_28_sys_nv_delete_existing_missing_virtual_and_fault() {
    let mut server = ZnpServer::new(FaultyNvStore::new(), COORD_IEEE);

    // Truncated 0..=4 bytes -> InvalidParam.
    for len in 0..=4 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_DELETE, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Missing non-virtual item -> NvOperFailed.
    let miss = wire_dispatch(
        &mut server,
        SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0099,
            sub_id: 0,
        }
        .to_frame(sys_cmd::NV_DELETE),
    );
    assert_eq!(
        miss.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );

    // Virtual EX_TCLK_TABLE sub 0 -> first delete succeeds (tombstoned), second -> NvOperFailed.
    let v1 = wire_dispatch(
        &mut server,
        SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 0,
        }
        .to_frame(sys_cmd::NV_DELETE),
    );
    assert_eq!(v1.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let v2 = wire_dispatch(
        &mut server,
        SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 0,
        }
        .to_frame(sys_cmd::NV_DELETE),
    );
    assert_eq!(
        v2.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );

    // Existing item with delete() fault -> NvOperFailed.
    server.nv_mut().set(NV_SYS_ID_ZSTACK, 0x0099, 1, &[1, 2]);
    server.nv_mut().fail_delete = true;
    let f = wire_dispatch(
        &mut server,
        SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0099,
            sub_id: 1,
        }
        .to_frame(sys_cmd::NV_DELETE),
    );
    assert_eq!(
        f.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );
}

#[test]
fn swra198_3_8_1_29_sys_nv_length_existing_missing_virtual_bounds_and_truncated() {
    let mut server = new_server();

    // Truncated 0..=4 bytes -> 0u32.
    for len in 0..=4 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_LENGTH, vec![0; len]),
        );
        assert_eq!(out.responses[0].payload, 0u32.to_le_bytes());
    }

    // Virtual table boundaries: last valid sub_id vs first out-of-range sub_id.
    let virtual_cases = [
        (EX_ADDRMGR, 0u16, 11u32),
        (EX_ADDRMGR, 63, 11),
        (EX_ADDRMGR, 64, 0),
        (EX_TCLK_TABLE, 0, 19),
        (EX_TCLK_TABLE, 63, 19),
        (EX_TCLK_TABLE, 64, 0),
        (EX_APS_KEY_DATA_TABLE, 0, 24),
        (EX_APS_KEY_DATA_TABLE, 63, 24),
        (EX_APS_KEY_DATA_TABLE, 64, 0),
        (EX_NWK_SEC_MATERIAL_TABLE, 0, 12),
        (EX_NWK_SEC_MATERIAL_TABLE, 1, 12),
        (EX_NWK_SEC_MATERIAL_TABLE, 2, 0),
    ];
    for (item_id, sub_id, expected_len) in virtual_cases {
        let out = wire_dispatch(
            &mut server,
            SysNvKeyReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id,
                sub_id,
            }
            .to_frame(sys_cmd::NV_LENGTH),
        );
        assert_eq!(
            out.responses[0].payload,
            expected_len.to_le_bytes(),
            "item_id={item_id:#06x} sub_id={sub_id}"
        );
    }
}

#[test]
fn swra198_3_8_1_30_sys_nv_read_boundaries_zero_len_offset_gt_len_and_248_cap() {
    let mut server = new_server();

    // Truncated 0..=7 bytes -> [InvalidParam, 0].
    for len in 0..=7 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_READ, vec![0; len]),
        );
        let rsp = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(rsp.status, ZnpStatus::InvalidParam.as_u8());
        assert!(rsp.value.is_empty());
    }

    // Seed 600-byte item to exercise both fast (<257) and slow (>=257) paths.
    let data: Vec<u8> = (0..600u16).map(|i| ((i * 13) & 0xFF) as u8).collect();
    server.nv_mut().set(NV_SYS_ID_ZSTACK, 0x0030, 1, &data);

    // Request len = 0 -> Success + 0 bytes.
    let r0 = wire_dispatch(
        &mut server,
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0030,
            sub_id: 1,
            offset: 10,
            len: 0,
        }
        .to_frame(),
    );
    let rsp0 = SysNvReadRsp::decode(&r0.responses[0].payload).unwrap();
    assert_eq!(rsp0.status, ZnpStatus::Success.as_u8());
    assert!(rsp0.value.is_empty());

    // Request len = 255 -> capped at 248 bytes.
    let r255 = wire_dispatch(
        &mut server,
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0030,
            sub_id: 1,
            offset: 0,
            len: 255,
        }
        .to_frame(),
    );
    let rsp255 = SysNvReadRsp::decode(&r255.responses[0].payload).unwrap();
    assert_eq!(rsp255.status, ZnpStatus::Success.as_u8());
    assert_eq!(rsp255.value, data[..248]);

    // Slow path at offset 300, len 255 -> capped at 248 bytes.
    let r300 = wire_dispatch(
        &mut server,
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0030,
            sub_id: 1,
            offset: 300,
            len: 255,
        }
        .to_frame(),
    );
    let rsp300 = SysNvReadRsp::decode(&r300.responses[0].payload).unwrap();
    assert_eq!(rsp300.status, ZnpStatus::Success.as_u8());
    assert_eq!(rsp300.value, data[300..548]);

    // Offset == len -> Success + 0 bytes; offset == len + 1 -> InvalidParam.
    let r_eq = wire_dispatch(
        &mut server,
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0030,
            sub_id: 1,
            offset: 600,
            len: 10,
        }
        .to_frame(),
    );
    assert_eq!(
        SysNvReadRsp::decode(&r_eq.responses[0].payload).unwrap(),
        SysNvReadRsp {
            status: ZnpStatus::Success.as_u8(),
            value: vec![]
        }
    );

    let r_gt = wire_dispatch(
        &mut server,
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0030,
            sub_id: 1,
            offset: 601,
            len: 1,
        }
        .to_frame(),
    );
    assert_eq!(
        SysNvReadRsp::decode(&r_gt.responses[0].payload)
            .unwrap()
            .status,
        ZnpStatus::InvalidParam.as_u8()
    );
}

#[test]
fn swra198_3_8_1_31_sys_nv_write_uninit_bounds_overflow_and_virtual_materialization() {
    let mut server = new_server();

    // Truncated 0..=7 bytes -> InvalidParam.
    for len in 0..=7 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_WRITE, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Uninitialized item -> NvItemUninit (0x09).
    let uninit = wire_dispatch(
        &mut server,
        SysNvWriteReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0040,
            sub_id: 1,
            offset: 0,
            value: vec![0xAA],
        }
        .to_frame(),
    );
    assert_eq!(
        uninit.responses[0].payload,
        vec![ZnpStatus::NvItemUninit.as_u8()]
    );

    // Writing to virtual item (EX_TCLK_TABLE sub 5) materializes it in NV.
    let v_write = wire_dispatch(
        &mut server,
        SysNvWriteReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 5,
            offset: 2,
            value: vec![0xDE, 0xAD],
        }
        .to_frame(),
    );
    assert_eq!(
        v_write.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    let stored = server.nv().get(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 5).unwrap();
    assert_eq!(stored.len(), 19);
    assert_eq!(&stored[2..4], &[0xDE, 0xAD]);

    // Offset + len > 4096 -> NvBadItemLen.
    let over = wire_dispatch(
        &mut server,
        SysNvWriteReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 5,
            offset: 4096,
            value: vec![0x01],
        }
        .to_frame(),
    );
    assert_eq!(
        over.responses[0].payload,
        vec![ZnpStatus::NvBadItemLen.as_u8()]
    );
}

#[test]
fn swra198_3_8_1_32_sys_nv_update_create_overwrite_osal_sync_and_fault() {
    let mut server = ZnpServer::new(FaultyNvStore::new(), COORD_IEEE);

    // Truncated 0..=5 bytes -> InvalidParam.
    for len in 0..=5 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_UPDATE, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Create + overwrite (grow and shrink).
    assert_eq!(
        wire_dispatch(
            &mut server,
            SysNvUpdateReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: 0x0050,
                sub_id: 7,
                value: vec![1, 2, 3, 4],
            }
            .to_frame()
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(
        wire_dispatch(
            &mut server,
            SysNvUpdateReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: 0x0050,
                sub_id: 7,
                value: vec![9, 8],
            }
            .to_frame()
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(
        server.nv().get(NV_SYS_ID_ZSTACK, 0x0050, 7),
        Some(vec![9, 8])
    );

    // Fault on try_set returns NvOperFailed and does NOT sync NV_PANID.
    let prev_pan = server.pan_id();
    server.nv_mut().fail_try_set = true;
    let f = wire_dispatch(
        &mut server,
        SysNvUpdateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_LEGACY_ZNP,
            sub_id: NV_PANID,
            value: 0xBEEFu16.to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(
        f.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );
    assert_eq!(server.pan_id(), prev_pan);
}

#[test]
fn swra198_3_8_nv_ex_legacy_znp_aliasing_across_all_six_sys_nv_cmds() {
    let mut server = new_server();
    let custom_osal_id = 0x04A0u16;

    // 1. NV_CREATE via EX_LEGACY_ZNP aliases to OSAL.
    assert_eq!(
        wire_dispatch(
            &mut server,
            SysNvCreateReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_LEGACY_ZNP,
                sub_id: custom_osal_id,
                length: 6,
            }
            .to_frame()
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(server.nv().len_osal(custom_osal_id), Some(6));

    // 2. NV_WRITE via EX_LEGACY_ZNP writes OSAL item.
    assert_eq!(
        wire_dispatch(
            &mut server,
            SysNvWriteReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_LEGACY_ZNP,
                sub_id: custom_osal_id,
                offset: 1,
                value: vec![0xAA, 0xBB, 0xCC],
            }
            .to_frame()
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::Success.as_u8()]
    );

    // 3. NV_LENGTH via EX_LEGACY_ZNP returns 6.
    assert_eq!(
        wire_dispatch(
            &mut server,
            SysNvKeyReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_LEGACY_ZNP,
                sub_id: custom_osal_id,
            }
            .to_frame(sys_cmd::NV_LENGTH)
        )
        .responses[0]
            .payload,
        6u32.to_le_bytes()
    );

    // 4. NV_READ via EX_LEGACY_ZNP reads OSAL item.
    let rd = wire_dispatch(
        &mut server,
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_LEGACY_ZNP,
            sub_id: custom_osal_id,
            offset: 0,
            len: 6,
        }
        .to_frame(),
    );
    assert_eq!(
        SysNvReadRsp::decode(&rd.responses[0].payload).unwrap(),
        SysNvReadRsp {
            status: ZnpStatus::Success.as_u8(),
            value: vec![0, 0xAA, 0xBB, 0xCC, 0, 0],
        }
    );

    // 5. NV_UPDATE via EX_LEGACY_ZNP replaces OSAL item.
    assert_eq!(
        wire_dispatch(
            &mut server,
            SysNvUpdateReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_LEGACY_ZNP,
                sub_id: custom_osal_id,
                value: vec![0x11, 0x22],
            }
            .to_frame()
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(server.nv().get_osal(custom_osal_id), Some(vec![0x11, 0x22]));

    // 6. NV_DELETE via EX_LEGACY_ZNP deletes OSAL item.
    assert_eq!(
        wire_dispatch(
            &mut server,
            SysNvKeyReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_LEGACY_ZNP,
                sub_id: custom_osal_id,
            }
            .to_frame(sys_cmd::NV_DELETE)
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(server.nv().len_osal(custom_osal_id), None);
}

#[test]
fn swra198_3_8_nv_fault_injection_reconcile_extaddr_and_nwk_cfg() {
    let persisted_ieee = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22];
    let persisted_ext_pan = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    let mut store = FaultyNvStore::new();
    store.inner.set_osal(NV_EXTADDR, &persisted_ieee);
    store.inner.set_osal(NV_PANID, &0x7788u16.to_le_bytes());
    store.inner.set_osal(NV_EXTENDED_PAN_ID, &persisted_ext_pan);
    store
        .inner
        .set_osal(NV_CHANLIST, &(1u32 << 25).to_le_bytes());
    store.fail_try_len = true;
    store.fail_get = true;

    let mut server = ZnpServer::new(store, COORD_IEEE);
    // While faulted, boot fell back to defaults without clobbering NV.
    assert_eq!(server.ieee_addr(), COORD_IEEE);
    assert!(!server.reconcile_extaddr());
    assert!(!server.reconcile_nwk_cfg());

    // Once fault clears, reconciliation restores persisted values from NV.
    server.nv_mut().fail_try_len = false;
    server.nv_mut().fail_get = false;
    assert!(server.reconcile_extaddr());
    assert!(server.reconcile_nwk_cfg());
    assert_eq!(server.ieee_addr(), persisted_ieee);
    assert_eq!(server.pan_id(), 0x7788);
    assert_eq!(server.extended_pan_id(), persisted_ext_pan);
    assert_eq!(server.channel(), 25);
}

// ===========================================================================
// SECTION 3: MT_AF (SWRA198 §3.2)
// ===========================================================================

#[test]
fn swra198_3_2_1_1_af_register_endpoint_range_0_to_255() {
    let mut server = new_server();

    // Endpoint 0 (ZDO) and 255 (broadcast) must be rejected with InvalidParam.
    for ep in [0u8, 255u8] {
        assert_eq!(
            register_endpoint(&mut server, ep, 0x0104, vec![], vec![]),
            ZnpStatus::InvalidParam.as_u8()
        );
        assert!(!server.endpoints().contains_key(&ep));
    }

    // Valid endpoints 1..=240 and 242 succeed once, and second registration returns DuplicateEntry (0xB8).
    // Reserved endpoints 241 and 243..=254 must be rejected with InvalidParam.
    let mut valid_count = 0usize;
    for ep in 1u8..=254 {
        if matches!(ep, 1..=240 | 242) {
            assert_eq!(
                register_endpoint(&mut server, ep, 0x0104, vec![0x0000], vec![0x0019]),
                ZnpStatus::Success.as_u8(),
                "ep={ep}"
            );
            assert_eq!(
                register_endpoint(&mut server, ep, 0x0104, vec![], vec![]),
                ZnpStatus::DuplicateEntry.as_u8(),
                "dup ep={ep}"
            );
            // Delete endpoint to stay within MAX_AF_ENDPOINTS (32) while exhaustively testing 1..=254.
            let del_out =
                server.handle_frame(&MtFrame::sreq(MtSubsys::Af, af_cmd::DELETE, vec![ep]));
            assert_eq!(
                del_out.responses[0].payload[0],
                ZnpStatus::Success.as_u8(),
                "del ep={ep}"
            );
            valid_count += 1;
        } else {
            assert_eq!(
                register_endpoint(&mut server, ep, 0x0104, vec![0x0000], vec![0x0019]),
                ZnpStatus::InvalidParam.as_u8(),
                "reserved ep={ep}"
            );
        }
    }
    assert_eq!(valid_count, 241);
    assert!(server.endpoints().is_empty());
}

#[test]
fn swra198_3_2_1_1_af_register_latency_req_and_cluster_list_boundaries() {
    let mut server = new_server();

    // Truncated payloads 0..=8 bytes -> InvalidParam.
    for len in 0..=8 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::REGISTER, vec![0x01; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Declared num_in_clusters exceeds remaining bytes -> InvalidParam.
    let bad_in = vec![1, 0x04, 0x01, 0x05, 0x00, 0, 0, 2, 0x00, 0x00];
    assert_eq!(
        wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::REGISTER, bad_in)
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    // Declared num_out_clusters exceeds remaining bytes -> InvalidParam.
    let bad_out = vec![1, 0x04, 0x01, 0x05, 0x00, 0, 0, 0, 2, 0x19, 0x00];
    assert_eq!(
        wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::REGISTER, bad_out)
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    // SWRA198 §3.2.1.1: latency_req 0x00, 0x01, 0x02; 0 clusters (9 B) and 16+16 clusters (73 B = 0x49).
    for (idx, lat) in [0x00u8, 0x01, 0x02].into_iter().enumerate() {
        let ep = (idx + 1) as u8;
        let req = AfRegisterReq {
            endpoint: ep,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0x02,
            latency_req: lat,
            in_clusters: (0..16u16).collect(),
            out_clusters: (100..116u16).collect(),
        };
        let frame = req.to_frame();
        assert_eq!(frame.payload.len(), 0x49);
        assert_eq!(
            wire_dispatch(&mut server, frame).responses[0].payload,
            vec![ZnpStatus::Success.as_u8()]
        );
        let stored = server.endpoints().get(&ep).unwrap();
        assert_eq!(stored.latency_req, lat);
        assert_eq!(stored.in_clusters.len(), 16);
        assert_eq!(stored.out_clusters.len(), 16);
    }
}

#[test]
fn swra198_3_2_1_af_delete_endpoint_0_to_255_and_side_effects() {
    let mut server = new_server();

    // Empty payload -> InvalidParam.
    let empty = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Af, af_cmd::DELETE, vec![]),
    );
    assert_eq!(
        empty.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    // Unregistered endpoint -> Failure (0x01).
    for ep in [0u8, 1, 242, 255] {
        let out = wire_dispatch(&mut server, AfDeleteReq { endpoint: ep }.to_frame());
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Failure.as_u8()]);
    }

    // Register ep 10 and ep 11, bind Inter-PAN to ep 10, add groups to both.
    assert_eq!(
        register_endpoint(&mut server, 10, 0x0104, vec![], vec![]),
        0
    );
    assert_eq!(
        register_endpoint(&mut server, 11, 0x0104, vec![], vec![]),
        0
    );
    let _ = wire_dispatch(
        &mut server,
        AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Reg.as_u8(),
            data: [10, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
    );
    assert_eq!(server.interpan_endpoint(), Some(10));
    let _ = wire_dispatch(
        &mut server,
        ZdoExtAddGroupReq {
            endpoint: 10,
            group_id: 0x1001,
            group_name: b"ep10".to_vec(),
        }
        .to_frame(),
    );
    let _ = wire_dispatch(
        &mut server,
        ZdoExtAddGroupReq {
            endpoint: 11,
            group_id: 0x1002,
            group_name: b"ep11".to_vec(),
        }
        .to_frame(),
    );

    // Delete ep 10 -> Success, clears interpan_endpoint, prunes only ep 10's groups.
    let del = wire_dispatch(&mut server, AfDeleteReq { endpoint: 10 }.to_frame());
    assert_eq!(del.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(!server.endpoints().contains_key(&10));
    assert!(server.endpoints().contains_key(&11));
    assert_eq!(server.interpan_endpoint(), None);
    assert_eq!(server.groups().len(), 1);
    assert_eq!(server.groups()[0].0, 11);
}

#[test]
fn swra198_3_2_1_2_af_data_request_length_boundaries_0_min_max_truncated() {
    let mut server = new_server();

    // Truncated 0..=9 bytes -> InvalidParam, zero actions.
    for len in 0..=9 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out.actions.is_empty());
    }

    // Declared data len > remaining bytes -> InvalidParam.
    let mut bad = vec![0x34, 0x12, 1, 1, 0x06, 0x00, 1, 0x30, 30, 5];
    bad.extend_from_slice(&[0xAA; 4]);
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, bad),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    assert!(out.actions.is_empty());

    // Valid payload sizes: 0 (min 10 B), 1, 128, 240 (max fitting in 250 B MT frame).
    for data_len in [0usize, 1, 128, 240] {
        let out = wire_dispatch(
            &mut server,
            AfDataRequest {
                dst_addr: 0x1234,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: 0x0006,
                trans_id: 7,
                options: 0x30,
                radius: 30,
                data: vec![0x5A; data_len],
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        match &out.actions[0] {
            ZnpAction::SendAfData(req) => {
                assert_eq!(req.dst_addr_mode, 0x02);
                assert_eq!(req.dst_short_addr(), 0x1234);
                assert_eq!(req.data.len(), data_len);
            }
            other => panic!("unexpected action: {other:?}"),
        }
    }

    // Broadcast addresses 0xFFFC/0xFFFD/0xFFFF map to dst_addr_mode = 0x0F; 0xFFF7 maps to 0x02.
    // Reserved 0xFFF8..=0xFFFA and 0xFFFE are rejected with InvalidParam.
    for (addr, expected_mode) in [
        (0xFFF7u16, Some(0x02u8)),
        (0xFFF8, None),
        (0xFFFC, Some(0x0F)),
        (0xFFFD, Some(0x0F)),
        (0xFFFF, Some(0x0F)),
    ] {
        let out = wire_dispatch(
            &mut server,
            AfDataRequest {
                dst_addr: addr,
                dst_endpoint: 0xFF,
                src_endpoint: 1,
                cluster_id: 0x0000,
                trans_id: 1,
                options: 0x00,
                radius: 1,
                data: vec![],
            }
            .to_frame(),
        );
        if let Some(mode) = expected_mode {
            match &out.actions[0] {
                ZnpAction::SendAfData(req) => assert_eq!(req.dst_addr_mode, mode),
                other => panic!("unexpected action: {other:?}"),
            }
        } else {
            assert_eq!(
                out.responses[0].payload,
                vec![ZnpStatus::InvalidParam.as_u8()]
            );
            assert!(out.actions.is_empty());
        }
    }
}

#[test]
fn swra198_3_2_1_2_af_data_request_options_bitmask_and_radius_preserved() {
    let mut server = new_server();
    for (options, radius) in [
        (0x00u8, 0u8),
        (0x01, 1),
        (0x10, 7),
        (0x20, 15),
        (0x30, 30),
        (0x40, 31),
        (0x80, 128),
        (0xFF, 255),
    ] {
        let out = wire_dispatch(
            &mut server,
            AfDataRequest {
                dst_addr: 0x2222,
                dst_endpoint: 2,
                src_endpoint: 1,
                cluster_id: 0x0008,
                trans_id: 9,
                options,
                radius,
                data: vec![0x01, 0x02],
            }
            .to_frame(),
        );
        // ZH-9: Bare `ZnpServer` delegates unicast `AF_OPT_EN_SECURITY (0x40)` to `ZigbeeHost` /
        // `ZigbeeNcp` for per-device TCLK verification, preserving all option bits & radius.
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        match &out.actions[0] {
            ZnpAction::SendAfData(req) => {
                assert_eq!(req.options, options);
                assert_eq!(req.radius, radius);
            }
            other => panic!("unexpected action: {other:?}"),
        }
    }

    // Broadcast with `AF_OPT_EN_SECURITY (0x40)` is still rejected synchronously by `ZnpServer`.
    let bcast_out = wire_dispatch(
        &mut server,
        AfDataRequest {
            dst_addr: 0xFFFC,
            dst_endpoint: 2,
            src_endpoint: 1,
            cluster_id: 0x0008,
            trans_id: 10,
            options: 0x40,
            radius: 30,
            data: vec![0x01, 0x02],
        }
        .to_frame(),
    );
    assert_eq!(
        bcast_out.responses[0].payload,
        vec![ZnpStatus::ApsSecurityFail.as_u8()]
    );
    assert!(bcast_out.actions.is_empty());
}

#[test]
fn swra198_3_2_1_3_af_data_request_ext_all_256_addr_modes_exhaustively() {
    let mut server = new_server();
    for mode in 0u8..=255 {
        let out = wire_dispatch(
            &mut server,
            AfDataRequestExt {
                dst_addr_mode: mode,
                dst_addr: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
                dst_endpoint: 1,
                dst_pan_id: 0x0000,
                src_endpoint: 1,
                cluster_id: 0x0006,
                trans_id: 3,
                options: 0x30,
                radius: 30,
                data: vec![0x01],
            }
            .to_frame(),
        );
        if mode == 0x00 {
            assert_eq!(
                out.responses[0].payload,
                vec![ZnpStatus::UnsupportedMode.as_u8()],
                "mode=0x00"
            );
            assert!(out.actions.is_empty());
        } else if matches!(mode, 0x01 | 0x02 | 0x03 | 0x0F) {
            assert_eq!(
                out.responses[0].payload,
                vec![ZnpStatus::Success.as_u8()],
                "mode={mode:#04x}"
            );
            assert_eq!(out.actions.len(), 1);
            match &out.actions[0] {
                ZnpAction::SendAfData(req) => assert_eq!(req.dst_addr_mode, mode),
                other => panic!("unexpected action: {other:?}"),
            }
        } else {
            assert_eq!(
                out.responses[0].payload,
                vec![ZnpStatus::InvalidParam.as_u8()],
                "mode={mode:#04x}"
            );
            assert!(out.actions.is_empty());
        }
    }
}

#[test]
fn swra198_3_2_1_3_af_data_request_ext_length_boundaries_and_16bit_len() {
    let mut server = new_server();

    // Truncated 0..=19 bytes -> InvalidParam.
    for len in 0..=19 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST_EXT, vec![0x02; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out.actions.is_empty());
    }

    // 16-bit data_len > remaining bytes -> InvalidParam.
    let mut bad = vec![0u8; 20];
    bad[0] = 0x02; // short addr mode
    bad[18..20].copy_from_slice(&10u16.to_le_bytes());
    bad.extend_from_slice(&[0xAA; 9]);
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST_EXT, bad),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    // Valid data lengths: 0 (min 20 B), 128, 230 (max fitting 250 B MT frame) + Inter-PAN dst_pan_id.
    for (data_len, pan_id) in [(0usize, 0x0000u16), (128, 0xFFFF), (230, 0x1234)] {
        let out = wire_dispatch(
            &mut server,
            AfDataRequestExt {
                dst_addr_mode: 0x03,
                dst_addr: [0xAA; 8],
                dst_endpoint: 0xFE,
                dst_pan_id: pan_id,
                src_endpoint: 1,
                cluster_id: 0x1000,
                trans_id: 5,
                options: 0x00,
                radius: 1,
                data: vec![0x7E; data_len],
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        match &out.actions[0] {
            ZnpAction::SendAfData(req) => {
                assert_eq!(req.dst_pan_id, pan_id);
                assert_eq!(req.data.len(), data_len);
            }
            other => panic!("unexpected action: {other:?}"),
        }
    }
}

#[test]
fn swra198_3_2_1_4_af_data_request_src_rtg_relay_count_0_to_20_exhaustive() {
    let mut server = new_server();

    for relay_count in 0usize..=20 {
        let relays: Vec<u16> = (0..relay_count).map(|i| 0x1000 + i as u16).collect();
        let out = wire_dispatch(
            &mut server,
            AfDataRequestSrcRtg {
                dst_addr: 0x5555,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: 0x0006,
                trans_id: relay_count as u8,
                options: 0x30,
                radius: 30,
                relay_list: relays.clone(),
                data: vec![0x01, 0x02],
            }
            .to_frame(),
        );
        if relay_count <= 12 {
            assert_eq!(
                out.responses[0].payload,
                vec![ZnpStatus::Success.as_u8()],
                "relay_count={relay_count}"
            );
            assert_eq!(out.actions.len(), 1);
            match &out.actions[0] {
                ZnpAction::SendAfData(req) => assert_eq!(req.relay_list, relays),
                other => panic!("unexpected action: {other:?}"),
            }
        } else {
            assert_eq!(
                out.responses[0].payload,
                vec![ZnpStatus::InvalidParam.as_u8()],
                "relay_count={relay_count}"
            );
            assert!(out.actions.is_empty());
        }
    }

    // Truncated relay list (claims 2 relays = 4 bytes, only 2 bytes present) -> InvalidParam.
    let bad_relays = vec![0x55, 0x55, 1, 1, 0x06, 0x00, 1, 0x30, 30, 2, 0x11, 0x11];
    assert_eq!(
        wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST_SRC_RTG, bad_relays)
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
}

#[test]
fn swra198_3_2_1_4_af_data_request_src_rtg_min_len_and_broadcast_addr_mode() {
    let mut server = new_server();

    // Truncated 0..=10 bytes -> InvalidParam.
    for len in 0..=10 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST_SRC_RTG, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Min valid 11 B (0 relays, 0 data) + broadcast address 0xFFFC -> dst_addr_mode 0x0F.
    let min_req = AfDataRequestSrcRtg {
        dst_addr: 0xFFFC,
        dst_endpoint: 0xFF,
        src_endpoint: 1,
        cluster_id: 0x0000,
        trans_id: 1,
        options: 0,
        radius: 1,
        relay_list: vec![],
        data: vec![],
    };
    let frame = min_req.to_frame();
    assert_eq!(frame.payload.len(), 11);
    let out = wire_dispatch(&mut server, frame);
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    match &out.actions[0] {
        ZnpAction::SendAfData(req) => assert_eq!(req.dst_addr_mode, 0x0F),
        other => panic!("unexpected action: {other:?}"),
    }
}

#[test]
fn swra198_3_2_1_5_af_inter_pan_ctl_clr_set_reg_chk_boundaries() {
    let mut server = new_server();
    assert_eq!(
        register_endpoint(&mut server, 12, 0xC05E, vec![], vec![]),
        0
    );

    // Empty payload -> InvalidParam.
    assert_eq!(
        wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, vec![])
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    // Set (1): missing data -> InvalidParam; channels 0..=10 and 27..=255 -> InvalidParam; 11..=26 -> Success.
    assert_eq!(
        wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, vec![1])
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    for bad_ch in [0u8, 10, 27, 255] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, vec![1, bad_ch]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out.actions.is_empty());
    }
    for ch in 11u8..=26 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, vec![1, ch]),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(server.interpan_channel(), Some(ch));
        assert_eq!(
            out.actions,
            vec![ZnpAction::InterPanCtl(zigbee_znp::InterPanCtlAction::Set {
                channel: ch
            },)]
        );
    }

    // Clr (0): clears channel & emits action.
    let clr = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, vec![0]),
    );
    assert_eq!(clr.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.interpan_channel(), None);
    assert_eq!(
        clr.actions,
        vec![ZnpAction::InterPanCtl(zigbee_znp::InterPanCtlAction::Clr)]
    );

    // Reg (2): missing ep or unregistered ep -> InvalidParam; registered ep 12 -> Success.
    for payload in [vec![2u8], vec![2, 99]] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, payload),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }
    let reg = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, vec![2, 12]),
    );
    assert_eq!(reg.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.interpan_endpoint(), Some(12));

    // Chk (3): <3 data bytes -> InvalidParam; ep 0xFE -> Success; pan 0 or own pan -> Failure; other pan -> Success.
    for payload in [vec![3u8], vec![3, 0x00], vec![3, 0x00, 0x00]] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, payload),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }
    let own_pan = server.pan_id().to_le_bytes();
    assert_eq!(
        wire_dispatch(
            &mut server,
            MtFrame::sreq(
                MtSubsys::Af,
                af_cmd::INTER_PAN_CTL,
                vec![3, own_pan[0], own_pan[1], 0xFE]
            )
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(
        wire_dispatch(
            &mut server,
            MtFrame::sreq(
                MtSubsys::Af,
                af_cmd::INTER_PAN_CTL,
                vec![3, own_pan[0], own_pan[1], 1]
            )
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::Failure.as_u8()]
    );
    assert_eq!(
        wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, vec![3, 0x00, 0x00, 1])
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::Failure.as_u8()]
    );
    assert_eq!(
        wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, vec![3, 0x99, 0x88, 1])
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::Success.as_u8()]
    );

    // Unknown InterPanCtl commands 4..=255 -> InvalidParam.
    for cmd in [4u8, 5, 128, 255] {
        assert_eq!(InterPanCtlCmd::from_u8(cmd), None);
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, vec![cmd]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }
}

#[test]
fn swra198_3_2_1_5_af_inter_pan_ctl_data_len_max_3_and_overlong_4() {
    assert_eq!(AfInterPanCtlReq::decode(&[]), Err(CodecError::Truncated));
    let ok = AfInterPanCtlReq::decode(&[3, 0x11, 0x22, 0xFE]).unwrap();
    assert_eq!(ok.data_slice(), &[0x11, 0x22, 0xFE]);
    assert_eq!(
        AfInterPanCtlReq::decode(&[3, 0x11, 0x22, 0xFE, 0x99]),
        Err(CodecError::InvalidLength)
    );
}

#[test]
fn swra198_3_2_2_1_af_data_confirm_codec_roundtrip_and_truncation() {
    let server = new_server();
    let frame = server.build_af_data_confirm(ZnpStatus::ApsNoAck.as_u8(), 1, 0x7F);
    assert_eq!(frame.cmd_type, MtCmdType::Areq);
    assert_eq!(frame.subsys, MtSubsys::Af);
    assert_eq!(frame.cmd1, af_cmd::DATA_CONFIRM);
    assert_eq!(
        AfDataConfirm::decode(&frame.payload).unwrap(),
        AfDataConfirm {
            status: ZnpStatus::ApsNoAck.as_u8(),
            endpoint: 1,
            trans_id: 0x7F
        }
    );
    for len in 0..=2 {
        assert_eq!(
            AfDataConfirm::decode(&vec![0; len]),
            Err(CodecError::Truncated)
        );
    }
}

#[test]
fn swra198_3_2_2_3_af_incoming_msg_with_and_without_zstack3_tail_and_borrowed_ref() {
    let msg_no_tail = AfIncomingMsg {
        group_id: 0x1234,
        cluster_id: 0x0006,
        src_addr: 0x5678,
        src_endpoint: 1,
        dst_endpoint: 1,
        was_broadcast: 0,
        link_quality: 200,
        security_use: 1,
        timestamp: 0xAABB_CCDD,
        trans_seq_num: 9,
        data: vec![0x18, 0x09, 0x0A],
        mac_src_addr: None,
        msg_result_radius: None,
    };
    let f1 = msg_no_tail.to_frame();
    assert_eq!(f1.payload.len(), 17 + 3);
    assert_eq!(AfIncomingMsg::decode(&f1.payload).unwrap(), msg_no_tail);

    let msg_with_tail = AfIncomingMsg {
        mac_src_addr: Some(0x9999),
        msg_result_radius: Some(28),
        ..msg_no_tail.clone()
    };
    let f2 = msg_with_tail.to_frame();
    assert_eq!(f2.payload.len(), 17 + 3 + 3);
    assert_eq!(AfIncomingMsg::decode(&f2.payload).unwrap(), msg_with_tail);

    // Borrowed ref exact buffer vs minus-1 buffer.
    let req_len = msg_with_tail.as_ref().payload_len();
    let mut exact = vec![0u8; req_len];
    assert_eq!(
        msg_with_tail.as_ref().encode_payload_into(&mut exact),
        Ok(req_len)
    );
    assert_eq!(exact, f2.payload);

    let mut short = vec![0u8; req_len - 1];
    assert_eq!(
        msg_with_tail.as_ref().encode_payload_into(&mut short),
        Err(FrameError::BufferTooSmall {
            required: req_len,
            available: req_len - 1
        })
    );

    // Truncation at every offset < 17 header bytes.
    for len in 0..17 {
        assert_eq!(
            AfIncomingMsg::decode(&f1.payload[..len]),
            Err(CodecError::Truncated)
        );
    }
}

#[test]
fn swra198_3_2_2_4_af_incoming_msg_ext_all_addr_modes_and_borrowed_encode_errors() {
    let server = new_server();
    for mode in [0x01u8, 0x02, 0x03, 0x0F] {
        let msg = AfIncomingMsgExt {
            group_id: 0x0000,
            cluster_id: 0x1000,
            src_addr_mode: mode,
            src_addr: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            src_endpoint: 0xFE,
            src_pan_id: 0xABCD,
            dst_endpoint: 12,
            was_broadcast: 1,
            link_quality: 180,
            security_use: 0,
            timestamp: 0x1122_3344,
            trans_seq_num: 4,
            data: vec![0xDE, 0xAD, 0xBE, 0xEF],
            mac_src_addr: Some(0xFFFE),
            msg_result_radius: Some(0),
        };
        let frame = server.build_af_incoming_msg_ext(&msg);
        assert_eq!(frame.cmd_type, MtCmdType::Areq);
        assert_eq!(frame.subsys, MtSubsys::Af);
        assert_eq!(frame.cmd1, af_cmd::INCOMING_MSG_EXT);
        assert_eq!(AfIncomingMsgExt::decode(&frame.payload).unwrap(), msg);

        let mut buf = [0u8; MAX_PAYLOAD_LEN];
        let n = msg.as_ref().encode_payload_into(&mut buf).unwrap();
        assert_eq!(&buf[..n], frame.payload.as_slice());
    }

    // Oversized data causing total payload > 250 -> PayloadTooLong.
    let huge = AfIncomingMsgExt {
        group_id: 0,
        cluster_id: 0,
        src_addr_mode: 0x02,
        src_addr: [0; 8],
        src_endpoint: 1,
        src_pan_id: 0,
        dst_endpoint: 1,
        was_broadcast: 0,
        link_quality: 0,
        security_use: 0,
        timestamp: 0,
        trans_seq_num: 0,
        data: vec![0; 224], // 27 + 224 = 251 > MAX_PAYLOAD_LEN
        mac_src_addr: None,
        msg_result_radius: None,
    };
    let mut buf = [0u8; 300];
    assert_eq!(
        huge.as_ref().encode_payload_into(&mut buf),
        Err(FrameError::PayloadTooLong(251))
    );
    for len in 0..27 {
        assert_eq!(
            AfIncomingMsgExt::decode(&vec![0; len]),
            Err(CodecError::Truncated)
        );
    }
}

#[test]
fn swra198_3_2_1_af_send_request_ref_to_owned_and_dst_short_addr() {
    let mut server = new_server();
    let frame = AfDataRequest {
        dst_addr: 0xCAFE,
        dst_endpoint: 3,
        src_endpoint: 1,
        cluster_id: 0x0402,
        trans_id: 11,
        options: 0x30,
        radius: 15,
        data: vec![0xAA, 0xBB],
    }
    .to_frame();

    let mut owned = None;
    server.handle_frame_ref_with(
        frame.as_ref(),
        |_| {},
        |act| {
            if let zigbee_znp::ZnpActionRef::SendAfData(req_ref) = act {
                assert_eq!(req_ref.dst_short_addr(), 0xCAFE);
                let o = req_ref.to_owned();
                assert_eq!(o.dst_short_addr(), 0xCAFE);
                owned = Some(o);
            }
        },
    );
    let o = owned.expect("SendAfData action");
    assert_eq!(o.cluster_id, 0x0402);
    assert_eq!(o.data, vec![0xAA, 0xBB]);
}

#[test]
fn swra198_3_2_1_af_unsupported_cmd_ids_return_rpc_error() {
    let mut server = new_server();
    for cmd1 in [0x05u8, 0x11, 0x12, 0x13, 0xFF] {
        let sreq = MtFrame::sreq(MtSubsys::Af, cmd1, vec![]);
        let out = wire_dispatch(&mut server, sreq.clone());
        assert_eq!(out.responses[0].subsys, MtSubsys::RpcError);
        assert_eq!(
            out.responses[0].payload,
            vec![rpc_err::COMMAND_ID_NOT_SUPPORTED, sreq.cmd0(), cmd1]
        );
    }
}

// ===========================================================================
// SECTION 4: MT_ZDO (SWRA198 §3.12)
// ===========================================================================

#[test]
fn swra198_3_12_1_1_zdo_nwk_addr_req_length_boundaries_0_9_10_11() {
    let mut server = new_server();
    for len in 0..=9 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::NWK_ADDR_REQ, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out.actions.is_empty());
    }
    for len in [10usize, 11] {
        let payload = vec![0x11; len];
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::NWK_ADDR_REQ, payload.clone()),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(
            out.actions,
            vec![ZnpAction::SendZdo {
                cluster_id: u16::from(zdo_cmd::NWK_ADDR_REQ),
                payload
            }]
        );
    }
}

#[test]
fn swra198_3_12_1_2_zdo_ieee_addr_req_length_boundaries_0_3_4_5() {
    let mut server = new_server();
    for len in 0..=3 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::IEEE_ADDR_REQ, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out.actions.is_empty());
    }
    for len in [4usize, 5] {
        let payload = vec![0x22; len];
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::IEEE_ADDR_REQ, payload.clone()),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(
            out.actions,
            vec![ZnpAction::SendZdo {
                cluster_id: u16::from(zdo_cmd::IEEE_ADDR_REQ),
                payload
            }]
        );
    }
}

#[test]
fn swra198_3_12_1_3_zdo_node_desc_req_local_mismatch_remote_and_truncated() {
    let mut server = new_server();
    for len in 0..=3 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::NODE_DESC_REQ, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out.actions.is_empty());
    }

    // Local coordinator query (0x0000 / 0x0000) -> SRSP Success + 18-byte ZDO_NODE_DESC_RSP AREQ.
    let local = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::NODE_DESC_REQ, vec![0, 0, 0, 0]),
    );
    assert_eq!(local.responses.len(), 2);
    assert_eq!(local.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let areq = &local.responses[1];
    assert_eq!(areq.cmd_type, MtCmdType::Areq);
    assert_eq!(areq.cmd1, zdo_cmd::NODE_DESC_RSP);
    assert_eq!(areq.payload.len(), 18);
    assert_eq!(areq.payload[2], ZnpStatus::Success.as_u8());
    assert_eq!(areq.payload[5], 0x00); // Coordinator
    assert_eq!(areq.payload[6], 0x40); // 2.4 GHz band
    assert_eq!(areq.payload[7], 0x8F); // MAC cap flags
    assert_eq!(
        u16::from_le_bytes([areq.payload[13], areq.payload[14]]),
        0x2C41
    );
    assert!(local.actions.is_empty());

    // Local dst=0x0000 with mismatched nwk_addr_of_interest=0x1234 -> 0x81 (ZDO_DEVICE_NOT_FOUND).
    let mismatch = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::NODE_DESC_REQ,
            vec![0, 0, 0x34, 0x12],
        ),
    );
    assert_eq!(mismatch.responses[1].payload[2], 0x81);
    assert_eq!(
        u16::from_le_bytes([
            mismatch.responses[1].payload[3],
            mismatch.responses[1].payload[4]
        ]),
        0x1234
    );

    // Remote dst=0x1234 -> SendZdo action.
    let remote = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::NODE_DESC_REQ,
            vec![0x34, 0x12, 0x34, 0x12],
        ),
    );
    assert_eq!(remote.responses.len(), 1);
    assert_eq!(
        remote.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(
        remote.actions,
        vec![ZnpAction::SendZdo {
            cluster_id: u16::from(zdo_cmd::NODE_DESC_REQ),
            payload: vec![0x34, 0x12, 0x34, 0x12]
        }]
    );
}

#[test]
fn swra198_3_12_1_4_zdo_power_desc_req_local_mismatch_remote_and_truncated() {
    let mut server = new_server();
    for len in 0..=3 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::POWER_DESC_REQ, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Local 0x0000 / 0x0000 -> 7-byte ZDO_POWER_DESC_RSP with 0xC110.
    let local = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::POWER_DESC_REQ, vec![0, 0, 0, 0]),
    );
    assert_eq!(local.responses.len(), 2);
    let areq = &local.responses[1];
    assert_eq!(areq.cmd1, zdo_cmd::POWER_DESC_RSP);
    assert_eq!(areq.payload.len(), 7);
    assert_eq!(areq.payload[2], ZnpStatus::Success.as_u8());
    assert_eq!(
        u16::from_le_bytes([areq.payload[5], areq.payload[6]]),
        0xC110
    );

    // Local mismatch -> 0x81.
    let mismatch = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::POWER_DESC_REQ,
            vec![0, 0, 0x78, 0x56],
        ),
    );
    assert_eq!(mismatch.responses[1].payload[2], 0x81);

    // Remote -> SendZdo(0x0003).
    let remote = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::POWER_DESC_REQ,
            vec![0x78, 0x56, 0x78, 0x56],
        ),
    );
    assert_eq!(
        remote.actions,
        vec![ZnpAction::SendZdo {
            cluster_id: u16::from(zdo_cmd::POWER_DESC_REQ),
            payload: vec![0x78, 0x56, 0x78, 0x56]
        }]
    );
}

#[test]
fn swra198_3_12_1_5_zdo_simple_desc_req_local_active_inactive_invalid_ep_and_remote() {
    let mut server = new_server();
    assert_eq!(
        register_endpoint(&mut server, 1, 0x0104, vec![0x0000, 0x0006], vec![0x0019]),
        0
    );

    // Truncated 0..=4 bytes -> InvalidParam.
    for len in 0..=4 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::SIMPLE_DESC_REQ, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Active endpoint 1 -> Success + full descriptor.
    let active = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::SIMPLE_DESC_REQ, vec![0, 0, 0, 0, 1]),
    );
    let rsp = &active.responses[1];
    assert_eq!(rsp.cmd1, zdo_cmd::SIMPLE_DESC_RSP);
    assert_eq!(rsp.payload[2], ZnpStatus::Success.as_u8());
    assert_eq!(rsp.payload[6], 1); // ep
    assert_eq!(u16::from_le_bytes([rsp.payload[7], rsp.payload[8]]), 0x0104);
    assert_eq!(rsp.payload[12], 2); // 2 in clusters
    assert_eq!(rsp.payload[17], 1); // 1 out cluster

    // Valid range but unregistered endpoint (2, 240, 242) -> 0x83 (ZDO_NOT_ACTIVE).
    for ep in [2u8, 240, 242] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::SIMPLE_DESC_REQ,
                vec![0, 0, 0, 0, ep],
            ),
        );
        assert_eq!(out.responses[1].payload[2], 0x83, "ep={ep}");
    }

    // Out-of-range invalid endpoint (0, 241, 243, 255) -> 0x82 (ZDO_INVALID_EP).
    for ep in [0u8, 241, 243, 255] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::SIMPLE_DESC_REQ,
                vec![0, 0, 0, 0, ep],
            ),
        );
        assert_eq!(out.responses[1].payload[2], 0x82, "ep={ep}");
    }

    // Local mismatch -> 0x81.
    let mismatch = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::SIMPLE_DESC_REQ,
            vec![0, 0, 0x11, 0x22, 1],
        ),
    );
    assert_eq!(mismatch.responses[1].payload[2], 0x81);

    // Remote -> SendZdo(0x0004).
    let remote = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::SIMPLE_DESC_REQ,
            vec![0x11, 0x22, 0x11, 0x22, 1],
        ),
    );
    assert_eq!(
        remote.actions,
        vec![ZnpAction::SendZdo {
            cluster_id: u16::from(zdo_cmd::SIMPLE_DESC_REQ),
            payload: vec![0x11, 0x22, 0x11, 0x22, 1]
        }]
    );
}

#[test]
fn swra198_3_12_1_6_zdo_active_ep_req_local_sorted_eps_mismatch_remote_and_truncated() {
    let mut server = new_server();
    for len in 0..=3 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::ACTIVE_EP_REQ, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // 0 endpoints initially.
    let empty = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::ACTIVE_EP_REQ, vec![0, 0, 0, 0]),
    );
    assert_eq!(empty.responses[1].payload, vec![0, 0, 0, 0, 0, 0]);

    // Register out of order -> returned sorted ascending.
    assert_eq!(
        register_endpoint(&mut server, 242, 0xA1E0, vec![], vec![]),
        0
    );
    assert_eq!(register_endpoint(&mut server, 1, 0x0104, vec![], vec![]), 0);
    assert_eq!(
        register_endpoint(&mut server, 11, 0x0104, vec![], vec![]),
        0
    );

    let populated = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::ACTIVE_EP_REQ, vec![0, 0, 0, 0]),
    );
    assert_eq!(
        populated.responses[1].payload,
        vec![0, 0, 0, 0, 0, 3, 1, 11, 242]
    );

    // Local mismatch -> 0x81.
    let mismatch = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::ACTIVE_EP_REQ,
            vec![0, 0, 0x99, 0x88],
        ),
    );
    assert_eq!(mismatch.responses[1].payload[2], 0x81);

    // Remote -> SendZdo(0x0005).
    let remote = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::ACTIVE_EP_REQ,
            vec![0x99, 0x88, 0x99, 0x88],
        ),
    );
    assert_eq!(
        remote.actions,
        vec![ZnpAction::SendZdo {
            cluster_id: u16::from(zdo_cmd::ACTIVE_EP_REQ),
            payload: vec![0x99, 0x88, 0x99, 0x88]
        }]
    );
}

#[test]
fn swra198_3_12_1_7_zdo_match_desc_req_profile_wildcard_in_out_broadcast_and_truncated() {
    let mut server = new_server();
    assert_eq!(
        register_endpoint(&mut server, 1, 0x0104, vec![0x0006], vec![0x0019]),
        0
    );
    assert_eq!(
        register_endpoint(&mut server, 2, 0xC05E, vec![0x1000], vec![]),
        0
    );

    // Truncated 0..=7 bytes -> InvalidParam.
    for len in 0..=7 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MATCH_DESC_REQ, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Truncated in-cluster list and truncated out-cluster list -> InvalidParam.
    let bad_in = vec![0, 0, 0, 0, 0x04, 0x01, 2, 0x06, 0x00, 0];
    assert_eq!(
        wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MATCH_DESC_REQ, bad_in)
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    let bad_out = vec![0, 0, 0, 0, 0x04, 0x01, 0, 2, 0x19, 0x00];
    assert_eq!(
        wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MATCH_DESC_REQ, bad_out)
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    // Exact profile 0x0104 matching out-cluster 0x0019 -> matches ep 1 only.
    let req_out = vec![0, 0, 0, 0, 0x04, 0x01, 0, 1, 0x19, 0x00];
    let out1 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MATCH_DESC_REQ, req_out),
    );
    assert_eq!(out1.responses[1].payload, vec![0, 0, 0, 0, 0, 1, 1]);

    // Wildcard profile 0xFFFF + broadcast nwk_addr_of_interest 0xFFFD matching 0x0006 & 0x1000 -> eps [1, 2].
    let req_wild = vec![0, 0, 0xFD, 0xFF, 0xFF, 0xFF, 2, 0x06, 0x00, 0x00, 0x10, 0];
    let out2 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MATCH_DESC_REQ, req_wild),
    );
    assert_eq!(out2.responses[1].payload, vec![0, 0, 0, 0, 0, 2, 1, 2]);

    // Unicast mismatch nwk_addr_of_interest 0x1234 -> 0x81.
    let req_mis = vec![0, 0, 0x34, 0x12, 0x04, 0x01, 0, 0];
    let out3 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MATCH_DESC_REQ, req_mis),
    );
    assert_eq!(out3.responses[1].payload[2], 0x81);
}

#[test]
fn swra198_3_12_1_14_zdo_bind_req_every_addr_mode_0x00_to_0xff_and_exact_lengths() {
    let mut server = new_server();

    // Mode 0x01 (group): len 0..=15 -> InvalidParam; len 16 -> Success + SendZdo(0x0021).
    for len in 0..=15 {
        let mut p = vec![0u8; len];
        if len > 13 {
            p[13] = 0x01;
        }
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::BIND_REQ, p),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out.actions.is_empty());
    }
    let mut p16 = vec![0u8; 16];
    p16[13] = 0x01;
    let ok1 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::BIND_REQ, p16.clone()),
    );
    assert_eq!(ok1.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        ok1.actions,
        vec![ZnpAction::SendZdo {
            cluster_id: 0x0021,
            payload: p16
        }]
    );

    // Mode 0x03 (extended): len 16..=22 -> InvalidParam; len 23 -> Success + SendZdo(0x0021).
    for len in 16..=22 {
        let mut p = vec![0u8; len];
        p[13] = 0x03;
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::BIND_REQ, p),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out.actions.is_empty());
    }
    let mut p23 = vec![0u8; 23];
    p23[13] = 0x03;
    let ok3 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::BIND_REQ, p23.clone()),
    );
    assert_eq!(ok3.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        ok3.actions,
        vec![ZnpAction::SendZdo {
            cluster_id: 0x0021,
            payload: p23
        }]
    );

    // Exhaustively verify all other 254 dstAddrMode values are rejected even at 23 bytes.
    for mode in 0u8..=255 {
        if matches!(mode, 0x01 | 0x03) {
            continue;
        }
        let mut p = vec![0u8; 23];
        p[13] = mode;
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::BIND_REQ, p),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()],
            "bind mode={mode:#04x}"
        );
        assert!(out.actions.is_empty());
    }
}

#[test]
fn swra198_3_12_1_15_zdo_unbind_req_every_addr_mode_0x00_to_0xff_and_exact_lengths() {
    let mut server = new_server();

    let mut p16 = vec![0u8; 16];
    p16[13] = 0x01;
    let ok1 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::UNBIND_REQ, p16.clone()),
    );
    assert_eq!(ok1.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        ok1.actions,
        vec![ZnpAction::SendZdo {
            cluster_id: 0x0022,
            payload: p16
        }]
    );

    let mut p22 = vec![0u8; 22];
    p22[13] = 0x03;
    assert_eq!(
        wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::UNBIND_REQ, p22)
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    let mut p23 = vec![0u8; 23];
    p23[13] = 0x03;
    let ok3 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::UNBIND_REQ, p23.clone()),
    );
    assert_eq!(ok3.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        ok3.actions,
        vec![ZnpAction::SendZdo {
            cluster_id: 0x0022,
            payload: p23
        }]
    );

    for mode in 0u8..=255 {
        if matches!(mode, 0x01 | 0x03) {
            continue;
        }
        let mut p = vec![0u8; 23];
        p[13] = mode;
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::UNBIND_REQ, p),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }
}

#[test]
fn swra198_3_12_1_17_to_19_zdo_mgmt_lqi_rtg_bind_req_length_boundaries_0_2_3_4() {
    let mut server = new_server();
    for cmd1 in [
        zdo_cmd::MGMT_LQI_REQ,
        zdo_cmd::MGMT_RTG_REQ,
        zdo_cmd::MGMT_BIND_REQ,
    ] {
        for len in 0..=2 {
            let out = wire_dispatch(
                &mut server,
                MtFrame::sreq(MtSubsys::Zdo, cmd1, vec![0; len]),
            );
            assert_eq!(
                out.responses[0].payload,
                vec![ZnpStatus::InvalidParam.as_u8()]
            );
            assert!(out.actions.is_empty());
        }
        for len in [3usize, 4] {
            let payload = vec![0x33; len];
            let out = wire_dispatch(
                &mut server,
                MtFrame::sreq(MtSubsys::Zdo, cmd1, payload.clone()),
            );
            assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
            assert_eq!(
                out.actions,
                vec![ZnpAction::SendZdo {
                    cluster_id: u16::from(cmd1),
                    payload
                }]
            );
        }
    }
}

#[test]
fn swra198_3_12_1_20_zdo_mgmt_leave_req_length_boundaries_0_10_11_12() {
    let mut server = new_server();
    for len in 0..=10 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LEAVE_REQ, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out.actions.is_empty());
    }
    for len in [11usize, 12] {
        let payload = vec![0x44; len];
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LEAVE_REQ, payload.clone()),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(
            out.actions,
            vec![ZnpAction::SendZdo {
                cluster_id: u16::from(zdo_cmd::MGMT_LEAVE_REQ),
                payload
            }]
        );
    }
}

#[test]
fn swra198_3_12_1_22_zdo_mgmt_permit_join_req_length_boundaries_and_255_clamp() {
    let mut server = new_server();
    for len in 0..=4 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_PERMIT_JOIN_REQ, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out.actions.is_empty());
    }

    for (req_dur, expected_dur) in [(0u8, 0u8), (1, 1), (180, 180), (254, 254), (255, 254)] {
        let out = wire_dispatch(
            &mut server,
            ZdoMgmtPermitJoinReq {
                addr_mode: 0x0F,
                dst_addr: 0xFFFC,
                duration: req_dur,
                tc_significance: 0x01,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(
            out.actions,
            vec![ZnpAction::PermitJoin {
                addr_mode: 0x0F,
                dst_addr: 0xFFFC,
                duration: expected_dur,
                tc_significance: 0x01,
            }]
        );
    }
}

#[test]
fn swra198_3_12_1_23_zdo_mgmt_nwk_update_req_remaps_cmd1_0x37_to_ota_cluster_0x0038() {
    let mut server = new_server();
    for len in 0..=10 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out.actions.is_empty());
    }

    let payload = vec![
        0xFC, 0xFF, 0x0F, 0x00, 0x80, 0x00, 0x00, 0xFE, 0x01, 0x00, 0x00,
    ];
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, payload.clone()),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    // SWRA198 §3.12.1.23 cmd1 is 0x37, but Zigbee PRO OTA Mgmt_NWK_Update_req cluster is 0x0038.
    assert_eq!(
        out.actions,
        vec![ZnpAction::SendZdo {
            cluster_id: 0x0038,
            payload
        }]
    );
}

#[test]
fn swra198_3_12_1_25_zdo_startup_from_app_new_vs_restored_and_truncation() {
    let mut server = new_server();
    for len in [0usize, 1] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::STARTUP_FROM_APP, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out.actions.is_empty());
    }

    // Fresh NV -> 0x01 (NewNetworkState).
    let fresh = wire_dispatch(
        &mut server,
        ZdoStartupFromAppReq { start_delay: 100 }.to_frame(),
    );
    assert_eq!(fresh.responses[0].payload, vec![0x01]);
    assert_eq!(server.device_state(), ZdoDeviceState::CoordStarting);
    assert!(matches!(
        fresh.actions.as_slice(),
        [ZnpAction::FormNetwork { .. }]
    ));

    // NV_BDBNODEISONANETWORK = [0] -> still 0x01.
    server.nv_mut().set_osal(NV_BDBNODEISONANETWORK, &[0x00]);
    let zero = wire_dispatch(
        &mut server,
        ZdoStartupFromAppReq { start_delay: 0 }.to_frame(),
    );
    assert_eq!(zero.responses[0].payload, vec![0x01]);

    // NV_BDBNODEISONANETWORK = [1] -> 0x00 (RestoredNetworkState).
    server.nv_mut().set_osal(NV_BDBNODEISONANETWORK, &[0x01]);
    let restored = wire_dispatch(
        &mut server,
        ZdoStartupFromAppReq { start_delay: 0 }.to_frame(),
    );
    assert_eq!(restored.responses[0].payload, vec![0x00]);
}

#[test]
fn swra198_3_12_1_26_zdo_msg_cb_register_and_remove_table_0_to_65_and_wildcard() {
    let mut server = new_server();

    // Truncated 0, 1 bytes -> InvalidParam for both REGISTER and REMOVE.
    for cmd1 in [zdo_cmd::MSG_CB_REGISTER, zdo_cmd::MSG_CB_REMOVE] {
        for len in [0usize, 1] {
            let out = wire_dispatch(
                &mut server,
                MtFrame::sreq(MtSubsys::Zdo, cmd1, vec![0; len]),
            );
            assert_eq!(
                out.responses[0].payload,
                vec![ZnpStatus::InvalidParam.as_u8()]
            );
        }
    }

    // Fill 0..MAX_ZDO_CALLBACKS distinct clusters -> Success.
    let max_cbs = zigbee_znp::server::MAX_ZDO_CALLBACKS;
    for i in 0u16..(max_cbs as u16) {
        let out = wire_dispatch(
            &mut server,
            ZdoMsgCbRegisterReq {
                cluster_id: 0x8000 + i,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    }
    assert_eq!(server.zdo_callbacks().len(), max_cbs);

    // Re-registering an existing cluster while table is full (64/64) is idempotent -> Success.
    let dup = wire_dispatch(
        &mut server,
        ZdoMsgCbRegisterReq { cluster_id: 0x8000 }.to_frame(),
    );
    assert_eq!(dup.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // 65th distinct cluster -> MemError (0x10).
    let full = wire_dispatch(
        &mut server,
        ZdoMsgCbRegisterReq { cluster_id: 0x9999 }.to_frame(),
    );
    assert_eq!(full.responses[0].payload, vec![ZnpStatus::MemError.as_u8()]);

    // Removing missing cluster -> Failure (0x01).
    let rem_miss = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MSG_CB_REMOVE,
            0x9999u16.to_le_bytes().to_vec(),
        ),
    );
    assert_eq!(
        rem_miss.responses[0].payload,
        vec![ZnpStatus::Failure.as_u8()]
    );

    // Removing an existing cluster frees a slot, allowing wildcard 0xFFFF registration.
    let rem_ok = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MSG_CB_REMOVE,
            0x8000u16.to_le_bytes().to_vec(),
        ),
    );
    assert_eq!(
        rem_ok.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert!(!server.has_zdo_callback(0x8000));

    let wild = wire_dispatch(
        &mut server,
        ZdoMsgCbRegisterReq { cluster_id: 0xFFFF }.to_frame(),
    );
    assert_eq!(wild.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(server.has_zdo_callback(0x8000));
    assert!(server.has_zdo_callback(0x1234));
}

#[test]
fn swra198_3_12_1_37_38_zdo_ext_route_disc_and_route_check_local_srsp_only() {
    let mut server = new_server();
    let disc = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_DISC,
            vec![0x34, 0x12, 0x01, 0x1E],
        ),
    );
    assert_eq!(disc.responses.len(), 1);
    assert_eq!(disc.responses[0].cmd_type, MtCmdType::Srsp);
    assert_eq!(disc.responses[0].cmd1, zdo_cmd::EXT_ROUTE_DISC);
    assert_eq!(disc.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        disc.actions,
        vec![ZnpAction::ExtRouteDisc {
            dst_addr: 0x1234,
            options: 0x01,
            radius: 0x1E,
        }]
    );

    let chk = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_CHECK,
            vec![0x34, 0x12, 0x00, 0x01],
        ),
    );
    assert_eq!(chk.responses.len(), 1);
    assert_eq!(chk.responses[0].cmd_type, MtCmdType::Srsp);
    assert_eq!(chk.responses[0].cmd1, zdo_cmd::EXT_ROUTE_CHECK);
    assert_eq!(chk.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        chk.actions,
        vec![ZnpAction::ExtRouteCheck {
            dst_addr: 0x1234,
            rt_status: 0x00,
            options: 0x01,
        }]
    );

    // Truncated payloads (< 2 bytes) must be rejected with InvalidParam and emit no action.
    for cmd1 in [zdo_cmd::EXT_ROUTE_DISC, zdo_cmd::EXT_ROUTE_CHECK] {
        let short = wire_dispatch(&mut server, MtFrame::sreq(MtSubsys::Zdo, cmd1, vec![0x34]));
        assert_eq!(
            short.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(short.actions.is_empty());
    }
}

#[test]
fn swra198_3_12_1_40_to_42_zdo_ext_groups_0_to_65_duplicate_find_remove_and_truncation() {
    let mut server = new_server();

    // Truncated EXT_ADD_GROUP (0..=3), EXT_FIND_GROUP (0..=2), EXT_REMOVE_GROUP (0..=2).
    for len in 0..=3 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_ADD_GROUP, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }
    for len in 0..=2 {
        let f_out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_FIND_GROUP, vec![0; len]),
        );
        assert_eq!(
            f_out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8(), 0, 0, 0]
        );
        let r_out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_REMOVE_GROUP, vec![0; len]),
        );
        assert_eq!(
            r_out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Fill MAX_GROUPS distinct groups -> Success.
    let max_groups = zigbee_znp::server::MAX_GROUPS;
    for i in 0u16..(max_groups as u16) {
        let out = wire_dispatch(
            &mut server,
            ZdoExtAddGroupReq {
                endpoint: 1,
                group_id: 0x0100 + i,
                group_name: format!("g{i}").into_bytes(),
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    }
    assert_eq!(server.groups().len(), max_groups);

    // Duplicate (ep=1, gid=0x0100) -> DuplicateEntry (0xB8).
    let dup = wire_dispatch(
        &mut server,
        ZdoExtAddGroupReq {
            endpoint: 1,
            group_id: 0x0100,
            group_name: vec![],
        }
        .to_frame(),
    );
    assert_eq!(
        dup.responses[0].payload,
        vec![ZnpStatus::DuplicateEntry.as_u8()]
    );

    // 65th distinct group (even on different endpoint) -> MemError (0x10).
    let full = wire_dispatch(
        &mut server,
        ZdoExtAddGroupReq {
            endpoint: 2,
            group_id: 0x0100,
            group_name: vec![],
        }
        .to_frame(),
    );
    assert_eq!(full.responses[0].payload, vec![ZnpStatus::MemError.as_u8()]);

    // Find existing group returns exact name; find missing returns Failure.
    let find_ok = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_FIND_GROUP, vec![1, 0x05, 0x01]),
    );
    let rsp = ZdoExtFindGroupRsp::decode(&find_ok.responses[0].payload).unwrap();
    assert_eq!(rsp.status, ZnpStatus::Success.as_u8());
    assert_eq!(rsp.group_id, 0x0105);
    assert_eq!(rsp.group_name, b"g5");

    let find_miss = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_FIND_GROUP, vec![2, 0x05, 0x01]),
    );
    assert_eq!(
        find_miss.responses[0].payload[0],
        ZnpStatus::Failure.as_u8()
    );

    // Remove missing -> Failure; remove existing -> Success, allowing 65th add on ep 2.
    let rem_miss = wire_dispatch(
        &mut server,
        ZdoExtRemoveGroupReq {
            endpoint: 2,
            group_id: 0x0100,
        }
        .to_frame(),
    );
    assert_eq!(
        rem_miss.responses[0].payload,
        vec![ZnpStatus::Failure.as_u8()]
    );

    let rem_ok = wire_dispatch(
        &mut server,
        ZdoExtRemoveGroupReq {
            endpoint: 1,
            group_id: 0x0100,
        }
        .to_frame(),
    );
    assert_eq!(
        rem_ok.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );

    let add_after = wire_dispatch(
        &mut server,
        ZdoExtAddGroupReq {
            endpoint: 2,
            group_id: 0x0100,
            group_name: b"ep2".to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(
        add_after.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
}

#[test]
fn swra198_3_12_1_48_zdo_ext_nwk_info_before_and_after_network_formed() {
    let mut server = new_server();
    let before = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_NWK_INFO, vec![]),
    );
    assert_eq!(before.responses[0].payload.len(), 24);
    let info0 = ZdoExtNwkInfoRsp::decode(&before.responses[0].payload).unwrap();
    assert_eq!(info0.short_addr, 0x0000);
    assert_eq!(info0.dev_state, ZdoDeviceState::Hold.as_u8());
    assert_eq!(info0.parent_addr, 0xFFFE);
    assert_eq!(info0.extended_parent_addr, [0u8; 8]);

    let epan = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
    let _ = server.set_network_formed(0x4321, epan, 25);
    let after = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_NWK_INFO, vec![]),
    );
    let info1 = ZdoExtNwkInfoRsp::decode(&after.responses[0].payload).unwrap();
    assert_eq!(info1.dev_state, ZdoDeviceState::ZbCoord.as_u8());
    assert_eq!(info1.pan_id, 0x4321);
    assert_eq!(info1.extended_pan_id, epan);
    assert_eq!(info1.channel, 25);
    assert_eq!(
        ZdoExtNwkInfoRsp::decode(&[0; 23]),
        Err(CodecError::Truncated)
    );
}

#[test]
fn swra198_3_12_2_22_zdo_state_change_ind_all_device_states_0x00_to_0x0a_and_invalid() {
    let mut server = new_server();
    for raw in 0x00u8..=0x0A {
        let state = ZdoDeviceState::from_u8(raw).expect("valid state");
        assert_eq!(state.as_u8(), raw);
        let frame = server.build_zdo_state_change_ind(state);
        assert_eq!(frame.cmd_type, MtCmdType::Areq);
        assert_eq!(frame.subsys, MtSubsys::Zdo);
        assert_eq!(frame.cmd1, zdo_cmd::STATE_CHANGE_IND);
        assert_eq!(
            ZdoStateChangeInd::decode(&frame.payload).unwrap().state,
            raw
        );
        assert_eq!(server.device_state(), state);
    }
    for invalid in 0x0Bu8..=0xFF {
        assert_eq!(ZdoDeviceState::from_u8(invalid), None);
    }
    assert_eq!(ZdoStateChangeInd::decode(&[]), Err(CodecError::Truncated));
}

#[test]
fn swra198_3_12_2_23_zdo_end_device_annce_ind_codec_and_addr_mgr_update() {
    let mut server = new_server();
    let ind = ZdoEndDeviceAnnceInd {
        src_addr: 0x3344,
        nwk_addr: 0x3344,
        ieee_addr: [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17],
        capabilities: 0x8E,
    };
    let frame = server.build_zdo_end_device_annce_ind(&ind);
    assert_eq!(frame.cmd1, zdo_cmd::END_DEVICE_ANNCE_IND);
    assert_eq!(frame.payload.len(), 13);
    assert_eq!(ZdoEndDeviceAnnceInd::decode(&frame.payload).unwrap(), ind);
    assert_eq!(server.assoc_devices(), &[0x3344]);

    let lookup = wire_dispatch(
        &mut server,
        UtilAddrMgrExtAddrLookupReq {
            ext_addr: ind.ieee_addr,
        }
        .to_frame(),
    );
    assert_eq!(lookup.responses[0].payload, 0x3344u16.to_le_bytes());

    for len in 0..=12 {
        assert_eq!(
            ZdoEndDeviceAnnceInd::decode(&vec![0; len]),
            Err(CodecError::Truncated)
        );
    }
}

#[test]
fn swra198_3_12_2_26_zdo_src_rtg_ind_0_to_16_relays_and_truncation() {
    let server = new_server();
    for count in [0usize, 1, 12, 16] {
        let ind = ZdoSrcRtgInd {
            dst_addr: 0x7777,
            relay_list: (0..count).map(|i| 0x2000 + i as u16).collect(),
        };
        let frame = server.build_zdo_src_rtg_ind(&ind);
        assert_eq!(frame.cmd1, zdo_cmd::SRC_RTG_IND);
        assert_eq!(frame.payload.len(), 3 + count * 2);
        assert_eq!(ZdoSrcRtgInd::decode(&frame.payload).unwrap(), ind);
    }
    for len in 0..=2 {
        assert_eq!(
            ZdoSrcRtgInd::decode(&vec![0; len]),
            Err(CodecError::Truncated)
        );
    }
    // Claims 2 relays (4 bytes) but only 2 bytes follow.
    assert_eq!(
        ZdoSrcRtgInd::decode(&[0x77, 0x77, 2, 0x01, 0x20]),
        Err(CodecError::Truncated)
    );
}

#[test]
fn swra198_3_12_2_30_zdo_leave_ind_rejoin_0_vs_1_addr_cleanup_and_truncation() {
    let mut server = new_server();
    let dev_ieee = [0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02, 0x03, 0x04];
    server.register_device_addr(dev_ieee, 0x5555);
    server.set_assoc_node_relation(0x5555, 0x01);

    // rejoin = 1 retains device in addr_mgr and assoc_devices.
    let rejoin_ind = ZdoLeaveInd {
        src_addr: 0x5555,
        ext_addr: dev_ieee,
        request: 0,
        remove: 0,
        rejoin: 1,
    };
    let f1 = server.build_zdo_leave_ind(&rejoin_ind);
    assert_eq!(ZdoLeaveInd::decode(&f1.payload).unwrap(), rejoin_ind);
    assert_eq!(server.assoc_devices(), &[0x5555]);

    // rejoin = 0 removes device from addr_mgr and assoc_devices.
    let leave_ind = ZdoLeaveInd {
        rejoin: 0,
        ..rejoin_ind
    };
    let f2 = server.build_zdo_leave_ind(&leave_ind);
    assert_eq!(ZdoLeaveInd::decode(&f2.payload).unwrap(), leave_ind);
    assert!(server.assoc_devices().is_empty());

    let lookup = wire_dispatch(
        &mut server,
        UtilAddrMgrExtAddrLookupReq { ext_addr: dev_ieee }.to_frame(),
    );
    assert_eq!(lookup.responses[0].payload, 0xFFFEu16.to_le_bytes());

    for len in 0..=12 {
        assert_eq!(
            ZdoLeaveInd::decode(&vec![0; len]),
            Err(CodecError::Truncated)
        );
    }
}

#[test]
fn swra198_3_12_2_31_zdo_msg_cb_incoming_borrowed_encode_and_filtering() {
    let mut server = new_server();
    let msg = ZdoMsgCbIncoming {
        src_addr: 0x4444,
        was_broadcast: 0,
        cluster_id: 0x8002,
        security_use: 1,
        seq_num: 12,
        mac_dst_addr: 0x0000,
        data: vec![0x00, 0x44, 0x44, 0x01],
    };
    assert!(server.build_zdo_msg_cb_incoming(&msg).is_none());

    let _ = wire_dispatch(
        &mut server,
        ZdoMsgCbRegisterReq { cluster_id: 0x8002 }.to_frame(),
    );
    let frame = server.build_zdo_msg_cb_incoming(&msg).expect("registered");
    assert_eq!(frame.cmd1, zdo_cmd::MSG_CB_INCOMING);
    assert_eq!(ZdoMsgCbIncoming::decode(&frame.payload).unwrap(), msg);

    let req_len = msg.as_ref().payload_len();
    let mut exact = vec![0u8; req_len];
    assert_eq!(msg.as_ref().encode_payload_into(&mut exact), Ok(req_len));
    assert_eq!(exact, frame.payload);

    let mut short = vec![0u8; req_len - 1];
    assert_eq!(
        msg.as_ref().encode_payload_into(&mut short),
        Err(FrameError::BufferTooSmall {
            required: req_len,
            available: req_len - 1
        })
    );

    let huge = ZdoMsgCbIncoming {
        data: vec![0u8; 242], // 9 + 242 = 251 > 250
        ..msg.clone()
    };
    let mut big = [0u8; 300];
    assert_eq!(
        huge.as_ref().encode_payload_into(&mut big),
        Err(FrameError::PayloadTooLong(251))
    );
    for len in 0..9 {
        assert_eq!(
            ZdoMsgCbIncoming::decode(&vec![0; len]),
            Err(CodecError::Truncated)
        );
    }
}

#[test]
fn swra198_3_12_2_32_zdo_tc_dev_ind_and_3_12_2_33_permit_join_ind_and_rsp() {
    let mut server = new_server();
    let tc = ZdoTcDevInd {
        src_nwk_addr: 0x6677,
        ext_addr: [0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28],
        parent_addr: 0x0000,
    };
    let tc_frame = server.build_zdo_tc_dev_ind(&tc);
    assert_eq!(tc_frame.cmd1, zdo_cmd::TC_DEV_IND);
    assert_eq!(tc_frame.payload.len(), 12);
    assert_eq!(ZdoTcDevInd::decode(&tc_frame.payload).unwrap(), tc);
    assert_eq!(ZdoTcDevInd::decode(&[0; 11]), Err(CodecError::Truncated));

    let pj_ind = server.build_zdo_permit_join_ind(180);
    assert_eq!(pj_ind.cmd1, zdo_cmd::PERMIT_JOIN_IND);
    assert_eq!(
        ZdoPermitJoinInd::decode(&pj_ind.payload).unwrap().duration,
        180
    );
    assert_eq!(ZdoPermitJoinInd::decode(&[]), Err(CodecError::Truncated));

    let pj_rsp = server.build_zdo_mgmt_permit_join_rsp(0x0000, ZnpStatus::Success.as_u8());
    assert_eq!(pj_rsp.cmd1, zdo_cmd::MGMT_PERMIT_JOIN_RSP);
    assert_eq!(
        ZdoMgmtPermitJoinRsp::decode(&pj_rsp.payload).unwrap(),
        ZdoMgmtPermitJoinRsp {
            src_addr: 0x0000,
            status: ZnpStatus::Success.as_u8()
        }
    );
    assert_eq!(
        ZdoMgmtPermitJoinRsp::decode(&[0; 2]),
        Err(CodecError::Truncated)
    );
}

#[test]
fn swra198_3_12_1_zdo_ext_add_group_name_length_boundaries_0_16_and_truncated() {
    let mut server = new_server();

    // 0-byte name and 16-byte name both succeed.
    for (gid, name) in [(0x1000u16, vec![]), (0x1001, vec![b'A'; 16])] {
        let out = wire_dispatch(
            &mut server,
            ZdoExtAddGroupReq {
                endpoint: 1,
                group_id: gid,
                group_name: name.clone(),
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        let find = wire_dispatch(
            &mut server,
            MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::EXT_FIND_GROUP,
                vec![1, (gid & 0xFF) as u8, (gid >> 8) as u8],
            ),
        );
        let rsp = ZdoExtFindGroupRsp::decode(&find.responses[0].payload).unwrap();
        assert_eq!(rsp.group_name, name);
    }

    // Declared name_len > remaining bytes -> InvalidParam.
    let bad = vec![1, 0x02, 0x10, 5, b'a', b'b'];
    assert_eq!(
        wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_ADD_GROUP, bad)
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
}

#[test]
fn swra198_3_12_1_zdo_device_addr_registration_ignores_coord_and_broadcast_and_bounds_118() {
    let mut server = new_server();
    // Coordinator 0x0000 and broadcast 0xFFF8..=0xFFFF are ignored.
    for bad_short in [0x0000u16, 0xFFF8, 0xFFFC, 0xFFFD, 0xFFFF] {
        server.register_device_addr([0x11; 8], bad_short);
    }
    assert!(server.assoc_devices().is_empty());

    // Register 125 devices -> bounded to MAX_ASSOC_DEVICES (evicts oldest).
    let max_assoc = zigbee_znp::server::MAX_ASSOC_DEVICES;
    for i in 1u16..=125 {
        let mut ieee = [0u8; 8];
        ieee[0..2].copy_from_slice(&i.to_le_bytes());
        server.register_device_addr(ieee, i);
    }
    assert_eq!(server.assoc_devices().len(), max_assoc);
    assert_eq!(server.assoc_devices()[0], (125 - max_assoc + 1) as u16);
    assert_eq!(*server.assoc_devices().last().unwrap(), 125);
}

// ===========================================================================
// SECTION 5: MT_UTIL (§3.10), MT_APP_CNF (§3.13), MT_SAPI (§3.9), MT_GP (§3.14)
// ===========================================================================

#[test]
fn swra198_3_10_1_1_util_get_device_info_header_and_assoc_list_0_to_118() {
    let mut server = new_server();

    // 0 associated devices -> 14-byte SRSP.
    let out0 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::GET_DEVICE_INFO, vec![]),
    );
    assert_eq!(out0.responses[0].payload.len(), 14);
    let info0 = UtilGetDeviceInfoRsp::decode(&out0.responses[0].payload).unwrap();
    assert_eq!(info0.status, ZnpStatus::Success.as_u8());
    assert_eq!(info0.ieee_addr, COORD_IEEE);
    assert_eq!(info0.short_addr, 0x0000);
    assert_eq!(info0.device_type, 0x07);
    assert_eq!(info0.device_state, ZdoDeviceState::Hold.as_u8());
    assert!(info0.assoc_devices.is_empty());

    // Populate MAX_ASSOC_DEVICES associated devices.
    let max_assoc = zigbee_znp::server::MAX_ASSOC_DEVICES;
    for i in 1u16..=(max_assoc as u16) {
        let mut ieee = [0u8; 8];
        ieee[0..2].copy_from_slice(&i.to_le_bytes());
        server.register_device_addr(ieee, i);
    }
    let out118 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::GET_DEVICE_INFO, vec![]),
    );
    assert_eq!(out118.responses[0].payload.len(), 14 + max_assoc * 2);
    let info118 = UtilGetDeviceInfoRsp::decode(&out118.responses[0].payload).unwrap();
    assert_eq!(info118.assoc_devices.len(), max_assoc);
    assert_eq!(info118.assoc_devices[0], 1);
    assert_eq!(info118.assoc_devices[max_assoc - 1], max_assoc as u16);

    assert_eq!(
        UtilGetDeviceInfoRsp::decode(&[0; 13]),
        Err(CodecError::Truncated)
    );
}

#[test]
fn swra198_3_10_1_2_util_get_nv_info_with_and_without_precfgkey_and_sec_level() {
    let mut server = new_server();

    // Without NV_PRECFGKEY: status has bit 4 set (0x10) and key filled with 0xFF.
    let out0 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::GET_NV_INFO, vec![]),
    );
    assert_eq!(out0.responses[0].payload.len(), 32);
    let nv0 = UtilGetNvInfoRsp::decode(&out0.responses[0].payload).unwrap();
    assert_eq!(nv0.status, 0x10);
    assert_eq!(nv0.ieee_addr, COORD_IEEE);
    assert_eq!(nv0.security_level, 0x05);
    assert_eq!(nv0.preconfig_key, [0xFF; 16]);

    // With 16-byte NV_PRECFGKEY and custom NV_SECURITY_LEVEL: status = 0x00, exact key.
    let key = [0x42u8; 16];
    server.nv_mut().set_osal(NV_PRECFGKEY, &key);
    server.nv_mut().set_osal(NV_SECURITY_LEVEL, &[0x04]);
    let out1 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::GET_NV_INFO, vec![]),
    );
    let nv1 = UtilGetNvInfoRsp::decode(&out1.responses[0].payload).unwrap();
    assert_eq!(nv1.status, ZnpStatus::Success.as_u8());
    assert_eq!(nv1.security_level, 0x04);
    assert_eq!(nv1.preconfig_key, key);
    assert_eq!(
        UtilGetNvInfoRsp::decode(&[0; 31]),
        Err(CodecError::Truncated)
    );
}

#[test]
fn swra198_3_10_1_10_util_led_control_valid_and_truncated_0_1_bytes() {
    let mut server = new_server();
    for len in [0usize, 1] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Util, util_cmd::LED_CONTROL, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }
    for (led_id, mode) in [(1u8, 0u8), (1, 1), (2, 1), (0xFF, 0xFF)] {
        let out = wire_dispatch(&mut server, UtilLedControlReq { led_id, mode }.to_frame());
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    }
}

#[test]
fn swra198_3_10_1_19_util_addrmgr_ext_addr_lookup_coord_device_unknown_external_and_truncated() {
    let mut server = new_server();

    // Truncated 0..=7 bytes -> 0xFFFE.
    for len in 0..=7 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(
                MtSubsys::Util,
                util_cmd::ADDRMGR_EXT_ADDR_LOOKUP,
                vec![0; len],
            ),
        );
        assert_eq!(out.responses[0].payload, 0xFFFEu16.to_le_bytes());
    }

    // Coordinator IEEE -> 0x0000.
    let coord = wire_dispatch(
        &mut server,
        UtilAddrMgrExtAddrLookupReq {
            ext_addr: COORD_IEEE,
        }
        .to_frame(),
    );
    assert_eq!(coord.responses[0].payload, 0x0000u16.to_le_bytes());

    // Registered device -> short addr; unknown -> 0xFFFE.
    let dev_ieee = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8];
    server.register_device_addr(dev_ieee, 0x2468);
    let found = wire_dispatch(
        &mut server,
        UtilAddrMgrExtAddrLookupReq { ext_addr: dev_ieee }.to_frame(),
    );
    assert_eq!(found.responses[0].payload, 0x2468u16.to_le_bytes());

    let unknown = wire_dispatch(
        &mut server,
        UtilAddrMgrExtAddrLookupReq {
            ext_addr: [0xEE; 8],
        }
        .to_frame(),
    );
    assert_eq!(unknown.responses[0].payload, 0xFFFEu16.to_le_bytes());

    // External lookup fallback.
    let ext_ieee = [0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8];
    let ext_u64 = u64::from_le_bytes(ext_ieee);
    let req = UtilAddrMgrExtAddrLookupReq { ext_addr: ext_ieee }.to_frame();
    let mut got = 0u16;
    server.handle_frame_ref_with_addr_lookup(
        req.as_ref(),
        |rsp| got = u16::from_le_bytes([rsp.payload[0], rsp.payload[1]]),
        |_| {},
        |ieee| (ieee == ext_u64).then_some(0x7654),
    );
    assert_eq!(got, 0x7654);
}

#[test]
fn swra198_3_10_1_25_util_assoc_find_device_index_bounds_telemetry_and_truncated() {
    let mut server = new_server();
    let dev_ieee = [0x11; 8];
    server.register_device_addr(dev_ieee, 0x1357);
    server.set_assoc_node_relation(0x1357, 0x03);

    // Empty payload -> not_found() (28 bytes, short_addr=0xFFFF).
    let empty = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_FIND_DEVICE, vec![]),
    );
    assert_eq!(empty.responses[0].payload.len(), 28);
    assert_eq!(
        UtilAssocFindDeviceRsp::decode(&empty.responses[0].payload).unwrap(),
        UtilAssocFindDeviceRsp::not_found()
    );

    // Index 0 with live telemetry lookup callback.
    let req = UtilAssocFindDeviceReq { number: 0 }.to_frame();
    let mut rsp_opt = None;
    server.handle_frame_ref_with_lookups(
        req.as_ref(),
        |rsp| rsp_opt = Some(UtilAssocFindDeviceRsp::decode(rsp.payload).unwrap()),
        |_| {},
        |_| None,
        |short| {
            (short == 0x1357).then_some(AssocDeviceTelemetry {
                rx_lqi: 210,
                tx_cost: 1,
                age: 2,
                in_key_seq_num: 3,
                in_frm_cntr: 0x0001_2345,
                device_timeout: 256,
                timeout_counter: 120,
                keepalive_rcv: 1,
            })
        },
    );
    let rsp = rsp_opt.unwrap();
    assert_eq!(rsp.short_addr, 0x1357);
    assert_eq!(rsp.addr_idx, 0);
    assert_eq!(rsp.node_relation, 0x03);
    assert_eq!(rsp.rx_lqi, 210);
    assert_eq!(rsp.tx_cost, 1);
    assert_eq!(rsp.age, 2);
    assert_eq!(rsp.in_key_seq_num, 3);
    assert_eq!(rsp.in_frm_cntr, 0x0001_2345);
    assert_eq!(rsp.device_timeout, 256);
    assert_eq!(rsp.timeout_counter, 120);
    assert_eq!(rsp.keepalive_rcv, 1);

    // Out-of-range index 1 and 255 -> not_found().
    for idx in [1u8, 255] {
        let out = wire_dispatch(
            &mut server,
            UtilAssocFindDeviceReq { number: idx }.to_frame(),
        );
        assert_eq!(
            UtilAssocFindDeviceRsp::decode(&out.responses[0].payload).unwrap(),
            UtilAssocFindDeviceRsp::not_found()
        );
    }
    assert_eq!(
        UtilAssocFindDeviceRsp::decode(&[0; 27]),
        Err(CodecError::Truncated)
    );
}

#[test]
fn swra198_3_10_1_26_util_assoc_get_with_address_ieee_first_nwk_fallback_and_truncated() {
    let mut server = new_server();
    let dev_ieee = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38];
    server.register_device_addr(dev_ieee, 0x2468);

    // Truncated 0..=9 bytes -> not_found().
    for len in 0..=9 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(
                MtSubsys::Util,
                util_cmd::ASSOC_GET_WITH_ADDRESS,
                vec![0; len],
            ),
        );
        assert_eq!(
            UtilAssocFindDeviceRsp::decode(&out.responses[0].payload).unwrap(),
            UtilAssocFindDeviceRsp::not_found()
        );
    }

    // IEEE-first lookup with nwk=0xFFFE.
    let mut p_ieee = [0u8; 10];
    p_ieee[0..8].copy_from_slice(&dev_ieee);
    p_ieee[8..10].copy_from_slice(&0xFFFEu16.to_le_bytes());
    let out1 = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Util,
            util_cmd::ASSOC_GET_WITH_ADDRESS,
            p_ieee.to_vec(),
        ),
    );
    assert_eq!(
        UtilAssocFindDeviceRsp::decode(&out1.responses[0].payload)
            .unwrap()
            .short_addr,
        0x2468
    );

    // All-zero IEEE falls back to valid nwk 0x2468.
    let mut p_nwk = [0u8; 10];
    p_nwk[8..10].copy_from_slice(&0x2468u16.to_le_bytes());
    let out2 = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Util,
            util_cmd::ASSOC_GET_WITH_ADDRESS,
            p_nwk.to_vec(),
        ),
    );
    assert_eq!(
        UtilAssocFindDeviceRsp::decode(&out2.responses[0].payload)
            .unwrap()
            .short_addr,
        0x2468
    );

    // All-zero IEEE with invalid fallback nwk (0x0000, 0xFFFE, 0xFFFF) -> not_found().
    for bad_nwk in [0x0000u16, 0xFFFE, 0xFFFF] {
        let mut p = [0u8; 10];
        p[8..10].copy_from_slice(&bad_nwk.to_le_bytes());
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_GET_WITH_ADDRESS, p.to_vec()),
        );
        assert_eq!(
            UtilAssocFindDeviceRsp::decode(&out.responses[0].payload).unwrap(),
            UtilAssocFindDeviceRsp::not_found()
        );
    }
}

#[test]
fn swra198_3_13_1_5_app_cnf_bdb_start_commissioning_all_modes_and_truncation() {
    let mut server = new_server();
    let empty = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_START_COMMISSIONING,
            vec![],
        ),
    );
    assert_eq!(
        empty.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    assert!(empty.actions.is_empty());

    // INITIALIZATION (0x00) -> FormNetwork.
    let init = wire_dispatch(
        &mut server,
        AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::INITIALIZATION,
        }
        .to_frame(),
    );
    assert_eq!(init.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(matches!(
        init.actions.as_slice(),
        [ZnpAction::FormNetwork { .. }]
    ));

    // TOUCHLINK (0x01) -> Success, no FormNetwork/StartNetworkSteering.
    let tl = wire_dispatch(
        &mut server,
        AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::TOUCHLINK,
        }
        .to_frame(),
    );
    assert_eq!(tl.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(tl.actions.is_empty());

    // NETWORK_STEERING (0x02) -> StartNetworkSteering.
    let steer = wire_dispatch(
        &mut server,
        AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_STEERING,
        }
        .to_frame(),
    );
    assert_eq!(steer.actions, vec![ZnpAction::StartNetworkSteering]);

    // NETWORK_FORMATION | NETWORK_STEERING (0x06) -> FormNetwork + StartNetworkSteering.
    let both = wire_dispatch(
        &mut server,
        AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION | bdb_mode::NETWORK_STEERING,
        }
        .to_frame(),
    );
    assert_eq!(both.actions.len(), 2);
    assert!(matches!(both.actions[0], ZnpAction::FormNetwork { .. }));
    assert_eq!(both.actions[1], ZnpAction::StartNetworkSteering);

    // FINDING_AND_BINDING (0x08) -> Success, no actions.
    let fb = wire_dispatch(
        &mut server,
        AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::FINDING_AND_BINDING,
        }
        .to_frame(),
    );
    assert_eq!(fb.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(fb.actions.is_empty());
}

#[test]
fn swra198_3_13_1_6_app_cnf_bdb_set_channel_primary_secondary_nv_fault_and_truncation() {
    let mut server = ZnpServer::new(FaultyNvStore::new(), COORD_IEEE);

    // Truncated 0..=4 bytes -> InvalidParam.
    for len in 0..=4 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::AppCnf, app_cnf_cmd::BDB_SET_CHANNEL, vec![0; len]),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Primary channel mask with multiple bits (ch 20 + ch 25) -> selects lowest set channel (20).
    let mask = (1u32 << 20) | (1u32 << 25);
    let ok = wire_dispatch(
        &mut server,
        AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: mask,
        }
        .to_frame(),
    );
    assert_eq!(ok.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.primary_channel_mask(), mask);
    assert_eq!(server.channel(), 20);
    assert_eq!(
        server.nv().get_osal(NV_CHANLIST),
        Some(mask.to_le_bytes().to_vec())
    );

    // Secondary channel mask does NOT modify primary channel or NV_CHANLIST.
    let sec = wire_dispatch(
        &mut server,
        AppCnfBdbSetChannelReq {
            is_primary: false,
            channel_mask: 1u32 << 11,
        }
        .to_frame(),
    );
    assert_eq!(sec.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.channel(), 20);
    assert_eq!(server.primary_channel_mask(), mask);

    // Fault on NV write -> NvOperFailed and primary_channel_mask unchanged.
    server.nv_mut().fail_try_set = true;
    let fault = wire_dispatch(
        &mut server,
        AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 11,
        }
        .to_frame(),
    );
    assert_eq!(
        fault.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );
    assert_eq!(server.primary_channel_mask(), mask);
    assert_eq!(server.channel(), 20);
}

#[test]
fn swra198_3_13_1_7_app_cnf_bdb_add_installcode_format01_all_4_lengths_crc_and_bad_crc() {
    let mut server = new_server();
    let target_ieee = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];

    // Valid BDB install code lengths: 6+2=8, 8+2=10, 12+2=14, 16+2=18 bytes.
    for body_len in [6usize, 8, 12, 16] {
        let body: Vec<u8> = (0..body_len)
            .map(|i| (i as u8).wrapping_mul(11) ^ 0x3C)
            .collect();
        let crc = crc16_x25(&body);
        let mut code = body.clone();
        code.extend_from_slice(&crc.to_le_bytes());

        let out = wire_dispatch(
            &mut server,
            AppCnfBdbAddInstallCodeReq {
                install_code_format: 0x01,
                ieee_addr: target_ieee,
                install_code: code.clone(),
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(
            out.actions,
            vec![ZnpAction::AddInstallCode {
                format: 0x01,
                ieee_addr: target_ieee,
                code: code.clone(),
            }]
        );

        // Single-bit flip in CRC must be rejected with InvalidParam.
        let mut bad_crc = code;
        *bad_crc.last_mut().unwrap() ^= 0x01;
        let out_bad = wire_dispatch(
            &mut server,
            AppCnfBdbAddInstallCodeReq {
                install_code_format: 0x01,
                ieee_addr: target_ieee,
                install_code: bad_crc,
            }
            .to_frame(),
        );
        assert_eq!(
            out_bad.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out_bad.actions.is_empty());
    }

    // Invalid format-0x01 lengths: 1..=7, 9, 11, 12, 13, 15, 16, 17, 19.
    for bad_len in [1usize, 2, 7, 9, 11, 12, 13, 15, 16, 17, 19] {
        let mut code = vec![0x55u8; bad_len];
        if bad_len >= 2 {
            let crc = crc16_x25(&code[..bad_len - 2]);
            code[bad_len - 2..].copy_from_slice(&crc.to_le_bytes());
        }
        let out = wire_dispatch(
            &mut server,
            AppCnfBdbAddInstallCodeReq {
                install_code_format: 0x01,
                ieee_addr: target_ieee,
                install_code: code,
            }
            .to_frame(),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()],
            "bad_len={bad_len}"
        );
    }
}

#[test]
fn swra198_3_13_1_7_app_cnf_bdb_add_installcode_format02_derived_key_and_reserved_formats() {
    let mut server = new_server();
    let target_ieee = [0x99; 8];

    // Truncated 0..=9 bytes -> InvalidParam.
    for len in 0..=9 {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(
                MtSubsys::AppCnf,
                app_cnf_cmd::BDB_ADD_INSTALLCODE,
                vec![0x02; len],
            ),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Format 0x02 (derived key): exact 16 bytes -> Success; 15 or 17 bytes -> InvalidParam.
    let key16 = vec![0xAB; 16];
    let ok = wire_dispatch(
        &mut server,
        AppCnfBdbAddInstallCodeReq {
            install_code_format: 0x02,
            ieee_addr: target_ieee,
            install_code: key16.clone(),
        }
        .to_frame(),
    );
    assert_eq!(ok.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        ok.actions,
        vec![ZnpAction::AddInstallCode {
            format: 0x02,
            ieee_addr: target_ieee,
            code: key16
        }]
    );

    for bad_len in [15usize, 17] {
        let out = wire_dispatch(
            &mut server,
            AppCnfBdbAddInstallCodeReq {
                install_code_format: 0x02,
                ieee_addr: target_ieee,
                install_code: vec![0xAB; bad_len],
            }
            .to_frame(),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Reserved formats 0x00, 0x03, 0xFF -> InvalidParam.
    for fmt in [0x00u8, 0x03, 0xFF] {
        let out = wire_dispatch(
            &mut server,
            AppCnfBdbAddInstallCodeReq {
                install_code_format: fmt,
                ieee_addr: target_ieee,
                install_code: vec![0xAB; 16],
            }
            .to_frame(),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }
}

#[test]
fn swra198_3_13_1_8_app_cnf_bdb_set_tc_require_key_exchange_toggle_and_truncation() {
    let mut server = new_server();
    let empty = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE,
            vec![],
        ),
    );
    assert_eq!(
        empty.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    assert!(empty.actions.is_empty());

    for (raw, expected) in [(0x01u8, true), (0x00, false), (0xFF, true)] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(
                MtSubsys::AppCnf,
                app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE,
                vec![raw],
            ),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(
            out.actions,
            vec![ZnpAction::SetTcRequireKeyExchange(expected)]
        );
        assert_eq!(server.tc_require_key_exchange(), expected);
    }
}

#[test]
fn swra198_3_13_1_9_app_cnf_bdb_set_join_uses_install_code_key_toggle_and_truncation() {
    let mut server = new_server();
    let empty = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_SET_JOIN_USES_INSTALL_CODE_KEY,
            vec![],
        ),
    );
    assert_eq!(
        empty.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    assert!(empty.actions.is_empty());

    for (raw, expected) in [(0x01u8, true), (0x00, false), (0x42, true)] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(
                MtSubsys::AppCnf,
                app_cnf_cmd::BDB_SET_JOIN_USES_INSTALL_CODE_KEY,
                vec![raw],
            ),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(
            out.actions,
            vec![ZnpAction::SetJoinUsesInstallCodeKey(expected)]
        );
        assert_eq!(server.join_uses_install_code_key(), expected);
    }
}

#[test]
fn swra198_3_13_2_1_app_cnf_bdb_commissioning_notification_all_modes_and_truncation() {
    for mode in [
        bdb_notif_mode::INITIALIZATION,
        bdb_notif_mode::NWK_STEERING,
        bdb_notif_mode::FORMATION,
        bdb_notif_mode::FINDING_BINDING,
        bdb_notif_mode::TOUCHLINK,
        bdb_notif_mode::PARENT_LOST,
    ] {
        let notif = AppCnfBdbCommissioningNotification {
            status: ZnpStatus::Success.as_u8(),
            commissioning_mode: mode,
            remaining_commissioning_modes: 0x02,
        };
        let frame = notif.to_frame();
        assert_eq!(frame.cmd_type, MtCmdType::Areq);
        assert_eq!(frame.subsys, MtSubsys::AppCnf);
        assert_eq!(frame.cmd1, app_cnf_cmd::BDB_COMMISSIONING_NOTIFICATION);
        assert_eq!(
            AppCnfBdbCommissioningNotification::decode(&frame.payload).unwrap(),
            notif
        );
    }
    for len in 0..=2 {
        assert_eq!(
            AppCnfBdbCommissioningNotification::decode(&vec![0; len]),
            Err(CodecError::Truncated)
        );
    }
}

#[test]
fn swra198_3_9_sapi_read_configuration_existing_missing_virtual_clamp_and_truncation() {
    let mut server = ZnpServer::new(FaultyNvStore::new(), COORD_IEEE);

    // Empty payload -> [InvalidParam, 0, 0].
    let empty = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sapi, sapi_cmd::READ_CONFIGURATION, vec![]),
    );
    assert_eq!(
        empty.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8(), 0, 0]
    );

    // Missing config_id -> [NvOperFailed, id, 0].
    let miss = wire_dispatch(
        &mut server,
        SapiReadConfigurationReq { config_id: 0x99 }.to_frame(),
    );
    let rsp_miss = SapiReadConfigurationRsp::decode(&miss.responses[0].payload).unwrap();
    assert_eq!(rsp_miss.status, ZnpStatus::NvOperFailed.as_u8());
    assert_eq!(rsp_miss.config_id, 0x99);
    assert!(rsp_miss.value.is_empty());

    // Existing NV_EXTADDR (0x01) -> 8 bytes.
    let ext = wire_dispatch(
        &mut server,
        SapiReadConfigurationReq {
            config_id: NV_EXTADDR as u8,
        }
        .to_frame(),
    );
    let rsp_ext = SapiReadConfigurationRsp::decode(&ext.responses[0].payload).unwrap();
    assert_eq!(rsp_ext.status, ZnpStatus::Success.as_u8());
    assert_eq!(rsp_ext.value, COORD_IEEE);

    // Virtual default NV_APS_LINK_KEY_TABLE (0x4C, 322 B) clamps to MAX_PAYLOAD_LEN - 3 = 247 B.
    let virt = wire_dispatch(
        &mut server,
        SapiReadConfigurationReq {
            config_id: NV_APS_LINK_KEY_TABLE as u8,
        }
        .to_frame(),
    );
    let rsp_virt = SapiReadConfigurationRsp::decode(&virt.responses[0].payload).unwrap();
    assert_eq!(rsp_virt.status, ZnpStatus::Success.as_u8());
    assert_eq!(rsp_virt.value.len(), MAX_PAYLOAD_LEN - 3);

    // Fault on try_len -> [NvOperFailed, id, 0].
    server.nv_mut().fail_try_len = true;
    let fault = wire_dispatch(
        &mut server,
        SapiReadConfigurationReq {
            config_id: NV_APS_LINK_KEY_TABLE as u8,
        }
        .to_frame(),
    );
    assert_eq!(
        fault.responses[0].payload,
        vec![
            ZnpStatus::NvOperFailed.as_u8(),
            NV_APS_LINK_KEY_TABLE as u8,
            0
        ]
    );
}

#[test]
fn swra198_3_9_sapi_write_configuration_boundaries_osal_sync_and_nv_fault() {
    let mut server = ZnpServer::new(FaultyNvStore::new(), COORD_IEEE);

    // Truncated 0, 1 bytes and declared len > remaining -> InvalidParam.
    for payload in [vec![], vec![0x83], vec![0x83, 2, 0xAA]] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Sapi, sapi_cmd::WRITE_CONFIGURATION, payload),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Valid write to NV_PANID (0x83) and NV_CHANLIST (0x84) syncs server state.
    assert_eq!(
        wire_dispatch(
            &mut server,
            SapiWriteConfigurationReq {
                config_id: NV_PANID as u8,
                value: 0x5566u16.to_le_bytes().to_vec(),
            }
            .to_frame()
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(server.pan_id(), 0x5566);

    assert_eq!(
        wire_dispatch(
            &mut server,
            SapiWriteConfigurationReq {
                config_id: NV_CHANLIST as u8,
                value: (1u32 << 26).to_le_bytes().to_vec(),
            }
            .to_frame()
        )
        .responses[0]
            .payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(server.channel(), 26);

    // Fault on try_set -> NvOperFailed, pan_id unchanged.
    server.nv_mut().fail_try_set = true;
    let fault = wire_dispatch(
        &mut server,
        SapiWriteConfigurationReq {
            config_id: NV_PANID as u8,
            value: 0x9999u16.to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(
        fault.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );
    assert_eq!(server.pan_id(), 0x5566);
}

#[test]
fn swra198_3_14_1_1_gp_data_req_and_3_14_1_2_gp_sec_rsp_sreq_vs_areq_and_unknown() {
    let mut server = new_server();

    // GP_DATA_REQ (0x01) SREQ -> BufferFull (0x11) when green-power enabled, or RpcError(SUBSYSTEM_NOT_SUPPORTED); AREQ -> no SRSP.
    let req_data = MtFrame::sreq(MtSubsys::Gp, gp_cmd::DATA_REQ, vec![0x01, 0x02]);
    let sreq_data = wire_dispatch(&mut server, req_data.clone());
    #[cfg(feature = "green-power")]
    assert_eq!(
        sreq_data.responses[0].payload,
        vec![ZnpStatus::BufferFull.as_u8()]
    );
    #[cfg(not(feature = "green-power"))]
    {
        assert_eq!(sreq_data.responses[0].subsys, MtSubsys::RpcError);
        assert_eq!(
            sreq_data.responses[0].payload,
            vec![
                rpc_err::SUBSYSTEM_NOT_SUPPORTED,
                req_data.cmd0(),
                gp_cmd::DATA_REQ
            ]
        );
    }
    assert!(wire_dispatch(
        &mut server,
        MtFrame::areq(MtSubsys::Gp, gp_cmd::DATA_REQ, vec![0x01])
    )
    .responses
    .is_empty());

    // GP_SEC_RSP (0x02) SREQ -> Success (0x00) when green-power enabled, or RpcError(SUBSYSTEM_NOT_SUPPORTED); AREQ -> no SRSP.
    let req_sec = MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, vec![0x00; 24]);
    let sreq_sec = wire_dispatch(&mut server, req_sec.clone());
    #[cfg(feature = "green-power")]
    assert_eq!(
        sreq_sec.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    #[cfg(not(feature = "green-power"))]
    {
        assert_eq!(sreq_sec.responses[0].subsys, MtSubsys::RpcError);
        assert_eq!(
            sreq_sec.responses[0].payload,
            vec![
                rpc_err::SUBSYSTEM_NOT_SUPPORTED,
                req_sec.cmd0(),
                gp_cmd::SEC_RSP
            ]
        );
    }
    assert!(wire_dispatch(
        &mut server,
        MtFrame::areq(MtSubsys::Gp, gp_cmd::SEC_RSP, vec![0x00])
    )
    .responses
    .is_empty());

    // Unknown GP SREQ cmd1 -> RpcError(COMMAND_ID_NOT_SUPPORTED or SUBSYSTEM_NOT_SUPPORTED).
    #[cfg(feature = "green-power")]
    let expected_err = rpc_err::COMMAND_ID_NOT_SUPPORTED;
    #[cfg(not(feature = "green-power"))]
    let expected_err = rpc_err::SUBSYSTEM_NOT_SUPPORTED;
    for cmd1 in [0x00u8, 0x06, 0xFF] {
        let req = MtFrame::sreq(MtSubsys::Gp, cmd1, vec![]);
        let out = wire_dispatch(&mut server, req.clone());
        assert_eq!(out.responses[0].subsys, MtSubsys::RpcError);
        assert_eq!(
            out.responses[0].payload,
            vec![expected_err, req.cmd0(), cmd1]
        );
    }
}

#[test]
fn swra198_3_14_2_3_gp_data_ind_ref_wire_layout_length_boundaries_and_errors() {
    // Empty ASDU (36 B = 0x24) and max fitting ASDU (250 - 36 = 214 B).
    for asdu_len in [0usize, 1, 16, MAX_PAYLOAD_LEN - 36] {
        let asdu: Vec<u8> = (0..asdu_len).map(|i| (i as u8).wrapping_mul(5)).collect();
        let ind = GpDataIndRef {
            status: 0x00,
            rssi: -45,
            link_quality: 220,
            seq_num: 7,
            src_addr_mode: 0x02,
            src_pan_id: 0x1A62,
            src_addr: [0x11, 0x22, 0, 0, 0, 0, 0, 0],
            frame_type: 0x00,
            app_id: 0x00,
            gpdf_sec_lvl: 0x02,
            gpdf_key_type: 0x01,
            auto_commissioning: 0,
            rx_after_tx: 0,
            src_id: 0x0123_4567,
            endpoint: 0x01,
            gpd_sec_frame_counter: 0x0000_0042,
            gpd_cmd_id: 0x22,
            gpd_asdu: &asdu,
            mic: 0xDEADBEEF,
        };
        assert_eq!(ind.payload_len(), 36 + asdu_len);
        let frame = ind.to_frame();
        assert_eq!(frame.cmd_type, MtCmdType::Areq);
        assert_eq!(frame.subsys, MtSubsys::Gp);
        assert_eq!(frame.cmd1, gp_cmd::DATA_IND);
        assert_eq!(frame.payload.len(), 36 + asdu_len);
        assert_eq!(GpDataIndRef::decode(&frame.payload).unwrap(), ind);
    }

    // Oversized ASDU (215 B -> 251 B total) -> PayloadTooLong(251).
    let over_asdu = vec![0xAA; MAX_PAYLOAD_LEN - 35];
    let over = GpDataIndRef {
        status: 0,
        rssi: 0,
        link_quality: 0,
        seq_num: 0,
        src_addr_mode: 0,
        src_pan_id: 0,
        src_addr: [0; 8],
        frame_type: 0,
        app_id: 0,
        gpdf_sec_lvl: 0,
        gpdf_key_type: 0,
        auto_commissioning: 0,
        rx_after_tx: 0,
        src_id: 0,
        endpoint: 0,
        gpd_sec_frame_counter: 0,
        gpd_cmd_id: 0,
        gpd_asdu: &over_asdu,
        mic: 0,
    };
    let mut big = [0u8; 300];
    assert_eq!(
        over.encode_payload_into(&mut big),
        Err(FrameError::PayloadTooLong(251))
    );

    // Truncated 0..=35 bytes -> Truncated.
    for len in 0..36 {
        assert_eq!(
            GpDataIndRef::decode(&vec![0; len]),
            Err(CodecError::Truncated)
        );
    }

    // BufferTooSmall on exact - 1.
    let small_ind = GpDataIndRef {
        gpd_asdu: &[1, 2, 3],
        ..over
    };
    let mut tiny = [0u8; 38];
    assert_eq!(
        small_ind.encode_payload_into(&mut tiny),
        Err(FrameError::BufferTooSmall {
            required: 39,
            available: 38
        })
    );
}

#[test]
fn swra198_3_8_set_network_formed_nv_nib_key_seq_fc_and_fault_closed_semantics() {
    let mut server = ZnpServer::new(FaultyNvStore::new(), COORD_IEEE);
    let key = [0x5Au8; 16];
    let epan = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    // Seed preconfigured key + existing keySeqNum=7 and frame counter=0x0001_0000.
    server.nv_mut().set_osal(NV_PRECFGKEY, &key);
    let mut active_info = [0u8; 17];
    active_info[0] = 7;
    active_info[1..17].copy_from_slice(&key);
    server
        .nv_mut()
        .set_osal(NV_NWK_ACTIVE_KEY_INFO, &active_info);
    let mut sec_mat = [0u8; 12];
    sec_mat[0..4].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    sec_mat[4..12].copy_from_slice(&epan);
    server
        .nv_mut()
        .set(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &sec_mat);

    let inds = server.set_network_formed(0x2345, epan, 20);
    assert_eq!(inds.len(), 2);
    assert_eq!(
        ZdoStateChangeInd::decode(&inds[0].payload).unwrap().state,
        ZdoDeviceState::ZbCoord.as_u8()
    );
    let notif = AppCnfBdbCommissioningNotification::decode(&inds[1].payload).unwrap();
    assert_eq!(notif.status, ZnpStatus::Success.as_u8());
    assert_eq!(notif.commissioning_mode, bdb_notif_mode::FORMATION);

    // Verify NV_NIB (110 B), NV_NWKKEY (21 B), NV_NWK_ALTERN_KEY_INFO (17 B), and preserved keySeqNum/FC.
    let nib = server.nv().get_osal(NV_NIB).unwrap();
    assert_eq!(nib.len(), 110);
    assert_eq!(nib[22], 20);
    assert_eq!(u16::from_le_bytes([nib[33], nib[34]]), 0x2345);
    assert_eq!(&nib[53..61], &epan);

    let nwk_key = server.nv().get_osal(NV_NWKKEY).unwrap();
    assert_eq!(nwk_key.len(), 21);
    assert_eq!(nwk_key[0], 7);
    assert_eq!(&nwk_key[1..17], &key);
    assert_eq!(
        u32::from_le_bytes([nwk_key[17], nwk_key[18], nwk_key[19], nwk_key[20]]),
        0x0001_0000
    );
    assert_eq!(
        server.nv().get_osal(NV_NWK_ALTERN_KEY_INFO),
        Some(active_info.to_vec())
    );

    // Now inject a transient read fault on EX_NWK_SEC_MATERIAL_TABLE and call set_network_formed again:
    // it must fail closed and NOT overwrite NV_NWKKEY with a zeroed frame counter.
    server
        .nv_mut()
        .fail_keys
        .insert(pack_key(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0));
    server.nv_mut().fail_get = true;
    server.nv_mut().fail_try_len = true;
    let _ = server.set_network_formed(0x2345, epan, 20);
    server.nv_mut().fail_get = false;
    server.nv_mut().fail_try_len = false;
    server.nv_mut().fail_keys.clear();

    let nwk_key_after = server.nv().get_osal(NV_NWKKEY).unwrap();
    assert_eq!(
        u32::from_le_bytes([
            nwk_key_after[17],
            nwk_key_after[18],
            nwk_key_after[19],
            nwk_key_after[20]
        ]),
        0x0001_0000
    );
}
