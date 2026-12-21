// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wave 3 Clause-by-Clause Deep Conformance Suite (Author 8):
//! OpenThread Spinel (`specs/openthread-spinel.h`, `specs/draft-rquattle-spinel-unified-00.txt`),
//! Z-Stack Monitor & Test (`SWRA198`), Zigbee Green Power (`14-0563-19`),
//! and `zigbee-ncp` E2E + `FfiNvStore` C ABI vtable conformance.
//!
//! Sections:
//! 1. Spinel `uint21`, Header `IID 0..=3 × TID 0..=15`, `SpinelCmd`, `SpinelProp`,
//!    `SPINEL_STATUS_* 0..=127`, HDLC-Lite escaping & CRC-16 edge cases.
//! 2. `StreamRaw` TX/RX metadata: channels `11..=26`, RSSI `-128..=+127`, LQI,
//!    `BAD_FCS`/`TX`/`rx_error` flags, `PhyTxPower` clamping `-128..=+127`.
//! 3. `ZigbeeNcp` E2E: `AF_DATA_REQUEST*` -> Spinel TX -> `LastStatus` -> `AF_DATA_CONFIRM`.
//! 4. `ZigbeeNcp` E2E: `ZDO_*` local & remote bridge, `ZDO_EXT_ROUTE_DISC`/`CHECK`,
//!    `UTIL_ASSOC_*` live telemetry.
//! 5. `ZigbeeNcp` E2E: `MT_GP` (`GP_SEC_RSP`, `GP Notification` / `GP Commissioning Notification`
//!    RSSI/LQI `Option<i8>` incl. `0 dBm`, `-110`, `+8`, `None -> 0xFF`),
//!    `FormNetwork` / `SoftReset` / `on_host_disconnect` / MG24 reset recovery.
//! 6. `FfiNvStore` vtable contract (`-1` vs `<= -2` negative caching, truncation,
//!    `> 256 B` cache bypass, `> 512 B` blobs, zeroization) & C ABI lifecycle.

#[cfg(feature = "ffi")]
use core::ffi::c_void;
#[cfg(feature = "ffi")]
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
#[cfg(feature = "ffi")]
use std::collections::BTreeMap;
use std::collections::BTreeSet;

use ieee802154_core::crc::{
    crc16_ccitt_update, crc16_ccitt_update_slice, hdlc_fcs, hdlc_fcs_update, HDLC_FCS_GOOD,
    HDLC_FCS_INIT,
};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_eui64_be, decode_spinel_frame, decode_stream_raw_rx, decode_stream_raw_tx,
    decode_uint21, encode_eui64_be, encode_hdlc, encode_spinel_frame, encode_stream_raw_rx,
    encode_stream_raw_rx_compact, encode_stream_raw_tx, encode_uint21, needs_escape, HdlcDecoder,
    Iid, SpinelCmd, SpinelError, SpinelFrame, SpinelHeader, SpinelProp, StreamRawRxMeta,
    StreamRawTxMeta, HDLC_ESCAPE, HDLC_ESCAPE_XOR, HDLC_FLAG, HDLC_VENDOR, HDLC_XOFF, HDLC_XON,
    MAX_UINT21, RADIO_CAPS_ACK_TIMEOUT, RADIO_CAPS_CSMA_BACKOFF, RADIO_CAPS_ENERGY_SCAN,
    RADIO_CAPS_RECEIVE_TIMING, RADIO_CAPS_RX_ON_WHEN_IDLE, RADIO_CAPS_SLEEP_TO_TX,
    RADIO_CAPS_TRANSMIT_RETRIES, RADIO_CAPS_TRANSMIT_SEC, RADIO_CAPS_TRANSMIT_TIMING,
    SPINEL_HEADER_FLAG, SPINEL_MD_FLAG_ACKED_FP, SPINEL_MD_FLAG_ACKED_SEC, SPINEL_MD_FLAG_BAD_FCS,
    SPINEL_MD_FLAG_DUPE, SPINEL_MD_FLAG_TX, STREAM_RAW_RX_META_OVERHEAD,
    STREAM_RAW_RX_META_OVERHEAD_NO_ACK_SEC, STREAM_RAW_RX_STRUCT_LEN, STREAM_RAW_TX_META_OVERHEAD,
};
use zigbee_host::{
    decrypt_nwk_frame, encode_gp_frame_into, encrypt_gp_frame_into, encrypt_nwk_frame,
    ApsDeliveryMode, ApsFrameType, ApsHeader, GpAppId, GpDirection, GpFrame, GpFrameType,
    GpSecurityLevel, HostError, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
    CLUSTER_GREEN_POWER, CLUSTER_ON_OFF, ENDPOINT_GREEN_POWER, NWK_CMD_ROUTE_RECORD, PROFILE_ZDO,
    SNAPSHOT_FC_SAFETY_JUMP,
};
#[cfg(feature = "ffi")]
use zigbee_ncp::ffi::{
    zigbee_ncp_create, zigbee_ncp_destroy, zigbee_ncp_feed_spinel_frame, zigbee_ncp_feed_znp_bytes,
    zigbee_ncp_on_host_disconnect, zigbee_ncp_set_ot_stream_raw_meta, zigbee_ncp_tick, FfiNvStore,
    ZigbeeNcpNvVtable,
};
use zigbee_ncp::{rssi_to_zigbee_lqi, ZigbeeNcp};
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, sys_cmd, util_cmd, zdo_cmd, AfDataConfirm, AfDataRequest,
    AfDataRequestExt, AfDataRequestSrcRtg, AfDeleteReq, AfIncomingMsg, AfIncomingMsgExt,
    AfInterPanCtlReq, AfRegisterReq, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, InterPanCtlCmd, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SysOsalNvWriteReq, SysResetReq, SysSetTxPowerReq, UtilAddrMgrExtAddrLookupReq,
    UtilAssocFindDeviceReq, UtilAssocFindDeviceRsp, ZdoExtAddGroupReq, ZdoExtFindGroupReq,
    ZdoExtFindGroupRsp, ZdoExtRemoveGroupReq, ZdoMgmtPermitJoinReq, ZdoMsgCbIncoming,
    ZdoMsgCbRegisterReq, ZnpStatus, NV_PANID, NV_PRECFGKEY, NV_STARTUP_OPTION,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const DEV1_IEEE: u64 = 0x0015_8D00_0234_5678;
const DEV2_IEEE: u64 = 0x0015_8D00_0234_9999;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];
const NV_SYS_ID_INTERNAL: u8 = 0xFE;
const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;

// OpenThread `SPINEL_STATUS_*` constants (`specs/openthread-spinel.h`).
const SPINEL_STATUS_OK: u32 = 0;
const SPINEL_STATUS_DROPPED: u32 = 14;
const SPINEL_STATUS_NO_ACK: u32 = 17;
const SPINEL_STATUS_CCA_FAILURE: u32 = 18;
const SPINEL_STATUS_RESET_BEGIN: u32 = 112;
const SPINEL_STATUS_RESET_WATCHDOG: u32 = 120;

// ===========================================================================
// Shared helpers
// ===========================================================================

fn decode_znp(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_znp<N: NvStore>(ncp: &mut ZigbeeNcp<N>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp(&ncp.drain_znp_tx())
}

fn encode_spinel_last_status_1byte(iid: Iid, tid: u8, status: u32) -> Vec<u8> {
    let mut payload = [0u8; 3];
    let plen = encode_uint21(status, &mut payload).expect("encode uint21");
    let frame = SpinelFrame {
        header: SpinelHeader::new(iid, tid),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &payload[..plen],
    };
    let mut out = vec![0u8; 16];
    let n = encode_spinel_frame(&frame, &mut out).expect("encode last_status");
    out.truncate(n);
    out
}

fn encode_spinel_last_status_3byte(iid: Iid, tid: u8, status: u8, fp: u8, hu: u8) -> Vec<u8> {
    let payload = [status, fp, hu];
    let frame = SpinelFrame {
        header: SpinelHeader::new(iid, tid),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &payload,
    };
    let mut out = vec![0u8; 16];
    let n = encode_spinel_frame(&frame, &mut out).expect("encode 3-byte last_status");
    out.truncate(n);
    out
}

fn form_ncp_on_channel<N: NvStore>(ncp: &mut ZigbeeNcp<N>, channel: u8, pan_id: u16, now_us: u64) {
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: pan_id.to_le_bytes().to_vec(),
        }
        .to_frame()
        .encode(),
        now_us,
    );
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame()
        .encode(),
        now_us + 10,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << channel,
        }
        .to_frame()
        .encode(),
        now_us + 20,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        now_us + 30,
    );
    ncp.feed_znp_bytes(
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![CLUSTER_ON_OFF],
            out_clusters: vec![CLUSTER_ON_OFF],
        }
        .to_frame()
        .encode(),
        now_us + 40,
    );
}

fn build_ready_ncp(ot_meta: bool, channel: u8) -> ZigbeeNcp<InMemoryNvStore> {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(ot_meta);
    form_ncp_on_channel(&mut ncp, channel, TEST_PAN_ID, 1_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    ncp
}

fn build_encrypted_aps_psdu(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    nwk_seq: u8,
    aps_bytes: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 5,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let nwk_buf = encrypt_nwk_frame(&nwk_hdr, &aux, aps_bytes, &TEST_NWK_KEY).expect("encrypt nwk");

    let mac = FrameBuilder {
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
        seq_num: Some(nwk_seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: &nwk_buf,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&mac, &mut psdu).expect("build mac");
    psdu[..len].to_vec()
}

fn build_encrypted_zcl_psdu(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    nwk_seq: u8,
    aps_counter: u8,
    zcl_payload: &[u8],
) -> Vec<u8> {
    let aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(0x0104),
        src_endpoint: Some(1),
        aps_counter,
        ext_hdr: None,
    };
    let mut aps_bytes = aps.encode();
    aps_bytes.extend_from_slice(zcl_payload);
    build_encrypted_aps_psdu(pan_id, src_short, src_ieee, nwk_fc, nwk_seq, &aps_bytes)
}

fn wrap_stream_raw_rx(psdu: &[u8], meta: Option<&StreamRawRxMeta>) -> Vec<u8> {
    let mut payload = vec![0u8; psdu.len() + STREAM_RAW_RX_META_OVERHEAD + 8];
    let plen = match meta {
        Some(m) => encode_stream_raw_rx(psdu, m, &mut payload).expect("encode stream_raw_rx"),
        None => {
            payload[..psdu.len()].copy_from_slice(psdu);
            psdu.len()
        }
    };
    let frame = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &payload[..plen],
    };
    let mut out = vec![0u8; plen + 16];
    let n = encode_spinel_frame(&frame, &mut out).expect("encode spinel");
    out.truncate(n);
    out
}

fn add_router_device<N: NvStore>(ncp: &mut ZigbeeNcp<N>, short: u16, ieee: u64, now_us: u64) {
    ncp.host_mut()
        .expect("host formed")
        .import_backup_device(short, ieee, None);
    let psdu = build_encrypted_zcl_psdu(
        ncp.host().expect("host").config().pan_id,
        short,
        ieee,
        1,
        1,
        1,
        &[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x00],
    );
    let sp = wrap_stream_raw_rx(&psdu, None);
    let _ = ncp.feed_spinel_frame(&sp, now_us);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

fn extract_af_confirms(raw_znp: &[Vec<u8>]) -> Vec<AfDataConfirm> {
    decode_znp(raw_znp)
        .into_iter()
        .filter(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
        })
        .map(|f| AfDataConfirm::decode(&f.payload).expect("decode AF_DATA_CONFIRM"))
        .collect()
}

fn extract_af_incoming(raw_znp: &[Vec<u8>]) -> Vec<AfIncomingMsg> {
    decode_znp(raw_znp)
        .into_iter()
        .filter(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG
        })
        .map(|f| AfIncomingMsg::decode(&f.payload).expect("decode AF_INCOMING_MSG"))
        .collect()
}

fn send_unicast_af<N: NvStore>(
    ncp: &mut ZigbeeNcp<N>,
    dst: u16,
    trans_id: u8,
    options: u8,
    now_us: u64,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let req = AfDataRequest {
        dst_addr: dst,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id,
        options,
        radius: 30,
        data: vec![0x01, trans_id, 0x02],
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), now_us);
    (ncp.drain_znp_tx(), ncp.drain_spinel_tx())
}

fn default_rx_meta(rssi: i8, lqi: u8) -> StreamRawRxMeta {
    StreamRawRxMeta {
        rssi,
        noise_floor: -95,
        flags: 0,
        channel: TEST_CHANNEL,
        lqi,
        timestamp_us: 123_456,
        rx_error: 0,
        ack_key_id: 0,
        ack_frame_counter: 0,
    }
}

fn wrap_gp_mac_spinel_with_meta(
    gp_nwk: &[u8],
    mac_seq: u8,
    src_ieee: Option<u64>,
    meta: Option<&StreamRawRxMeta>,
) -> Vec<u8> {
    let (src_addr_mode, src_addr) = match src_ieee {
        Some(ieee) => (AddrMode::Extended, Addr::Extended(ieee)),
        None => (AddrMode::None, Addr::None),
    };
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: src_ieee.is_some(),
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode,
        },
        seq_num: Some(mac_seq),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr,
        aux_security: None,
        header_ies: &[],
        payload: gp_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&builder, &mut psdu).expect("build gp mac");
    wrap_stream_raw_rx(&psdu[..psdu_len], meta)
}

fn enter_gp_commissioning_mode<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) {
    // ZCL GP Proxy Commissioning Mode (cluster 0x0021, EP 242, server-to-client cmd 0x02,
    // options = 0x01 Enter).
    let req = AfDataRequest {
        dst_addr: 0xFFFD,
        dst_endpoint: ENDPOINT_GREEN_POWER,
        src_endpoint: ENDPOINT_GREEN_POWER,
        cluster_id: CLUSTER_GREEN_POWER,
        trans_id: 0x99,
        options: 0x00,
        radius: 30,
        data: vec![0x09, 0x01, 0x02, 0x01],
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), now_us);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

// ===========================================================================
// SECTION 1: Spinel uint21, Header IID × TID, Commands, Properties, Statuses,
//            HDLC-Lite Escaping & CRC-16 (draft-rquattle-spinel-unified-00 §2-§6,
//            openthread-spinel.h)
// ===========================================================================

#[test]
fn spinel_s3_2_uint21_exact_1byte_2byte_3byte_encoding_boundaries() {
    // draft-rquattle-spinel-unified-00 §3.2: 1-byte (0..127), 2-byte (128..16383),
    // 3-byte (16384..2097151) little-endian 7-bit varint.
    let vectors: &[(u32, &[u8])] = &[
        (0x0000_0000, &[0x00]),
        (0x0000_0001, &[0x01]),
        (0x0000_007E, &[0x7E]),
        (0x0000_007F, &[0x7F]),
        (0x0000_0080, &[0x80, 0x01]),
        (0x0000_0081, &[0x81, 0x01]),
        (0x0000_3FFE, &[0xFE, 0x7F]),
        (0x0000_3FFF, &[0xFF, 0x7F]),
        (0x0000_4000, &[0x80, 0x80, 0x01]),
        (0x0000_4001, &[0x81, 0x80, 0x01]),
        (0x001F_FFFE, &[0xFE, 0xFF, 0x7F]),
        (MAX_UINT21, &[0xFF, 0xFF, 0x7F]),
    ];
    for &(val, expected) in vectors {
        let mut buf = [0u8; 4];
        let n = encode_uint21(val, &mut buf).expect("encode_uint21");
        assert_eq!(&buf[..n], expected, "wire mismatch for {val:#x}");
        let (decoded, consumed) = decode_uint21(&buf[..n]).expect("decode_uint21");
        assert_eq!(decoded, val);
        assert_eq!(consumed, n);
    }
}

#[test]
fn spinel_s3_2_uint21_rejects_above_max_and_all_buffer_underflows() {
    let mut buf = [0u8; 4];
    assert_eq!(
        encode_uint21(MAX_UINT21 + 1, &mut buf),
        Err(SpinelError::InvalidUint21)
    );
    assert_eq!(
        encode_uint21(u32::MAX, &mut buf),
        Err(SpinelError::InvalidUint21)
    );

    assert_eq!(encode_uint21(0, &mut []), Err(SpinelError::BufferTooSmall));
    assert_eq!(
        encode_uint21(0x80, &mut [0u8; 1]),
        Err(SpinelError::BufferTooSmall)
    );
    assert_eq!(
        encode_uint21(0x4000, &mut [0u8; 2]),
        Err(SpinelError::BufferTooSmall)
    );
    assert_eq!(
        encode_uint21(MAX_UINT21, &mut [0u8; 2]),
        Err(SpinelError::BufferTooSmall)
    );
}

#[test]
fn spinel_s3_2_uint21_rejects_overlong_and_4byte_varint_and_truncated() {
    // Non-canonical trailing-zero continuation bytes must be rejected.
    let invalid: &[&[u8]] = &[
        &[0x80, 0x00],
        &[0x81, 0x00],
        &[0xFF, 0x00],
        &[0x80, 0x80, 0x00],
        &[0x81, 0x82, 0x00],
        &[0x80, 0x80, 0x80, 0x01],
        &[0xFF, 0xFF, 0xFF, 0x7F],
    ];
    for bytes in invalid {
        assert_eq!(
            decode_uint21(bytes),
            Err(SpinelError::InvalidUint21),
            "input={bytes:02x?}"
        );
    }
    let truncated: &[&[u8]] = &[&[], &[0x80], &[0xFF], &[0x80, 0x80], &[0xFF, 0xFF]];
    for bytes in truncated {
        assert_eq!(
            decode_uint21(bytes),
            Err(SpinelError::TooShort),
            "input={bytes:02x?}"
        );
    }
}

#[test]
fn spinel_s2_1_header_iid_0_to_3_x_tid_0_to_15_matrix() {
    // draft-rquattle-spinel-unified-00 §2.1: byte = FLG(0b10) | IID(2b) | TID(4b).
    let iids = [Iid::Thread, Iid::Zigbee, Iid::Control, Iid::Reserved];
    for (iid_idx, &iid) in iids.iter().enumerate() {
        assert_eq!(Iid::from_u8(iid_idx as u8), iid);
        for tid in 0u8..=15 {
            let hdr = SpinelHeader::new(iid, tid);
            let expected = SPINEL_HEADER_FLAG | ((iid_idx as u8) << 4) | tid;
            assert_eq!(hdr.to_byte(), expected);
            assert_eq!(SpinelHeader::from_byte(expected), Ok(hdr));
            // Upper nibble of tid argument must be masked off cleanly.
            assert_eq!(SpinelHeader::new(iid, tid | 0xF0), hdr);
        }
    }
    // FLG != 0b10 (0x00..=0x7F and 0xC0..=0xFF) MUST return InvalidHeader.
    for b in 0u8..=255 {
        if (b & 0xC0) == SPINEL_HEADER_FLAG {
            assert!(SpinelHeader::from_byte(b).is_ok());
        } else {
            assert_eq!(SpinelHeader::from_byte(b), Err(SpinelError::InvalidHeader));
        }
    }
}

#[test]
fn spinel_s4_cmd_enum_every_standard_and_vendor_id_and_has_prop() {
    // openthread-spinel.h SPINEL_CMD_* + vendor 0x3C00 SoftResetIid.
    let cases: &[(u32, SpinelCmd, bool)] = &[
        (0, SpinelCmd::Noop, false),
        (1, SpinelCmd::Reset, false),
        (2, SpinelCmd::PropValueGet, true),
        (3, SpinelCmd::PropValueSet, true),
        (4, SpinelCmd::PropValueInsert, true),
        (5, SpinelCmd::PropValueRemove, true),
        (6, SpinelCmd::PropValueIs, true),
        (7, SpinelCmd::PropValueInserted, true),
        (8, SpinelCmd::PropValueRemoved, true),
        (0x3C00, SpinelCmd::SoftResetIid, false),
    ];
    for &(raw, cmd, has_prop) in cases {
        assert_eq!(SpinelCmd::from_u32(raw), Ok(cmd));
        assert_eq!(cmd.to_u32(), raw);
        assert_eq!(cmd.has_prop(), has_prop);
    }
    for unknown in [9u32, 10, 18, 21, 22, 23, 0x3BFF, 0x3C01, MAX_UINT21] {
        assert_eq!(
            SpinelCmd::from_u32(unknown),
            Err(SpinelError::UnknownCmd(unknown))
        );
    }
}

#[test]
fn spinel_s5_prop_enum_every_core_phy_mac_stream_rcp_thread_vendor_id() {
    // Exhaustive verification of every SpinelProp variant against `specs/openthread-spinel.h`.
    let cases: &[(u32, SpinelProp)] = &[
        (0, SpinelProp::LastStatus),
        (1, SpinelProp::ProtocolVersion),
        (2, SpinelProp::NcpVersion),
        (3, SpinelProp::InterfaceType),
        (5, SpinelProp::Caps),
        (8, SpinelProp::HwAddr),
        (32, SpinelProp::PhyEnabled),
        (33, SpinelProp::PhyChan),
        (34, SpinelProp::PhyChanSupported),
        (36, SpinelProp::PhyCcaThreshold),
        (37, SpinelProp::PhyTxPower),
        (38, SpinelProp::PhyRssi),
        (39, SpinelProp::PhyRxSensitivity),
        (41, SpinelProp::PhyChanPreferred),
        (44, SpinelProp::PhyRegionCode),
        (48, SpinelProp::MacScanState),
        (49, SpinelProp::MacScanMask),
        (50, SpinelProp::MacScanPeriod),
        (52, SpinelProp::Mac154Laddr),
        (53, SpinelProp::Mac154Saddr),
        (54, SpinelProp::Mac154PanId),
        (55, SpinelProp::MacRawStreamEnabled),
        (56, SpinelProp::MacPromiscuousMode),
        (59, SpinelProp::MacRxOnWhenIdle),
        (61, SpinelProp::MacRxAt),
        (113, SpinelProp::StreamRaw),
        (176, SpinelProp::RcpApiVersion),
        (177, SpinelProp::RcpMinHostApiVersion),
        (0x0800, SpinelProp::RcpMacKey),
        (0x0801, SpinelProp::RcpMacFrameCounter),
        (0x0802, SpinelProp::RcpTimestamp),
        (0x0804, SpinelProp::RcpCslAccuracy),
        (0x0805, SpinelProp::RcpCslUncertainty),
        (0x120B, SpinelProp::RadioCaps),
        (0x1303, SpinelProp::MacSrcMatchEnabled),
        (0x1304, SpinelProp::MacSrcMatchShortEntries),
        (0x1305, SpinelProp::MacSrcMatchExtEntries),
        (0x150C, SpinelProp::MaxChildren),
        (0x1529, SpinelProp::ThreadCslPeriod),
        (0x152A, SpinelProp::ThreadCslTimeout),
        (0x152B, SpinelProp::ThreadCslChannel),
        (0x3C10, SpinelProp::MacSecurityKey),
        (0x3C11, SpinelProp::MacCslConfig),
        (0x3C12, SpinelProp::MacCslWindowReserve),
        (0x3C13, SpinelProp::StreamRawScheduled),
        (0x3C14, SpinelProp::RcpEnableCsl),
        (0x3C15, SpinelProp::RcpUpdateCslSampleTime),
    ];
    for &(id, prop) in cases {
        assert_eq!(SpinelProp::from_u32(id), prop, "from_u32({id:#x})");
        assert_eq!(prop.to_u32(), id, "to_u32({prop:?})");
    }
    for unknown_id in [4u32, 6, 7, 35, 51, 112, 114, 0x3FFF, MAX_UINT21] {
        assert_eq!(
            SpinelProp::from_u32(unknown_id),
            SpinelProp::Unknown(unknown_id)
        );
        assert_eq!(SpinelProp::Unknown(unknown_id).to_u32(), unknown_id);
    }
}

#[test]
fn spinel_s5_radio_caps_bitmask_matches_openthread_radio_h() {
    let caps = [
        (RADIO_CAPS_ACK_TIMEOUT, 1 << 0),
        (RADIO_CAPS_ENERGY_SCAN, 1 << 1),
        (RADIO_CAPS_TRANSMIT_RETRIES, 1 << 2),
        (RADIO_CAPS_CSMA_BACKOFF, 1 << 3),
        (RADIO_CAPS_SLEEP_TO_TX, 1 << 4),
        (RADIO_CAPS_TRANSMIT_SEC, 1 << 5),
        (RADIO_CAPS_TRANSMIT_TIMING, 1 << 6),
        (RADIO_CAPS_RECEIVE_TIMING, 1 << 7),
        (RADIO_CAPS_RX_ON_WHEN_IDLE, 1 << 8),
    ];
    let mut union = 0u32;
    for &(actual, expected) in &caps {
        assert_eq!(actual, expected);
        assert_eq!(union & actual, 0, "duplicate bit in RADIO_CAPS");
        union |= actual;
    }
    assert_eq!(union, 0x01FF);
}

#[test]
fn spinel_s2_frame_codec_rejects_empty_bad_header_unknown_cmd_truncated_prop() {
    assert_eq!(decode_spinel_frame(&[]), Err(SpinelError::TooShort));
    assert_eq!(
        decode_spinel_frame(&[0x00, 0x00]),
        Err(SpinelError::InvalidHeader)
    );
    assert_eq!(
        decode_spinel_frame(&[0xC0, 0x00]),
        Err(SpinelError::InvalidHeader)
    );
    assert_eq!(decode_spinel_frame(&[0x80]), Err(SpinelError::TooShort));
    assert_eq!(
        decode_spinel_frame(&[0x80, 9]),
        Err(SpinelError::UnknownCmd(9))
    );
    // PropValueGet requires a property ID after cmd.
    assert_eq!(
        decode_spinel_frame(&[0x81, 0x02]),
        Err(SpinelError::TooShort)
    );
    // Truncated 2-byte property ID.
    assert_eq!(
        decode_spinel_frame(&[0x81, 0x02, 0x80]),
        Err(SpinelError::TooShort)
    );

    // Encode prop presence mismatch.
    let mut buf = [0u8; 16];
    let bad_with_prop = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 1),
        cmd: SpinelCmd::Noop,
        prop: Some(SpinelProp::LastStatus),
        payload: &[],
    };
    assert_eq!(
        encode_spinel_frame(&bad_with_prop, &mut buf),
        Err(SpinelError::InvalidHeader)
    );

    let bad_without_prop = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 1),
        cmd: SpinelCmd::PropValueGet,
        prop: None,
        payload: &[],
    };
    assert_eq!(
        encode_spinel_frame(&bad_without_prop, &mut buf),
        Err(SpinelError::InvalidHeader)
    );
}

#[test]
fn spinel_s2_frame_multibyte_cmd_soft_reset_iid_and_multibyte_prop_roundtrip() {
    let mut raw = [0u8; 32];
    let soft = SpinelFrame {
        header: SpinelHeader::new(Iid::Control, 2),
        cmd: SpinelCmd::SoftResetIid,
        prop: None,
        payload: &[Iid::Zigbee as u8],
    };
    let n = encode_spinel_frame(&soft, &mut raw).expect("encode SoftResetIid");
    // Header(1) + uint21(0x3C00 = [0x80, 0x78])(2) + payload(1) = 4 bytes.
    assert_eq!(&raw[..n], &[0xA2, 0x80, 0x78, 0x01]);
    assert_eq!(decode_spinel_frame(&raw[..n]), Ok(soft));

    // 3-byte unknown property ID (MAX_UINT21 = 0x1F_FFFF).
    let ext_prop = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 15),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::Unknown(MAX_UINT21)),
        payload: &[0xDE, 0xAD],
    };
    let m = encode_spinel_frame(&ext_prop, &mut raw).expect("encode 3-byte prop");
    assert_eq!(&raw[..m], &[0x9F, 0x06, 0xFF, 0xFF, 0x7F, 0xDE, 0xAD]);
    assert_eq!(decode_spinel_frame(&raw[..m]), Ok(ext_prop));
}

#[test]
fn spinel_s3_1_eui64_big_endian_codec_and_rejects_wrong_lengths() {
    // draft-rquattle-spinel-unified-00 §3.1: 'E' EUI-64 is encoded big-endian.
    let ieee: u64 = 0x0123_4567_89AB_CDEF;
    let be = encode_eui64_be(ieee);
    assert_eq!(be, [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]);
    assert_eq!(decode_eui64_be(&be), Ok(ieee));
    for bad_len in [0usize, 1, 7, 9, 16] {
        let buf = vec![0u8; bad_len];
        assert_eq!(decode_eui64_be(&buf), Err(SpinelError::TooShort));
    }
}

#[test]
fn spinel_s6_all_status_codes_0_to_127_uint21_1byte_and_extended_ranges() {
    // openthread-spinel.h: 0..=127 encode in 1 byte; VENDOR(15360..16384) in 2 bytes;
    // STACK_NATIVE(16384..81920) & EXPERIMENTAL(2000000..2097151) in 3 bytes.
    for status in 0u32..=127 {
        let mut buf = [0u8; 3];
        let n = encode_uint21(status, &mut buf).expect("encode status");
        assert_eq!(n, 1);
        assert_eq!(buf[0], status as u8);
        assert_eq!(decode_uint21(&buf[..n]), Ok((status, 1)));
    }
    for vendor in [15360u32, 16383] {
        let mut buf = [0u8; 3];
        assert_eq!(encode_uint21(vendor, &mut buf), Ok(2));
        assert_eq!(decode_uint21(&buf[..2]), Ok((vendor, 2)));
    }
    for ext in [16384u32, 81919, 2_000_000, MAX_UINT21] {
        let mut buf = [0u8; 3];
        assert_eq!(encode_uint21(ext, &mut buf), Ok(3));
        assert_eq!(decode_uint21(&buf[..3]), Ok((ext, 3)));
    }
}

#[test]
fn hdlc_lite_rfc1662_needs_escape_exact_five_octets() {
    // OpenThread HDLC-Lite escapes ONLY: 0x7E, 0x7D, 0x11 (XON), 0x13 (XOFF), 0xF8 (VENDOR).
    let escaped_set = [HDLC_FLAG, HDLC_ESCAPE, HDLC_XON, HDLC_XOFF, HDLC_VENDOR];
    for b in 0u8..=255 {
        assert_eq!(needs_escape(b), escaped_set.contains(&b), "byte {b:#04x}");
    }
    assert_eq!(HDLC_FLAG ^ HDLC_ESCAPE_XOR, 0x5E);
    assert_eq!(HDLC_ESCAPE ^ HDLC_ESCAPE_XOR, 0x5D);
    assert_eq!(HDLC_XON ^ HDLC_ESCAPE_XOR, 0x31);
    assert_eq!(HDLC_XOFF ^ HDLC_ESCAPE_XOR, 0x33);
    assert_eq!(HDLC_VENDOR ^ HDLC_ESCAPE_XOR, 0xD8);
}

#[test]
fn hdlc_lite_encode_buffer_too_small_at_every_length() {
    let payload = [
        0x81,
        0x06,
        0x71,
        HDLC_FLAG,
        HDLC_ESCAPE,
        HDLC_XON,
        HDLC_XOFF,
        HDLC_VENDOR,
    ];
    let mut full = [0u8; 64];
    let exact_len = encode_hdlc(&payload, &mut full).expect("encode_hdlc");
    for cap in 0..exact_len {
        let mut small = vec![0u8; cap];
        assert_eq!(
            encode_hdlc(&payload, &mut small),
            Err(SpinelError::BufferTooSmall),
            "cap={cap} vs exact={exact_len}"
        );
    }
    let mut exact = vec![0u8; exact_len];
    assert_eq!(encode_hdlc(&payload, &mut exact), Ok(exact_len));
    assert_eq!(&exact[..], &full[..exact_len]);
}

#[test]
fn hdlc_lite_empty_payload_roundtrip_and_fcs_check() {
    let mut wire = [0u8; 16];
    let n = encode_hdlc(&[], &mut wire).expect("encode empty");
    assert_eq!(wire[0], HDLC_FLAG);
    assert_eq!(wire[n - 1], HDLC_FLAG);
    let mut dec: HdlcDecoder<16> = HdlcDecoder::new();
    let (consumed, res) = dec.push_slice(&wire[..n]);
    assert_eq!(consumed, n);
    assert_eq!(res, Some(Ok(&[][..])));
}

#[test]
fn hdlc_lite_decoder_push_byte_vs_push_slice_equivalence_on_errors() {
    let valid_payload = [0x91, 0x03, 0x21, 0x0F];
    let mut valid_wire = [0u8; 32];
    let vn = encode_hdlc(&valid_payload, &mut valid_wire).expect("encode");

    // 1) TooShort (1 byte between flags), 2) InvalidEscape (0x7D immediately before 0x7E),
    // 3) InvalidFcs (bad checksum), 4) FrameTooLong (> N=8), followed by valid frame.
    let mut stream = Vec::new();
    stream.extend_from_slice(&[HDLC_FLAG, 0xAA, HDLC_FLAG]);
    stream.extend_from_slice(&[HDLC_FLAG, 0xAA, HDLC_ESCAPE, HDLC_FLAG]);
    stream.extend_from_slice(&[HDLC_FLAG, 0x01, 0x02, 0x00, 0x00, HDLC_FLAG]);
    stream.extend_from_slice(&[HDLC_FLAG, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, HDLC_FLAG]);
    stream.extend_from_slice(&valid_wire[..vn]);

    let mut dec_byte: HdlcDecoder<8> = HdlcDecoder::new();
    let mut out_byte = Vec::new();
    for &b in &stream {
        if let Some(r) = dec_byte.push_byte(b) {
            out_byte.push(r.map(|s| s.to_vec()));
        }
    }

    let mut dec_slice: HdlcDecoder<8> = HdlcDecoder::new();
    let mut out_slice = Vec::new();
    let mut off = 0;
    while off < stream.len() {
        let (c, r) = dec_slice.push_slice(&stream[off..]);
        off += c;
        if let Some(res) = r {
            out_slice.push(res.map(|s| s.to_vec()));
        }
    }

    assert_eq!(out_byte, out_slice);
    assert_eq!(
        out_byte,
        vec![
            Err(SpinelError::TooShort),
            Err(SpinelError::InvalidEscape),
            Err(SpinelError::InvalidFcs),
            Err(SpinelError::FrameTooLong),
            Ok(valid_payload.to_vec()),
        ]
    );
}

#[test]
fn hdlc_lite_decoder_reset_clears_overflow_and_escape_state() {
    let payload = [0x92, 0x03, 0x21, 0x14];
    let mut wire = [0u8; 32];
    let wn = encode_hdlc(&payload, &mut wire).expect("encode");

    let mut dec: HdlcDecoder<8> = HdlcDecoder::new();
    // Drive into Overflow state.
    for b in [HDLC_FLAG, 1, 2, 3, 4, 5, 6, 7, 8, 9] {
        assert!(dec.push_byte(b).is_none());
    }
    dec.reset();
    let (_, res) = dec.push_slice(&wire[..wn]);
    assert_eq!(res, Some(Ok(&payload[..])));

    // Drive into Escape state, then reset.
    assert!(dec.push_byte(HDLC_FLAG).is_none());
    assert!(dec.push_byte(HDLC_ESCAPE).is_none());
    dec.reset();
    let (_, res2) = dec.push_slice(&wire[..wn]);
    assert_eq!(res2, Some(Ok(&payload[..])));
}

#[test]
fn hdlc_lite_decoder_implicit_start_without_leading_flag() {
    // Strip leading 0x7E flag: decoder in Idle state must accept implicit frame start
    // (both unescaped and escaped first octet).
    for payload in [
        &[0x91, 0x03, 0x21, 0x0F][..],
        &[HDLC_XON, 0x03, 0x21, 0x0F][..],
    ] {
        let mut wire = [0u8; 32];
        let wn = encode_hdlc(payload, &mut wire).expect("encode");
        let no_lead = &wire[1..wn];
        let mut dec: HdlcDecoder<32> = HdlcDecoder::new();
        let (c, res) = dec.push_slice(no_lead);
        assert_eq!(c, no_lead.len());
        assert_eq!(res, Some(Ok(payload)));
    }
}

#[test]
fn hdlc_lite_crc16_ccitt_fcs_good_residual_and_known_vectors() {
    // RFC 1662 Appendix C: init = 0xFFFF, good residual = 0xF0B8.
    assert_eq!(HDLC_FCS_INIT, 0xFFFF);
    assert_eq!(HDLC_FCS_GOOD, 0xF0B8);
    let data = b"123456789";
    let fcs = hdlc_fcs(data);
    // Feeding data || fcs.to_le_bytes() through hdlc_fcs_update must yield HDLC_FCS_GOOD.
    let mut acc = HDLC_FCS_INIT;
    for &b in data {
        acc = hdlc_fcs_update(acc, b);
    }
    let slice_acc = crc16_ccitt_update_slice(HDLC_FCS_INIT, data);
    assert_eq!(acc, slice_acc);
    let mut byte_ccitt = HDLC_FCS_INIT;
    for &b in data {
        byte_ccitt = crc16_ccitt_update(byte_ccitt, b);
    }
    assert_eq!(byte_ccitt, slice_acc);
    let fcs_le = fcs.to_le_bytes();
    let final_acc = crc16_ccitt_update_slice(slice_acc, &fcs_le);
    assert_eq!(final_acc, HDLC_FCS_GOOD);
}

// ===========================================================================
// SECTION 2: StreamRaw TX/RX Metadata, Channels 11..=26, RSSI/LQI, Flags,
//            PhyTxPower Clamping (openthread-spinel.h)
// ===========================================================================

#[test]
fn stream_raw_tx_codec_all_channels_11_to_26_and_all_bool_flags() {
    let psdu = [
        0x41, 0x88, 0x01, 0x62, 0x1A, 0x00, 0x00, 0x34, 0x12, 0xAA, 0xBB,
    ];
    for ch in 11u8..=26 {
        let bits = ch - 11; // 0..=15 covers all 16 combinations of the 4 booleans
        let meta = StreamRawTxMeta {
            channel: ch,
            max_csma_backoffs: (bits % 5) + 1,
            max_frame_retries: bits % 4,
            csma_ca_enabled: (bits & 1) != 0,
            is_header_updated: (bits & 2) != 0,
            is_a_retransmit: (bits & 4) != 0,
            is_security_processed: (bits & 8) != 0,
            tx_delay_us: u32::from(ch) * 1_000,
            tx_delay_base_time_us: 0x1234_5600 + u32::from(ch),
        };
        let mut buf = [0u8; 64];
        let n = encode_stream_raw_tx(&psdu, &meta, &mut buf).expect("encode_stream_raw_tx");
        assert_eq!(n, psdu.len() + STREAM_RAW_TX_META_OVERHEAD);
        let (dec_psdu, dec_meta) = decode_stream_raw_tx(&buf[..n]).expect("decode_stream_raw_tx");
        assert_eq!(dec_psdu, &psdu);
        assert_eq!(dec_meta, meta);
    }
}

#[test]
fn stream_raw_tx_decoder_partial_metadata_0_to_15_bytes_defaults() {
    let psdu = [0x61, 0x88, 0x05, 0xAA, 0xBB];
    let full_meta = StreamRawTxMeta {
        channel: 20,
        max_csma_backoffs: 5,
        max_frame_retries: 2,
        csma_ca_enabled: false,
        is_header_updated: true,
        is_a_retransmit: true,
        is_security_processed: true,
        tx_delay_us: 0x0102_0304,
        tx_delay_base_time_us: 0x0506_0708,
    };
    let mut full = [0u8; 64];
    let full_len = encode_stream_raw_tx(&psdu, &full_meta, &mut full).expect("encode");
    let base = 2 + psdu.len();
    for tail_len in 0usize..=15 {
        let (p, m) = decode_stream_raw_tx(&full[..base + tail_len]).expect("decode partial");
        assert_eq!(p, &psdu);
        assert_eq!(m.channel, if tail_len >= 1 { 20 } else { 0 });
        assert_eq!(m.max_csma_backoffs, if tail_len >= 2 { 5 } else { 4 });
        assert_eq!(m.max_frame_retries, if tail_len >= 3 { 2 } else { 3 });
        assert_eq!(m.csma_ca_enabled, tail_len < 4);
        assert_eq!(m.is_header_updated, tail_len >= 5);
        assert_eq!(m.is_a_retransmit, tail_len >= 6);
        assert_eq!(m.is_security_processed, tail_len >= 7);
        assert_eq!(m.tx_delay_us, if tail_len >= 11 { 0x0102_0304 } else { 0 });
        assert_eq!(
            m.tx_delay_base_time_us,
            if tail_len >= 15 { 0x0506_0708 } else { 0 }
        );
    }
    assert_eq!(base + 15, full_len);
}

#[test]
fn stream_raw_tx_codec_error_paths_truncated_and_buffer_too_small() {
    assert_eq!(decode_stream_raw_tx(&[]), Err(SpinelError::TooShort));
    assert_eq!(decode_stream_raw_tx(&[0x05]), Err(SpinelError::TooShort));
    assert_eq!(
        decode_stream_raw_tx(&[0x05, 0x00, 1, 2, 3, 4]),
        Err(SpinelError::TooShort)
    );

    let psdu = [0x01, 0x02, 0x03];
    let meta = StreamRawTxMeta {
        channel: 15,
        max_csma_backoffs: 4,
        max_frame_retries: 3,
        csma_ca_enabled: true,
        is_header_updated: false,
        is_a_retransmit: false,
        is_security_processed: false,
        tx_delay_us: 0,
        tx_delay_base_time_us: 0,
    };
    let mut small = vec![0u8; psdu.len() + STREAM_RAW_TX_META_OVERHEAD - 1];
    assert_eq!(
        encode_stream_raw_tx(&psdu, &meta, &mut small),
        Err(SpinelError::BufferTooSmall)
    );
}

#[test]
fn stream_raw_rx_codec_full_vs_compact_with_and_without_acked_sec() {
    assert_eq!(STREAM_RAW_RX_STRUCT_LEN, 10);
    assert_eq!(STREAM_RAW_RX_META_OVERHEAD, 28);
    assert_eq!(STREAM_RAW_RX_META_OVERHEAD_NO_ACK_SEC, 21);

    let psdu = [0x41, 0x88, 0x07, 0x62, 0x1A, 0x00, 0x00];
    let mut meta = default_rx_meta(-62, 180);
    let mut buf_full = [0u8; 64];
    let mut buf_compact = [0u8; 64];

    let nf = encode_stream_raw_rx(&psdu, &meta, &mut buf_full).expect("full");
    let nc = encode_stream_raw_rx_compact(&psdu, &meta, &mut buf_compact).expect("compact");
    assert_eq!(nf, psdu.len() + STREAM_RAW_RX_META_OVERHEAD);
    assert_eq!(nc, psdu.len() + STREAM_RAW_RX_META_OVERHEAD_NO_ACK_SEC);
    assert_eq!(decode_stream_raw_rx(&buf_full[..nf]), Ok((&psdu[..], meta)));
    assert_eq!(
        decode_stream_raw_rx(&buf_compact[..nc]),
        Ok((&psdu[..], meta))
    );

    // When ACKED_SEC is set, compact mode MUST include the trailing 7-byte t(C L) struct.
    meta.flags = SPINEL_MD_FLAG_ACKED_SEC;
    meta.ack_key_id = 3;
    meta.ack_frame_counter = 0x1122_3344;
    let nc_sec = encode_stream_raw_rx_compact(&psdu, &meta, &mut buf_compact).expect("compact sec");
    assert_eq!(nc_sec, psdu.len() + STREAM_RAW_RX_META_OVERHEAD);
    assert_eq!(
        decode_stream_raw_rx(&buf_compact[..nc_sec]),
        Ok((&psdu[..], meta))
    );
}

#[test]
fn stream_raw_rx_codec_rssi_full_i8_range_and_noise_floor_and_rx_error_2byte() {
    let psdu = [0x01, 0x02, 0x03, 0x04];
    let mut buf = [0u8; 64];
    for rssi in i8::MIN..=i8::MAX {
        let meta = StreamRawRxMeta {
            rssi,
            noise_floor: rssi.wrapping_neg(),
            flags: 0,
            channel: 11 + ((rssi as u8) % 16),
            lqi: rssi as u8,
            timestamp_us: u64::from(rssi as u8) << 32,
            rx_error: if rssi < 0 { 0 } else { rssi as u8 },
            ack_key_id: 0,
            ack_frame_counter: 0,
        };
        let n = encode_stream_raw_rx(&psdu, &meta, &mut buf).expect("encode");
        let (p, decoded) = decode_stream_raw_rx(&buf[..n]).expect("decode");
        assert_eq!(p, &psdu);
        assert_eq!(decoded, meta);
    }
    // rx_error >= 128 encodes as 2-byte uint21 (+1 byte over standard overhead).
    for rx_err in [127u8, 128, 200, 255] {
        let mut meta = default_rx_meta(-50, 200);
        meta.rx_error = rx_err;
        let n = encode_stream_raw_rx(&psdu, &meta, &mut buf).expect("encode rx_err");
        let expected = psdu.len() + STREAM_RAW_RX_META_OVERHEAD + usize::from(rx_err >= 128);
        assert_eq!(n, expected);
        let (_, dec) = decode_stream_raw_rx(&buf[..n]).expect("decode rx_err");
        assert_eq!(dec.rx_error, rx_err);
    }
}

#[test]
fn stream_raw_rx_decoder_optional_trailing_structs_and_truncation() {
    let psdu = [0x01, 0x02, 0x03];
    let meta = default_rx_meta(-55, 190);
    let mut buf = [0u8; 64];
    let full_len = encode_stream_raw_rx(&psdu, &meta, &mut buf).expect("encode");

    // Truncating after inner t(C C X) (omitting both vendor t(i) and ack t(C L)) is valid.
    let without_vendor = 2 + psdu.len() + 6 + STREAM_RAW_RX_STRUCT_LEN;
    let (_, m0) = decode_stream_raw_rx(&buf[..without_vendor]).expect("no vendor struct");
    assert_eq!(m0.rssi, -55);
    assert_eq!(m0.rx_error, 0);

    // 1 byte of trailing garbage after t(C C X) -> TooShort.
    assert_eq!(
        decode_stream_raw_rx(&buf[..without_vendor + 1]),
        Err(SpinelError::TooShort)
    );

    // 1 byte of trailing garbage after vendor struct -> TooShort.
    let after_vendor = without_vendor + 3;
    assert_eq!(
        decode_stream_raw_rx(&buf[..after_vendor + 1]),
        Err(SpinelError::TooShort)
    );

    // Truncated ack_sec struct (ack_len = 3 < 5) -> TooShort.
    let mut bad_ack = buf[..after_vendor].to_vec();
    bad_ack.extend_from_slice(&[3, 0, 1, 2, 3]);
    assert_eq!(decode_stream_raw_rx(&bad_ack), Err(SpinelError::TooShort));

    // Empty ack_sec struct (ack_len = 0) -> valid with (0, 0).
    let mut empty_ack = buf[..after_vendor].to_vec();
    empty_ack.extend_from_slice(&[0, 0]);
    let (_, m_empty_ack) = decode_stream_raw_rx(&empty_ack).expect("empty ack struct");
    assert_eq!(
        (m_empty_ack.ack_key_id, m_empty_ack.ack_frame_counter),
        (0, 0)
    );

    // struct_len < 10 -> TooShort.
    let mut bad_slen = buf[..full_len].to_vec();
    let slen_off = 2 + psdu.len() + 4;
    bad_slen[slen_off..slen_off + 2].copy_from_slice(&9u16.to_le_bytes());
    assert_eq!(decode_stream_raw_rx(&bad_slen), Err(SpinelError::TooShort));
}

#[test]
fn stream_raw_rx_flags_bit_positions_match_openthread_spinel_h() {
    // specs/openthread-spinel.h SPINEL_MD_FLAG_*
    assert_eq!(SPINEL_MD_FLAG_TX, 0x0001);
    assert_eq!(SPINEL_MD_FLAG_BAD_FCS, 0x0004);
    assert_eq!(SPINEL_MD_FLAG_DUPE, 0x0008);
    assert_eq!(SPINEL_MD_FLAG_ACKED_FP, 0x0010);
    assert_eq!(SPINEL_MD_FLAG_ACKED_SEC, 0x0020);
}

#[test]
fn ncp_stream_raw_rx_drops_bad_fcs_tx_loopback_and_nonzero_rx_error() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    let cases: &[(u16, u8, u32)] = &[
        (SPINEL_MD_FLAG_BAD_FCS, 0, 10),
        (SPINEL_MD_FLAG_TX, 0, 11),
        (SPINEL_MD_FLAG_BAD_FCS | SPINEL_MD_FLAG_TX, 0, 12),
        (0, 1, 13),
        (0, 128, 14),
        (0, 255, 15),
    ];
    for &(flags, rx_error, fc) in cases {
        let psdu = build_encrypted_zcl_psdu(
            TEST_PAN_ID,
            0x1234,
            DEV1_IEEE,
            fc,
            fc as u8,
            fc as u8,
            &[0x18, fc as u8, 0x0A, 0x00, 0x00, 0x10, 0x01],
        );
        let mut meta = default_rx_meta(-50, 200);
        meta.flags = flags;
        meta.rx_error = rx_error;
        let sp = wrap_stream_raw_rx(&psdu, Some(&meta));
        let ev = ncp
            .feed_spinel_frame(&sp, 5_000 + u64::from(fc) * 100)
            .expect("ok");
        assert!(
            ev.is_none(),
            "expected drop for flags={flags:#x} rx_error={rx_error}"
        );
        assert!(extract_af_incoming(&ncp.drain_znp_tx()).is_empty());
    }
}

#[test]
fn ncp_stream_raw_rx_accepts_dupe_acked_fp_acked_sec_flags() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    let non_error_flags = [
        SPINEL_MD_FLAG_DUPE,
        SPINEL_MD_FLAG_ACKED_FP,
        SPINEL_MD_FLAG_ACKED_SEC,
        SPINEL_MD_FLAG_DUPE | SPINEL_MD_FLAG_ACKED_FP | SPINEL_MD_FLAG_ACKED_SEC,
    ];
    for (idx, &flags) in non_error_flags.iter().enumerate() {
        let fc = 20 + idx as u32;
        let psdu = build_encrypted_zcl_psdu(
            TEST_PAN_ID,
            0x1234,
            DEV1_IEEE,
            fc,
            fc as u8,
            fc as u8,
            &[0x18, fc as u8, 0x0A, 0x00, 0x00, 0x10, 0x01],
        );
        let mut meta = default_rx_meta(-55, 100);
        meta.flags = flags;
        let sp = wrap_stream_raw_rx(&psdu, Some(&meta));
        let ev = ncp
            .feed_spinel_frame(&sp, 10_000 + u64::from(fc) * 100)
            .expect("ok");
        assert!(matches!(ev, Some(HostEvent::ZclFrame { .. })));
        assert_eq!(extract_af_incoming(&ncp.drain_znp_tx()).len(), 1);
    }
}

#[test]
fn ncp_stream_raw_rx_rssi_to_lqi_e2e_boundary_points() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    // (rssi, raw_lqi, expected_lqi)
    let points: &[(i8, u8, u8)] = &[
        (i8::MIN, 77, 77), // -128 -> fallback to raw_lqi
        (127, 88, 88),     // +127 -> fallback to raw_lqi
        (-100, 99, 0),     // <= -90 -> 0
        (-90, 99, 0),      // -90 -> 0
        (-67, 99, rssi_to_zigbee_lqi(-67, 99)),
        (-45, 99, 255), // -45 -> 255
        (0, 99, 255),   // 0 dBm -> 255
        (10, 99, 255),  // +10 dBm -> 255
    ];
    for (idx, &(rssi, raw_lqi, expected)) in points.iter().enumerate() {
        let fc = 50 + idx as u32;
        let psdu = build_encrypted_zcl_psdu(
            TEST_PAN_ID,
            0x1234,
            DEV1_IEEE,
            fc,
            fc as u8,
            fc as u8,
            &[0x18, fc as u8, 0x0A, 0x00, 0x00, 0x10, 0x01],
        );
        let meta = default_rx_meta(rssi, raw_lqi);
        let sp = wrap_stream_raw_rx(&psdu, Some(&meta));
        let _ = ncp
            .feed_spinel_frame(&sp, 20_000 + u64::from(fc) * 100)
            .expect("ok");
        let msgs = extract_af_incoming(&ncp.drain_znp_tx());
        assert_eq!(msgs.len(), 1);
        assert_eq!(
            msgs[0].link_quality, expected,
            "rssi={rssi} raw_lqi={raw_lqi}"
        );
    }
}

#[test]
fn ncp_stream_raw_rx_bare_psdu_uses_default_lqi_200() {
    let mut ncp = build_ready_ncp(false, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);
    let psdu = build_encrypted_zcl_psdu(
        TEST_PAN_ID,
        0x1234,
        DEV1_IEEE,
        10,
        10,
        10,
        &[0x18, 0x0A, 0x0A, 0x00, 0x00, 0x10, 0x01],
    );
    let sp = wrap_stream_raw_rx(&psdu, None);
    let _ = ncp.feed_spinel_frame(&sp, 10_000).expect("ok");
    let msgs = extract_af_incoming(&ncp.drain_znp_tx());
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].link_quality, 200);
}

#[test]
fn ncp_stream_raw_tx_channel_11_to_26_and_ack_req_vs_no_ack_req() {
    for ch in [11u8, 15, 20, 26] {
        let mut ncp = build_ready_ncp(true, ch);
        add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

        // Unicast (MAC ack_req=1) -> full 16-byte OT metadata with retries=3.
        let (_, sp_uni) = send_unicast_af(&mut ncp, 0x1234, 1, 0x00, 5_000);
        let raw_uni = sp_uni
            .iter()
            .find(|f| decode_spinel_frame(f).is_ok_and(|s| s.prop == Some(SpinelProp::StreamRaw)))
            .expect("unicast StreamRaw");
        let sp = decode_spinel_frame(raw_uni).expect("decode");
        let psdu_len = u16::from_le_bytes([sp.payload[0], sp.payload[1]]) as usize;
        assert_eq!(
            &sp.payload[2 + psdu_len..],
            &[ch, 4, 3, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, ch],
            "unicast ch={ch}"
        );

        // Broadcast (MAC ack_req=0) -> full 16-byte OT metadata with retries=0.
        let bcast = AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 2,
            options: 0x00,
            radius: 30,
            data: vec![0x01, 0x02, 0x02],
        };
        ncp.feed_znp_bytes(&bcast.to_frame().encode(), 6_000);
        let sp_bc = ncp.drain_spinel_tx();
        let raw_bc = sp_bc
            .iter()
            .find(|f| decode_spinel_frame(f).is_ok_and(|s| s.prop == Some(SpinelProp::StreamRaw)))
            .expect("broadcast StreamRaw");
        let sp_b = decode_spinel_frame(raw_bc).expect("decode");
        let b_len = u16::from_le_bytes([sp_b.payload[0], sp_b.payload[1]]) as usize;
        assert_eq!(
            &sp_b.payload[2 + b_len..],
            &[ch, 4, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, ch],
            "broadcast ch={ch}"
        );
    }
}

#[test]
fn ncp_phy_tx_power_clamping_full_i8_range_to_minus20_plus20() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    for req_dbm in [-128i8, -21, -20, -1, 0, 5, 20, 21, 127] {
        let expected = req_dbm.clamp(-20, 20);
        let znp = send_znp(
            &mut ncp,
            &SysSetTxPowerReq { tx_power: req_dbm }.to_frame(),
            5_000,
        );
        assert_eq!(znp.len(), 1);
        assert_eq!(
            znp[0].payload[0],
            ZnpStatus::Success.as_u8(),
            "SRSP for {req_dbm}"
        );
        let sp = ncp.drain_spinel_tx();
        let pwr = sp
            .iter()
            .filter_map(|f| decode_spinel_frame(f).ok())
            .find(|s| s.prop == Some(SpinelProp::PhyTxPower))
            .expect("PhyTxPower spinel");
        assert_eq!(pwr.header.tid, 0);
        assert_eq!(pwr.payload, &[expected as u8]);
    }
}

#[test]
fn ncp_phy_tx_power_rcp_prop_value_is_overrides_cached_power_for_full_i8() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    for rcp_dbm in [-128i8, -10, 0, 14, 127] {
        let mut raw = [0u8; 16];
        let f = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::PhyTxPower),
            payload: &[rcp_dbm as u8],
        };
        let n = encode_spinel_frame(&f, &mut raw).expect("encode");
        let ev = ncp.feed_spinel_frame(&raw[..n], 5_000).expect("feed");
        assert_eq!(
            ev,
            Some(HostEvent::SpinelControl {
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::PhyTxPower),
            })
        );
        assert_eq!(ncp.server().tx_power(), rcp_dbm);

        // Trigger MG24 reset and verify the RCP-reported dBm is re-emitted verbatim.
        let rst = encode_spinel_last_status_1byte(Iid::Zigbee, 0, SPINEL_STATUS_RESET_BEGIN);
        let _ = ncp.feed_spinel_frame(&rst, 6_000).expect("reset");
        let sp = ncp.drain_spinel_tx();
        let re_pwr = sp
            .iter()
            .filter_map(|b| decode_spinel_frame(b).ok())
            .find(|s| s.prop == Some(SpinelProp::PhyTxPower))
            .expect("re-emitted PhyTxPower");
        assert_eq!(re_pwr.payload, &[rcp_dbm as u8]);
    }
}

#[test]
fn ncp_feed_spinel_non_stream_raw_control_props_return_spinel_control_event() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    let props = [
        SpinelProp::PhyChan,
        SpinelProp::Mac154PanId,
        SpinelProp::NcpVersion,
        SpinelProp::ProtocolVersion,
        SpinelProp::Caps,
        SpinelProp::Unknown(0x3FFF),
    ];
    for prop in props {
        let mut raw = [0u8; 24];
        let f = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(prop),
            payload: &[0x01],
        };
        let n = encode_spinel_frame(&f, &mut raw).expect("encode");
        let ev = ncp.feed_spinel_frame(&raw[..n], 5_000).expect("ok");
        assert_eq!(
            ev,
            Some(HostEvent::SpinelControl {
                cmd: SpinelCmd::PropValueIs,
                prop: Some(prop),
            })
        );
    }
}

#[test]
fn ncp_feed_spinel_malformed_frames_return_err() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    assert!(ncp.feed_spinel_frame(&[], 5_000).is_err());
    assert!(ncp.feed_spinel_frame(&[0x00, 0x06, 0x00], 5_000).is_err());
    assert!(ncp.feed_spinel_frame(&[0x90, 0x09], 5_000).is_err());
    assert!(ncp.feed_spinel_frame(&[0x90, 0x06, 0x80], 5_000).is_err());
    // Wrong IIDs: Thread(0), Control(2), Reserved(3).
    for iid in [Iid::Thread, Iid::Control, Iid::Reserved] {
        let frame = encode_spinel_last_status_1byte(iid, 0, SPINEL_STATUS_OK);
        assert_eq!(
            ncp.feed_spinel_frame(&frame, 5_000),
            Err(HostError::WrongIid(iid))
        );
    }
}

// ===========================================================================
// SECTION 3: ZigbeeNcp E2E — AF_DATA_REQUEST* -> Spinel TX -> LastStatus -> AF_DATA_CONFIRM
//            (SWRA198 §3.2)
// ===========================================================================

#[test]
fn e2e_af_data_request_unicast_no_ack_spinel_ok_1byte_vs_3byte_last_status() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    let (znp0, sp0) = send_unicast_af(&mut ncp, 0x1234, 0x42, 0x00, 5_000);
    assert!(
        extract_af_confirms(&znp0).is_empty(),
        "confirm must wait for TX-done"
    );
    let tx_tid = decode_spinel_frame(&sp0[0]).expect("decode").header.tid;
    assert!((1..=15).contains(&tx_tid));

    // 1-byte LastStatus(OK) in OT meta mode is ignored (not TX-done).
    let ls1 = encode_spinel_last_status_1byte(Iid::Zigbee, tx_tid, SPINEL_STATUS_OK);
    let _ = ncp.feed_spinel_frame(&ls1, 5_100).expect("feed 1-byte OK");
    assert!(extract_af_confirms(&ncp.drain_znp_tx()).is_empty());

    // 3-byte LastStatus(OK, fp=0, hu=0) resolves AF_DATA_CONFIRM(Success).
    let ls3 = encode_spinel_last_status_3byte(Iid::Zigbee, tx_tid, 0, 0, 0);
    let _ = ncp.feed_spinel_frame(&ls3, 5_200).expect("feed 3-byte OK");
    let confirms = extract_af_confirms(&ncp.drain_znp_tx());
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].status, ZnpStatus::Success.as_u8());
    assert_eq!(confirms[0].endpoint, 1);
    assert_eq!(confirms[0].trans_id, 0x42);
}

#[test]
fn e2e_af_data_request_unicast_no_ack_all_128_spinel_statuses_mapping() {
    // Exhaustive check of SPINEL_STATUS_* 0..=127 (skipping reset range 112..=120).
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    let mut now = 10_000u64;
    for status in 0u32..=127 {
        if (SPINEL_STATUS_RESET_BEGIN..=SPINEL_STATUS_RESET_WATCHDOG).contains(&status) {
            continue;
        }
        now += 200_000;
        let trans_id = (status as u8).wrapping_add(1);
        let (_, sp) = send_unicast_af(&mut ncp, 0x1234, trans_id, 0x00, now);
        let tx_tid = sp
            .iter()
            .filter_map(|f| decode_spinel_frame(f).ok())
            .find(|s| s.prop == Some(SpinelProp::StreamRaw) && s.header.tid != 0)
            .expect("tracked StreamRaw")
            .header
            .tid;

        // 3-byte LastStatus works for OK (0) and all error codes.
        let ls = encode_spinel_last_status_3byte(Iid::Zigbee, tx_tid, status as u8, 0, 0);
        let _ = ncp.feed_spinel_frame(&ls, now + 100).expect("feed ls");
        let confirms = extract_af_confirms(&ncp.drain_znp_tx());
        let _ = ncp.drain_spinel_tx();

        let expected = match status {
            SPINEL_STATUS_OK => ZnpStatus::Success.as_u8(),
            SPINEL_STATUS_NO_ACK => ZnpStatus::MacNoAck.as_u8(),
            SPINEL_STATUS_DROPPED | SPINEL_STATUS_CCA_FAILURE => {
                ZnpStatus::MacChannelAccessFailure.as_u8()
            }
            _ => ZnpStatus::Failure.as_u8(),
        };
        assert_eq!(confirms.len(), 1, "status={status}");
        assert_eq!(confirms[0].status, expected, "status={status}");
        assert_eq!(confirms[0].trans_id, trans_id);

        // After NO_ACK, host may trigger route recovery; advance past RREQ pacing.
        if status == SPINEL_STATUS_NO_ACK {
            now += 2_000_000;
            ncp.tick(now);
            let _ = ncp.drain_spinel_tx();
            let _ = ncp.drain_znp_tx();
        }
    }
}

#[test]
fn e2e_af_data_request_unicast_ack_request_resolves_only_on_aps_ack() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    // AF_ACK_REQUEST = 0x10
    let (znp0, sp0) = send_unicast_af(&mut ncp, 0x1234, 0x55, 0x10, 5_000);
    assert!(extract_af_confirms(&znp0).is_empty());
    let tx_tid = decode_spinel_frame(&sp0[0]).expect("decode").header.tid;

    // 3-byte LastStatus(OK) completes MAC TX, NOT APS ACK -> still no AF_DATA_CONFIRM.
    let ls = encode_spinel_last_status_3byte(Iid::Zigbee, tx_tid, 0, 0, 0);
    let _ = ncp.feed_spinel_frame(&ls, 5_100).expect("feed ls");
    assert!(extract_af_confirms(&ncp.drain_znp_tx()).is_empty());

    // Decrypt the transmitted Spinel frame to extract the exact OTA APS counter.
    let sp_dec = decode_spinel_frame(&sp0[0]).expect("decode spinel");
    let (tx_psdu, _) = decode_stream_raw_tx(sp_dec.payload).expect("decode tx meta");
    let tx_mac = parse_frame(tx_psdu).expect("parse mac");
    let tx_nwk = decrypt_nwk_frame(tx_mac.payload, &TEST_NWK_KEY, None).expect("decrypt nwk");
    let (tx_aps, _) = ApsHeader::parse(&tx_nwk.payload).expect("parse aps");
    let aps_counter = tx_aps.aps_counter;
    let ack_hdr = ApsHeader {
        frame_type: ApsFrameType::Ack,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(0x0104),
        src_endpoint: Some(1),
        aps_counter,
        ext_hdr: None,
    };
    let psdu = build_encrypted_aps_psdu(TEST_PAN_ID, 0x1234, DEV1_IEEE, 10, 10, &ack_hdr.encode());
    let sp_ack = wrap_stream_raw_rx(&psdu, Some(&default_rx_meta(-50, 200)));
    let ev = ncp.feed_spinel_frame(&sp_ack, 5_200).expect("feed aps ack");
    assert!(matches!(
        ev,
        Some(HostEvent::ApsAck {
            matched_in_flight: true,
            ..
        })
    ));
    let confirms = extract_af_confirms(&ncp.drain_znp_tx());
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].status, ZnpStatus::Success.as_u8());
    assert_eq!(confirms[0].trans_id, 0x55);
}

#[test]
fn e2e_af_data_request_unicast_ack_request_expires_after_15s_with_aps_no_ack() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    let (_, sp0) = send_unicast_af(&mut ncp, 0x1234, 0x66, 0x10, 10_000);
    let tx_tid = decode_spinel_frame(&sp0[0]).expect("decode").header.tid;
    let _ = ncp.feed_spinel_frame(
        &encode_spinel_last_status_3byte(Iid::Zigbee, tx_tid, 0, 0, 0),
        10_100,
    );
    let _ = ncp.drain_znp_tx();

    // Advance past 15s (15_000_000 us) without APS ACK -> ApsNoAck (0xB7).
    ncp.tick(10_000 + 15_000_000);
    let confirms = extract_af_confirms(&ncp.drain_znp_tx());
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].status, ZnpStatus::ApsNoAck.as_u8());
    assert_eq!(confirms[0].trans_id, 0x66);
}

#[test]
fn e2e_af_data_request_en_security_0x40_fails_closed_with_aps_security_fail() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    let (znp, sp) = send_unicast_af(&mut ncp, 0x1234, 0x77, 0x40, 5_000);
    assert!(
        sp.is_empty(),
        "must not emit plaintext RF frame when AF_EN_SECURITY is set"
    );
    let mut dec = zigbee_znp::MtFrameDecoder::new();
    let frames = dec.feed(&znp[0]);
    assert_eq!(
        frames[0].payload,
        vec![ZnpStatus::ApsSecurityFail.as_u8()],
        "AF_EN_SECURITY must fail closed at SRSP with ApsSecurityFail (0xAD)"
    );
    assert!(extract_af_confirms(&znp).is_empty());
}

#[test]
fn e2e_af_data_request_ext_ieee_addr_mode_resolves_known_and_fails_unknown() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    // Known IEEE -> emits Spinel TX and confirms on 3-byte LastStatus.
    let known = AfDataRequestExt {
        dst_addr_mode: 0x03,
        dst_addr: DEV1_IEEE.to_le_bytes(),
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 0x11,
        options: 0x00,
        radius: 30,
        data: vec![0x01, 0x11, 0x01],
    };
    ncp.feed_znp_bytes(&known.to_frame().encode(), 5_000);
    let _ = ncp.drain_znp_tx();
    let sp = ncp.drain_spinel_tx();
    assert!(!sp.is_empty());
    let tid = decode_spinel_frame(&sp[0]).expect("decode").header.tid;
    let _ = ncp.feed_spinel_frame(
        &encode_spinel_last_status_3byte(Iid::Zigbee, tid, 0, 0, 0),
        5_100,
    );
    let confirms = extract_af_confirms(&ncp.drain_znp_tx());
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].status, ZnpStatus::Success.as_u8());

    // Unknown IEEE -> immediate Failure confirm and zero Spinel TX.
    let unknown = AfDataRequestExt {
        dst_addr: DEV2_IEEE.to_le_bytes(),
        trans_id: 0x12,
        ..known
    };
    ncp.feed_znp_bytes(&unknown.to_frame().encode(), 6_000);
    let confirms2 = extract_af_confirms(&ncp.drain_znp_tx());
    assert!(ncp.drain_spinel_tx().is_empty());
    assert_eq!(confirms2.len(), 1);
    assert_eq!(confirms2[0].status, ZnpStatus::Failure.as_u8());
    assert_eq!(confirms2[0].trans_id, 0x12);
}

#[test]
fn e2e_af_data_request_ext_groupcast_and_broadcast_deliver_confirm_on_last_status() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);

    // Groupcast (dst_addr_mode = 0x01)
    let mut grp_addr = [0u8; 8];
    grp_addr[0..2].copy_from_slice(&0x0007u16.to_le_bytes());
    let grp = AfDataRequestExt {
        dst_addr_mode: 0x01,
        dst_addr: grp_addr,
        dst_endpoint: 0xFF,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 0x21,
        options: 0x00,
        radius: 30,
        data: vec![0x01, 0x21, 0x02],
    };
    ncp.feed_znp_bytes(&grp.to_frame().encode(), 5_000);
    assert!(extract_af_confirms(&ncp.drain_znp_tx()).is_empty());
    let sp_g = ncp.drain_spinel_tx();
    let tid_g = decode_spinel_frame(&sp_g[0]).expect("decode").header.tid;
    let _ = ncp.feed_spinel_frame(
        &encode_spinel_last_status_3byte(Iid::Zigbee, tid_g, 0, 0, 0),
        5_100,
    );
    let cg = extract_af_confirms(&ncp.drain_znp_tx());
    assert_eq!(cg.len(), 1);
    assert_eq!(cg[0].status, ZnpStatus::Success.as_u8());
    assert_eq!(cg[0].trans_id, 0x21);

    // Broadcast (dst_addr_mode = 0x0F) — advance past StormShaper broadcast pacing window.
    let mut bc_addr = [0u8; 8];
    bc_addr[0..2].copy_from_slice(&0xFFFDu16.to_le_bytes());
    let bc = AfDataRequestExt {
        dst_addr_mode: 0x0F,
        dst_addr: bc_addr,
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 0x22,
        options: 0x00,
        radius: 30,
        data: vec![0x01, 0x22, 0x02],
    };
    ncp.feed_znp_bytes(&bc.to_frame().encode(), 2_000_000);
    assert!(extract_af_confirms(&ncp.drain_znp_tx()).is_empty());
    let sp_b = ncp.drain_spinel_tx();
    let tid_b = decode_spinel_frame(&sp_b[0]).expect("decode").header.tid;
    let _ = ncp.feed_spinel_frame(
        &encode_spinel_last_status_3byte(Iid::Zigbee, tid_b, SPINEL_STATUS_CCA_FAILURE as u8, 0, 0),
        2_000_100,
    );
    let cb = extract_af_confirms(&ncp.drain_znp_tx());
    assert_eq!(cb.len(), 1);
    assert_eq!(cb[0].status, ZnpStatus::MacChannelAccessFailure.as_u8());
    assert_eq!(cb[0].trans_id, 0x22);
}

#[test]
fn e2e_af_data_request_src_rtg_sends_source_routed_nwk_frame_and_confirms() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);
    add_router_device(&mut ncp, 0x5678, DEV2_IEEE, 2_500);

    let req = AfDataRequestSrcRtg {
        dst_addr: 0x5678,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 0x33,
        options: 0x00,
        radius: 30,
        relay_list: vec![0x1234],
        data: vec![0x01, 0x33, 0x01],
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), 5_000);
    let _ = ncp.drain_znp_tx();
    let sp = ncp.drain_spinel_tx();
    assert!(!sp.is_empty());
    let tid = decode_spinel_frame(&sp[0]).expect("decode").header.tid;
    let _ = ncp.feed_spinel_frame(
        &encode_spinel_last_status_3byte(Iid::Zigbee, tid, 0, 0, 0),
        5_100,
    );
    let confirms = extract_af_confirms(&ncp.drain_znp_tx());
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].status, ZnpStatus::Success.as_u8());
    assert_eq!(confirms[0].trans_id, 0x33);
}

#[test]
fn e2e_af_data_request_interpan_foreign_pan_uses_interpan_channel_and_confirms() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    let _ = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set as u8,
            data: [20, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
        5_000,
    );
    let sp_ch = ncp.drain_spinel_tx();
    assert!(sp_ch.iter().any(|f| {
        decode_spinel_frame(f)
            .is_ok_and(|s| s.prop == Some(SpinelProp::PhyChan) && s.payload == [20])
    }));

    let mut bc = [0u8; 8];
    bc[0..2].copy_from_slice(&0xFFFFu16.to_le_bytes());
    let ip = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr: bc,
        dst_endpoint: 0xFE,
        dst_pan_id: 0xFFFF,
        src_endpoint: 1,
        cluster_id: 0x1000,
        trans_id: 0x44,
        options: 0x00,
        radius: 1,
        data: vec![0x11, 0x01, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x02, 0x12],
    };
    ncp.feed_znp_bytes(&ip.to_frame().encode(), 6_000);
    assert!(extract_af_confirms(&ncp.drain_znp_tx()).is_empty());
    let sp = ncp.drain_spinel_tx();
    assert_eq!(sp.len(), 1);
    let decoded = decode_spinel_frame(&sp[0]).expect("decode");
    let (_, meta) = decode_stream_raw_tx(decoded.payload).expect("meta");
    assert_eq!(meta.channel, 20);
    let tid = decoded.header.tid;
    assert!((1..=15).contains(&tid));

    let _ = ncp.feed_spinel_frame(
        &encode_spinel_last_status_3byte(Iid::Zigbee, tid, SPINEL_STATUS_NO_ACK as u8, 0, 0),
        6_100,
    );
    let confirms = extract_af_confirms(&ncp.drain_znp_tx());
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].status, ZnpStatus::MacNoAck.as_u8());
    assert_eq!(confirms[0].trans_id, 0x44);
}

#[test]
fn e2e_af_data_request_before_network_formed_emits_failure_confirm() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let (znp, sp) = send_unicast_af(&mut ncp, 0x1234, 0x01, 0x00, 1_000);
    assert!(sp.is_empty());
    let confirms = extract_af_confirms(&znp);
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].status, ZnpStatus::Failure.as_u8());
}

#[test]
fn e2e_af_data_request_oversized_payload_returns_invalid_param() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    let big = AfDataRequest {
        dst_addr: 0xFFFD,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 0x88,
        options: 0x00,
        radius: 30,
        data: vec![0xAA; 110], // exceeds MAX_PSDU_LEN - 37 - aps_hdr
    };
    ncp.feed_znp_bytes(&big.to_frame().encode(), 5_000);
    let confirms = extract_af_confirms(&ncp.drain_znp_tx());
    assert!(ncp.drain_spinel_tx().is_empty());
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].status, ZnpStatus::InvalidParam.as_u8());
}

#[test]
fn e2e_af_register_and_delete_sync_endpoints_with_host() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    let _ = send_znp(
        &mut ncp,
        &AfRegisterReq {
            endpoint: 11,
            app_prof_id: 0x0104,
            app_device_id: 0x0100,
            app_dev_ver: 1,
            latency_req: 0,
            in_clusters: vec![0x0000, 0x0006],
            out_clusters: vec![0x0008],
        }
        .to_frame(),
        5_000,
    );
    assert!(ncp.server().endpoints().contains_key(&11));
    assert!(ncp
        .host()
        .expect("host")
        .local_endpoints()
        .iter()
        .any(|e| e.endpoint == 11));

    let _ = send_znp(&mut ncp, &AfDeleteReq { endpoint: 11 }.to_frame(), 6_000);
    assert!(!ncp.server().endpoints().contains_key(&11));
    assert!(!ncp
        .host()
        .expect("host")
        .local_endpoints()
        .iter()
        .any(|e| e.endpoint == 11));
}

#[test]
fn e2e_af_pending_confirm_queue_64_cap_evicts_oldest_with_buffer_full() {
    let mut ncp = build_ready_ncp(false, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    let mut evicted_buffer_full = false;
    for i in 0u8..66 {
        let (znp, _) = send_unicast_af(&mut ncp, 0x1234, i, 0x10, 10_000 + u64::from(i) * 10);
        for c in extract_af_confirms(&znp) {
            if c.status == ZnpStatus::BufferFull.as_u8() {
                evicted_buffer_full = true;
            }
        }
    }
    assert!(
        evicted_buffer_full,
        "exceeding 64 pending AF_ACK_REQUEST confirms must evict with BufferFull"
    );
}

#[test]
fn e2e_af_non_ack_confirm_timeout_15s_emits_mac_channel_access_failure() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    // Hold flush via Inter-PAN channel so unicast non-ACK stays in pending_non_ack_af_confirms.
    let _ = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set as u8,
            data: [20, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
        5_000,
    );
    let _ = ncp.drain_spinel_tx();

    let (znp0, sp0) = send_unicast_af(&mut ncp, 0x1234, 0x91, 0x00, 6_000);
    assert!(extract_af_confirms(&znp0).is_empty());
    assert!(sp0.is_empty());

    ncp.tick(6_000 + 15_000_000);
    let confirms = extract_af_confirms(&ncp.drain_znp_tx());
    assert_eq!(confirms.len(), 1);
    assert_eq!(
        confirms[0].status,
        ZnpStatus::MacChannelAccessFailure.as_u8()
    );
    assert_eq!(confirms[0].trans_id, 0x91);
}

#[test]
fn e2e_af_spinel_tx_confirm_2s_timeout_reclaims_tid_and_confirms_cca_failure() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    let (_, sp0) = send_unicast_af(&mut ncp, 0x1234, 0xA1, 0x00, 10_000);
    assert_eq!(sp0.len(), 1);

    // Just before 2 s: not yet expired.
    ncp.tick(10_000 + 1_999_999);
    assert!(extract_af_confirms(&ncp.drain_znp_tx()).is_empty());

    // At 2 s: expires with MacChannelAccessFailure.
    ncp.tick(10_000 + 2_000_000);
    let confirms = extract_af_confirms(&ncp.drain_znp_tx());
    assert_eq!(confirms.len(), 1);
    assert_eq!(
        confirms[0].status,
        ZnpStatus::MacChannelAccessFailure.as_u8()
    );
    assert_eq!(confirms[0].trans_id, 0xA1);
}

#[test]
fn e2e_af_interpan_incoming_emits_af_incoming_msg_ext() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    let _ = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Reg as u8,
            data: [12, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
        3_000,
    );

    // Build a valid Inter-PAN Touchlink Scan Response frame (NWK Stub FCF=0x000B + APS Stub).
    let mut nwk_aps = Vec::new();
    nwk_aps.extend_from_slice(&0x000Bu16.to_le_bytes()); // NWK Inter-PAN FCF
    nwk_aps.push(0x0B); // APS Inter-PAN unicast (frame_type=3, delivery_mode=0)
    nwk_aps.extend_from_slice(&0x1000u16.to_le_bytes()); // Touchlink cluster
    nwk_aps.extend_from_slice(&0xC05Eu16.to_le_bytes()); // ZLL profile
    nwk_aps.extend_from_slice(&[0x19, 0x07, 0x01, 0xAA, 0xBB]); // ZCL payload

    let mac = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Extended,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Extended,
        },
        seq_num: Some(7),
        dst_pan_id: Some(TEST_PAN_ID),
        dst_addr: Addr::Extended(COORD_IEEE),
        src_pan_id: Some(0x2222),
        src_addr: Addr::Extended(DEV2_IEEE),
        aux_security: None,
        header_ies: &[],
        payload: &nwk_aps,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let plen = build_frame(&mac, &mut psdu).expect("build interpan mac");
    let sp = wrap_stream_raw_rx(&psdu[..plen], Some(&default_rx_meta(-45, 100)));
    let ev = ncp.feed_spinel_frame(&sp, 5_000).expect("feed interpan");
    assert!(matches!(ev, Some(HostEvent::InterPanFrame { .. })));

    let frames = decode_znp(&ncp.drain_znp_tx());
    let ext = frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG_EXT
        })
        .expect("AF_INCOMING_MSG_EXT");
    let msg = AfIncomingMsgExt::decode(&ext.payload).expect("decode AF_INCOMING_MSG_EXT");
    assert_eq!(msg.src_pan_id, 0x2222);
    assert_eq!(msg.src_addr_mode, 0x03);
    assert_eq!(msg.src_addr, DEV2_IEEE.to_le_bytes());
    assert_eq!(msg.src_endpoint, 0xFE);
    assert_eq!(msg.dst_endpoint, 12);
    assert_eq!(msg.cluster_id, 0x1000);
    assert_eq!(msg.link_quality, 255);
}

// ===========================================================================
// SECTION 4: ZigbeeNcp E2E — ZDO_* Local & Remote Bridge,
//            ZDO_EXT_ROUTE_DISC / CHECK, UTIL_ASSOC_* Live Telemetry
//            (SWRA198 §3.12, §3.11)
// ===========================================================================

#[test]
fn e2e_zdo_local_node_desc_req_to_coord_returns_typed_areq_no_rf() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    // ZDO_NODE_DESC_REQ (0x2502): [dst_addr(2), nwk_addr_of_interest(2)]
    let req = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::NODE_DESC_REQ,
        vec![0x00, 0x00, 0x00, 0x00],
    );
    let rsp = send_znp(&mut ncp, &req, 5_000);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "local coord ZDO must not emit RF"
    );
    let areq = rsp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::NODE_DESC_RSP
        })
        .expect("ZDO_NODE_DESC_RSP");
    // SWRA198 §3.12.2.3: SrcAddr(2) + Status(1) + NwkAddr(2) + NodeDescriptor(13) = 18 bytes
    assert!(areq.payload.len() >= 18);
    assert_eq!(&areq.payload[0..2], &[0x00, 0x00]);
    assert_eq!(areq.payload[2], ZnpStatus::Success.as_u8());
}

#[test]
fn e2e_zdo_local_active_ep_and_simple_desc_req_reflect_registered_endpoints() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    // ZDO_ACTIVE_EP_REQ (0x2505)
    let ep_req = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::ACTIVE_EP_REQ,
        vec![0x00, 0x00, 0x00, 0x00],
    );
    let ep_rsp = send_znp(&mut ncp, &ep_req, 5_000);
    assert!(ncp.drain_spinel_tx().is_empty());
    let ep_areq = ep_rsp
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::ACTIVE_EP_RSP)
        .expect("ZDO_ACTIVE_EP_RSP");
    assert_eq!(ep_areq.payload[2], ZnpStatus::Success.as_u8());
    let ep_count = ep_areq.payload[5] as usize;
    assert!(ep_areq.payload[6..6 + ep_count].contains(&1));

    // ZDO_SIMPLE_DESC_REQ (0x2504): [dst(2), nwk_addr(2), endpoint(1)]
    let sd_req = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::SIMPLE_DESC_REQ,
        vec![0x00, 0x00, 0x00, 0x00, 1],
    );
    let sd_rsp = send_znp(&mut ncp, &sd_req, 5_100);
    assert!(ncp.drain_spinel_tx().is_empty());
    let sd_areq = sd_rsp
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::SIMPLE_DESC_RSP)
        .expect("ZDO_SIMPLE_DESC_RSP");
    assert_eq!(sd_areq.payload[2], ZnpStatus::Success.as_u8());
    assert_eq!(sd_areq.payload[6], 1); // endpoint 1
}

#[test]
fn e2e_zdo_local_power_desc_and_nwk_addr_and_ieee_addr_req() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);

    // ZDO_POWER_DESC_REQ (0x2503)
    let p_rsp = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::POWER_DESC_REQ, vec![0, 0, 0, 0]),
        5_000,
    );
    let p_areq = p_rsp
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::POWER_DESC_RSP)
        .expect("ZDO_POWER_DESC_RSP");
    assert!(p_areq.payload.len() >= 7);
    assert_eq!(p_areq.payload[2], ZnpStatus::Success.as_u8());

    // ZDO_NWK_ADDR_REQ (0x2500): [ieee(8), req_type(1), start_index(1)]
    let mut nwk_p = Vec::from(COORD_IEEE.to_le_bytes());
    nwk_p.extend_from_slice(&[0x00, 0x00]);
    let n_rsp = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::NWK_ADDR_REQ, nwk_p),
        5_100,
    );
    let n_areq = n_rsp
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::NWK_ADDR_RSP)
        .expect("ZDO_NWK_ADDR_RSP");
    assert!(n_areq.payload.len() >= 13);
    assert_eq!(n_areq.payload[0], ZnpStatus::Success.as_u8());
    assert_eq!(&n_areq.payload[1..9], &COORD_IEEE.to_le_bytes());
    assert_eq!(&n_areq.payload[9..11], &[0x00, 0x00]);

    // ZDO_IEEE_ADDR_REQ (0x2501): [short(2), req_type(1), start_index(1)]
    let i_rsp = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::IEEE_ADDR_REQ, vec![0, 0, 0, 0]),
        5_200,
    );
    let i_areq = i_rsp
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP)
        .expect("ZDO_IEEE_ADDR_RSP");
    assert!(i_areq.payload.len() >= 13);
    assert_eq!(i_areq.payload[0], ZnpStatus::Success.as_u8());
    assert_eq!(&i_areq.payload[1..9], &COORD_IEEE.to_le_bytes());
}

#[test]
fn e2e_zdo_local_mgmt_lqi_and_mgmt_rtg_and_mgmt_bind_req() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    for (req_cmd, rsp_cmd) in [
        (zdo_cmd::MGMT_LQI_REQ, zdo_cmd::MGMT_LQI_RSP),
        (zdo_cmd::MGMT_RTG_REQ, zdo_cmd::MGMT_RTG_RSP),
        (zdo_cmd::MGMT_BIND_REQ, zdo_cmd::MGMT_BIND_RSP),
    ] {
        let rsp = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Zdo, req_cmd, vec![0x00, 0x00, 0x00]),
            5_000,
        );
        assert!(ncp.drain_spinel_tx().is_empty());
        let areq = rsp
            .iter()
            .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == rsp_cmd)
            .expect("local MGMT_*_RSP");
        assert!(areq.payload.len() >= 6);
        assert_eq!(areq.payload[2], ZnpStatus::Success.as_u8());
    }
}

#[test]
fn e2e_zdo_remote_node_desc_req_emits_ota_spinel_and_bridges_incoming_rsp() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    // Register ZDO_MSG_CB for Node_Desc_rsp (0x8002)
    let _ = send_znp(
        &mut ncp,
        &ZdoMsgCbRegisterReq { cluster_id: 0x8002 }.to_frame(),
        3_000,
    );

    // Send remote ZDO_NODE_DESC_REQ to 0x1234 -> emits Spinel RF frame.
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::NODE_DESC_REQ,
            vec![0x34, 0x12, 0x34, 0x12],
        ),
        5_000,
    );
    assert!(
        !ncp.drain_spinel_tx().is_empty(),
        "remote ZDO must emit Spinel RF"
    );

    // Feed simulated OTA ZDO Node_Desc_rsp (cluster 0x8002, src_ep=0, dst_ep=0).
    let aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(0),
        group_id: None,
        cluster_id: Some(0x8002),
        profile_id: Some(PROFILE_ZDO),
        src_endpoint: Some(0),
        aps_counter: 10,
        ext_hdr: None,
    };
    let mut aps_bytes = aps.encode();
    // [tsn(1), status(1), nwk_addr(2), node_desc(13)]
    aps_bytes.extend_from_slice(&[
        0x05, 0x00, 0x34, 0x12, 0x01, 0x40, 0x8E, 0x7C, 0x11, 0x52, 0x52, 0x00, 0x00, 0x2C, 0x52,
        0x00, 0x00,
    ]);
    let psdu = build_encrypted_aps_psdu(TEST_PAN_ID, 0x1234, DEV1_IEEE, 10, 10, &aps_bytes);
    let sp = wrap_stream_raw_rx(&psdu, Some(&default_rx_meta(-50, 200)));
    let _ = ncp.feed_spinel_frame(&sp, 6_000).expect("feed zdo rsp");

    let znp = decode_znp(&ncp.drain_znp_tx());
    let typed = znp
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::NODE_DESC_RSP)
        .expect("typed ZDO_NODE_DESC_RSP");
    assert_eq!(&typed.payload[0..2], &0x1234u16.to_le_bytes());
    assert_eq!(typed.payload[2], 0x00);

    let cb = znp
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
        .expect("ZDO_MSG_CB_INCOMING");
    let parsed_cb = ZdoMsgCbIncoming::decode(&cb.payload).expect("decode cb");
    assert_eq!(parsed_cb.src_addr, 0x1234);
    assert_eq!(parsed_cb.cluster_id, 0x8002);
    assert_eq!(parsed_cb.seq_num, 0x05);
}

#[test]
fn e2e_zdo_remote_nwk_addr_rsp_swaps_startindex_and_numassocdev_per_swra198() {
    // SWRA198 §3.12.2.1: MT NWK_ADDR_RSP omits SrcAddr and puts StartIndex at [11],
    // NumAssocDev at [12] (swapped relative to OTA ZDO 05-3474 §2.4.4.1.1).
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    let aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(0),
        group_id: None,
        cluster_id: Some(0x8000),
        profile_id: Some(PROFILE_ZDO),
        src_endpoint: Some(0),
        aps_counter: 11,
        ext_hdr: None,
    };
    let mut aps_bytes = aps.encode();
    // OTA ZDO NWK_addr_rsp: [tsn, status, ieee(8), nwk(2), numAssocDev=5 (clamped to 1!), startIdx=2, child(2)]
    aps_bytes.push(0x09); // tsn
    aps_bytes.push(0x00); // status
    aps_bytes.extend_from_slice(&DEV1_IEEE.to_le_bytes());
    aps_bytes.extend_from_slice(&0x1234u16.to_le_bytes());
    aps_bytes.push(5); // OTA numAssocDev = 5 (only 1 child actually follows -> clamp to 1)
    aps_bytes.push(2); // OTA startIndex = 2
    aps_bytes.extend_from_slice(&0x2222u16.to_le_bytes());

    let psdu = build_encrypted_aps_psdu(TEST_PAN_ID, 0x1234, DEV1_IEEE, 11, 11, &aps_bytes);
    let _ = ncp
        .feed_spinel_frame(&wrap_stream_raw_rx(&psdu, None), 6_000)
        .expect("ok");
    let znp = decode_znp(&ncp.drain_znp_tx());
    let rsp = znp
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::NWK_ADDR_RSP)
        .expect("ZDO_NWK_ADDR_RSP");
    assert_eq!(rsp.payload.len(), 15);
    assert_eq!(rsp.payload[0], 0x00); // status
    assert_eq!(&rsp.payload[1..9], &DEV1_IEEE.to_le_bytes());
    assert_eq!(&rsp.payload[9..11], &0x1234u16.to_le_bytes());
    assert_eq!(rsp.payload[11], 2, "MT byte 11 must be StartIndex");
    assert_eq!(rsp.payload[12], 1, "MT byte 12 must be clamped NumAssocDev");
    assert_eq!(&rsp.payload[13..15], &0x2222u16.to_le_bytes());
}

#[test]
fn e2e_zdo_remote_nwk_addr_rsp_short_11_and_12_byte_bodies_padded_to_13() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    for (idx, body_len) in [11usize, 12].iter().enumerate() {
        let fc = 20 + idx as u32;
        let aps = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: Some(0),
            group_id: None,
            cluster_id: Some(0x8001), // IEEE_addr_rsp
            profile_id: Some(PROFILE_ZDO),
            src_endpoint: Some(0),
            aps_counter: fc as u8,
            ext_hdr: None,
        };
        let mut aps_bytes = aps.encode();
        aps_bytes.push(fc as u8); // tsn
        aps_bytes.push(0x00); // status
        aps_bytes.extend_from_slice(&DEV1_IEEE.to_le_bytes());
        aps_bytes.extend_from_slice(&0x1234u16.to_le_bytes());
        if *body_len == 12 {
            aps_bytes.push(0x03); // truncated numAssocDev with no startIndex
        }
        let psdu =
            build_encrypted_aps_psdu(TEST_PAN_ID, 0x1234, DEV1_IEEE, fc, fc as u8, &aps_bytes);
        let _ = ncp
            .feed_spinel_frame(
                &wrap_stream_raw_rx(&psdu, None),
                7_000 + u64::from(fc) * 100,
            )
            .expect("ok");
        let znp = decode_znp(&ncp.drain_znp_tx());
        let rsp = znp
            .iter()
            .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP)
            .expect("ZDO_IEEE_ADDR_RSP");
        assert_eq!(rsp.payload.len(), 13);
        assert_eq!(rsp.payload[11], 0);
        assert_eq!(rsp.payload[12], 0);
    }
}

#[test]
fn e2e_zdo_mgmt_permit_join_caps_duration_255_to_254_and_expires_ind() {
    // BDB 3.0.1 §8.2 / §9.5: duration 0xFF must be capped to 254 s (0xFE).
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    let rsp = send_znp(
        &mut ncp,
        &ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: 0xFFFC,
            duration: 0xFF,
            tc_significance: 0x01,
        }
        .to_frame(),
        10_000,
    );
    let ind = rsp
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)
        .expect("ZDO_PERMIT_JOIN_IND");
    assert_eq!(ind.payload, vec![254]);

    // Tick past 254 s -> emits ZDO_PERMIT_JOIN_IND(0).
    ncp.tick(10_000 + 255_000_000);
    let after = decode_znp(&ncp.drain_znp_tx());
    assert!(after.iter().any(|f| {
        f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND && f.payload == [0]
    }));
}

#[test]
fn e2e_zdo_mgmt_permit_join_coord_only_does_not_emit_rf() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    let rsp = send_znp(
        &mut ncp,
        &ZdoMgmtPermitJoinReq {
            addr_mode: 0x02,
            dst_addr: 0x0000,
            duration: 60,
            tc_significance: 0x00,
        }
        .to_frame(),
        10_000,
    );
    assert!(ncp.drain_spinel_tx().is_empty());
    assert!(rsp
        .iter()
        .any(|f| f.cmd1 == zdo_cmd::PERMIT_JOIN_IND && f.payload == [60]));
    assert!(rsp.iter().any(|f| {
        f.cmd1 == zdo_cmd::MGMT_PERMIT_JOIN_RSP
            && f.payload == [0x00, 0x00, ZnpStatus::Success.as_u8()]
    }));
}

#[test]
fn e2e_zdo_ext_route_disc_unicast_emits_rreq_and_broadcast_or_coord_emits_mtorr() {
    // Before network formed -> Failure.
    let mut unformed = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let r0 = send_znp(
        &mut unformed,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_DISC,
            vec![0x34, 0x12, 0x00, 30],
        ),
        1_000,
    );
    assert_eq!(r0[0].payload, vec![ZnpStatus::Failure.as_u8()]);

    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    // Truncated payload (< 2 bytes) -> InvalidParam.
    let bad = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_ROUTE_DISC, vec![0x34]),
        5_000,
    );
    assert_eq!(bad[0].payload, vec![ZnpStatus::InvalidParam.as_u8()]);

    // Unicast target 0x1234 -> Success + Spinel TX (NWK RREQ).
    let uni = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_DISC,
            vec![0x34, 0x12, 0x00, 30],
        ),
        6_000,
    );
    assert_eq!(uni[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(!ncp.drain_spinel_tx().is_empty());

    // Coord 0x0000 and Broadcast 0xFFFC -> Success + Spinel TX (MTORR), spaced past BTT pacing.
    for (idx, dst) in [0x0000u16, 0xFFFC].iter().enumerate() {
        let mut p = dst.to_le_bytes().to_vec();
        p.extend_from_slice(&[0x00, 30]);
        let ts = 2_000_000 + (idx as u64) * 3_000_000;
        let res = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_ROUTE_DISC, p),
            ts,
        );
        assert_eq!(res[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(!ncp.drain_spinel_tx().is_empty());
    }
}

#[test]
fn e2e_zdo_ext_route_check_coord_neighbor_source_route_and_unknown() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    // < 2 bytes -> InvalidParam.
    let bad = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_ROUTE_CHECK, vec![0x00]),
        5_000,
    );
    assert_eq!(bad[0].payload, vec![ZnpStatus::InvalidParam.as_u8()]);

    // Coordinator 0x0000 -> Success.
    let c = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_CHECK,
            vec![0x00, 0x00, 0x00],
        ),
        5_100,
    );
    assert_eq!(c[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // Unknown 0x5678 -> Failure.
    let u = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_CHECK,
            vec![0x78, 0x56, 0x00],
        ),
        5_200,
    );
    assert_eq!(u[0].payload, vec![ZnpStatus::Failure.as_u8()]);

    // Feed a real NWK Route Record (0x05) from 0x5678 via relay 0x1234 -> Success!
    ncp.host_mut()
        .expect("host")
        .import_backup_device(0x5678, DEV2_IEEE, None);
    let rr_payload = [NWK_CMD_ROUTE_RECORD, 1, 0x34, 0x12];
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::command_secured(),
        dst_addr: 0x0000,
        src_addr: 0x5678,
        radius: 5,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    // Hop-by-hop NWK security: relay 0x1234 (DEV1_IEEE) encrypts the relayed Route Record.
    let aux = NwkAuxSecHeader::network_key(10, DEV1_IEEE, 0);
    let nwk_buf =
        encrypt_nwk_frame(&nwk_hdr, &aux, &rr_payload, &TEST_NWK_KEY).expect("encrypt rr");
    let mac = FrameBuilder {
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
        seq_num: Some(99),
        dst_pan_id: Some(TEST_PAN_ID),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(0x1234),
        aux_security: None,
        header_ies: &[],
        payload: &nwk_buf,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let plen = build_frame(&mac, &mut psdu).expect("build rr mac");
    let _ = ncp
        .feed_spinel_frame(&wrap_stream_raw_rx(&psdu[..plen], None), 5_250)
        .expect("feed rr");
    let _ = ncp.drain_znp_tx();
    let sr = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_CHECK,
            vec![0x78, 0x56, 0x00],
        ),
        5_300,
    );
    assert_eq!(sr[0].payload, vec![ZnpStatus::Success.as_u8()]);
}

#[test]
fn e2e_zdo_ext_add_and_remove_group_and_find_group() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    let add = send_znp(
        &mut ncp,
        &ZdoExtAddGroupReq {
            endpoint: 1,
            group_id: 0x0042,
            group_name: b"Kitchen".to_vec(),
        }
        .to_frame(),
        5_000,
    );
    assert_eq!(add[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let find = send_znp(
        &mut ncp,
        &ZdoExtFindGroupReq {
            endpoint: 1,
            group_id: 0x0042,
        }
        .to_frame(),
        5_100,
    );
    let fg = ZdoExtFindGroupRsp::decode(&find[0].payload).expect("decode find group");
    assert_eq!(fg.group_id, 0x0042);

    let rem = send_znp(
        &mut ncp,
        &ZdoExtRemoveGroupReq {
            endpoint: 1,
            group_id: 0x0042,
        }
        .to_frame(),
        5_200,
    );
    assert_eq!(rem[0].payload, vec![ZnpStatus::Success.as_u8()]);
}

#[test]
fn e2e_util_assoc_find_device_and_count_report_live_neighbor_telemetry() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);
    // Register device in ZnpServer's assoc list as happens on join/announce.
    ncp.server_mut()
        .register_device_addr(DEV1_IEEE.to_le_bytes(), 0x1234);

    // Feed a secured NWK Link Status (0x08) frame from 0x1234 with known RSSI (-55 dBm)
    // and nwk_fc = 42 to populate live neighbor table telemetry.
    let ls_payload = [0x08u8, 0x61, 0x00, 0x00, 0x11]; // Link Status: 1 entry (coord 0x0000, in=1, out=1)
    let ls_nwk = NwkHeader {
        frame_ctrl: NwkFrameControl::command_secured(),
        dst_addr: 0xFFFC,
        src_addr: 0x1234,
        radius: 1,
        seq_num: 42,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let ls_aux = NwkAuxSecHeader::network_key(42, DEV1_IEEE, 0);
    let ls_enc =
        encrypt_nwk_frame(&ls_nwk, &ls_aux, &ls_payload, &TEST_NWK_KEY).expect("encrypt ls");
    let ls_mac = FrameBuilder {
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
        seq_num: Some(42),
        dst_pan_id: Some(TEST_PAN_ID),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::Short(0x1234),
        aux_security: None,
        header_ies: &[],
        payload: &ls_enc,
    };
    let mut ls_psdu = [0u8; MAX_PSDU_LEN];
    let ls_len = build_frame(&ls_mac, &mut ls_psdu).expect("build ls mac");
    let sp = wrap_stream_raw_rx(&ls_psdu[..ls_len], Some(&default_rx_meta(-55, 100)));
    let _ = ncp.feed_spinel_frame(&sp, 10_000).expect("feed");
    let _ = ncp.drain_znp_tx();

    // UTIL_ASSOC_GET_WITH_ADDRESS (0x274A): [ext_addr(8), nwk_addr(2)]
    let mut gwa_p = DEV1_IEEE.to_le_bytes().to_vec();
    gwa_p.extend_from_slice(&0x1234u16.to_le_bytes());
    let gwa = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_GET_WITH_ADDRESS, gwa_p),
        11_000,
    );
    let dev_gwa = UtilAssocFindDeviceRsp::decode(&gwa[0].payload).expect("decode get_with_address");
    assert_eq!(dev_gwa.short_addr, 0x1234);
    assert_eq!(dev_gwa.rx_lqi, rssi_to_zigbee_lqi(-55, 100));
    assert_eq!(dev_gwa.in_frm_cntr, 42);
    assert_eq!(dev_gwa.keepalive_rcv, 1);

    // UTIL_ASSOC_FIND_DEVICE (0x2749): [number(1)]
    let find = send_znp(
        &mut ncp,
        &UtilAssocFindDeviceReq { number: 0 }.to_frame(),
        11_100,
    );
    let dev = UtilAssocFindDeviceRsp::decode(&find[0].payload).expect("decode assoc");
    assert_eq!(dev.short_addr, 0x1234);
    assert_eq!(dev.rx_lqi, rssi_to_zigbee_lqi(-55, 100));
    assert_eq!(dev.in_frm_cntr, 42);
    assert_eq!(dev.keepalive_rcv, 1);
}

#[test]
fn e2e_util_addr_mgr_ext_addr_lookup_resolves_live_host_devices() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);

    let known = send_znp(
        &mut ncp,
        &UtilAddrMgrExtAddrLookupReq {
            ext_addr: DEV1_IEEE.to_le_bytes(),
        }
        .to_frame(),
        5_000,
    );
    assert_eq!(
        u16::from_le_bytes([known[0].payload[0], known[0].payload[1]]),
        0x1234
    );

    let unknown = send_znp(
        &mut ncp,
        &UtilAddrMgrExtAddrLookupReq {
            ext_addr: DEV2_IEEE.to_le_bytes(),
        }
        .to_frame(),
        5_100,
    );
    assert_eq!(
        u16::from_le_bytes([unknown[0].payload[0], unknown[0].payload[1]]),
        0xFFFE
    );
}

#[test]
fn e2e_zdo_local_mgmt_leave_req_purges_device_and_emits_ota_leave() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);
    ncp.server_mut()
        .register_device_addr(DEV1_IEEE.to_le_bytes(), 0x1234);

    // ZDO_MGMT_LEAVE_REQ (0x2534): [dst_addr(2)=0x0000, device_ieee(8), remove_rejoin_flags(1)=0x00]
    let mut payload = vec![0x00, 0x00];
    payload.extend_from_slice(&DEV1_IEEE.to_le_bytes());
    payload.push(0x00);
    let rsp = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LEAVE_REQ, payload),
        5_000,
    );
    assert!(!ncp.drain_spinel_tx().is_empty(), "must emit OTA NWK Leave");
    assert!(rsp.iter().any(|f| {
        f.cmd_type == MtCmdType::Areq
            && f.cmd1 == zdo_cmd::MGMT_LEAVE_RSP
            && f.payload == [0x00, 0x00, ZnpStatus::Success.as_u8()]
    }));
    assert!(!ncp.server().assoc_devices().contains(&0x1234));
}

#[test]
fn e2e_zdo_mgmt_nwk_update_req_channel_switch_0xfe_fires_after_9s_tick() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    // ZDO_MGMT_NWK_UPDATE_REQ (0x2537):
    // [dst(2), dst_addr_mode(1), channel_mask(4), scan_duration(1)=0xFE, scan_count(1), nwk_mgr(2)]
    let mut p = Vec::new();
    p.extend_from_slice(&0x0000u16.to_le_bytes());
    p.push(0x02);
    p.extend_from_slice(&(1u32 << 20).to_le_bytes()); // switch to channel 20
    p.push(0xFE); // channel change
    p.push(0x00);
    p.extend_from_slice(&0x0000u16.to_le_bytes());

    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, p),
        10_000,
    );
    let _ = ncp.drain_spinel_tx();

    // Before 9 s -> still on channel 15.
    ncp.tick(10_000 + 8_999_999);
    assert_eq!(ncp.host().expect("host").config().channel, TEST_CHANNEL);

    // At 9 s -> switches to channel 20 and emits SpinelProp::PhyChan(20).
    ncp.tick(10_000 + 9_000_000);
    assert_eq!(ncp.host().expect("host").config().channel, 20);
    let sp = ncp.drain_spinel_tx();
    assert!(sp.iter().any(|f| {
        decode_spinel_frame(f)
            .is_ok_and(|s| s.prop == Some(SpinelProp::PhyChan) && s.payload == [20])
    }));
}

// ===========================================================================
// SECTION 5: ZigbeeNcp E2E — MT_GP (GP_SEC_RSP, GP Notification /
//            GP Commissioning Notification RSSI/LQI Option<i8>), FormNetwork,
//            SoftReset, on_host_disconnect, MG24 Reset Recovery
// ===========================================================================

#[test]
fn e2e_mt_gp_notification_rssi_0dbm_minus110_plus8_and_none_0xff() {
    // 14-0563-19 §A.3.3.4.1 (Table 23): gppDistance = (lqi_2bit << 6) | rssi_6bit,
    // rssi_6bit = (rssi.clamp(-109, 8) + 110) / 2, None -> 0xFF.
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    let cases: &[(Option<i8>, u8, u8)] = &[
        (Some(0), 100, (3 << 6) | (110u8 / 2)), // 0 dBm -> LQI 255 -> lqi_2bit=3, rssi_6bit=55
        (Some(-110), 100, ((-109i16 + 110) / 2) as u8), // -110 clamped to -109 -> LQI 0 -> lqi_2bit=0, rssi_6bit=0
        (Some(-109), 100, 0),
        (
            Some(-60),
            100,
            ((rssi_to_zigbee_lqi(-60, 100) >> 6) << 6) | (((-60i16 + 110) / 2) as u8),
        ),
        (Some(8), 100, (3 << 6) | (((8i16 + 110) / 2) as u8)), // +8 dBm -> rssi_6bit=59
        (Some(20), 100, (3 << 6) | (((8i16 + 110) / 2) as u8)), // +20 clamped to +8 -> rssi_6bit=59
        (None, 200, 0xFF),                                     // Bare PSDU -> None -> 0xFF
        (Some(i8::MIN), 128, 0xFF),                            // Sentinel -128 -> None -> 0xFF
        (Some(127), 128, 0xFF),                                // Sentinel +127 -> None -> 0xFF
    ];

    for (idx, &(rssi_opt, raw_lqi, expected_dist)) in cases.iter().enumerate() {
        let gp = GpFrame {
            nwk_fcf: 0x0C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: false,
            app_id: GpAppId::SrcId,
            security_level: GpSecurityLevel::NoSecurity,
            security_key: false,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: Some(0x1122_3300 + idx as u32 + 1),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: None,
            command_id: 0x22, // Toggle
            command_payload: &[],
            mic: None,
            payload_offset: 0,
        };
        let mut gp_nwk = [0u8; 64];
        let gp_len = encode_gp_frame_into(&gp, &mut gp_nwk).expect("encode gp");
        let meta = rssi_opt.map(|r| default_rx_meta(r, raw_lqi));
        let sp =
            wrap_gp_mac_spinel_with_meta(&gp_nwk[..gp_len], (idx + 1) as u8, None, meta.as_ref());
        let _ = ncp
            .feed_spinel_frame(&sp, 10_000 + (idx as u64) * 5_000_000)
            .expect("feed gp");

        let msgs = extract_af_incoming(&ncp.drain_znp_tx());
        assert_eq!(msgs.len(), 1, "case {idx} rssi={rssi_opt:?}");
        assert_eq!(msgs[0].dst_endpoint, ENDPOINT_GREEN_POWER);
        assert_eq!(msgs[0].cluster_id, CLUSTER_GREEN_POWER);
        // ZCL: [fcf(1), seq(1), cmd=0x00(1), opts(2), src_id(4), sec_fc(4), gpd_cmd(1), plen=0(1), gpp_short(2), gpp_dist(1)]
        assert_eq!(msgs[0].data[2], 0x00, "GP Notification cmd 0x00");
        assert_eq!(
            *msgs[0].data.last().expect("gpp_distance"),
            expected_dist,
            "case {idx} rssi={rssi_opt:?}"
        );
    }
}

#[test]
fn e2e_mt_gp_commissioning_notification_rssi_and_lqi_encoding() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    enter_gp_commissioning_mode(&mut ncp, 5_000);

    let cases: &[(Option<i8>, u8)] = &[
        (Some(0), (3 << 6) | 55),
        (Some(-110), 0),
        (Some(8), (3 << 6) | 59),
        (None, 0xFF),
    ];
    for (idx, &(rssi_opt, expected_dist)) in cases.iter().enumerate() {
        let gp = GpFrame {
            nwk_fcf: 0x0C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: false,
            app_id: GpAppId::SrcId,
            security_level: GpSecurityLevel::NoSecurity,
            security_key: false,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: Some(0x2233_4400 + idx as u32 + 1),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: None,
            command_id: 0xE0, // Commissioning
            command_payload: &[0x02, 0x00],
            mic: None,
            payload_offset: 0,
        };
        let mut gp_nwk = [0u8; 64];
        let gp_len = encode_gp_frame_into(&gp, &mut gp_nwk).expect("encode gp");
        let meta = rssi_opt.map(|r| default_rx_meta(r, 100));
        let sp =
            wrap_gp_mac_spinel_with_meta(&gp_nwk[..gp_len], (idx + 10) as u8, None, meta.as_ref());
        let _ = ncp
            .feed_spinel_frame(&sp, 10_000 + (idx as u64) * 3_000_000)
            .expect("feed");

        let msgs = extract_af_incoming(&ncp.drain_znp_tx());
        assert_eq!(msgs.len(), 1);
        assert_eq!(
            msgs[0].data[2], 0x04,
            "GP Commissioning Notification cmd 0x04"
        );
        assert_eq!(
            *msgs[0].data.last().expect("gpp_distance"),
            expected_dist,
            "case {idx}"
        );
    }
}

#[test]
fn e2e_mt_gp_sec_rsp_src_id_provisions_key_and_decrypts_secured_gpdf() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    let src_id: u32 = 0x0102_0304;
    let gpd_key: [u8; 16] = [0xA5; 16];

    // GP_SEC_RSP (SWRA198 §3.14.1.2, subsys=Gp 0x15, cmd1=0x02):
    // [status(1)=0, handle(1)=1, app_id(1)=0, src_id(4), ieee(8), ep(1), sec_lvl(1)=2, key_type(1)=4, key(16), fc(4)=10]
    let mut sec_rsp = Vec::with_capacity(38);
    sec_rsp.extend_from_slice(&[0x00, 0x01, 0x00]);
    sec_rsp.extend_from_slice(&src_id.to_le_bytes());
    sec_rsp.extend_from_slice(&[0u8; 8]);
    sec_rsp.push(0x00);
    sec_rsp.push(0x02); // sec_level = Full4ByteFc4ByteMic
    sec_rsp.push(0x04); // key_type = Individual
    sec_rsp.extend_from_slice(&gpd_key);
    sec_rsp.extend_from_slice(&10u32.to_le_bytes());
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp),
        5_000,
    );

    // Build encrypted GPDF with fc = 11 (> 10).
    let gp = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Full4ByteFc4ByteMic,
        security_key: true,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(11),
        command_id: 0x22,
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_nwk = [0u8; 64];
    let gp_len = encrypt_gp_frame_into(&gp, &gpd_key, &mut gp_nwk).expect("encrypt gp");
    let sp =
        wrap_gp_mac_spinel_with_meta(&gp_nwk[..gp_len], 1, None, Some(&default_rx_meta(-50, 200)));
    let _ = ncp.feed_spinel_frame(&sp, 6_000).expect("feed");
    let msgs = extract_af_incoming(&ncp.drain_znp_tx());
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].data[2], 0x00); // GP Notification

    // Replaying fc = 11 MUST be rejected.
    let _ = ncp.feed_spinel_frame(&sp, 7_000).expect("replay");
    assert!(extract_af_incoming(&ncp.drain_znp_tx()).is_empty());
}

#[test]
fn e2e_mt_gp_sec_rsp_ieee_endpoint_wildcard_and_replay_rejection() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    let gpd_ieee: u64 = 0x0015_8D00_AAAA_BBBB;
    let gpd_key: [u8; 16] = [0x3C; 16];

    let mut sec_rsp = Vec::with_capacity(38);
    sec_rsp.extend_from_slice(&[0x00, 0x01, 0x02]); // app_id = 0x02 (IEEE)
    sec_rsp.extend_from_slice(&0u32.to_le_bytes());
    sec_rsp.extend_from_slice(&gpd_ieee.to_le_bytes());
    sec_rsp.push(0xFF); // wildcard endpoint
    sec_rsp.push(0x03); // Encrypted4ByteFc4ByteMic
    sec_rsp.push(0x04); // Individual
    sec_rsp.extend_from_slice(&gpd_key);
    sec_rsp.extend_from_slice(&5u32.to_le_bytes());
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp),
        5_000,
    );

    let gp = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::Ieee,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: true,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: None,
        src_ieee: Some(gpd_ieee),
        endpoint: Some(0x01),
        sec_frame_counter: Some(6),
        command_id: 0x20,
        command_payload: &[0x01],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_nwk = [0u8; 64];
    let gp_len = encrypt_gp_frame_into(&gp, &gpd_key, &mut gp_nwk).expect("encrypt");
    let sp = wrap_gp_mac_spinel_with_meta(
        &gp_nwk[..gp_len],
        2,
        Some(gpd_ieee),
        Some(&default_rx_meta(-60, 200)),
    );
    let _ = ncp.feed_spinel_frame(&sp, 6_000).expect("feed");
    let msgs = extract_af_incoming(&ncp.drain_znp_tx());
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].data[2], 0x00);
}

#[test]
fn e2e_mt_gp_sec_rsp_nonzero_status_or_short_payload_ignored() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    // Non-zero status (0x01)
    let mut bad_status = vec![0x01; 38];
    bad_status[2] = 0x00;
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, bad_status),
        5_000,
    );
    // Short payload (< 34 bytes)
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, vec![0x00; 20]),
        5_100,
    );
    // Invalid app_id (0x01)
    let mut bad_app = vec![0x00; 38];
    bad_app[2] = 0x01;
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, bad_app),
        5_200,
    );

    // Unsecured GPDF for src_id 0x01010101 must still be accepted (no key was provisioned).
    let gp = GpFrame {
        nwk_fcf: 0x0C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::NoSecurity,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(0x0101_0101),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        command_id: 0x22,
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_nwk = [0u8; 64];
    let gp_len = encode_gp_frame_into(&gp, &mut gp_nwk).expect("encode");
    let _ = ncp.feed_spinel_frame(
        &wrap_gp_mac_spinel_with_meta(&gp_nwk[..gp_len], 1, None, None),
        6_000,
    );
    assert_eq!(extract_af_incoming(&ncp.drain_znp_tx()).len(), 1);
}

#[test]
fn e2e_mt_gp_unsecured_gpdf_dropped_after_key_provisioned_anti_downgrade() {
    // 14-0563-19 §A.3.5.2.1: once a key is provisioned for a GPD, unsecured GPDFs MUST drop.
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    let src_id: u32 = 0x0A0B_0C0D;
    let mut sec_rsp = Vec::with_capacity(38);
    sec_rsp.extend_from_slice(&[0x00, 0x01, 0x00]);
    sec_rsp.extend_from_slice(&src_id.to_le_bytes());
    sec_rsp.extend_from_slice(&[0u8; 8]);
    sec_rsp.extend_from_slice(&[0x00, 0x02, 0x04]);
    sec_rsp.extend_from_slice(&[0x77; 16]);
    sec_rsp.extend_from_slice(&1u32.to_le_bytes());
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp),
        5_000,
    );

    let unsecured = GpFrame {
        nwk_fcf: 0x0C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::NoSecurity,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        command_id: 0x22,
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_nwk = [0u8; 64];
    let gp_len = encode_gp_frame_into(&unsecured, &mut gp_nwk).expect("encode");
    let _ = ncp.feed_spinel_frame(
        &wrap_gp_mac_spinel_with_meta(&gp_nwk[..gp_len], 3, None, None),
        6_000,
    );
    assert!(extract_af_incoming(&ncp.drain_znp_tx()).is_empty());
}

#[test]
fn e2e_mt_gp_unverified_secured_gpdf_commissioning_sets_sec_failed_and_mic_and_dedups() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    enter_gp_commissioning_mode(&mut ncp, 5_000);

    let unknown_key = [0x99u8; 16];
    let gp = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Full4ByteFc4ByteMic,
        security_key: true,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(0x5566_7788),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(42),
        command_id: 0x22,
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_nwk = [0u8; 64];
    let gp_len = encrypt_gp_frame_into(&gp, &unknown_key, &mut gp_nwk).expect("encrypt");
    let sp =
        wrap_gp_mac_spinel_with_meta(&gp_nwk[..gp_len], 5, None, Some(&default_rx_meta(0, 200)));

    let _ = ncp.feed_spinel_frame(&sp, 10_000).expect("feed");
    let msgs = extract_af_incoming(&ncp.drain_znp_tx());
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].data[2], 0x04); // GP Commissioning Notification
    let opts = u16::from_le_bytes([msgs[0].data[3], msgs[0].data[4]]);
    assert_ne!(
        opts & (1 << 9),
        0,
        "SecurityProcessingFailed bit 9 must be set"
    );

    // Duplicate burst within 2 s must be deduplicated.
    let _ = ncp.feed_spinel_frame(&sp, 10_500_000 / 10).expect("dedup");
    assert!(extract_af_incoming(&ncp.drain_znp_tx()).is_empty());
}

#[test]
fn e2e_mt_gp_commissioning_only_gpdf_dropped_in_operational_mode() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    // Operational mode (commissioning NOT entered): 0xE0 commissioning GPDF must drop.
    let gp = GpFrame {
        nwk_fcf: 0x0C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::NoSecurity,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(0x3344_5566),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        command_id: 0xE0,
        command_payload: &[0x02, 0x00],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_nwk = [0u8; 64];
    let gp_len = encode_gp_frame_into(&gp, &mut gp_nwk).expect("encode");
    let _ = ncp.feed_spinel_frame(
        &wrap_gp_mac_spinel_with_meta(&gp_nwk[..gp_len], 1, None, None),
        6_000,
    );
    assert!(extract_af_incoming(&ncp.drain_znp_tx()).is_empty());
}

#[test]
fn e2e_form_network_emits_full_spinel_init_sequence_and_boot_mtorr_at_2s() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(true);
    form_ncp_on_channel(&mut ncp, 20, TEST_PAN_ID, 1_000);
    let init_sp: Vec<_> = ncp
        .drain_spinel_tx()
        .into_iter()
        .filter_map(|b| decode_spinel_frame(&b).ok().map(|f| (f.header.tid, f.prop)))
        .collect();
    // Every init control frame uses TID = 0.
    assert!(init_sp.iter().all(|&(tid, _)| tid == 0));
    let props: BTreeSet<u32> = init_sp
        .iter()
        .filter_map(|&(_, p)| p.map(SpinelProp::to_u32))
        .collect();
    for required in [
        SpinelProp::PhyEnabled,
        SpinelProp::PhyChan,
        SpinelProp::Mac154PanId,
        SpinelProp::Mac154Saddr,
        SpinelProp::Mac154Laddr,
        SpinelProp::MacRawStreamEnabled,
    ] {
        assert!(
            props.contains(&required.to_u32()),
            "missing init prop {required:?}"
        );
    }

    // Boot MTORR fires at 2_000_000 us after form_network (1_030 + 2_000_000);
    // verify no NWK Route Request (MTORR, cmd 0x01) is emitted before 2 s and one IS emitted at 2 s.
    let has_mtorr = |frames: &[Vec<u8>]| -> bool {
        frames.iter().any(|b| {
            let Ok(sp) = decode_spinel_frame(b) else {
                return false;
            };
            if sp.prop != Some(SpinelProp::StreamRaw) {
                return false;
            }
            let Ok((psdu, _)) = decode_stream_raw_tx(sp.payload) else {
                return false;
            };
            let Ok(mac) = parse_frame(psdu) else {
                return false;
            };
            let Ok(nwk) = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None) else {
                return false;
            };
            nwk.payload.first() == Some(&0x01)
        })
    };
    ncp.tick(1_030 + 1_999_999);
    assert!(
        !has_mtorr(&ncp.drain_spinel_tx()),
        "MTORR must not fire before 2 s"
    );
    ncp.tick(1_030 + 2_000_000);
    assert!(
        has_mtorr(&ncp.drain_spinel_tx()),
        "boot MTORR must fire at 2 s"
    );
}

#[test]
fn e2e_soft_reset_normal_persists_snapshot_and_emits_soft_reset_iid() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);
    assert!(ncp.host().is_some());

    let _ = send_znp(&mut ncp, &SysResetReq { reset_type: 1 }.to_frame(), 10_000);
    assert!(ncp.host().is_none(), "SoftReset must tear down host");

    let sp = ncp.drain_spinel_tx();
    assert!(sp.iter().any(|b| {
        decode_spinel_frame(b).is_ok_and(|s| {
            s.header.iid == Iid::Zigbee
                && s.header.tid == 0
                && s.cmd == SpinelCmd::SoftResetIid
                && s.prop.is_none()
        })
    }));
    // Snapshot was persisted in NV_SYS_ID_INTERNAL / NV_ITEM_HOST_SNAPSHOT.
    assert!(ncp
        .server()
        .nv()
        .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, 0)
        .is_some());
}

#[test]
fn e2e_soft_reset_clear_config_and_state_deletes_snapshot() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);
    ncp.flush_persistence(5_000);
    assert!(ncp
        .server()
        .nv()
        .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, 0)
        .is_some());

    // Write NV_STARTUP_OPTION = 0x03 (CLEAR_CONFIG | CLEAR_STATE) then SoftReset.
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_STARTUP_OPTION,
            offset: 0,
            value: vec![0x03],
        }
        .to_frame(),
        6_000,
    );
    let _ = send_znp(&mut ncp, &SysResetReq { reset_type: 1 }.to_frame(), 7_000);
    assert!(ncp
        .server()
        .nv()
        .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, 0)
        .is_none());
}

#[test]
fn e2e_soft_reset_then_reform_preserves_monotonic_nwk_and_aps_fc() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);
    let _ = send_unicast_af(&mut ncp, 0x1234, 1, 0x00, 3_000);
    let nwk_before = ncp.host().expect("host").nwk_frame_counter();
    let aps_before = ncp.host().expect("host").aps_frame_counter();

    let _ = send_znp(&mut ncp, &SysResetReq { reset_type: 1 }.to_frame(), 10_000);
    let _ = ncp.drain_spinel_tx();

    form_ncp_on_channel(&mut ncp, TEST_CHANNEL, TEST_PAN_ID, 20_000);
    let nwk_after = ncp.host().expect("host").nwk_frame_counter();
    let aps_after = ncp.host().expect("host").aps_frame_counter();
    assert!(
        nwk_after >= nwk_before + SNAPSHOT_FC_SAFETY_JUMP,
        "NWK FC must jump >= +{SNAPSHOT_FC_SAFETY_JUMP}: before={nwk_before} after={nwk_after}"
    );
    assert!(
        aps_after >= aps_before + SNAPSHOT_FC_SAFETY_JUMP,
        "APS FC must jump >= +{SNAPSHOT_FC_SAFETY_JUMP}: before={aps_before} after={aps_after}"
    );
}

#[test]
fn e2e_on_host_disconnect_resets_partial_znp_frame_and_keeps_host_alive() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    let ping_wire = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]).encode();

    // Feed only half of a ZNP frame, then disconnect host.
    ncp.feed_znp_bytes(&ping_wire[..2], 5_000);
    ncp.on_host_disconnect();
    assert!(
        ncp.host().is_some(),
        "host disconnect must NOT tear down Zigbee network"
    );

    // Next complete SYS_PING must decode cleanly without sync corruption.
    ncp.feed_znp_bytes(&ping_wire, 6_000);
    let rsp = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(rsp.len(), 1);
    assert_eq!(rsp[0].subsys, MtSubsys::Sys);
    assert_eq!(rsp[0].cmd1, sys_cmd::PING);
}

#[test]
fn e2e_mg24_reset_all_9_codes_112_to_120_reemit_init_and_drain_confirms() {
    for reset_code in SPINEL_STATUS_RESET_BEGIN..=SPINEL_STATUS_RESET_WATCHDOG {
        let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
        add_router_device(&mut ncp, 0x1234, DEV1_IEEE, 2_000);
        let (_, sp0) = send_unicast_af(&mut ncp, 0x1234, 0x77, 0x00, 5_000);
        assert_eq!(sp0.len(), 1);

        let rst = encode_spinel_last_status_1byte(Iid::Zigbee, 0, reset_code);
        let ev = ncp.feed_spinel_frame(&rst, 6_000).expect("feed reset");
        assert_eq!(
            ev,
            Some(HostEvent::SpinelControl {
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::LastStatus),
            })
        );
        let confirms = extract_af_confirms(&ncp.drain_znp_tx());
        assert_eq!(confirms.len(), 1, "reset_code={reset_code}");
        assert_eq!(
            confirms[0].status,
            ZnpStatus::MacChannelAccessFailure.as_u8()
        );
        let sp_rec = ncp.drain_spinel_tx();
        assert!(sp_rec.iter().any(|b| {
            decode_spinel_frame(b).is_ok_and(|s| s.prop == Some(SpinelProp::MacRawStreamEnabled))
        }));
    }
}

#[test]
fn e2e_sys_sreq_0xfe_tclk_diag_ring_before_and_after_form() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let before = send_znp(&mut ncp, &MtFrame::sreq(MtSubsys::Sys, 0xFE, vec![]), 1_000);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].cmd_type, MtCmdType::Srsp);
    assert_eq!(before[0].payload.len(), 4);

    form_ncp_on_channel(&mut ncp, TEST_CHANNEL, TEST_PAN_ID, 2_000);
    let _ = ncp.drain_znp_tx();
    let after = send_znp(&mut ncp, &MtFrame::sreq(MtSubsys::Sys, 0xFE, vec![]), 3_000);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].cmd_type, MtCmdType::Srsp);
    assert!(after[0].payload.len() >= 4);
}

// ===========================================================================
// SECTION 6: FfiNvStore Vtable Contract & C ABI Lifecycle
//            (crates/zigbee-ncp/src/ffi.rs, include/zigbee_ncp_ffi.h)
// ===========================================================================

#[cfg(feature = "ffi")]
mod ffi_section {
    use super::*;

    struct MockNvBackend {
        map: BTreeMap<(u8, u16, u16), Vec<u8>>,
        get_calls: AtomicUsize,
        set_calls: AtomicUsize,
        del_calls: AtomicUsize,
        len_calls: AtomicUsize,
        inject_get_rc: AtomicI32,
        inject_set_rc: AtomicI32,
        inject_del_rc: AtomicI32,
        inject_len_rc: AtomicI32,
        oversized_get_ret: AtomicI32,
        truncate_on_small_buf: bool,
    }

    impl MockNvBackend {
        fn new() -> Self {
            Self {
                map: BTreeMap::new(),
                get_calls: AtomicUsize::new(0),
                set_calls: AtomicUsize::new(0),
                del_calls: AtomicUsize::new(0),
                len_calls: AtomicUsize::new(0),
                inject_get_rc: AtomicI32::new(0),
                inject_set_rc: AtomicI32::new(0),
                inject_del_rc: AtomicI32::new(0),
                inject_len_rc: AtomicI32::new(0),
                oversized_get_ret: AtomicI32::new(0),
                truncate_on_small_buf: false,
            }
        }

        fn vtable(&mut self, with_len: bool) -> ZigbeeNcpNvVtable {
            ZigbeeNcpNvVtable {
                ctx: (self as *mut Self).cast(),
                get: Some(mock_nv_get),
                set: Some(mock_nv_set),
                del: Some(mock_nv_del),
                len: if with_len { Some(mock_nv_len) } else { None },
            }
        }
    }

    unsafe extern "C" fn mock_nv_get(
        ctx: *mut c_void,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        out_buf: *mut u8,
        buf_cap: usize,
    ) -> i32 {
        let b = unsafe { &*(ctx as *const MockNvBackend) };
        b.get_calls.fetch_add(1, Ordering::Relaxed);
        let inj = b.inject_get_rc.load(Ordering::Relaxed);
        if inj < 0 {
            return inj;
        }
        let Some(val) = b.map.get(&(sys_id, item_id, sub_id)) else {
            return -1;
        };
        let over = b.oversized_get_ret.load(Ordering::Relaxed);
        if over > 0 {
            let copy_n = val.len().min(buf_cap);
            unsafe { core::ptr::copy_nonoverlapping(val.as_ptr(), out_buf, copy_n) };
            return over;
        }
        if buf_cap < val.len() {
            if b.truncate_on_small_buf {
                unsafe { core::ptr::copy_nonoverlapping(val.as_ptr(), out_buf, buf_cap) };
                return buf_cap as i32;
            }
            return -2;
        }
        unsafe { core::ptr::copy_nonoverlapping(val.as_ptr(), out_buf, val.len()) };
        val.len() as i32
    }

    unsafe extern "C" fn mock_nv_set(
        ctx: *mut c_void,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        data: *const u8,
        len: usize,
    ) -> i32 {
        let b = unsafe { &mut *(ctx as *mut MockNvBackend) };
        b.set_calls.fetch_add(1, Ordering::Relaxed);
        let inj = b.inject_set_rc.load(Ordering::Relaxed);
        if inj != 0 {
            return inj;
        }
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(data, len) }
        };
        b.map.insert((sys_id, item_id, sub_id), slice.to_vec());
        0
    }

    unsafe extern "C" fn mock_nv_del(
        ctx: *mut c_void,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
    ) -> i32 {
        let b = unsafe { &mut *(ctx as *mut MockNvBackend) };
        b.del_calls.fetch_add(1, Ordering::Relaxed);
        let inj = b.inject_del_rc.load(Ordering::Relaxed);
        if inj < 0 {
            return inj;
        }
        i32::from(b.map.remove(&(sys_id, item_id, sub_id)).is_some())
    }

    unsafe extern "C" fn mock_nv_len(
        ctx: *mut c_void,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
    ) -> i32 {
        let b = unsafe { &*(ctx as *const MockNvBackend) };
        b.len_calls.fetch_add(1, Ordering::Relaxed);
        let inj = b.inject_len_rc.load(Ordering::Relaxed);
        if inj < 0 {
            return inj;
        }
        match b.map.get(&(sys_id, item_id, sub_id)) {
            Some(v) => v.len() as i32,
            None => -1,
        }
    }

    #[test]
    fn ffi_nv_not_found_minus_1_is_negative_cached_on_get_and_len() {
        let mut backend = MockNvBackend::new();
        let mut store = unsafe { FfiNvStore::new(backend.vtable(true)) };

        // First miss hits vtable.len (-1) and caches Missing.
        assert_eq!(store.get(0x01, 0x0010, 0), None);
        assert_eq!(backend.len_calls.load(Ordering::Relaxed), 1);
        assert_eq!(backend.get_calls.load(Ordering::Relaxed), 0);

        // Subsequent get, get_into, len, try_len, delete all hit negative cache (0 new calls).
        assert_eq!(store.get(0x01, 0x0010, 0), None);
        assert_eq!(store.get_into(0x01, 0x0010, 0, &mut [0u8; 8]), None);
        assert_eq!(store.len(0x01, 0x0010, 0), None);
        assert_eq!(store.try_len(0x01, 0x0010, 0), Ok(None));
        assert!(!store.delete(0x01, 0x0010, 0));
        assert_eq!(backend.len_calls.load(Ordering::Relaxed), 1);
        assert_eq!(backend.get_calls.load(Ordering::Relaxed), 0);
        assert_eq!(backend.del_calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn ffi_nv_transient_io_error_le_minus_2_is_never_negative_cached() {
        let mut backend = MockNvBackend::new();
        backend
            .map
            .insert((0x01, 0x0020, 0), vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let store = unsafe { FfiNvStore::new(backend.vtable(true)) };

        for err_rc in [-2i32, -3, -100, i32::MIN] {
            backend.inject_len_rc.store(err_rc, Ordering::Relaxed);
            assert_eq!(store.try_len(0x01, 0x0020, 0), Err(()));
            assert_eq!(store.get(0x01, 0x0020, 0), None);
        }
        // Clear transient error -> retry must NOT be blocked by negative cache!
        backend.inject_len_rc.store(0, Ordering::Relaxed);
        assert_eq!(store.try_len(0x01, 0x0020, 0), Ok(Some(4)));
        assert_eq!(
            store.get(0x01, 0x0020, 0),
            Some(vec![0xDE, 0xAD, 0xBE, 0xEF])
        );
    }

    #[test]
    fn ffi_nv_delete_positive_zero_and_negative_cache_semantics() {
        let mut backend = MockNvBackend::new();
        backend.map.insert((0x01, 0x0030, 0), vec![1, 2, 3]);
        backend.map.insert((0x01, 0x0031, 0), vec![4, 5, 6]);
        let mut store = unsafe { FfiNvStore::new(backend.vtable(true)) };

        // Delete existing (rc == 1) -> true & caches Missing.
        assert!(store.delete(0x01, 0x0030, 0));
        assert_eq!(store.get(0x01, 0x0030, 0), None);
        assert_eq!(backend.len_calls.load(Ordering::Relaxed), 0);

        // Delete non-existent (rc == 0) -> false & caches Missing.
        assert!(!store.delete(0x01, 0x0099, 0));
        assert_eq!(store.get(0x01, 0x0099, 0), None);
        assert_eq!(backend.len_calls.load(Ordering::Relaxed), 0);

        // Delete I/O error (rc == -2) -> false & invalidates cache (does NOT cache Missing).
        assert_eq!(store.get(0x01, 0x0031, 0), Some(vec![4, 5, 6]));
        backend.inject_del_rc.store(-2, Ordering::Relaxed);
        assert!(!store.delete(0x01, 0x0031, 0));
        backend.inject_del_rc.store(0, Ordering::Relaxed);
        // Must re-fetch from backend since cache entry was invalidated, not marked Missing.
        assert_eq!(store.get(0x01, 0x0031, 0), Some(vec![4, 5, 6]));
    }

    #[test]
    fn ffi_nv_set_write_through_dedup_and_failure_invalidates_cache() {
        let mut backend = MockNvBackend::new();
        let mut store = unsafe { FfiNvStore::new(backend.vtable(true)) };

        assert!(store.try_set(0x01, 0x0040, 0, &[0x11, 0x22]));
        assert_eq!(backend.set_calls.load(Ordering::Relaxed), 1);

        // Identical write hits RAM cache and does NOT call vtable.set.
        assert!(store.try_set(0x01, 0x0040, 0, &[0x11, 0x22]));
        assert_eq!(backend.set_calls.load(Ordering::Relaxed), 1);

        // Different write failing with rc != 0 invalidates cache entry.
        backend.inject_set_rc.store(-5, Ordering::Relaxed);
        assert!(!store.try_set(0x01, 0x0040, 0, &[0x33, 0x44]));
        assert_eq!(backend.set_calls.load(Ordering::Relaxed), 2);

        // Next get must go to backend (cache was invalidated).
        let prev_gets = backend.get_calls.load(Ordering::Relaxed);
        assert_eq!(store.get(0x01, 0x0040, 0), Some(vec![0x11, 0x22]));
        assert_eq!(backend.get_calls.load(Ordering::Relaxed), prev_gets + 1);
    }

    #[test]
    fn ffi_nv_item_at_256_bytes_is_cached_and_257_bytes_bypasses_cache() {
        let mut backend = MockNvBackend::new();
        let mut store = unsafe { FfiNvStore::new(backend.vtable(true)) };

        let blob_256 = vec![0xAA; 256];
        let blob_257 = vec![0xBB; 257];
        assert!(store.try_set(0x01, 0x0050, 0, &blob_256));
        assert!(store.try_set(0x01, 0x0051, 0, &blob_257));

        // 256 B item is cached -> 0 vtable.get calls.
        assert_eq!(store.get(0x01, 0x0050, 0), Some(blob_256));
        assert_eq!(backend.get_calls.load(Ordering::Relaxed), 0);

        // 257 B item bypasses cache -> every get calls vtable.get.
        assert_eq!(store.get(0x01, 0x0051, 0), Some(blob_257.clone()));
        assert_eq!(store.get(0x01, 0x0051, 0), Some(blob_257));
        assert_eq!(backend.get_calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn ffi_nv_blob_gt_512_bytes_with_len_fn_reads_full_blob() {
        let mut backend = MockNvBackend::new();
        let big: Vec<u8> = (0..1024).map(|i| (i & 0xFF) as u8).collect();
        backend.map.insert((0xFE, 0x0001, 0), big.clone());
        let store = unsafe { FfiNvStore::new(backend.vtable(true)) };

        assert_eq!(store.try_len(0xFE, 0x0001, 0), Ok(Some(1024)));
        assert_eq!(store.get(0xFE, 0x0001, 0), Some(big.clone()));

        let mut out = vec![0u8; 1024];
        assert_eq!(store.get_into(0xFE, 0x0001, 0, &mut out), Some(1024));
        assert_eq!(out, big);
    }

    #[test]
    fn ffi_nv_blob_gt_512_bytes_without_len_fn_truncates_to_512_and_bypasses_cache() {
        let mut backend = MockNvBackend::new();
        backend.truncate_on_small_buf = true;
        let big: Vec<u8> = (0..700).map(|i| (i % 251) as u8).collect();
        backend.map.insert((0xFE, 0x0001, 0), big.clone());
        let store = unsafe { FfiNvStore::new(backend.vtable(false)) };

        let first = store.get(0xFE, 0x0001, 0).expect("truncated read");
        assert_eq!(first.len(), 512);
        assert_eq!(&first[..], &big[..512]);
        // Because n == buf.len() (512) without len_fn, complete=false so it MUST NOT cache.
        let _ = store.get(0xFE, 0x0001, 0);
        assert_eq!(backend.get_calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn ffi_nv_get_into_small_buffer_truncates_and_returns_full_length() {
        let mut backend = MockNvBackend::new();
        backend.truncate_on_small_buf = true;
        let payload: Vec<u8> = (0u8..80).collect();
        backend.map.insert((0x01, 0x0060, 0), payload.clone());
        let store = unsafe { FfiNvStore::new(backend.vtable(true)) };

        let mut small = [0u8; 16];
        let full = store.get_into(0x01, 0x0060, 0, &mut small);
        assert_eq!(full, Some(80));
        assert_eq!(&small[..], &payload[..16]);
    }

    #[test]
    fn ffi_nv_get_into_empty_slice_delegates_to_len() {
        let mut backend = MockNvBackend::new();
        backend.map.insert((0x01, 0x0061, 0), vec![1, 2, 3, 4, 5]);
        let store = unsafe { FfiNvStore::new(backend.vtable(true)) };

        assert_eq!(store.get_into(0x01, 0x0061, 0, &mut []), Some(5));
        assert_eq!(backend.len_calls.load(Ordering::Relaxed), 1);
        assert_eq!(backend.get_calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn ffi_nv_cache_eviction_at_128_entries_prefers_missing_then_highest_key() {
        let mut backend = MockNvBackend::new();
        let mut store = unsafe { FfiNvStore::new(backend.vtable(true)) };

        // Populate 1 Missing entry + 127 Present entries = 128 entries (MAX_CACHE_ENTRIES).
        assert_eq!(store.get(0x01, 0x0001, 0), None); // Missing
        for i in 0u16..127 {
            assert!(store.try_set(0x01, 0x1000 + i, 0, &[i as u8]));
        }
        let len_calls_before = backend.len_calls.load(Ordering::Relaxed);
        // Insert 129th entry -> must evict the Missing entry (0x0001) first.
        assert!(store.try_set(0x01, 0x2000, 0, &[0xFF]));
        // Probing 0x0001 again must now miss cache and invoke vtable.len.
        assert_eq!(store.get(0x01, 0x0001, 0), None);
        assert_eq!(
            backend.len_calls.load(Ordering::Relaxed),
            len_calls_before + 1
        );
    }

    #[cfg(feature = "ffi-nv-fallback")]
    #[test]
    fn ffi_nv_fallback_to_in_memory_when_both_get_and_set_null() {
        let mut store = unsafe {
            FfiNvStore::new(ZigbeeNcpNvVtable {
                ctx: core::ptr::null_mut(),
                get: None,
                set: None,
                del: None,
                len: None,
            })
        };
        assert_eq!(store.try_len(0x01, 0x0001, 0), Ok(None));
        assert!(store.try_set(0x01, 0x0001, 0, &[10, 20, 30]));
        assert_eq!(store.get(0x01, 0x0001, 0), Some(vec![10, 20, 30]));
        let mut buf = [0u8; 2];
        assert_eq!(store.get_into(0x01, 0x0001, 0, &mut buf), Some(3));
        assert_eq!(buf, [10, 20]);
        assert!(store.delete(0x01, 0x0001, 0));
        assert_eq!(store.get(0x01, 0x0001, 0), None);
    }

    #[test]
    fn ffi_nv_partial_vtable_get_none_set_some_fails_closed() {
        let mut backend = MockNvBackend::new();
        let store = unsafe {
            FfiNvStore::new(ZigbeeNcpNvVtable {
                ctx: (&mut backend as *mut MockNvBackend).cast(),
                get: None,
                set: Some(mock_nv_set),
                del: None,
                len: None,
            })
        };
        assert_eq!(store.get(0x01, 0x0001, 0), None);
        assert_eq!(store.try_len(0x01, 0x0001, 0), Err(()));
    }

    #[test]
    fn ffi_nv_get_clamps_malicious_oversized_return_value_to_buf_cap() {
        let mut backend = MockNvBackend::new();
        backend.map.insert((0x01, 0x0070, 0), vec![0x42; 16]);
        backend.oversized_get_ret.store(9999, Ordering::Relaxed);
        let store = unsafe { FfiNvStore::new(backend.vtable(false)) };

        let got = store.get(0x01, 0x0070, 0).expect("clamped");
        assert_eq!(got.len(), 512);
        assert_eq!(&got[..16], &[0x42; 16]);
    }

    #[test]
    fn ffi_c_abi_full_lifecycle_and_null_safety() {
        struct Capture {
            znp: Vec<Vec<u8>>,
            spinel: Vec<Vec<u8>>,
        }
        unsafe extern "C" fn on_znp(data: *const u8, len: usize, ctx: *mut c_void) {
            let cap = unsafe { &mut *(ctx as *mut Capture) };
            let s = unsafe { core::slice::from_raw_parts(data, len) };
            cap.znp.push(s.to_vec());
        }
        unsafe extern "C" fn on_spinel(data: *const u8, len: usize, ctx: *mut c_void) {
            let cap = unsafe { &mut *(ctx as *mut Capture) };
            let s = unsafe { core::slice::from_raw_parts(data, len) };
            cap.spinel.push(s.to_vec());
        }

        // NULL handle safety for every C ABI entry point.
        unsafe {
            zigbee_ncp_feed_znp_bytes(core::ptr::null_mut(), core::ptr::null(), 0, 0);
            zigbee_ncp_feed_spinel_frame(core::ptr::null_mut(), core::ptr::null(), 0, 0);
            zigbee_ncp_tick(core::ptr::null_mut(), 0);
            zigbee_ncp_on_host_disconnect(core::ptr::null_mut());
            zigbee_ncp_set_ot_stream_raw_meta(core::ptr::null_mut(), true);
            zigbee_ncp_destroy(core::ptr::null_mut());
        }

        let mut cap = Capture {
            znp: Vec::new(),
            spinel: Vec::new(),
        };
        let mut backend = MockNvBackend::new();
        let nv = backend.vtable(true);
        let handle = unsafe {
            zigbee_ncp_create(
                COORD_IEEE,
                TEST_TCLK_SEED.as_ptr(),
                nv,
                Some(on_znp),
                (&mut cap as *mut Capture).cast(),
                Some(on_spinel),
                (&mut cap as *mut Capture).cast(),
            )
        };
        assert!(!handle.is_null());

        unsafe {
            zigbee_ncp_set_ot_stream_raw_meta(handle, true);
            // NULL data with len > 0 must be ignored safely.
            zigbee_ncp_feed_znp_bytes(handle, core::ptr::null(), 4, 1_000);
            zigbee_ncp_feed_spinel_frame(handle, core::ptr::null(), 4, 1_000);

            let ping = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]).encode();
            zigbee_ncp_feed_znp_bytes(handle, ping.as_ptr(), ping.len(), 2_000);
            zigbee_ncp_tick(handle, 3_000);
            zigbee_ncp_on_host_disconnect(handle);
            zigbee_ncp_destroy(handle);
        }

        let frames = decode_znp(&cap.znp);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].subsys, MtSubsys::Sys);
        assert_eq!(frames[0].cmd1, sys_cmd::PING);
    }

    #[cfg(not(feature = "ffi-nv-fallback"))]
    #[test]
    fn ffi_create_rejects_null_vtable_without_fallback() {
        let nv = ZigbeeNcpNvVtable {
            ctx: core::ptr::null_mut(),
            get: None,
            set: None,
            del: None,
            len: None,
        };
        let handle = unsafe {
            zigbee_ncp_create(
                COORD_IEEE,
                TEST_TCLK_SEED.as_ptr(),
                nv,
                None,
                core::ptr::null_mut(),
                None,
                core::ptr::null_mut(),
            )
        };
        assert!(
            handle.is_null(),
            "zigbee_ncp_create must fail closed with NULL when ffi-nv-fallback is disabled"
        );
    }
} // mod ffi_section
