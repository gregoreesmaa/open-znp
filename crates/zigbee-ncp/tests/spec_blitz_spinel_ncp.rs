// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spec Test Blitz – Author 8: Spinel (`openthread-spinel.h` & `draft-rquattle-spinel-unified-00.txt`)
//! and `zigbee-ncp` (`SWRA198`) End-to-End Conformance & Edge-Case Suite.
//!
//! Coverage:
//! 1. Spinel `uint21` packed integer codec boundaries, header encoding, HDLC-Lite escaping &
//!    CRC-16-CCITT / PPP FCS-16 corruption.
//! 2. Spinel `StreamRaw` TX/RX metadata (`11..=26` mandatory channel byte, `ack_req` `[ch]` vs
//!    `!ack_req` `[ch, 4, 0]`, RSSI-to-LQI curve `-128..=+127` & `-128`/`+127` fallback to `meta.lqi`).
//! 3. Spinel TID & `PROP_LAST_STATUS` matrix (`TID = 0` on control/untracked frames, `TID 1..=15`
//!    saturation & wraparound, 15-TID cap / shaper pause / Inter-PAN `BufferFull`, 1-byte vs 3-byte
//!    `LAST_STATUS`, `AF_ACK_REQUEST` retry preservation vs non-ACK immediate `MacNoAck`).
//! 4. MG24 unsolicited reset (`112..=120`) recovery, `on_host_disconnect` (TID occupancy preservation
//!    + `PhyChan` restoration), and `PhyTxPower` clamped readback.
//! 5. NVS fault-injection matrix across `FormNetwork`, `SoftReset`, snapshot restore, Z-Stack backup
//!    restore, and FC persistence across every individual NV item.

use core::cell::Cell;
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
    decode_spinel_frame, decode_stream_raw_rx, decode_stream_raw_tx, decode_uint21, encode_hdlc,
    encode_spinel_frame, encode_stream_raw_rx, encode_stream_raw_rx_compact, encode_stream_raw_tx,
    encode_uint21, needs_escape, HdlcDecoder, Iid, SpinelCmd, SpinelError, SpinelFrame,
    SpinelHeader, SpinelProp, StreamRawRxMeta, StreamRawTxMeta, HDLC_ESCAPE, HDLC_ESCAPE_XOR,
    HDLC_FLAG, HDLC_VENDOR, HDLC_XOFF, HDLC_XON, MAX_UINT21, SPINEL_HEADER_FLAG,
    SPINEL_MD_FLAG_ACKED_FP, SPINEL_MD_FLAG_ACKED_SEC, SPINEL_MD_FLAG_BAD_FCS, SPINEL_MD_FLAG_DUPE,
    SPINEL_MD_FLAG_TX, STREAM_RAW_RX_META_OVERHEAD, STREAM_RAW_RX_META_OVERHEAD_NO_ACK_SEC,
    STREAM_RAW_TX_META_OVERHEAD,
};
use zigbee_host::{
    encrypt_nwk_frame, ApsDeliveryMode, ApsHeader, HostError, HostEvent, NwkAuxSecHeader,
    NwkFrameControl, NwkHeader, CLUSTER_ON_OFF,
};
use zigbee_ncp::{rssi_to_zigbee_lqi, ZigbeeNcp, NV_ITEM_HOST_FC};
use zigbee_znp::{
    af_cmd, bdb_mode, pack_key, sys_cmd, AfDataConfirm, AfDataRequest, AfDataRequestExt,
    AfIncomingMsg, AfInterPanCtlReq, AfRegisterReq, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, InterPanCtlCmd, MtCmdType, MtFrame,
    MtFrameDecoder, MtSubsys, NvStore, SysNvCreateReq, SysNvUpdateReq, SysNvWriteReq,
    SysOsalNvItemInitReq, SysOsalNvWriteReq, SysResetReq, SysSetTxPowerReq, ZnpStatus, EX_ADDRMGR,
    EX_APS_KEY_DATA_TABLE, EX_NWK_SEC_MATERIAL_TABLE, EX_TCLK_TABLE, NV_APS_LINK_KEY_TABLE,
    NV_CHANLIST, NV_EXTADDR, NV_EXTENDED_PAN_ID, NV_NIB, NV_NWKKEY, NV_NWK_ACTIVE_KEY_INFO,
    NV_OSAL_SUB_ID, NV_PANID, NV_PRECFGKEY, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK, NV_TCLK_SEED,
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

// OpenThread `SPINEL_STATUS_*` values from `specs/openthread-spinel.h`.
const SPINEL_STATUS_OK: u32 = 0;
const SPINEL_STATUS_FAILURE: u32 = 1;
const SPINEL_STATUS_INVALID_ARGUMENT: u32 = 3;
const SPINEL_STATUS_INVALID_COMMAND: u32 = 5;
const SPINEL_STATUS_DROPPED: u32 = 14;
const SPINEL_STATUS_EMPTY: u32 = 15;
const SPINEL_STATUS_CMD_TOO_BIG: u32 = 16;
const SPINEL_STATUS_NO_ACK: u32 = 17;
const SPINEL_STATUS_CCA_FAILURE: u32 = 18;
const SPINEL_STATUS_RESET_POWER_ON: u32 = 112;
const SPINEL_STATUS_RESET_SOFTWARE: u32 = 114;
const SPINEL_STATUS_RESET_WATCHDOG: u32 = 120;

// ===========================================================================
// Shared test helpers
// ===========================================================================

fn decode_znp_frames(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn encode_spinel_last_status(iid: Iid, tid: u8, status: u32) -> Vec<u8> {
    let mut payload = [0u8; 3];
    let plen = encode_uint21(status, &mut payload).expect("encode uint21 status");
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

/// Encode OpenThread 3-byte TX-done `PROP_LAST_STATUS` (`[status, frame_pending, header_updated]`).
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

fn add_router_device<N: NvStore>(ncp: &mut ZigbeeNcp<N>, short: u16, ieee: u64) {
    ncp.host_mut()
        .expect("host formed")
        .import_backup_device(short, ieee, None);
    // Feed one valid encrypted ZCL RX frame from this router so it is recorded as a direct
    // 1-hop neighbor (preventing NWK Route Request broadcasts on subsequent unicast TX).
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
    let _ = ncp.feed_spinel_frame(&sp, 2_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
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
        frame_type: zigbee_host::ApsFrameType::Data,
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
    let nwk_buf =
        encrypt_nwk_frame(&nwk_hdr, &aux, &aps_bytes, &TEST_NWK_KEY).expect("encrypt nwk");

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
    let psdu_len = build_frame(&mac, &mut psdu).expect("build mac frame");
    psdu[..psdu_len].to_vec()
}

fn wrap_stream_raw_rx(psdu: &[u8], meta: Option<&StreamRawRxMeta>) -> Vec<u8> {
    let payload = if let Some(m) = meta {
        let mut p = vec![0u8; psdu.len() + STREAM_RAW_RX_META_OVERHEAD + 4];
        let n = encode_stream_raw_rx(psdu, m, &mut p).expect("encode stream_raw_rx");
        p.truncate(n);
        p
    } else {
        psdu.to_vec()
    };
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &payload,
    };
    let mut out = vec![0u8; payload.len() + 16];
    let n = encode_spinel_frame(&sp, &mut out).expect("encode spinel frame");
    out.truncate(n);
    out
}

fn extract_af_confirms(raw_znp: &[Vec<u8>]) -> Vec<AfDataConfirm> {
    decode_znp_frames(raw_znp)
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
    decode_znp_frames(raw_znp)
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
    dst_addr: u16,
    trans_id: u8,
    options: u8,
    now_us: u64,
) {
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id,
            options,
            radius: 30,
            data: vec![0x01, trans_id, 0x02],
        }
        .to_frame()
        .encode(),
        now_us,
    );
}

// ===========================================================================
// AREA 1: Spinel `uint21` Packed Integer, Header, HDLC-Lite & CRC-16-CCITT
// ===========================================================================

#[test]
fn uint21_spec_appendix_b1_exact_vectors() {
    // draft-rquattle-spinel-unified-00.txt Appendix B.1
    let vectors: &[(u32, &[u8])] = &[
        (0, &[0x00]),
        (1, &[0x01]),
        (127, &[0x7F]),
        (128, &[0x80, 0x01]),
        (129, &[0x81, 0x01]),
        (1_337, &[0xB9, 0x0A]),
        (16_383, &[0xFF, 0x7F]),
        (16_384, &[0x80, 0x80, 0x01]),
        (16_385, &[0x81, 0x80, 0x01]),
        (2_097_151, &[0xFF, 0xFF, 0x7F]),
    ];

    for &(val, expected) in vectors {
        let mut buf = [0u8; 4];
        let n = encode_uint21(val, &mut buf).expect("encode appendix B.1 vector");
        assert_eq!(&buf[..n], expected, "encode mismatch for {val}");

        let (decoded, consumed) = decode_uint21(expected).expect("decode appendix B.1 vector");
        assert_eq!(decoded, val, "decode value mismatch for {val}");
        assert_eq!(consumed, expected.len(), "consumed len mismatch for {val}");

        // Trailing bytes after a valid uint21 must not be consumed.
        let mut with_tail = expected.to_vec();
        with_tail.extend_from_slice(&[0xAA, 0xBB]);
        let (decoded2, consumed2) = decode_uint21(&with_tail).expect("decode with tail");
        assert_eq!(decoded2, val);
        assert_eq!(consumed2, expected.len());
    }
}

#[test]
fn uint21_boundary_transitions_overflow_and_small_buffers() {
    // 1-byte / 2-byte / 3-byte boundary transitions
    let mut buf = [0u8; 3];
    assert_eq!(encode_uint21(0x7F, &mut buf), Ok(1));
    assert_eq!(encode_uint21(0x80, &mut buf), Ok(2));
    assert_eq!(encode_uint21(0x3FFF, &mut buf), Ok(2));
    assert_eq!(encode_uint21(0x4000, &mut buf), Ok(3));
    assert_eq!(encode_uint21(MAX_UINT21, &mut buf), Ok(3));

    // Values above 2^21 - 1 must be rejected
    for &bad in &[MAX_UINT21 + 1, 0x0020_0000, 0x00FF_FFFF, u32::MAX] {
        assert_eq!(
            encode_uint21(bad, &mut buf),
            Err(SpinelError::InvalidUint21),
            "expected InvalidUint21 for {bad:#x}"
        );
    }

    // Output buffer too small at every tier
    assert_eq!(encode_uint21(0, &mut []), Err(SpinelError::BufferTooSmall));
    assert_eq!(
        encode_uint21(128, &mut [0u8; 1]),
        Err(SpinelError::BufferTooSmall)
    );
    assert_eq!(
        encode_uint21(16_384, &mut [0u8; 2]),
        Err(SpinelError::BufferTooSmall)
    );
}

#[test]
fn uint21_truncated_and_overlong_noncanonical_encodings_rejected() {
    // Truncated sequences -> TooShort
    let truncated: &[&[u8]] = &[&[], &[0x80], &[0xFF], &[0x80, 0x80], &[0xFF, 0xFF]];
    for &raw in truncated {
        assert_eq!(
            decode_uint21(raw),
            Err(SpinelError::TooShort),
            "expected TooShort for {raw:02X?}"
        );
    }

    // Overlong (>3 bytes / continuation bit set on 3rd byte) and non-canonical zero MSB octets
    let invalid: &[&[u8]] = &[
        &[0x80, 0x00],             // overlong 2-byte zero
        &[0x81, 0x00],             // non-canonical 2-byte 1
        &[0xFF, 0x00],             // non-canonical 2-byte 127
        &[0x80, 0x80, 0x00],       // overlong 3-byte zero
        &[0x81, 0x80, 0x00],       // non-canonical 3-byte 1
        &[0xFF, 0xFF, 0x00],       // non-canonical 3-byte 16383
        &[0x80, 0x80, 0x80, 0x01], // 4-byte varint (>21 bits)
        &[0xFF, 0xFF, 0xFF, 0x7F], // 4-byte max
        &[0x80, 0x80, 0x80],       // 3rd byte continuation bit set
    ];
    for &raw in invalid {
        assert_eq!(
            decode_uint21(raw),
            Err(SpinelError::InvalidUint21),
            "expected InvalidUint21 for {raw:02X?}"
        );
    }
}

#[test]
fn spinel_header_exhaustive_all_256_bytes() {
    // draft-rquattle-spinel-unified-00.txt §2.1: FLG = 0b10 (0x80), IID = bits 5..4, TID = bits 3..0
    for b in 0u8..=255 {
        let res = SpinelHeader::from_byte(b);
        if (b & 0xC0) == SPINEL_HEADER_FLAG {
            let hdr = res.expect("valid FLG=0b10 header");
            let expected_iid = match (b >> 4) & 0x03 {
                0 => Iid::Thread,
                1 => Iid::Zigbee,
                2 => Iid::Control,
                _ => Iid::Reserved,
            };
            assert_eq!(hdr.iid, expected_iid);
            assert_eq!(hdr.tid, b & 0x0F);
            assert_eq!(hdr.to_byte(), b);
        } else {
            assert_eq!(
                res,
                Err(SpinelError::InvalidHeader),
                "byte {b:#04x} has invalid FLG bits and must be rejected"
            );
        }
    }
}

#[test]
fn spinel_spec_appendix_b2_b3_and_multibyte_prop_frames() {
    // Appendix B.2: Reset Command -> [0x80, 0x01]
    let mut out = [0u8; 32];
    let reset_cmd = SpinelFrame {
        header: SpinelHeader::new(Iid::Thread, 0),
        cmd: SpinelCmd::Reset,
        prop: None,
        payload: &[],
    };
    let n = encode_spinel_frame(&reset_cmd, &mut out).expect("encode B.2");
    assert_eq!(&out[..n], &[0x80, 0x01]);
    assert_eq!(decode_spinel_frame(&out[..n]), Ok(reset_cmd));

    // Appendix B.3: Reset Notification (STATUS_RESET_SOFTWARE = 114 = 0x72) -> [0x80, 0x06, 0x00, 0x72]
    let reset_ind = SpinelFrame {
        header: SpinelHeader::new(Iid::Thread, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &[0x72],
    };
    let n = encode_spinel_frame(&reset_ind, &mut out).expect("encode B.3");
    assert_eq!(&out[..n], &[0x80, 0x06, 0x00, 0x72]);
    assert_eq!(decode_spinel_frame(&out[..n]), Ok(reset_ind));

    // Multi-byte property ID: MacSrcMatchShortEntries = 0x1304 -> uint21 [0x84, 0x26]
    let src_match = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueInsert,
        prop: Some(SpinelProp::MacSrcMatchShortEntries),
        payload: &[0x34, 0x12],
    };
    let n = encode_spinel_frame(&src_match, &mut out).expect("encode src_match");
    assert_eq!(&out[..n], &[0x90, 0x04, 0x84, 0x26, 0x34, 0x12]);
    assert_eq!(decode_spinel_frame(&out[..n]), Ok(src_match));

    // Multi-byte vendor command: SoftResetIid = 0x3C00 -> uint21 [0x80, 0x78]
    let soft_reset = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::SoftResetIid,
        prop: None,
        payload: &[],
    };
    let n = encode_spinel_frame(&soft_reset, &mut out).expect("encode SoftResetIid");
    assert_eq!(&out[..n], &[0x90, 0x80, 0x78]);
    assert_eq!(decode_spinel_frame(&out[..n]), Ok(soft_reset));
}

#[test]
fn hdlc_lite_escaping_all_five_special_octets_and_all_256_bytes() {
    // draft-rquattle-spinel-unified-00.txt Appendix A.1.2:
    // Special octets: 0x7E (FLAG), 0x7D (ESC), 0x11 (XON), 0x13 (XOFF), 0xF8 (VENDOR)
    let specials = [HDLC_FLAG, HDLC_ESCAPE, HDLC_XON, HDLC_XOFF, HDLC_VENDOR];
    for b in 0u8..=255 {
        assert_eq!(
            needs_escape(b),
            specials.contains(&b),
            "needs_escape({b:#04x}) mismatch"
        );
    }

    // Encode a payload containing all 5 special octets and verify wire escape sequences.
    let mut wire = [0u8; 64];
    let n = encode_hdlc(&specials, &mut wire).expect("encode specials");
    assert_eq!(wire[0], HDLC_FLAG);
    assert_eq!(wire[n - 1], HDLC_FLAG);
    let inner = &wire[1..n - 1];
    // None of the 5 special bytes except HDLC_ESCAPE (introducing a pair) may appear unescaped;
    // specifically FLAG, XON, XOFF, VENDOR must NEVER appear anywhere inside `inner`.
    for &forbidden in &[HDLC_FLAG, HDLC_XON, HDLC_XOFF, HDLC_VENDOR] {
        assert!(
            !inner.contains(&forbidden),
            "unescaped special byte {forbidden:#04x} leaked into HDLC frame body"
        );
    }
    // Check exact escaped prefix for the 5 payload bytes:
    let expected_prefix: Vec<u8> = specials
        .iter()
        .flat_map(|&b| [HDLC_ESCAPE, b ^ HDLC_ESCAPE_XOR])
        .collect();
    assert_eq!(&inner[..expected_prefix.len()], expected_prefix.as_slice());

    // Roundtrip all 256 byte values through both `push_byte` and `push_slice`.
    let all_bytes: Vec<u8> = (0u8..=255).collect();
    let mut wire_all = vec![0u8; 600];
    let wn = encode_hdlc(&all_bytes, &mut wire_all).expect("encode all 256 bytes");

    let mut dec_byte = HdlcDecoder::<512>::new();
    let mut decoded_byte = None;
    for &b in &wire_all[..wn] {
        if let Some(res) = dec_byte.push_byte(b) {
            decoded_byte = Some(res.expect("push_byte decode").to_vec());
        }
    }
    assert_eq!(decoded_byte.as_deref(), Some(all_bytes.as_slice()));

    let mut dec_slice = HdlcDecoder::<512>::new();
    let (consumed, res) = dec_slice.push_slice(&wire_all[..wn]);
    assert_eq!(consumed, wn);
    assert_eq!(res.expect("frame").expect("ok"), all_bytes.as_slice());
}

#[test]
fn hdlc_lite_crc16_ccitt_every_single_bit_corruption_rejected_and_recovers() {
    let payload = [0x91, 0x03, 0x71, 0x05, 0x00, 0x41, 0x88, 0x01, 0x62, 0x1A];
    let mut good_wire = [0u8; 64];
    let gn = encode_hdlc(&payload, &mut good_wire).expect("encode good frame");

    // Flip every single bit in every unescaped byte (payload + 2-byte FCS) and re-frame
    // with the corrupted FCS/payload so we test pure CRC-16-CCITT error detection.
    let fcs = hdlc_fcs(&payload);
    let mut raw_with_fcs = payload.to_vec();
    raw_with_fcs.extend_from_slice(&fcs.to_le_bytes());

    let mut dec = HdlcDecoder::<128>::new();
    for byte_idx in 0..raw_with_fcs.len() {
        for bit in 0..8 {
            let mut corrupted = raw_with_fcs.clone();
            corrupted[byte_idx] ^= 1 << bit;

            // Manually wrap corrupted bytes with HDLC escaping (keeping corrupted FCS intact).
            let mut wire = Vec::with_capacity(corrupted.len() * 2 + 2);
            wire.push(HDLC_FLAG);
            for &b in &corrupted {
                if needs_escape(b) {
                    wire.push(HDLC_ESCAPE);
                    wire.push(b ^ HDLC_ESCAPE_XOR);
                } else {
                    wire.push(b);
                }
            }
            wire.push(HDLC_FLAG);

            let mut got = None;
            for &b in &wire {
                if let Some(r) = dec.push_byte(b) {
                    got = Some(r.map(|s| s.to_vec()));
                }
            }
            assert_eq!(
                got,
                Some(Err(SpinelError::InvalidFcs)),
                "single-bit flip at byte {byte_idx} bit {bit} must fail FCS"
            );

            // Immediately feed a valid frame to prove decoder recovers cleanly.
            let mut recovered = None;
            for &b in &good_wire[..gn] {
                if let Some(r) = dec.push_byte(b) {
                    recovered = Some(r.expect("recovery frame must succeed").to_vec());
                }
            }
            assert_eq!(recovered.as_deref(), Some(payload.as_slice()));
        }
    }
}

#[test]
fn hdlc_lite_consecutive_flags_truncation_escape_and_overflow_recovery() {
    let payload = [0x90, 0x06, 0x00, 0x72];
    let mut good = [0u8; 32];
    let gn = encode_hdlc(&payload, &mut good).expect("encode");

    let mut dec = HdlcDecoder::<16>::new();

    // 1. Consecutive 0x7E flags MUST NOT be treated as a framing error (RFC §A.1.2).
    for _ in 0..8 {
        assert!(dec.push_byte(HDLC_FLAG).is_none());
    }

    // 2. 1-byte frame before closing flag -> TooShort.
    assert!(dec.push_byte(0xAA).is_none());
    assert_eq!(dec.push_byte(HDLC_FLAG), Some(Err(SpinelError::TooShort)));

    // 3. Dangling escape byte before closing flag -> InvalidEscape.
    assert!(dec.push_byte(0x90).is_none());
    assert!(dec.push_byte(HDLC_ESCAPE).is_none());
    assert_eq!(
        dec.push_byte(HDLC_FLAG),
        Some(Err(SpinelError::InvalidEscape))
    );

    // 4. Overflow past capacity N=16 -> FrameTooLong, followed by clean recovery.
    for _ in 0..24 {
        assert!(dec.push_byte(0x42).is_none());
    }
    assert_eq!(
        dec.push_byte(HDLC_FLAG),
        Some(Err(SpinelError::FrameTooLong))
    );

    // 5. Valid frame immediately after all error conditions decodes cleanly.
    let (consumed, res) = dec.push_slice(&good[..gn]);
    assert_eq!(consumed, gn);
    assert_eq!(res.expect("frame").expect("valid"), &payload);
}

#[test]
fn crc16_ccitt_and_hdlc_fcs_standard_check_vectors_and_slice_equivalence() {
    // Standard CRC-16 check string "123456789":
    // - CRC-16/KERMIT (init 0x0000, final 0x0000, poly 0x8408): 0x2189
    // - HDLC PPP FCS-16 (CRC-16/X-25, init 0xFFFF, final ^0xFFFF): 0x906E, residue 0xF0B8
    let check = b"123456789";
    assert_eq!(crc16_ccitt_update_slice(0x0000, check), 0x2189);
    let fcs = hdlc_fcs(check);
    assert_eq!(fcs, 0x906E);

    let mut running = HDLC_FCS_INIT;
    for &b in check {
        running = hdlc_fcs_update(running, b);
    }
    for &b in &fcs.to_le_bytes() {
        running = hdlc_fcs_update(running, b);
    }
    assert_eq!(running, HDLC_FCS_GOOD);

    // Byte-by-byte vs slice-by-8 equivalence across lengths 0..=64.
    let data: Vec<u8> = (0u8..64)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    for len in 0..=64 {
        let mut by_byte = 0xFFFFu16;
        for &b in &data[..len] {
            by_byte = crc16_ccitt_update(by_byte, b);
        }
        let by_slice = crc16_ccitt_update_slice(0xFFFF, &data[..len]);
        assert_eq!(by_byte, by_slice, "slice-by-8 mismatch at len={len}");
    }
}

// ===========================================================================
// AREA 2: Spinel `StreamRaw` TX/RX Metadata & RSSI-to-LQI Curve
// ===========================================================================

#[test]
fn stream_raw_tx_codec_channels_11_to_26_and_partial_metadata_defaults() {
    let psdu = [0x61, 0x88, 0x01, 0x62, 0x1A, 0x00, 0x00, 0x34, 0x12];
    let mut buf = [0u8; 64];

    for ch in 11u8..=26 {
        let meta = StreamRawTxMeta {
            channel: ch,
            max_csma_backoffs: (ch - 11) % 6,
            max_frame_retries: ch % 4,
            csma_ca_enabled: ch % 2 == 0,
            is_header_updated: ch % 3 == 0,
            is_a_retransmit: ch % 5 == 0,
            is_security_processed: ch % 7 == 0,
            tx_delay_us: u32::from(ch) * 1_000,
            tx_delay_base_time_us: 0x1234_5678 + u32::from(ch),
        };
        let n = encode_stream_raw_tx(&psdu, &meta, &mut buf).expect("encode tx");
        assert_eq!(n, psdu.len() + STREAM_RAW_TX_META_OVERHEAD);
        let (dec_psdu, dec_meta) = decode_stream_raw_tx(&buf[..n]).expect("decode tx");
        assert_eq!(dec_psdu, &psdu);
        assert_eq!(dec_meta, meta);
    }

    // Partial trailing metadata: [ch] only -> defaults max_csma_backoffs=4, max_frame_retries=3, csma_ca_enabled=true.
    let mut short_ack = Vec::new();
    short_ack.extend_from_slice(&(psdu.len() as u16).to_le_bytes());
    short_ack.extend_from_slice(&psdu);
    short_ack.push(15);
    let (p1, m1) = decode_stream_raw_tx(&short_ack).expect("decode 1-byte meta");
    assert_eq!(p1, &psdu);
    assert_eq!(m1.channel, 15);
    assert_eq!(m1.max_csma_backoffs, 4);
    assert_eq!(m1.max_frame_retries, 3);
    assert!(m1.csma_ca_enabled);
    assert!(!m1.is_header_updated);
    assert!(!m1.is_a_retransmit);
    assert!(!m1.is_security_processed);
    assert_eq!(m1.tx_delay_us, 0);
    assert_eq!(m1.tx_delay_base_time_us, 0);

    // Partial trailing metadata: [ch, 4, 0] (no-ACK broadcast) -> max_frame_retries=0.
    let mut short_noack = short_ack.clone();
    short_noack.extend_from_slice(&[4, 0]);
    let (p2, m2) = decode_stream_raw_tx(&short_noack).expect("decode 3-byte meta");
    assert_eq!(p2, &psdu);
    assert_eq!(m2.channel, 15);
    assert_eq!(m2.max_csma_backoffs, 4);
    assert_eq!(m2.max_frame_retries, 0);
    assert!(m2.csma_ca_enabled);
}

#[test]
fn stream_raw_rx_codec_full_vs_compact_and_truncation_matrix() {
    let psdu = [0x41, 0x88, 0x22, 0x62, 0x1A, 0x00, 0x00, 0x01, 0x02];
    for &rx_err in &[0u8, 1, 127, 128, 255] {
        for &flags in &[
            0u16,
            SPINEL_MD_FLAG_TX,
            SPINEL_MD_FLAG_BAD_FCS,
            SPINEL_MD_FLAG_DUPE,
            SPINEL_MD_FLAG_ACKED_FP,
            SPINEL_MD_FLAG_ACKED_SEC,
            SPINEL_MD_FLAG_ACKED_FP | SPINEL_MD_FLAG_ACKED_SEC,
        ] {
            let meta = StreamRawRxMeta {
                rssi: -63,
                noise_floor: -98,
                flags,
                channel: 15,
                lqi: 180,
                timestamp_us: 0x0102_0304_0506_0708,
                rx_error: rx_err,
                ack_key_id: if (flags & SPINEL_MD_FLAG_ACKED_SEC) != 0 {
                    2
                } else {
                    0
                },
                ack_frame_counter: if (flags & SPINEL_MD_FLAG_ACKED_SEC) != 0 {
                    0xDEAD_BEEF
                } else {
                    0
                },
            };

            let mut full = [0u8; 128];
            let fn_len = encode_stream_raw_rx(&psdu, &meta, &mut full).expect("encode full rx");
            let err_extra = usize::from(rx_err >= 128);
            assert_eq!(fn_len, psdu.len() + STREAM_RAW_RX_META_OVERHEAD + err_extra);
            let (dp, dm) = decode_stream_raw_rx(&full[..fn_len]).expect("decode full rx");
            assert_eq!(dp, &psdu);
            assert_eq!(dm, meta);

            let mut compact = [0u8; 128];
            let cn_len =
                encode_stream_raw_rx_compact(&psdu, &meta, &mut compact).expect("encode compact");
            if (flags & SPINEL_MD_FLAG_ACKED_SEC) == 0 {
                assert_eq!(
                    cn_len,
                    psdu.len() + STREAM_RAW_RX_META_OVERHEAD_NO_ACK_SEC + err_extra
                );
            } else {
                assert_eq!(cn_len, fn_len);
            }
            let (cp, cm) = decode_stream_raw_rx(&compact[..cn_len]).expect("decode compact rx");
            assert_eq!(cp, &psdu);
            assert_eq!(cm, meta);
        }
    }

    // Systematic truncation at every byte offset below minimum required length must return TooShort.
    let meta = StreamRawRxMeta {
        rssi: -50,
        noise_floor: -95,
        flags: SPINEL_MD_FLAG_ACKED_SEC,
        channel: 15,
        lqi: 200,
        timestamp_us: 42,
        rx_error: 0,
        ack_key_id: 1,
        ack_frame_counter: 99,
    };
    let mut full = [0u8; 128];
    let n = encode_stream_raw_rx(&psdu, &meta, &mut full).expect("encode");
    // Valid stopping points for optional trailing structs: after t(C C X), after t(i), and full end.
    let valid_cutoffs = [psdu.len() + 2 + 6 + 10, psdu.len() + 2 + 6 + 10 + 3, n];
    for cut in 0..n {
        if valid_cutoffs.contains(&cut) {
            assert!(decode_stream_raw_rx(&full[..cut]).is_ok());
        } else {
            assert_eq!(
                decode_stream_raw_rx(&full[..cut]),
                Err(SpinelError::TooShort),
                "truncation at {cut} must return TooShort"
            );
        }
    }
}

#[test]
fn ncp_stream_raw_tx_mandatory_channel_byte_across_11_to_26() {
    for ch in [11u8, 12, 15, 20, 25, 26] {
        let mut ncp = build_ready_ncp(true, ch);
        add_router_device(&mut ncp, 0x1234, DEV1_IEEE);
        send_unicast_af(&mut ncp, 0x1234, 1, 0x00, 10_000);
        let spinel_frames = ncp.drain_spinel_tx();

        let tx_frame = spinel_frames
            .iter()
            .map(|raw| decode_spinel_frame(raw).expect("decode spinel"))
            .find(|f| f.cmd == SpinelCmd::PropValueSet && f.prop == Some(SpinelProp::StreamRaw))
            .expect("must emit StreamRaw TX");

        let (psdu, meta) = decode_stream_raw_tx(tx_frame.payload).expect("decode StreamRaw TX");
        assert!(
            psdu.len() >= 9,
            "PSDU on ch {ch} should be a full IEEE 802.15.4 frame"
        );
        assert_eq!(
            meta.channel, ch,
            "mandatory StreamRaw TX channel byte must match active channel {ch}"
        );
        // Verify raw wire tail is strictly non-empty (channel byte MUST be present per openthread-spinel.h)
        let psdu_len = u16::from_le_bytes([tx_frame.payload[0], tx_frame.payload[1]]) as usize;
        let trailing = &tx_frame.payload[2 + psdu_len..];
        assert!(
            !trailing.is_empty(),
            "StreamRaw TX metadata must include mandatory channel byte"
        );
        assert_eq!(trailing[0], ch);
    }
}

#[test]
fn ncp_stream_raw_tx_ack_req_emits_ch_vs_broadcast_emits_ch_4_0() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE);

    // 1. Unicast -> IEEE 802.15.4 MAC ack_request == true -> metadata MUST be `[ch]`.
    send_unicast_af(&mut ncp, 0x1234, 1, 0x00, 10_000);
    let uni_frames = ncp.drain_spinel_tx();
    let uni_sp = uni_frames
        .iter()
        .map(|r| decode_spinel_frame(r).unwrap())
        .find(|f| f.cmd == SpinelCmd::PropValueSet && f.prop == Some(SpinelProp::StreamRaw))
        .expect("unicast StreamRaw");
    let uni_psdu_len = u16::from_le_bytes([uni_sp.payload[0], uni_sp.payload[1]]) as usize;
    let uni_psdu = &uni_sp.payload[2..2 + uni_psdu_len];
    let uni_mac = parse_frame(uni_psdu).expect("parse unicast MAC");
    assert!(
        uni_mac.prefix.fcf.ack_request,
        "unicast MAC frame must set ack_req"
    );
    let uni_meta = &uni_sp.payload[2 + uni_psdu_len..];
    assert_eq!(
        uni_meta,
        &[
            TEST_CHANNEL,
            4,
            3,
            1,
            1,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            TEST_CHANNEL
        ],
        "ack_req=true StreamRaw TX metadata must be full 16-byte OT metadata with retries=3"
    );

    // Complete unicast TID so radio queue is clean.
    let _ = ncp.feed_spinel_frame(
        &encode_spinel_last_status_3byte(Iid::Zigbee, uni_sp.header.tid, 0, 0, 0),
        11_000,
    );
    let _ = ncp.drain_znp_tx();

    // 2. Broadcast (0xFFFD) -> IEEE 802.15.4 MAC ack_request == false -> metadata MUST be `[ch, 4, 0]`.
    send_unicast_af(&mut ncp, 0xFFFD, 2, 0x00, 20_000);
    let bcast_frames = ncp.drain_spinel_tx();
    let bcast_sp = bcast_frames
        .iter()
        .map(|r| decode_spinel_frame(r).unwrap())
        .find(|f| f.cmd == SpinelCmd::PropValueSet && f.prop == Some(SpinelProp::StreamRaw))
        .expect("broadcast StreamRaw");
    let bcast_psdu_len = u16::from_le_bytes([bcast_sp.payload[0], bcast_sp.payload[1]]) as usize;
    let bcast_psdu = &bcast_sp.payload[2..2 + bcast_psdu_len];
    let bcast_mac = parse_frame(bcast_psdu).expect("parse broadcast MAC");
    assert!(
        !bcast_mac.prefix.fcf.ack_request,
        "broadcast MAC frame must clear ack_req"
    );
    let bcast_meta = &bcast_sp.payload[2 + bcast_psdu_len..];
    assert_eq!(
        bcast_meta,
        &[
            TEST_CHANNEL,
            4,
            0,
            1,
            1,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            TEST_CHANNEL
        ],
        "ack_req=false StreamRaw TX metadata must be full 16-byte OT metadata with retries=0"
    );
}

#[test]
fn rssi_to_zigbee_lqi_exhaustive_i8_range_and_fallbacks() {
    // Fallback sentinels: i8::MIN (-128) and i8::MAX (+127) must return raw_lqi untouched.
    for &raw_lqi in &[0u8, 1, 42, 127, 128, 200, 255] {
        assert_eq!(
            rssi_to_zigbee_lqi(i8::MIN, raw_lqi),
            raw_lqi,
            "RSSI -128 must fall back to raw_lqi={raw_lqi}"
        );
        assert_eq!(
            rssi_to_zigbee_lqi(i8::MAX, raw_lqi),
            raw_lqi,
            "RSSI +127 must fall back to raw_lqi={raw_lqi}"
        );
    }

    // Clamp below -90 dBm -> 0
    for r in -127i8..=-90i8 {
        assert_eq!(
            rssi_to_zigbee_lqi(r, 123),
            0,
            "RSSI {r} dBm must clamp to 0"
        );
    }

    // Clamp above -45 dBm (up to +126, including 0 dBm) -> 255
    for r in -45i8..=126i8 {
        assert_eq!(
            rssi_to_zigbee_lqi(r, 123),
            255,
            "RSSI {r} dBm must clamp to 255"
        );
    }
    assert_eq!(rssi_to_zigbee_lqi(0, 77), 255);

    // Strictly monotonic linear ramp across -90..=-45 dBm
    let mut prev = 0u8;
    for r in -90i8..=-45i8 {
        let lqi = rssi_to_zigbee_lqi(r, 99);
        assert!(
            lqi >= prev,
            "LQI must be monotonically non-decreasing: rssi={r} gave {lqi} < {prev}"
        );
        prev = lqi;
    }
    assert_eq!(rssi_to_zigbee_lqi(-90, 99), 0);
    assert_eq!(rssi_to_zigbee_lqi(-45, 99), 255);
    // Midpoint check: (-68 + 90) * 255 / 45 ~= 125, (-67 + 90) * 255 / 45 ~= 130
    assert!((120..=130).contains(&rssi_to_zigbee_lqi(-68, 0)));
    assert!((126..=135).contains(&rssi_to_zigbee_lqi(-67, 0)));
}

#[test]
fn ncp_stream_raw_rx_rssi_lqi_fallback_and_flag_filtering_e2e() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE);

    let cases: &[(i8, u8, u8)] = &[
        (-90, 111, 0),
        (-45, 111, 255),
        (0, 111, 255),
        (-68, 111, rssi_to_zigbee_lqi(-68, 111)),
        (-128, 177, 177), // RSSI absent -> fallback to meta.lqi
        (127, 99, 99),    // RSSI invalid -> fallback to meta.lqi
    ];

    let mut nwk_fc = 10u32;
    let mut seq = 2u8;
    for &(rssi, raw_lqi, expected_lqi) in cases {
        let psdu = build_encrypted_zcl_psdu(
            TEST_PAN_ID,
            0x1234,
            DEV1_IEEE,
            nwk_fc,
            seq,
            seq,
            &[0x18, seq, 0x0A, 0x00, 0x00, 0x10, 0x01],
        );
        let meta = StreamRawRxMeta {
            rssi,
            noise_floor: -95,
            flags: 0,
            channel: TEST_CHANNEL,
            lqi: raw_lqi,
            timestamp_us: 100_000 + u64::from(seq) * 1_000,
            rx_error: 0,
            ack_key_id: 0,
            ack_frame_counter: 0,
        };
        let sp = wrap_stream_raw_rx(&psdu, Some(&meta));
        let _ = ncp
            .feed_spinel_frame(&sp, 100_000 + u64::from(seq) * 1_000)
            .expect("feed valid StreamRaw RX");
        let msgs = extract_af_incoming(&ncp.drain_znp_tx());
        assert_eq!(msgs.len(), 1, "expected 1 AF_INCOMING_MSG for rssi={rssi}");
        assert_eq!(
            msgs[0].link_quality, expected_lqi,
            "LQI mismatch for rssi={rssi}, raw_lqi={raw_lqi}"
        );
        nwk_fc += 1;
        seq += 1;
    }

    // BAD_FCS and TX-loopback flags MUST be dropped before reaching AF_INCOMING_MSG.
    for &drop_flag in &[SPINEL_MD_FLAG_BAD_FCS, SPINEL_MD_FLAG_TX] {
        let psdu = build_encrypted_zcl_psdu(
            TEST_PAN_ID,
            0x1234,
            DEV1_IEEE,
            nwk_fc,
            seq,
            seq,
            &[0x18, seq, 0x0A, 0x00, 0x00, 0x10, 0x01],
        );
        let meta = StreamRawRxMeta {
            rssi: -50,
            noise_floor: -95,
            flags: drop_flag,
            channel: TEST_CHANNEL,
            lqi: 220,
            timestamp_us: 200_000,
            rx_error: 0,
            ack_key_id: 0,
            ack_frame_counter: 0,
        };
        let sp = wrap_stream_raw_rx(&psdu, Some(&meta));
        let ev = ncp.feed_spinel_frame(&sp, 200_000).expect("flag filter");
        assert!(
            ev.is_none(),
            "frame with flag {drop_flag:#06x} must be dropped"
        );
        assert!(extract_af_incoming(&ncp.drain_znp_tx()).is_empty());
        nwk_fc += 1;
        seq += 1;
    }

    // Bare PSDU without StreamRaw metadata -> default LQI (200).
    let bare_psdu = build_encrypted_zcl_psdu(
        TEST_PAN_ID,
        0x1234,
        DEV1_IEEE,
        nwk_fc,
        seq,
        seq,
        &[0x18, seq, 0x0A, 0x00, 0x00, 0x10, 0x01],
    );
    let bare_sp = wrap_stream_raw_rx(&bare_psdu, None);
    let _ = ncp.feed_spinel_frame(&bare_sp, 300_000).expect("bare psdu");
    let msgs = extract_af_incoming(&ncp.drain_znp_tx());
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].link_quality, 200);
}

#[test]
fn ncp_feed_spinel_wrong_iid_rejected_for_thread_control_reserved() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    for iid in [Iid::Thread, Iid::Control, Iid::Reserved] {
        let frame = encode_spinel_last_status(iid, 1, SPINEL_STATUS_OK);
        let res = ncp.feed_spinel_frame(&frame, 50_000);
        assert_eq!(res, Err(HostError::WrongIid(iid)));
    }
}

// ===========================================================================
// AREA 3: Spinel TID & `PROP_LAST_STATUS` Matrix
// ===========================================================================

#[test]
fn spinel_tid_zero_on_all_init_and_mac_src_match_control_frames() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(true);
    form_ncp_on_channel(&mut ncp, TEST_CHANNEL, TEST_PAN_ID, 1_000);

    // 1. All init_spinel_frames emitted during FormNetwork must have IID=Zigbee and TID=0.
    let init_raw = ncp.drain_spinel_tx();
    assert!(
        !init_raw.is_empty(),
        "FormNetwork must emit Spinel init frames"
    );
    let mut saw_src_match_en = false;
    for raw in &init_raw {
        let sp = decode_spinel_frame(raw).expect("decode init spinel");
        assert_eq!(sp.header.iid, Iid::Zigbee);
        assert_eq!(
            sp.header.tid, 0,
            "control/init frame {:?}/{:?} must carry TID=0",
            sp.cmd, sp.prop
        );
        if sp.prop == Some(SpinelProp::MacSrcMatchEnabled) {
            saw_src_match_en = true;
        }
    }
    assert!(saw_src_match_en, "init must enable MacSrcMatchEnabled");

    // 2. Host::init_spinel_frames() directly also carries TID=0 on every frame.
    let direct_init = ncp.host_mut().expect("host").init_spinel_frames();
    assert!(!direct_init.is_empty());
    for raw in &direct_init {
        let sp = decode_spinel_frame(raw).expect("decode direct init");
        assert_eq!(sp.header.iid, Iid::Zigbee);
        assert_eq!(sp.header.tid, 0);
    }

    // 3. MacSrcMatch* control frames when queueing indirect frame for a sleepy end device carry TID=0.
    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x2222, DEV2_IEEE, None);
    ncp.host_mut()
        .unwrap()
        .mark_backup_end_device(0x2222, false);
    send_unicast_af(&mut ncp, 0x2222, 7, 0x00, 10_000);
    let sed_frames = ncp.drain_spinel_tx();
    let src_match_frames: Vec<_> = sed_frames
        .iter()
        .map(|r| decode_spinel_frame(r).unwrap())
        .filter(|f| {
            matches!(
                f.prop,
                Some(
                    SpinelProp::MacSrcMatchEnabled
                        | SpinelProp::MacSrcMatchShortEntries
                        | SpinelProp::MacSrcMatchExtEntries
                )
            )
        })
        .collect();
    assert!(
        !src_match_frames.is_empty(),
        "queueing indirect frame for SED must emit MacSrcMatch* frames"
    );
    for f in src_match_frames {
        assert_eq!(f.header.tid, 0, "MacSrcMatch* frame must use TID=0");
    }
}

#[test]
fn spinel_tid_zero_on_untracked_bare_mode() {
    // Bare mode (ot_stream_raw_meta = false): untracked StreamRaw frames should use TID=0.
    let mut bare_ncp = build_ready_ncp(false, TEST_CHANNEL);
    add_router_device(&mut bare_ncp, 0x1234, DEV1_IEEE);
    send_unicast_af(&mut bare_ncp, 0x1234, 1, 0x00, 10_000);
    let bare_sp: Vec<_> = bare_ncp
        .drain_spinel_tx()
        .into_iter()
        .filter_map(|r| {
            let f = decode_spinel_frame(&r).ok()?;
            (f.prop == Some(SpinelProp::StreamRaw)).then_some(f.header.tid)
        })
        .collect();
    assert!(!bare_sp.is_empty());
    assert!(
        bare_sp.iter().all(|&tid| tid == 0),
        "untracked bare StreamRaw frames must use TID=0, got {bare_sp:?}"
    );
}

#[test]
fn spinel_tid_1_to_15_wraparound_in_ot_mode() {
    // OT StreamRaw mode: TIDs allocate strictly in 1..=15 and wrap 15 -> 1 (never 0).
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE);
    let mut seen_tids = Vec::new();
    for i in 0u8..20 {
        let now = 50_000 + u64::from(i) * 50_000;
        // Use Basic cluster (0x0000) so StormShaper does not coalesce repeated commands.
        ncp.feed_znp_bytes(
            &AfDataRequest {
                dst_addr: 0x1234,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: 0x0000,
                trans_id: i.wrapping_add(1),
                options: 0x00,
                radius: 30,
                data: vec![0x00, i, 0x00, 0x00, 0x00],
            }
            .to_frame()
            .encode(),
            now,
        );
        let frames = ncp.drain_spinel_tx();
        let tid = frames
            .iter()
            .filter_map(|r| {
                let f = decode_spinel_frame(r).ok()?;
                (f.cmd == SpinelCmd::PropValueSet && f.prop == Some(SpinelProp::StreamRaw))
                    .then_some(f.header.tid)
            })
            .next()
            .expect("StreamRaw TX frame");
        assert!(
            (1..=15).contains(&tid),
            "tracked StreamRaw TID must be in 1..=15, got {tid}"
        );
        seen_tids.push(tid);
        // Acknowledge with 3-byte TX-done LAST_STATUS(OK) so TID is freed for wraparound test.
        let _ = ncp.feed_spinel_frame(
            &encode_spinel_last_status_3byte(Iid::Zigbee, tid, 0, 0, 0),
            now + 1_000,
        );
        let _ = ncp.drain_znp_tx();
    }
    // Check all 15 distinct TIDs were visited and wraparound occurred cleanly.
    let unique: BTreeSet<u8> = seen_tids.iter().copied().collect();
    assert_eq!(
        unique.len(),
        15,
        "all 15 TIDs 1..=15 should be cycled: {seen_tids:?}"
    );
    assert!(!unique.contains(&0));
}

#[test]
fn spinel_tid_15_cap_shaper_pause_and_interpan_buffer_full() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    // Register 20 distinct router destinations so StormShaper does not coalesce them.
    for i in 0u16..20 {
        add_router_device(&mut ncp, 0x1000 + i, DEV1_IEEE + u64::from(i));
    }

    // Send 18 unicast frames spaced by 30ms WITHOUT returning PROP_LAST_STATUS so in-flight TIDs saturate.
    let mut in_flight_tids = Vec::new();
    for i in 0u16..18 {
        let now = 50_000 + u64::from(i) * 30_000;
        send_unicast_af(&mut ncp, 0x1000 + i, (i as u8) + 1, 0x00, now);
        for raw in ncp.drain_spinel_tx() {
            if let Ok(sp) = decode_spinel_frame(&raw) {
                if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw) {
                    in_flight_tids.push(sp.header.tid);
                }
            }
        }
    }

    // Every in-flight TID must be unique and in 1..=15; StormShaper must pause around <= 13
    // and MUST NEVER exceed 15 simultaneous occupied TIDs or reuse an occupied TID.
    let unique_count = in_flight_tids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .len();
    assert_eq!(
        unique_count,
        in_flight_tids.len(),
        "must never reuse an occupied TID while in-flight: {in_flight_tids:?}"
    );
    assert!(
        in_flight_tids.len() <= 14,
        "StormShaper should pause flushing at <= 14 occupied TIDs (enters at <= 13, pauses at 14) to reserve headroom, got {}",
        in_flight_tids.len()
    );

    // Register Inter-PAN endpoint 12 and fill remaining TID slots up to 15 using Inter-PAN AF_DATA_REQUEST_EXT.
    ncp.feed_znp_bytes(
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Reg.as_u8(),
            data: [12, 0, 0, 0],
            data_len: 1,
        }
        .to_frame()
        .encode(),
        600_000,
    );
    ncp.feed_znp_bytes(
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [TEST_CHANNEL, 0, 0, 0],
            data_len: 1,
        }
        .to_frame()
        .encode(),
        610_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    let mut saw_buffer_full = false;
    for k in 0u8..10 {
        let now = 620_000 + u64::from(k) * 5_000;
        let req = AfDataRequestExt {
            dst_addr_mode: 0x02, // 16-bit short broadcast
            dst_addr: [0xFF, 0xFF, 0, 0, 0, 0, 0, 0],
            dst_endpoint: 0xFE,
            dst_pan_id: 0xFFFF,
            src_endpoint: 12,
            cluster_id: 0x1000, // Touchlink
            trans_id: 50 + k,
            options: 0x00,
            radius: 1,
            data: vec![0x11, k, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05],
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), now);
        let znp_rsp = decode_znp_frames(&ncp.drain_znp_tx());
        for raw in ncp.drain_spinel_tx() {
            if let Ok(sp) = decode_spinel_frame(&raw) {
                if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw) {
                    assert!(
                        !in_flight_tids.contains(&sp.header.tid),
                        "Inter-PAN collided with occupied TID {}",
                        sp.header.tid
                    );
                    in_flight_tids.push(sp.header.tid);
                }
            }
        }
        if znp_rsp.iter().any(|f| {
            f.subsys == MtSubsys::Af
                && ((f.cmd_type == MtCmdType::Srsp && f.cmd1 == af_cmd::DATA_REQUEST_EXT)
                    || (f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM))
                && f.payload.first() == Some(&ZnpStatus::BufferFull.as_u8())
        }) {
            saw_buffer_full = true;
            break;
        }
    }
    assert_eq!(
        in_flight_tids.len(),
        15,
        "should have saturated all 15 TIDs before rejecting Inter-PAN"
    );
    assert!(
        saw_buffer_full,
        "Inter-PAN TX when all 15 TIDs are occupied must return ZnpStatus::BufferFull (0x11)"
    );
}

#[test]
fn spinel_tid_15_cap_interpan_returns_buffer_full_at_15() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    for i in 0u16..20 {
        add_router_device(&mut ncp, 0x1000 + i, DEV1_IEEE + u64::from(i));
    }

    let mut in_flight_tids = Vec::new();
    for i in 0u16..18 {
        let now = 50_000 + u64::from(i) * 30_000;
        send_unicast_af(&mut ncp, 0x1000 + i, (i as u8) + 1, 0x00, now);
        for raw in ncp.drain_spinel_tx() {
            if let Ok(sp) = decode_spinel_frame(&raw) {
                if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw) {
                    in_flight_tids.push(sp.header.tid);
                }
            }
        }
    }
    assert!(in_flight_tids.len() <= 15);

    ncp.feed_znp_bytes(
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Reg.as_u8(),
            data: [12, 0, 0, 0],
            data_len: 1,
        }
        .to_frame()
        .encode(),
        600_000,
    );
    ncp.feed_znp_bytes(
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [TEST_CHANNEL, 0, 0, 0],
            data_len: 1,
        }
        .to_frame()
        .encode(),
        610_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    let mut saw_buffer_full = false;
    for k in 0u8..10 {
        let now = 620_000 + u64::from(k) * 5_000;
        let req = AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [0xFF, 0xFF, 0, 0, 0, 0, 0, 0],
            dst_endpoint: 0xFE,
            dst_pan_id: 0xFFFF,
            src_endpoint: 12,
            cluster_id: 0x1000,
            trans_id: 50 + k,
            options: 0x00,
            radius: 1,
            data: vec![0x11, k, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05],
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), now);
        let znp_rsp = decode_znp_frames(&ncp.drain_znp_tx());
        for raw in ncp.drain_spinel_tx() {
            if let Ok(sp) = decode_spinel_frame(&raw) {
                if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw) {
                    assert!(
                        !in_flight_tids.contains(&sp.header.tid),
                        "Inter-PAN collided with occupied TID {}",
                        sp.header.tid
                    );
                    in_flight_tids.push(sp.header.tid);
                }
            }
        }
        if znp_rsp.iter().any(|f| {
            f.subsys == MtSubsys::Af
                && ((f.cmd_type == MtCmdType::Srsp && f.cmd1 == af_cmd::DATA_REQUEST_EXT)
                    || (f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM))
                && f.payload.first() == Some(&ZnpStatus::BufferFull.as_u8())
        }) {
            saw_buffer_full = true;
            break;
        }
    }
    assert_eq!(in_flight_tids.len(), 15);
    assert!(
        saw_buffer_full,
        "Inter-PAN TX when all 15 TIDs are occupied must return ZnpStatus::BufferFull (0x11)"
    );
}

#[test]
fn spinel_last_status_matrix_1byte_vs_3byte_error_codes_non_ack_af() {
    // Table-driven matrix over Spinel status codes 0, 1, 3, 5, 14, 15, 16, 17, 18
    // testing BOTH 1-byte `[status]` and 3-byte `[status, 0, 0]` encodings in OT StreamRaw mode.
    let matrix: &[(u8, ZnpStatus)] = &[
        (SPINEL_STATUS_OK as u8, ZnpStatus::Success),
        (SPINEL_STATUS_NO_ACK as u8, ZnpStatus::MacNoAck),
        (
            SPINEL_STATUS_CCA_FAILURE as u8,
            ZnpStatus::MacChannelAccessFailure,
        ),
        (
            SPINEL_STATUS_DROPPED as u8,
            ZnpStatus::MacChannelAccessFailure,
        ),
        (SPINEL_STATUS_FAILURE as u8, ZnpStatus::Failure),
        (SPINEL_STATUS_INVALID_ARGUMENT as u8, ZnpStatus::Failure),
        (SPINEL_STATUS_INVALID_COMMAND as u8, ZnpStatus::Failure),
        (SPINEL_STATUS_EMPTY as u8, ZnpStatus::Failure),
        (SPINEL_STATUS_CMD_TOO_BIG as u8, ZnpStatus::Failure),
    ];

    // Part A: 3-byte TX-done `[status, 0, 0]` resolves ALL statuses including OK (0).
    for &(spinel_status, expected_znp) in matrix {
        let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
        add_router_device(&mut ncp, 0x1234, DEV1_IEEE);

        send_unicast_af(&mut ncp, 0x1234, 42, 0x00, 10_000);
        let _ = ncp.drain_znp_tx();
        let tid = ncp
            .drain_spinel_tx()
            .iter()
            .filter_map(|r| {
                let f = decode_spinel_frame(r).ok()?;
                (f.prop == Some(SpinelProp::StreamRaw)).then_some(f.header.tid)
            })
            .next()
            .expect("StreamRaw TX");
        assert_ne!(tid, 0);

        let _ = ncp
            .feed_spinel_frame(
                &encode_spinel_last_status_3byte(Iid::Zigbee, tid, spinel_status, 0, 0),
                12_000,
            )
            .expect("feed 3-byte LAST_STATUS");

        let confirms = extract_af_confirms(&ncp.drain_znp_tx());
        assert_eq!(
            confirms.len(),
            1,
            "3-byte status {spinel_status} must emit exactly 1 AF_DATA_CONFIRM"
        );
        assert_eq!(confirms[0].trans_id, 42);
        assert_eq!(confirms[0].endpoint, 1);
        assert_eq!(
            confirms[0].status,
            expected_znp.as_u8(),
            "3-byte Spinel status {spinel_status} mapped to {:#04x}, expected {expected_znp:?}",
            confirms[0].status
        );
    }

    // Part B: 1-byte `[status]` in OT StreamRaw mode:
    // - OK (0) is an intermediate ack and does NOT resolve TX until 3-byte TX-done arrives.
    // - All error statuses (1, 3, 5, 14, 15, 16, 17, 18) resolve immediately even as 1-byte!
    for &(spinel_status, expected_znp) in matrix {
        let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
        add_router_device(&mut ncp, 0x1234, DEV1_IEEE);

        send_unicast_af(&mut ncp, 0x1234, 43, 0x00, 10_000);
        let _ = ncp.drain_znp_tx();
        let tid = ncp
            .drain_spinel_tx()
            .iter()
            .filter_map(|r| {
                let f = decode_spinel_frame(r).ok()?;
                (f.prop == Some(SpinelProp::StreamRaw)).then_some(f.header.tid)
            })
            .next()
            .expect("StreamRaw TX");

        let _ = ncp
            .feed_spinel_frame(
                &encode_spinel_last_status(Iid::Zigbee, tid, u32::from(spinel_status)),
                12_000,
            )
            .expect("feed 1-byte LAST_STATUS");
        let confirms = extract_af_confirms(&ncp.drain_znp_tx());
        if spinel_status == 0 {
            assert!(
                confirms.is_empty(),
                "1-byte LAST_STATUS(OK) in OT mode must NOT prematurely resolve TX"
            );
            // Following 3-byte TX-done MUST resolve it with Success.
            let _ = ncp.feed_spinel_frame(
                &encode_spinel_last_status_3byte(Iid::Zigbee, tid, 0, 0, 0),
                13_000,
            );
            let done = extract_af_confirms(&ncp.drain_znp_tx());
            assert_eq!(done.len(), 1);
            assert_eq!(done[0].status, ZnpStatus::Success.as_u8());
        } else {
            assert_eq!(
                confirms.len(),
                1,
                "1-byte error status {spinel_status} must resolve immediately"
            );
            assert_eq!(confirms[0].status, expected_znp.as_u8());
        }
    }
}

#[test]
fn spinel_last_status_3byte_uint21_encoded_status_codes_handled_cleanly() {
    // Vendor / stack-native / experimental Spinel status codes encoded as 2-byte and 3-byte uint21
    // (per openthread-spinel.h: VENDOR 15360..16384, STACK_NATIVE 16384..81920, EXPERIMENTAL 2000000..2097151).
    let multibyte_statuses: &[u32] = &[128, 1_337, 15_360, 16_384, 65_535, 2_000_000, MAX_UINT21];

    for &status in multibyte_statuses {
        let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
        add_router_device(&mut ncp, 0x1234, DEV1_IEEE);

        send_unicast_af(&mut ncp, 0x1234, 77, 0x00, 10_000);
        let _ = ncp.drain_znp_tx();
        let tid = ncp
            .drain_spinel_tx()
            .iter()
            .filter_map(|r| {
                let f = decode_spinel_frame(r).ok()?;
                (f.prop == Some(SpinelProp::StreamRaw)).then_some(f.header.tid)
            })
            .next()
            .expect("StreamRaw TX");

        let frame = encode_spinel_last_status(Iid::Zigbee, tid, status);
        let _ = ncp
            .feed_spinel_frame(&frame, 12_000)
            .expect("3-byte LAST_STATUS must decode cleanly");

        let confirms = extract_af_confirms(&ncp.drain_znp_tx());
        assert_eq!(
            confirms.len(),
            1,
            "multi-byte status {status} must resolve in-flight TID and emit AF_DATA_CONFIRM"
        );
        assert_ne!(
            confirms[0].status,
            ZnpStatus::Success.as_u8(),
            "non-zero multi-byte status {status} must NOT report Success"
        );
    }
}

#[test]
fn spinel_last_status_no_ack_does_not_abort_af_ack_request_on_first_attempt() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE);

    // Send unicast AF_DATA_REQUEST with AF_ACK_REQUEST (0x10).
    send_unicast_af(&mut ncp, 0x1234, 55, 0x10, 10_000);
    let _ = ncp.drain_znp_tx();
    let tid = ncp
        .drain_spinel_tx()
        .iter()
        .filter_map(|r| {
            let f = decode_spinel_frame(r).ok()?;
            (f.prop == Some(SpinelProp::StreamRaw)).then_some(f.header.tid)
        })
        .next()
        .expect("StreamRaw TX");

    // First attempt gets MAC NO_ACK (17). Because AF_ACK_REQUEST is set, NCP MUST NOT
    // immediately abort with AF_DATA_CONFIRM(MacNoAck) – APS retry layer owns retries.
    let _ = ncp
        .feed_spinel_frame(
            &encode_spinel_last_status(Iid::Zigbee, tid, SPINEL_STATUS_NO_ACK),
            12_000,
        )
        .expect("feed NO_ACK");
    let confirms = extract_af_confirms(&ncp.drain_znp_tx());
    assert!(
        confirms.is_empty(),
        "AF_ACK_REQUEST must NOT emit AF_DATA_CONFIRM on first MAC NO_ACK; got {confirms:?}"
    );

    // Advance past APS retry exhaustion + PendingAfConfirm timeout -> must eventually fail with ApsNoAck (0xB7).
    let mut all_confirms = Vec::new();
    for step in 1u64..=20 {
        let t = 12_000 + step * 1_000_000;
        ncp.tick(t);
        // Acknowledge any retransmissions with NO_ACK too.
        for raw in ncp.drain_spinel_tx() {
            if let Ok(sp) = decode_spinel_frame(&raw) {
                if sp.prop == Some(SpinelProp::StreamRaw) && sp.header.tid != 0 {
                    let _ = ncp.feed_spinel_frame(
                        &encode_spinel_last_status(
                            Iid::Zigbee,
                            sp.header.tid,
                            SPINEL_STATUS_NO_ACK,
                        ),
                        t + 5_000,
                    );
                }
            }
        }
        all_confirms.extend(extract_af_confirms(&ncp.drain_znp_tx()));
    }
    assert_eq!(
        all_confirms.len(),
        1,
        "should emit exactly one terminal AF_DATA_CONFIRM after retry exhaustion"
    );
    assert_eq!(all_confirms[0].trans_id, 55);
    assert_eq!(
        all_confirms[0].status,
        ZnpStatus::ApsNoAck.as_u8(),
        "AF_ACK_REQUEST exhaustion must report ZnpStatus::ApsNoAck (0xB7)"
    );
}

#[test]
fn spinel_last_status_tid_zero_and_unmatched_tid_ignored_without_spurious_confirm() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE);

    send_unicast_af(&mut ncp, 0x1234, 9, 0x00, 10_000);
    let _ = ncp.drain_znp_tx();
    let tid = ncp
        .drain_spinel_tx()
        .iter()
        .filter_map(|r| {
            let f = decode_spinel_frame(r).ok()?;
            (f.prop == Some(SpinelProp::StreamRaw)).then_some(f.header.tid)
        })
        .next()
        .expect("StreamRaw TX");

    // Non-reset LAST_STATUS with TID=0 or an unmatched TID must emit no AF_DATA_CONFIRM
    // and must leave the real in-flight TID intact.
    let other_tid = if tid == 1 { 2 } else { 1 };
    for &(t, st) in &[
        (0u8, SPINEL_STATUS_OK),
        (0, SPINEL_STATUS_NO_ACK),
        (0, SPINEL_STATUS_CCA_FAILURE),
        (other_tid, SPINEL_STATUS_OK),
        (other_tid, SPINEL_STATUS_NO_ACK),
    ] {
        let _ = ncp
            .feed_spinel_frame(&encode_spinel_last_status(Iid::Zigbee, t, st), 11_000)
            .expect("feed ignored LAST_STATUS");
        assert!(
            extract_af_confirms(&ncp.drain_znp_tx()).is_empty(),
            "spurious confirm for tid={t} status={st}"
        );
    }

    // Now acknowledge the real TID with 3-byte TX-done OK -> must still deliver Success!
    let _ = ncp
        .feed_spinel_frame(
            &encode_spinel_last_status_3byte(Iid::Zigbee, tid, 0, 0, 0),
            12_000,
        )
        .expect("feed real LAST_STATUS");
    let confirms = extract_af_confirms(&ncp.drain_znp_tx());
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].trans_id, 9);
    assert_eq!(confirms[0].status, ZnpStatus::Success.as_u8());
}

#[test]
fn spinel_tx_confirm_timeout_reclaims_leaked_tid_after_2s() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE);

    send_unicast_af(&mut ncp, 0x1234, 33, 0x00, 10_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Before 2 seconds: still pending, no confirm.
    ncp.tick(1_500_000);
    assert!(extract_af_confirms(&ncp.drain_znp_tx()).is_empty());

    // After 2 seconds (> SPINEL_TX_CONFIRM_TIMEOUT_US): reclaimed with failure confirm.
    ncp.tick(2_500_000);
    let confirms = extract_af_confirms(&ncp.drain_znp_tx());
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].trans_id, 33);
    assert_eq!(
        confirms[0].status,
        ZnpStatus::MacChannelAccessFailure.as_u8()
    );
}

// ===========================================================================
// AREA 4: MG24 Unsolicited Reset (112..=120), `on_host_disconnect`, `PhyTxPower`
// ===========================================================================

#[test]
fn mg24_unsolicited_reset_all_nine_codes_112_to_120_trigger_full_recovery() {
    for reset_code in SPINEL_STATUS_RESET_POWER_ON..=SPINEL_STATUS_RESET_WATCHDOG {
        let mut ncp = build_ready_ncp(true, TEST_CHANNEL);

        let ev = ncp
            .feed_spinel_frame(
                &encode_spinel_last_status(Iid::Zigbee, 0, reset_code),
                50_000,
            )
            .expect("feed reset status");
        assert!(
            matches!(
                ev,
                Some(HostEvent::SpinelControl {
                    cmd: SpinelCmd::PropValueIs,
                    prop: Some(SpinelProp::LastStatus),
                })
            ),
            "reset code {reset_code} must return HostEvent::SpinelControl"
        );

        let recovery_raw = ncp.drain_spinel_tx();
        let recovery: Vec<_> = recovery_raw
            .iter()
            .map(|r| decode_spinel_frame(r).expect("decode recovery frame"))
            .collect();
        let props: Vec<SpinelProp> = recovery.iter().filter_map(|f| f.prop).collect();
        for required in [
            SpinelProp::PhyEnabled,
            SpinelProp::PhyChan,
            SpinelProp::Mac154PanId,
            SpinelProp::Mac154Saddr,
            SpinelProp::Mac154Laddr,
            SpinelProp::MacRawStreamEnabled,
            SpinelProp::MacSrcMatchEnabled,
        ] {
            assert!(
                props.contains(&required),
                "reset code {reset_code} recovery missing {required:?}; emitted {props:?}"
            );
        }
        // Every recovery control frame MUST carry TID=0.
        for f in &recovery {
            assert_eq!(
                f.header.tid, 0,
                "recovery frame {:?} for reset {reset_code} must carry TID=0",
                f.prop
            );
        }
    }
}

#[test]
fn mg24_non_reset_boundary_statuses_111_and_121_do_not_trigger_recovery() {
    for &status in &[111u32, 121] {
        let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
        let _ = ncp.feed_spinel_frame(&encode_spinel_last_status(Iid::Zigbee, 0, status), 50_000);
        let emitted = ncp.drain_spinel_tx();
        assert!(
            emitted.is_empty(),
            "status {status} is outside 112..=120 and must NOT emit recovery frames, got {} frames",
            emitted.len()
        );
    }
}

#[test]
fn mg24_reset_drains_pending_spinel_tx_and_non_ack_af_confirms_with_cca_failure() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    for i in 0u16..16 {
        add_router_device(&mut ncp, 0x2000 + i, DEV1_IEEE + u64::from(i));
    }

    // Queue 16 non-ACK unicast AF frames: some go directly into `pending_spinel_tx`
    // (in-flight TIDs) and the remaining overflow stay in `pending_non_ack_af_confirms`.
    for i in 0u16..16 {
        send_unicast_af(
            &mut ncp,
            0x2000 + i,
            (i as u8) + 1,
            0x00,
            10_000 + u64::from(i) * 100,
        );
    }
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Inject unsolicited MG24 watchdog reset (120).
    let _ = ncp
        .feed_spinel_frame(
            &encode_spinel_last_status(Iid::Zigbee, 0, SPINEL_STATUS_RESET_WATCHDOG),
            30_000,
        )
        .expect("feed watchdog reset");
    let _ = ncp.drain_spinel_tx();

    let confirms = extract_af_confirms(&ncp.drain_znp_tx());
    assert_eq!(
        confirms.len(),
        16,
        "MG24 reset must drain ALL 16 pending_spinel_tx + pending_non_ack_af_confirms"
    );
    let mut seen_tids = BTreeSet::new();
    for c in &confirms {
        assert_eq!(
            c.status,
            ZnpStatus::MacChannelAccessFailure.as_u8(),
            "drained confirm trans_id={} must report MacChannelAccessFailure (0xE1)",
            c.trans_id
        );
        seen_tids.insert(c.trans_id);
    }
    assert_eq!(seen_tids.len(), 16);

    // After reset, TID pool is completely freed: next TX gets TID in 1..=15 immediately.
    send_unicast_af(&mut ncp, 0x2000, 99, 0x00, 40_000);
    let next_tid = ncp
        .drain_spinel_tx()
        .iter()
        .filter_map(|r| {
            let f = decode_spinel_frame(r).ok()?;
            (f.prop == Some(SpinelProp::StreamRaw)).then_some(f.header.tid)
        })
        .next()
        .expect("TX after MG24 reset must succeed immediately");
    assert!((1..=15).contains(&next_tid));
}

#[test]
fn mg24_reset_reinserts_mac_src_match_entries_for_queued_sed_indirect_frames() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    // Register sleepy end device (RFD: rx_on_when_idle = false).
    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x3333, DEV2_IEEE, None);
    ncp.host_mut()
        .unwrap()
        .mark_backup_end_device(0x3333, false);

    // Queue an indirect unicast frame to the SED so its address is in the indirect queue.
    send_unicast_af(&mut ncp, 0x3333, 12, 0x00, 10_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Trigger MG24 software reset (114).
    let _ = ncp
        .feed_spinel_frame(
            &encode_spinel_last_status(Iid::Zigbee, 0, SPINEL_STATUS_RESET_SOFTWARE),
            20_000,
        )
        .expect("feed software reset");

    let recovery_raw = ncp.drain_spinel_tx();
    let recovery: Vec<_> = recovery_raw
        .iter()
        .map(|r| decode_spinel_frame(r).expect("decode recovery"))
        .collect();

    let has_short_insert = recovery.iter().any(|f| {
        f.cmd == SpinelCmd::PropValueInsert
            && f.prop == Some(SpinelProp::MacSrcMatchShortEntries)
            && f.payload == 0x3333u16.to_le_bytes()
    });
    let has_ext_insert = recovery.iter().any(|f| {
        f.cmd == SpinelCmd::PropValueInsert
            && f.prop == Some(SpinelProp::MacSrcMatchExtEntries)
            && f.payload == DEV2_IEEE.to_be_bytes()
    });
    assert!(
        has_short_insert,
        "MG24 reset recovery must re-insert MacSrcMatchShortEntries for queued SED 0x3333"
    );
    assert!(
        has_ext_insert,
        "MG24 reset recovery must re-insert MacSrcMatchExtEntries for queued SED"
    );
}

#[test]
fn on_host_disconnect_preserves_radio_tid_occupancy_and_suppresses_stale_confirms() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    for i in 0u16..6 {
        add_router_device(&mut ncp, 0x4000 + i, DEV1_IEEE + u64::from(i));
    }

    // Occupy 5 in-flight TIDs on the radio without returning LAST_STATUS (spaced 50ms for StormShaper).
    let mut pre_disconnect_tids = Vec::new();
    for i in 0u16..5 {
        send_unicast_af(
            &mut ncp,
            0x4000 + i,
            (i as u8) + 1,
            0x00,
            50_000 + u64::from(i) * 50_000,
        );
        for raw in ncp.drain_spinel_tx() {
            if let Ok(sp) = decode_spinel_frame(&raw) {
                if sp.prop == Some(SpinelProp::StreamRaw) {
                    pre_disconnect_tids.push(sp.header.tid);
                }
            }
        }
    }
    assert_eq!(pre_disconnect_tids.len(), 5);

    // Host disconnects while those 5 frames are still in flight on MG24.
    ncp.on_host_disconnect();
    // Queued ZNP TX must be cleared.
    assert!(ncp.drain_znp_tx().is_empty());

    // A new TX right after reconnect MUST NOT collide with any of the 5 still-occupied radio TIDs!
    send_unicast_af(&mut ncp, 0x4005, 88, 0x00, 350_000);
    let _ = ncp.drain_znp_tx();
    let post_tid = ncp
        .drain_spinel_tx()
        .iter()
        .filter_map(|r| {
            let f = decode_spinel_frame(r).ok()?;
            (f.prop == Some(SpinelProp::StreamRaw)).then_some(f.header.tid)
        })
        .next()
        .expect("post-disconnect TX");
    assert!(
        !pre_disconnect_tids.contains(&post_tid),
        "post-disconnect TX reused still-occupied radio TID {post_tid} from {pre_disconnect_tids:?}"
    );

    // Late 3-byte LAST_STATUS for the 5 pre-disconnect TIDs must NOT emit stale AF_DATA_CONFIRM to new host.
    for &old_tid in &pre_disconnect_tids {
        let _ = ncp.feed_spinel_frame(
            &encode_spinel_last_status_3byte(Iid::Zigbee, old_tid, 0, 0, 0),
            360_000,
        );
        assert!(
            extract_af_confirms(&ncp.drain_znp_tx()).is_empty(),
            "stale pre-disconnect TID {old_tid} must not emit AF_DATA_CONFIRM"
        );
    }

    // 3-byte LAST_STATUS for the post-disconnect TX MUST still deliver AF_DATA_CONFIRM(Success).
    let _ = ncp.feed_spinel_frame(
        &encode_spinel_last_status_3byte(Iid::Zigbee, post_tid, 0, 0, 0),
        370_000,
    );
    let confirms = extract_af_confirms(&ncp.drain_znp_tx());
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].trans_id, 88);
    assert_eq!(confirms[0].status, ZnpStatus::Success.as_u8());
}

#[test]
fn on_host_disconnect_restores_network_phy_chan_only_when_in_interpan_scan() {
    let mut ncp = build_ready_ncp(true, 15);

    // 1. Disconnect when NOT in Inter-PAN scan -> no redundant PhyChan emitted.
    ncp.on_host_disconnect();
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "on_host_disconnect outside Inter-PAN should not emit PhyChan"
    );

    // 2. Enter Inter-PAN scan on channel 25.
    ncp.feed_znp_bytes(
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [25, 0, 0, 0],
            data_len: 1,
        }
        .to_frame()
        .encode(),
        10_000,
    );
    let _ = ncp.drain_znp_tx();
    let set_raw = ncp.drain_spinel_tx();
    let set_frames: Vec<_> = set_raw
        .iter()
        .map(|r| decode_spinel_frame(r).unwrap())
        .collect();
    assert!(set_frames
        .iter()
        .any(|f| f.prop == Some(SpinelProp::PhyChan) && f.payload == [25]));

    // 3. Host disconnects mid-Inter-PAN scan -> must clear interpan_channel & restore PhyChan = 15.
    ncp.on_host_disconnect();
    assert_eq!(ncp.server().interpan_channel(), None);
    let restore_raw = ncp.drain_spinel_tx();
    let restore_frames: Vec<_> = restore_raw
        .iter()
        .map(|r| decode_spinel_frame(r).unwrap())
        .collect();
    assert!(
        restore_frames.iter().any(|f| {
            f.cmd == SpinelCmd::PropValueSet
                && f.prop == Some(SpinelProp::PhyChan)
                && f.payload == [15]
                && f.header.tid == 0
        }),
        "on_host_disconnect mid-Inter-PAN must restore PhyChan=15"
    );
}

#[test]
fn phy_tx_power_srsp_clamped_readback_per_swra198() {
    // SWRA198 §3.8.1.14: SYS_SET_TX_POWER SRSP returns the actual clamped signed TX power (dBm).
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    let cases: &[(i8, i8)] = &[
        (-128, -20),
        (-21, -20),
        (-20, -20),
        (-10, -10),
        (0, 0),
        (8, 8),
        (19, 19),
        (20, 20),
        (21, 20),
        (50, 20),
        (127, 20),
    ];

    for &(requested, expected_clamped) in cases {
        ncp.feed_znp_bytes(
            &SysSetTxPowerReq {
                tx_power: requested,
            }
            .to_frame()
            .encode(),
            10_000,
        );
        let znp_rsp = decode_znp_frames(&ncp.drain_znp_tx());
        let spinel_raw = ncp.drain_spinel_tx();
        let srsp = znp_rsp
            .iter()
            .find(|f| {
                f.cmd_type == MtCmdType::Srsp
                    && f.subsys == MtSubsys::Sys
                    && f.cmd1 == sys_cmd::SET_TX_POWER
            })
            .expect("SYS_SET_TX_POWER SRSP");
        assert_eq!(srsp.payload.len(), 1);
        // Z-Stack 3.30 / zigpy-znp / Z2M Z-Stack 3.x: SYS_SET_TX_POWER SRSP returns ZnpStatus::Success (0x00).
        assert_eq!(
            srsp.payload[0],
            ZnpStatus::Success.as_u8(),
            "SYS_SET_TX_POWER({requested}) SRSP status mismatch"
        );
        let txp = spinel_raw
            .iter()
            .map(|r| decode_spinel_frame(r).unwrap())
            .find(|f| f.cmd == SpinelCmd::PropValueSet && f.prop == Some(SpinelProp::PhyTxPower))
            .expect("Spinel PhyTxPower");
        assert_eq!(
            txp.payload[0] as i8, expected_clamped,
            "SYS_SET_TX_POWER({requested}) clamped PhyTxPower mismatch"
        );
    }
}

#[test]
fn phy_tx_power_spinel_clamped_emission_and_reapplied_after_mg24_reset() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);

    // Spinel PhyTxPower emitted to MG24 must be clamped to [-20, +20] dBm.
    let cases: &[(i8, i8)] = &[
        (-128, -20),
        (-21, -20),
        (-20, -20),
        (-10, -10),
        (0, 0),
        (8, 8),
        (19, 19),
        (20, 20),
        (21, 20),
        (50, 20),
        (127, 20),
    ];

    for &(requested, expected_clamped) in cases {
        ncp.feed_znp_bytes(
            &SysSetTxPowerReq {
                tx_power: requested,
            }
            .to_frame()
            .encode(),
            10_000,
        );
        let _ = ncp.drain_znp_tx();
        let spinel_raw = ncp.drain_spinel_tx();
        let spinel: Vec<_> = spinel_raw
            .iter()
            .map(|r| decode_spinel_frame(r).unwrap())
            .collect();
        let txp = spinel
            .iter()
            .find(|f| f.cmd == SpinelCmd::PropValueSet && f.prop == Some(SpinelProp::PhyTxPower))
            .expect("must emit SpinelProp::PhyTxPower");
        assert_eq!(txp.header.tid, 0);
        assert_eq!(
            txp.payload,
            &[expected_clamped as u8],
            "Spinel PhyTxPower payload mismatch for requested={requested}"
        );
    }

    // Set a specific power (9 dBm) and verify MG24 unsolicited reset automatically re-applies it.
    ncp.feed_znp_bytes(
        &SysSetTxPowerReq { tx_power: 9 }.to_frame().encode(),
        20_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    let _ = ncp.feed_spinel_frame(
        &encode_spinel_last_status(Iid::Zigbee, 0, SPINEL_STATUS_RESET_POWER_ON),
        30_000,
    );
    let recovery_raw = ncp.drain_spinel_tx();
    let recovery: Vec<_> = recovery_raw
        .iter()
        .map(|r| decode_spinel_frame(r).unwrap())
        .collect();
    assert!(
        recovery.iter().any(|f| {
            f.cmd == SpinelCmd::PropValueSet
                && f.prop == Some(SpinelProp::PhyTxPower)
                && f.payload == [9u8]
        }),
        "MG24 reset recovery must re-apply previously configured PhyTxPower=9"
    );
}

// ===========================================================================
// AREA 5: NVS Fault-Injection Matrix Across Every Individual NV Item
// ===========================================================================

#[derive(Clone, Copy, Debug)]
struct NvKeySpec {
    name: &'static str,
    sys_id: u8,
    item_id: u16,
    sub_id: u16,
}

/// Complete 12-item NVS fault-injection matrix.
const ALL_NV_ITEMS: &[NvKeySpec] = &[
    NvKeySpec {
        name: "NV_EXTADDR",
        sys_id: NV_SYS_ID_OSAL,
        item_id: NV_EXTADDR,
        sub_id: NV_OSAL_SUB_ID,
    },
    NvKeySpec {
        name: "NV_PANID",
        sys_id: NV_SYS_ID_OSAL,
        item_id: NV_PANID,
        sub_id: NV_OSAL_SUB_ID,
    },
    NvKeySpec {
        name: "NV_EXTENDED_PAN_ID",
        sys_id: NV_SYS_ID_OSAL,
        item_id: NV_EXTENDED_PAN_ID,
        sub_id: NV_OSAL_SUB_ID,
    },
    NvKeySpec {
        name: "NV_CHANLIST",
        sys_id: NV_SYS_ID_OSAL,
        item_id: NV_CHANLIST,
        sub_id: NV_OSAL_SUB_ID,
    },
    NvKeySpec {
        name: "NV_NIB",
        sys_id: NV_SYS_ID_OSAL,
        item_id: NV_NIB,
        sub_id: NV_OSAL_SUB_ID,
    },
    NvKeySpec {
        name: "NV_PRECFGKEY",
        sys_id: NV_SYS_ID_OSAL,
        item_id: NV_PRECFGKEY,
        sub_id: NV_OSAL_SUB_ID,
    },
    NvKeySpec {
        name: "NV_NWK_ACTIVE_KEY_INFO",
        sys_id: NV_SYS_ID_OSAL,
        item_id: NV_NWK_ACTIVE_KEY_INFO,
        sub_id: NV_OSAL_SUB_ID,
    },
    NvKeySpec {
        name: "NV_NWKKEY",
        sys_id: NV_SYS_ID_OSAL,
        item_id: NV_NWKKEY,
        sub_id: NV_OSAL_SUB_ID,
    },
    NvKeySpec {
        name: "NV_ITEM_HOST_SNAPSHOT",
        sys_id: NV_SYS_ID_INTERNAL,
        item_id: NV_ITEM_HOST_SNAPSHOT,
        sub_id: 0x0000,
    },
    NvKeySpec {
        name: "NV_ITEM_HOST_FC",
        sys_id: NV_SYS_ID_INTERNAL,
        item_id: NV_ITEM_HOST_FC,
        sub_id: 0x0000,
    },
    NvKeySpec {
        name: "EX_TCLK_TABLE",
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_TCLK_TABLE,
        sub_id: 0x0000,
    },
    NvKeySpec {
        name: "EX_APS_KEY_DATA_TABLE",
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_APS_KEY_DATA_TABLE,
        sub_id: 0x0000,
    },
];

#[derive(Clone, Copy, Default)]
struct FaultMode {
    fail_get: bool,
    fail_write: bool,
    fail_len: bool,
    fail_delete: bool,
}

struct FaultInjectingNvStore {
    inner: InMemoryNvStore,
    target: Option<(u8, u16, Option<u16>)>, // (sys_id, item_id, optional sub_id; None = all sub_ids)
    mode: FaultMode,
    injected_faults: Cell<usize>,
}

impl FaultInjectingNvStore {
    fn new(inner: InMemoryNvStore) -> Self {
        Self {
            inner,
            target: None,
            mode: FaultMode::default(),
            injected_faults: Cell::new(0),
        }
    }

    fn set_fault(&mut self, spec: NvKeySpec, match_any_sub: bool, mode: FaultMode) {
        self.target = Some((
            spec.sys_id,
            spec.item_id,
            if match_any_sub {
                None
            } else {
                Some(spec.sub_id)
            },
        ));
        self.mode = mode;
    }

    fn clear_fault(&mut self) {
        self.target = None;
        self.mode = FaultMode::default();
    }

    fn matches(&self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        let Some((ts, ti, tsub)) = self.target else {
            return false;
        };
        ts == sys_id && ti == item_id && tsub.is_none_or(|s| s == sub_id)
    }

    fn fault_count(&self) -> usize {
        self.injected_faults.get()
    }
}

impl NvStore for FaultInjectingNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        if self.mode.fail_get && self.matches(sys_id, item_id, sub_id) {
            self.injected_faults.set(self.injected_faults.get() + 1);
            return None;
        }
        self.inner.get(sys_id, item_id, sub_id)
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        if self.mode.fail_write && self.matches(sys_id, item_id, sub_id) {
            self.injected_faults.set(self.injected_faults.get() + 1);
            return;
        }
        self.inner.set(sys_id, item_id, sub_id, value);
    }

    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        if self.mode.fail_write && self.matches(sys_id, item_id, sub_id) {
            self.injected_faults.set(self.injected_faults.get() + 1);
            return false;
        }
        self.inner.try_set(sys_id, item_id, sub_id, value)
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        if self.mode.fail_delete && self.matches(sys_id, item_id, sub_id) {
            self.injected_faults.set(self.injected_faults.get() + 1);
            return false;
        }
        self.inner.delete(sys_id, item_id, sub_id)
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        if self.mode.fail_len && self.matches(sys_id, item_id, sub_id) {
            self.injected_faults.set(self.injected_faults.get() + 1);
            return None;
        }
        self.inner.len(sys_id, item_id, sub_id)
    }

    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        if self.mode.fail_len && self.matches(sys_id, item_id, sub_id) {
            self.injected_faults.set(self.injected_faults.get() + 1);
            return Err(());
        }
        self.inner.try_len(sys_id, item_id, sub_id)
    }
}

fn build_full_zstack_backup_nv() -> InMemoryNvStore {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_EXTADDR, &COORD_IEEE.to_le_bytes());
    nv.set_osal(NV_PANID, &0x4242u16.to_le_bytes());
    let ext_pan = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    nv.set_osal(NV_EXTENDED_PAN_ID, &ext_pan);
    nv.set_osal(NV_CHANLIST, &(1u32 << 20).to_le_bytes());
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);

    let mut nib = [0u8; 110];
    nib[22] = 20;
    nib[33..35].copy_from_slice(&0x4242u16.to_le_bytes());
    nib[36..40].copy_from_slice(&(1u32 << 20).to_le_bytes());
    nib[53..61].copy_from_slice(&ext_pan);
    nv.set_osal(NV_NIB, &nib);

    let mut active_info = [0u8; 17];
    active_info[0] = 0x02;
    active_info[1..17].copy_from_slice(&TEST_NWK_KEY);
    nv.set_osal(NV_NWK_ACTIVE_KEY_INFO, &active_info);

    let mut nwkkey = [0u8; 21];
    nwkkey[0] = 0x02;
    nwkkey[1..17].copy_from_slice(&TEST_NWK_KEY);
    nwkkey[17..21].copy_from_slice(&50_000u32.to_le_bytes());
    nv.set_osal(NV_NWKKEY, &nwkkey);

    // EX_NWK_SEC_MATERIAL_TABLE[0]: frame_counter = 60_000
    let mut sec_mat = [0u8; 12];
    sec_mat[0..4].copy_from_slice(&60_000u32.to_le_bytes());
    sec_mat[4..12].copy_from_slice(&ext_pan);
    nv.set(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &sec_mat);

    // EX_ADDRMGR[0] = DEV1_IEEE (short 0x1111), EX_ADDRMGR[1] = DEV2_IEEE (short 0x2222)
    let mut rec0 = [0u8; 11];
    rec0[0] = 0x01;
    rec0[1..3].copy_from_slice(&0x1111u16.to_le_bytes());
    rec0[3..11].copy_from_slice(&DEV1_IEEE.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0, &rec0);

    let mut rec1 = [0u8; 11];
    rec1[0] = 0x01;
    rec1[1..3].copy_from_slice(&0x2222u16.to_le_bytes());
    rec1[3..11].copy_from_slice(&DEV2_IEEE.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 1, &rec1);

    // Path A: NV_TCLK_SEED + EX_TCLK_TABLE[0] for DEV1_IEEE
    let seed = [0xA5u8; 16];
    nv.set_osal(NV_TCLK_SEED, &seed);
    let mut tclk0 = [0u8; 19];
    tclk0[0..4].copy_from_slice(&12_000u32.to_le_bytes()); // txFrmCntr
    tclk0[4..8].copy_from_slice(&3_000u32.to_le_bytes()); // rxFrmCntr
    tclk0[8..16].copy_from_slice(&DEV1_IEEE.to_le_bytes());
    tclk0[16] = 0x02; // VERIFIED_KEY (seed-derived)
    tclk0[17] = 0x00;
    tclk0[18] = 1; // seedShift
    nv.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0, &tclk0);

    // Path B: NV_APS_LINK_KEY_TABLE + EX_APS_KEY_DATA_TABLE[0] for DEV2_IEEE
    let mut lk_tbl = vec![0u8; 2 + 5];
    lk_tbl[0..2].copy_from_slice(&1u16.to_le_bytes());
    lk_tbl[2..4].copy_from_slice(&1u16.to_le_bytes()); // addrMgrIdx = 1 (DEV2)
    lk_tbl[4..6].copy_from_slice(&0u16.to_le_bytes()); // keyDataIdx = 0
    lk_tbl[6] = 0x02; // VERIFIED_KEY
    nv.set_osal(NV_APS_LINK_KEY_TABLE, &lk_tbl);

    let mut kd0 = [0u8; 24];
    kd0[0..16].copy_from_slice(&[0xCC; 16]);
    kd0[16..20].copy_from_slice(&25_000u32.to_le_bytes()); // txFrmCntr
    kd0[20..24].copy_from_slice(&4_000u32.to_le_bytes()); // rxFrmCntr
    nv.set(NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 0, &kd0);

    nv
}

#[test]
fn nvs_fault_matrix_form_network_write_failures_per_item() {
    for &item in ALL_NV_ITEMS {
        let mut nv = FaultInjectingNvStore::new(InMemoryNvStore::new());
        nv.set_fault(
            item,
            true,
            FaultMode {
                fail_write: true,
                ..Default::default()
            },
        );
        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
        ncp.set_ot_stream_raw_meta(true);
        form_ncp_on_channel(&mut ncp, TEST_CHANNEL, TEST_PAN_ID, 1_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        // Clear transient fault, flush persistence & tick -> must recover cleanly without panic.
        ncp.server_mut().nv_mut().clear_fault();
        ncp.tick(120_000_000);
        ncp.flush_persistence(120_000_000);
        assert!(
            ncp.host().is_some(),
            "FormNetwork with transient write fault on {} must leave host formed",
            item.name
        );
        assert!(
            ncp.server()
                .nv()
                .exists(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0x0000),
            "after clearing transient write fault on {}, NV_ITEM_HOST_FC must persist",
            item.name
        );
    }
}

#[test]
fn nvs_fault_matrix_form_network_read_and_len_failures_per_item() {
    for &item in ALL_NV_ITEMS {
        let mut nv = FaultInjectingNvStore::new(InMemoryNvStore::new());
        nv.set_fault(
            item,
            true,
            FaultMode {
                fail_get: true,
                fail_len: true,
                ..Default::default()
            },
        );
        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
        form_ncp_on_channel(&mut ncp, TEST_CHANNEL, TEST_PAN_ID, 1_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        // Host must never panic; clearing fault and ticking must leave a healthy coordinator.
        ncp.server_mut().nv_mut().clear_fault();
        ncp.tick(65_000_000);
        ncp.flush_persistence(65_000_000);
        assert!(
            ncp.host().is_some(),
            "FormNetwork with read/len fault on {} must not crash",
            item.name
        );
    }
}

#[test]
fn nvs_fault_matrix_soft_reset_per_item_preserves_fc_monotonicity() {
    // Establish baseline persisted NV with high FCs.
    let mut base_ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut base_ncp, 0x1234, DEV1_IEEE);
    base_ncp.set_initial_frame_counters(50_000, 10_000);
    base_ncp.flush_persistence(10_000);
    // Advance host FCs by sending frames then flushing.
    for i in 1u8..=5 {
        send_unicast_af(&mut base_ncp, 0x1234, i, 0x00, 20_000 + u64::from(i) * 100);
    }
    base_ncp.flush_persistence(30_000);
    let baseline_fc_bytes = base_ncp
        .server()
        .nv()
        .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0x0000)
        .expect("baseline NV_ITEM_HOST_FC");
    let baseline_nwk_fc = u32::from_le_bytes(baseline_fc_bytes[0..4].try_into().unwrap());
    let baseline_nv = base_ncp.server().nv().clone();

    for &item in ALL_NV_ITEMS {
        let mut nv = FaultInjectingNvStore::new(baseline_nv.clone());
        let mut ncp = ZigbeeNcp::new(nv.inner.clone(), COORD_IEEE, Some(TEST_TCLK_SEED));
        // Boot from persisted NV first.
        ncp.feed_znp_bytes(
            &AppCnfBdbStartCommissioningReq {
                mode: bdb_mode::NETWORK_FORMATION,
            }
            .to_frame()
            .encode(),
            1_000,
        );
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        let pre_reset_nv = ncp.server().nv().clone();

        // Now wrap with fault on `item` during SoftReset.
        nv = FaultInjectingNvStore::new(pre_reset_nv);
        let mut fault_ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
        fault_ncp.feed_znp_bytes(
            &AppCnfBdbStartCommissioningReq {
                mode: bdb_mode::NETWORK_FORMATION,
            }
            .to_frame()
            .encode(),
            1_000,
        );
        let _ = fault_ncp.drain_znp_tx();
        let _ = fault_ncp.drain_spinel_tx();

        fault_ncp.server_mut().nv_mut().set_fault(
            item,
            true,
            FaultMode {
                fail_write: true,
                fail_delete: true,
                ..Default::default()
            },
        );
        fault_ncp.feed_znp_bytes(
            &SysResetReq { reset_type: 0x01 }.to_frame().encode(),
            50_000,
        );
        let znp_after_reset = decode_znp_frames(&fault_ncp.drain_znp_tx());
        assert!(
            znp_after_reset
                .iter()
                .any(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::RESET_IND),
            "SoftReset with fault on {} must still emit SYS_RESET_IND",
            item.name
        );

        // Clear fault and verify NV_ITEM_HOST_FC never regressed below baseline.
        fault_ncp.server_mut().nv_mut().clear_fault();
        let after_fc = fault_ncp
            .server()
            .nv()
            .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0x0000)
            .expect("NV_ITEM_HOST_FC must still exist after SoftReset");
        let after_nwk_fc = u32::from_le_bytes(after_fc[0..4].try_into().unwrap());
        assert!(
            after_nwk_fc >= baseline_nwk_fc,
            "SoftReset with fault on {} regressed NWK FC from {baseline_nwk_fc} to {after_nwk_fc}",
            item.name
        );
    }
}

#[test]
fn nvs_fault_matrix_snapshot_restore_per_item() {
    // Produce a valid persisted snapshot + FC in NV.
    let mut ncp1 = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp1, 0x1234, DEV1_IEEE);
    ncp1.register_group(0x000A, [0x1234]);
    ncp1.flush_persistence(50_000);
    let persisted_nv = ncp1.server().nv().clone();
    assert!(persisted_nv.exists(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, 0));
    assert!(persisted_nv.exists(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0));

    let persisted_fc = persisted_nv
        .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0)
        .unwrap();
    let saved_nwk_fc = u32::from_le_bytes(persisted_fc[0..4].try_into().unwrap());

    for &item in ALL_NV_ITEMS {
        let mut nv = FaultInjectingNvStore::new(persisted_nv.clone());
        nv.set_fault(
            item,
            true,
            FaultMode {
                fail_get: true,
                fail_len: true,
                ..Default::default()
            },
        );
        let mut ncp2 = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
        ncp2.feed_znp_bytes(
            &AppCnfBdbStartCommissioningReq {
                mode: bdb_mode::NETWORK_FORMATION,
            }
            .to_frame()
            .encode(),
            100_000,
        );
        let _ = ncp2.drain_znp_tx();
        let _ = ncp2.drain_spinel_tx();

        // Must never panic; if NV_ITEM_HOST_FC was readable, restored outgoing NWK FC must be > saved_nwk_fc.
        if item.item_id != NV_ITEM_HOST_FC || item.sys_id != NV_SYS_ID_INTERNAL {
            if let Some(host) = ncp2.host() {
                assert!(
                    host.nwk_frame_counter() > saved_nwk_fc,
                    "snapshot restore with fault on {} must jump NWK FC strictly above {saved_nwk_fc}, got {}",
                    item.name,
                    host.nwk_frame_counter()
                );
            }
        }
        // Snapshot restore when fault is NOT on NV_ITEM_HOST_SNAPSHOT must still recover DEV1_IEEE.
        if item.item_id != NV_ITEM_HOST_SNAPSHOT || item.sys_id != NV_SYS_ID_INTERNAL {
            if let Some(host) = ncp2.host() {
                assert_eq!(
                    host.ieee_to_short(DEV1_IEEE),
                    Some(0x1234),
                    "snapshot restore with fault on {} lost DEV1_IEEE",
                    item.name
                );
            }
        }
    }
}

#[test]
fn nvs_fault_matrix_zstack_backup_restore_per_item() {
    let backup_nv = build_full_zstack_backup_nv();

    for &item in ALL_NV_ITEMS {
        let mut nv = FaultInjectingNvStore::new(backup_nv.clone());
        nv.set_fault(
            item,
            true,
            FaultMode {
                fail_get: true,
                fail_len: true,
                ..Default::default()
            },
        );
        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
        ncp.feed_znp_bytes(
            &AppCnfBdbStartCommissioningReq {
                mode: bdb_mode::NETWORK_FORMATION,
            }
            .to_frame()
            .encode(),
            1_000,
        );
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        let host = ncp
            .host()
            .unwrap_or_else(|| panic!("backup restore with fault on {} must form host", item.name));

        // When NV_NIB is readable, channel 20 and PAN 0x4242 must be restored.
        if !(item.sys_id == NV_SYS_ID_OSAL && item.item_id == NV_NIB) {
            assert_eq!(
                host.config().channel,
                20,
                "backup restore with fault on {} should keep NIB channel 20",
                item.name
            );
            assert_eq!(
                host.config().pan_id,
                0x4242,
                "backup restore with fault on {} should keep NIB PAN 0x4242",
                item.name
            );
        }

        // When EX_NWK_SEC_MATERIAL_TABLE is readable (not faulted), NWK FC must stay >= 60_000.
        assert!(
            host.nwk_frame_counter() >= 60_000,
            "backup restore with fault on {} regressed NWK FC below 60_000: {}",
            item.name,
            host.nwk_frame_counter()
        );
    }
}

#[test]
fn nvs_fault_fc_persistence_blocks_tx_on_write_error_and_recovers_when_cleared() {
    let mut nv = FaultInjectingNvStore::new(InMemoryNvStore::new());
    nv.set_fault(
        NvKeySpec {
            name: "NV_ITEM_HOST_FC",
            sys_id: NV_SYS_ID_INTERNAL,
            item_id: NV_ITEM_HOST_FC,
            sub_id: 0x0000,
        },
        false,
        FaultMode {
            fail_write: true,
            ..Default::default()
        },
    );

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(true);
    form_ncp_on_channel(&mut ncp, TEST_CHANNEL, TEST_PAN_ID, 1_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE);

    assert!(
        ncp.server().nv().fault_count() > 0,
        "FormNetwork must have attempted NV_ITEM_HOST_FC write"
    );

    // While NV_ITEM_HOST_FC write is failing (nonce-reuse guard), AF TX must be blocked (fail closed).
    send_unicast_af(&mut ncp, 0x1234, 1, 0x00, 10_000);
    let blocked_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let blocked_spinel = ncp.drain_spinel_tx();
    assert!(
        blocked_spinel.is_empty(),
        "must NOT transmit encrypted NWK frame while NV_ITEM_HOST_FC persistence is blocked"
    );
    let srsp_failed = blocked_znp.iter().any(|f| {
        f.cmd_type == MtCmdType::Srsp
            && f.subsys == MtSubsys::Af
            && f.cmd1 == af_cmd::DATA_REQUEST
            && f.payload.first() != Some(&ZnpStatus::Success.as_u8())
    });
    let confirm_failed = blocked_znp.iter().any(|f| {
        f.cmd_type == MtCmdType::Areq
            && f.subsys == MtSubsys::Af
            && f.cmd1 == af_cmd::DATA_CONFIRM
            && f.payload.first() != Some(&ZnpStatus::Success.as_u8())
    });
    assert!(
        srsp_failed || confirm_failed,
        "AF_DATA_REQUEST must report failure via SRSP or AF_DATA_CONFIRM when NV_ITEM_HOST_FC write failed"
    );

    // Clear transient fault and advance tick past backoff -> NV_ITEM_HOST_FC persists and TX unblocks.
    ncp.server_mut().nv_mut().clear_fault();
    ncp.tick(10_000_000);
    assert!(
        ncp.server()
            .nv()
            .exists(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0x0000),
        "NV_ITEM_HOST_FC must persist after transient fault clears"
    );

    send_unicast_af(&mut ncp, 0x1234, 2, 0x00, 11_000_000);
    let unblocked_spinel = ncp.drain_spinel_tx();
    assert!(
        unblocked_spinel
            .iter()
            .any(|r| decode_spinel_frame(r).is_ok_and(|f| f.prop == Some(SpinelProp::StreamRaw))),
        "AF TX must resume cleanly once NV_ITEM_HOST_FC persistence recovers"
    );
}

#[test]
fn nvs_fault_snapshot_persistence_retries_and_succeeds_after_transient_write_error() {
    let mut nv = FaultInjectingNvStore::new(InMemoryNvStore::new());
    nv.set_fault(
        NvKeySpec {
            name: "NV_ITEM_HOST_SNAPSHOT",
            sys_id: NV_SYS_ID_INTERNAL,
            item_id: NV_ITEM_HOST_SNAPSHOT,
            sub_id: 0x0000,
        },
        false,
        FaultMode {
            fail_write: true,
            ..Default::default()
        },
    );

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp_on_channel(&mut ncp, TEST_CHANNEL, TEST_PAN_ID, 1_000);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE);
    ncp.flush_persistence(5_000);
    assert!(
        !ncp.server()
            .nv()
            .exists(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, 0x0000),
        "snapshot must not exist while write fault is active"
    );
    assert!(ncp.server().nv().fault_count() > 0);

    // Clear fault and advance tick past 60s flush interval -> dirty snapshot must retry and succeed.
    ncp.server_mut().nv_mut().clear_fault();
    ncp.tick(120_000_000);
    assert!(
        ncp.server()
            .nv()
            .exists(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, 0x0000),
        "dirty snapshot must retry and persist once transient NV write fault clears"
    );
}

#[test]
fn nvs_fault_znp_mutating_nv_commands_fail_closed_on_try_len_io_error() {
    for &item in ALL_NV_ITEMS {
        // Seed an existing sentinel value so we can prove it is never clobbered on I/O error.
        let mut inner = InMemoryNvStore::new();
        let sentinel = vec![0xDE, 0xAD, 0xBE, 0xEF];
        inner.set(item.sys_id, item.item_id, item.sub_id, &sentinel);

        let mut nv = FaultInjectingNvStore::new(inner);
        nv.set_fault(
            item,
            false,
            FaultMode {
                fail_len: true,
                ..Default::default()
            },
        );
        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));

        if item.sys_id == NV_SYS_ID_OSAL {
            // SYS_OSAL_NV_ITEM_INIT must NOT succeed or overwrite when try_len returns Err(()).
            ncp.feed_znp_bytes(
                &SysOsalNvItemInitReq {
                    id: item.item_id,
                    item_len: 4,
                    init_data: vec![0x11, 0x22, 0x33, 0x44],
                }
                .to_frame()
                .encode(),
                1_000,
            );
            let rsps = decode_znp_frames(&ncp.drain_znp_tx());
            let st = rsps
                .iter()
                .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::OSAL_NV_ITEM_INIT)
                .expect("OSAL_NV_ITEM_INIT SRSP")
                .payload[0];
            assert_ne!(
                st,
                ZnpStatus::Success.as_u8(),
                "OSAL_NV_ITEM_INIT on {} must fail closed when try_len errors",
                item.name
            );
        } else {
            // SYS_NV_CREATE / SYS_NV_WRITE / SYS_NV_UPDATE must fail closed on try_len Err(()).
            ncp.feed_znp_bytes(
                &SysNvCreateReq {
                    sys_id: item.sys_id,
                    item_id: item.item_id,
                    sub_id: item.sub_id,
                    length: 4,
                }
                .to_frame()
                .encode(),
                1_000,
            );
            let rsps = decode_znp_frames(&ncp.drain_znp_tx());
            let st = rsps
                .iter()
                .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::NV_CREATE)
                .expect("SYS_NV_CREATE SRSP")
                .payload[0];
            assert_ne!(
                st,
                ZnpStatus::Success.as_u8(),
                "SYS_NV_CREATE on {} must fail closed when try_len errors",
                item.name
            );

            ncp.feed_znp_bytes(
                &SysNvWriteReq {
                    sys_id: item.sys_id,
                    item_id: item.item_id,
                    sub_id: item.sub_id,
                    offset: 0,
                    value: vec![0x11, 0x22, 0x33, 0x44],
                }
                .to_frame()
                .encode(),
                2_000,
            );
            let rsps = decode_znp_frames(&ncp.drain_znp_tx());
            let st_w = rsps
                .iter()
                .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::NV_WRITE)
                .expect("SYS_NV_WRITE SRSP")
                .payload[0];
            assert_ne!(
                st_w,
                ZnpStatus::Success.as_u8(),
                "SYS_NV_WRITE on {} must fail closed when try_len errors",
                item.name
            );

            // Now also test SYS_NV_UPDATE with write fault (`fail_write: true`) -> must fail closed.
            ncp.server_mut().nv_mut().set_fault(
                item,
                false,
                FaultMode {
                    fail_write: true,
                    ..Default::default()
                },
            );
            ncp.feed_znp_bytes(
                &SysNvUpdateReq {
                    sys_id: item.sys_id,
                    item_id: item.item_id,
                    sub_id: item.sub_id,
                    value: vec![0x55, 0x66, 0x77, 0x88],
                }
                .to_frame()
                .encode(),
                3_000,
            );
            let rsps = decode_znp_frames(&ncp.drain_znp_tx());
            let st_u = rsps
                .iter()
                .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::NV_UPDATE)
                .expect("SYS_NV_UPDATE SRSP")
                .payload[0];
            assert_ne!(
                st_u,
                ZnpStatus::Success.as_u8(),
                "SYS_NV_UPDATE on {} must fail closed when try_set returns false",
                item.name
            );
        }

        // Verify original sentinel bytes were NEVER clobbered.
        ncp.server_mut().nv_mut().clear_fault();
        assert_eq!(
            ncp.server()
                .nv()
                .get(item.sys_id, item.item_id, item.sub_id)
                .as_deref(),
            Some(sentinel.as_slice()),
            "sentinel on {} was clobbered despite try_len I/O error",
            item.name
        );
    }

    // Also sanity-check pack_key uniqueness across all 12 NV items.
    let keys: BTreeSet<u64> = ALL_NV_ITEMS
        .iter()
        .map(|k| pack_key(k.sys_id, k.item_id, k.sub_id))
        .collect();
    assert_eq!(keys.len(), ALL_NV_ITEMS.len());
}

// ===========================================================================
// ADDITIONAL SPEC CONFORMANCE & EDGE-OF-EDGE-CASE MATRIX TESTS
// ===========================================================================

#[test]
fn spinel_prop_id_table_matches_openthread_spinel_h() {
    // Exact property IDs from `specs/openthread-spinel.h`.
    let table: &[(SpinelProp, u32)] = &[
        (SpinelProp::LastStatus, 0),
        (SpinelProp::ProtocolVersion, 1),
        (SpinelProp::NcpVersion, 2),
        (SpinelProp::InterfaceType, 3),
        (SpinelProp::Caps, 5),
        (SpinelProp::HwAddr, 8),
        (SpinelProp::PhyEnabled, 0x20),
        (SpinelProp::PhyChan, 0x21),
        (SpinelProp::PhyChanSupported, 0x22),
        (SpinelProp::PhyCcaThreshold, 0x24),
        (SpinelProp::PhyTxPower, 0x25),
        (SpinelProp::PhyRssi, 0x26),
        (SpinelProp::PhyRxSensitivity, 0x27),
        (SpinelProp::PhyChanPreferred, 0x29),
        (SpinelProp::PhyRegionCode, 0x2C),
        (SpinelProp::MacScanState, 0x30),
        (SpinelProp::MacScanMask, 0x31),
        (SpinelProp::MacScanPeriod, 0x32),
        (SpinelProp::Mac154Laddr, 0x34),
        (SpinelProp::Mac154Saddr, 0x35),
        (SpinelProp::Mac154PanId, 0x36),
        (SpinelProp::MacRawStreamEnabled, 0x37),
        (SpinelProp::MacPromiscuousMode, 0x38),
        (SpinelProp::MacRxOnWhenIdle, 0x3B),
        (SpinelProp::MacRxAt, 0x3D),
        (SpinelProp::StreamRaw, 0x71),
        (SpinelProp::RcpApiVersion, 0xB0),
        (SpinelProp::RcpMinHostApiVersion, 0xB1),
        (SpinelProp::RcpMacKey, 0x0800),
        (SpinelProp::RcpMacFrameCounter, 0x0801),
        (SpinelProp::RcpTimestamp, 0x0802),
        (SpinelProp::RcpCslAccuracy, 0x0804),
        (SpinelProp::RcpCslUncertainty, 0x0805),
        (SpinelProp::RadioCaps, 0x120B),
        (SpinelProp::MacSrcMatchEnabled, 0x1303),
        (SpinelProp::MacSrcMatchShortEntries, 0x1304),
        (SpinelProp::MacSrcMatchExtEntries, 0x1305),
        (SpinelProp::MaxChildren, 0x150C),
        (SpinelProp::ThreadCslPeriod, 0x1529),
        (SpinelProp::ThreadCslTimeout, 0x152A),
        (SpinelProp::ThreadCslChannel, 0x152B),
    ];

    for &(prop, id) in table {
        assert_eq!(prop.to_u32(), id, "to_u32 mismatch for {prop:?}");
        assert_eq!(
            SpinelProp::from_u32(id),
            prop,
            "from_u32 mismatch for {id:#x}"
        );
    }
    assert_eq!(SpinelProp::from_u32(0x1FFFF), SpinelProp::Unknown(0x1FFFF));
}

#[test]
fn spinel_cmd_id_table_and_has_prop_contract() {
    let table: &[(SpinelCmd, u32, bool)] = &[
        (SpinelCmd::Noop, 0, false),
        (SpinelCmd::Reset, 1, false),
        (SpinelCmd::PropValueGet, 2, true),
        (SpinelCmd::PropValueSet, 3, true),
        (SpinelCmd::PropValueInsert, 4, true),
        (SpinelCmd::PropValueRemove, 5, true),
        (SpinelCmd::PropValueIs, 6, true),
        (SpinelCmd::PropValueInserted, 7, true),
        (SpinelCmd::PropValueRemoved, 8, true),
        (SpinelCmd::SoftResetIid, 0x3C00, false),
    ];
    for &(cmd, id, has_prop) in table {
        assert_eq!(cmd.to_u32(), id);
        assert_eq!(SpinelCmd::from_u32(id), Ok(cmd));
        assert_eq!(cmd.has_prop(), has_prop);
    }
    for &bad in &[9u32, 10, 100, 0x3BFF, 0x3C01, MAX_UINT21] {
        assert_eq!(SpinelCmd::from_u32(bad), Err(SpinelError::UnknownCmd(bad)));
    }
}

#[test]
fn spinel_frame_prop_presence_mismatch_rejected() {
    let mut out = [0u8; 32];
    // Reset has_prop() == false -> providing Some(prop) must fail.
    let bad1 = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::Reset,
        prop: Some(SpinelProp::LastStatus),
        payload: &[],
    };
    assert_eq!(
        encode_spinel_frame(&bad1, &mut out),
        Err(SpinelError::InvalidHeader)
    );

    // PropValueSet has_prop() == true -> providing None must fail.
    let bad2 = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 1),
        cmd: SpinelCmd::PropValueSet,
        prop: None,
        payload: &[15],
    };
    assert_eq!(
        encode_spinel_frame(&bad2, &mut out),
        Err(SpinelError::InvalidHeader)
    );
}

#[test]
fn spinel_eui64_big_endian_codec_and_length_validation() {
    use ieee802154_core::spinel::{decode_eui64_be, encode_eui64_be};
    let ieee = 0x0012_4B00_14A5_CAFEu64;
    let be = encode_eui64_be(ieee);
    assert_eq!(be, [0x00, 0x12, 0x4B, 0x00, 0x14, 0xA5, 0xCA, 0xFE]);
    assert_eq!(decode_eui64_be(&be), Ok(ieee));
    assert_eq!(decode_eui64_be(&be[..7]), Err(SpinelError::TooShort));
    assert_eq!(decode_eui64_be(&[0u8; 9]), Err(SpinelError::TooShort));
    assert_eq!(decode_eui64_be(&[]), Err(SpinelError::TooShort));
}

#[test]
fn hdlc_decoder_push_slice_back_to_back_frames_all_chunk_sizes() {
    let f1 = [0x90, 0x06, 0x00, 0x72];
    let f2 = [0x91, 0x03, 0x71, 0x7E, 0x7D, 0x11, 0x13, 0xF8];
    let f3 = [0x9F, 0x02, 0x25];

    let mut stream = Vec::new();
    for frame in [&f1[..], &f2[..], &f3[..]] {
        let mut tmp = [0u8; 64];
        let n = encode_hdlc(frame, &mut tmp).expect("encode");
        stream.extend_from_slice(&tmp[..n]);
    }

    for chunk_size in 1usize..=13 {
        let mut dec = HdlcDecoder::<128>::new();
        let mut decoded = Vec::new();
        for chunk in stream.chunks(chunk_size) {
            let mut rem = chunk;
            while !rem.is_empty() {
                let (consumed, res) = dec.push_slice(rem);
                assert!(consumed > 0, "push_slice must always make forward progress");
                if let Some(frame) = res {
                    decoded.push(frame.expect("valid frame").to_vec());
                }
                rem = &rem[consumed..];
            }
        }
        assert_eq!(
            decoded,
            vec![f1.to_vec(), f2.to_vec(), f3.to_vec()],
            "chunk_size={chunk_size} mismatch"
        );
    }
}

#[test]
fn hdlc_lite_escapes_special_bytes_appearing_inside_fcs_itself() {
    // Search small 2-byte payloads whose HDLC FCS contains each of the 5 special bytes
    // (0x7E, 0x7D, 0x11, 0x13, 0xF8) and verify the encoded wire frame escapes the FCS bytes
    // and roundtrips cleanly through HdlcDecoder.
    let targets = [HDLC_FLAG, HDLC_ESCAPE, HDLC_XON, HDLC_XOFF, HDLC_VENDOR];
    let mut found = 0usize;
    for &target in &targets {
        let mut hit = None;
        'search: for a in 0u8..=255 {
            for b in 0u8..=255 {
                let fcs = hdlc_fcs(&[a, b]).to_le_bytes();
                if fcs[0] == target || fcs[1] == target {
                    hit = Some([a, b]);
                    break 'search;
                }
            }
        }
        let payload = hit.expect("should find payload whose FCS contains special byte");
        let mut wire = [0u8; 32];
        let n = encode_hdlc(&payload, &mut wire).expect("encode");
        let inner = &wire[1..n - 1];
        for &forbidden in &[HDLC_FLAG, HDLC_XON, HDLC_XOFF, HDLC_VENDOR] {
            assert!(
                !inner.contains(&forbidden),
                "special byte {forbidden:#04x} in FCS was not escaped!"
            );
        }
        let mut dec = HdlcDecoder::<32>::new();
        let (consumed, res) = dec.push_slice(&wire[..n]);
        assert_eq!(consumed, n);
        assert_eq!(res.expect("frame").expect("valid"), &payload);
        found += 1;
    }
    assert_eq!(found, targets.len());
}

#[test]
fn ncp_stream_raw_rx_compact_and_full_both_deliver_identical_af_incoming() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE);

    let meta = StreamRawRxMeta {
        rssi: -60,
        noise_floor: -96,
        flags: 0,
        channel: TEST_CHANNEL,
        lqi: 180,
        timestamp_us: 50_000,
        rx_error: 0,
        ack_key_id: 0,
        ack_frame_counter: 0,
    };

    // 1. Full 28-byte overhead metadata
    let psdu1 = build_encrypted_zcl_psdu(
        TEST_PAN_ID,
        0x1234,
        DEV1_IEEE,
        20,
        2,
        2,
        &[0x18, 0x02, 0x0A, 0x00, 0x00, 0x10, 0x01],
    );
    let sp1 = wrap_stream_raw_rx(&psdu1, Some(&meta));
    let _ = ncp.feed_spinel_frame(&sp1, 50_000).expect("full rx");
    let m1 = extract_af_incoming(&ncp.drain_znp_tx());
    assert_eq!(m1.len(), 1);

    // 2. Compact 21-byte overhead metadata (no trailing ACK-sec struct)
    let psdu2 = build_encrypted_zcl_psdu(
        TEST_PAN_ID,
        0x1234,
        DEV1_IEEE,
        21,
        3,
        3,
        &[0x18, 0x03, 0x0A, 0x00, 0x00, 0x10, 0x01],
    );
    let mut compact_payload = vec![0u8; psdu2.len() + STREAM_RAW_RX_META_OVERHEAD_NO_ACK_SEC + 4];
    let cn = encode_stream_raw_rx_compact(&psdu2, &meta, &mut compact_payload).expect("compact");
    compact_payload.truncate(cn);
    let sp_frame = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &compact_payload,
    };
    let mut raw2 = vec![0u8; compact_payload.len() + 16];
    let r2n = encode_spinel_frame(&sp_frame, &mut raw2).expect("encode");
    raw2.truncate(r2n);

    let _ = ncp.feed_spinel_frame(&raw2, 51_000).expect("compact rx");
    let m2 = extract_af_incoming(&ncp.drain_znp_tx());
    assert_eq!(m2.len(), 1);
    assert_eq!(m1[0].link_quality, m2[0].link_quality);
    assert_eq!(m1[0].src_addr, m2[0].src_addr);
}

#[test]
fn ncp_feed_spinel_before_network_formed_returns_ok_none() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let frame = encode_spinel_last_status(Iid::Zigbee, 0, SPINEL_STATUS_RESET_POWER_ON);
    assert_eq!(ncp.feed_spinel_frame(&frame, 1_000), Ok(None));
    assert!(ncp.drain_spinel_tx().is_empty());
    assert!(ncp.drain_znp_tx().is_empty());
}

#[test]
fn phy_tx_power_mg24_clamped_readback_updates_server_and_reapplies_on_reset() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);

    // Host requests 50 dBm -> NCP sends Spinel PhyTxPower, MG24 replies with clamped readback (20 dBm).
    ncp.feed_znp_bytes(
        &SysSetTxPowerReq { tx_power: 50 }.to_frame().encode(),
        10_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Feed MG24 PropValueIs(PhyTxPower, [20]) clamped readback.
    let readback = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::PhyTxPower),
        payload: &[20u8],
    };
    let mut raw = [0u8; 16];
    let n = encode_spinel_frame(&readback, &mut raw).expect("encode readback");
    let _ = ncp
        .feed_spinel_frame(&raw[..n], 12_000)
        .expect("feed readback");
    assert_eq!(
        ncp.server().tx_power(),
        20,
        "MG24 PhyTxPower clamped readback must update ZnpServer cached tx_power"
    );

    // Trigger MG24 unsolicited reset -> must re-apply the clamped 20 dBm (NOT unclamped 50 dBm!).
    let _ = ncp.feed_spinel_frame(
        &encode_spinel_last_status(Iid::Zigbee, 0, SPINEL_STATUS_RESET_POWER_ON),
        20_000,
    );
    let recovery_raw = ncp.drain_spinel_tx();
    let recovery: Vec<_> = recovery_raw
        .iter()
        .map(|r| decode_spinel_frame(r).unwrap())
        .collect();
    assert!(
        recovery.iter().any(|f| {
            f.cmd == SpinelCmd::PropValueSet
                && f.prop == Some(SpinelProp::PhyTxPower)
                && f.payload == [20u8]
        }),
        "MG24 reset recovery must re-apply clamped readback PhyTxPower=20"
    );
}

#[test]
fn spinel_last_status_broadcast_non_ack_af_confirm_matrix() {
    let cases: &[(u8, ZnpStatus)] = &[
        (SPINEL_STATUS_OK as u8, ZnpStatus::Success),
        (
            SPINEL_STATUS_CCA_FAILURE as u8,
            ZnpStatus::MacChannelAccessFailure,
        ),
        (
            SPINEL_STATUS_DROPPED as u8,
            ZnpStatus::MacChannelAccessFailure,
        ),
        (SPINEL_STATUS_NO_ACK as u8, ZnpStatus::MacNoAck),
    ];

    for &(status, expected_znp) in cases {
        let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
        send_unicast_af(&mut ncp, 0xFFFD, 61, 0x00, 10_000);
        let _ = ncp.drain_znp_tx();
        let tid = ncp
            .drain_spinel_tx()
            .iter()
            .filter_map(|r| {
                let f = decode_spinel_frame(r).ok()?;
                (f.prop == Some(SpinelProp::StreamRaw)).then_some(f.header.tid)
            })
            .next()
            .expect("broadcast StreamRaw TX");
        assert_ne!(tid, 0);

        let _ = ncp
            .feed_spinel_frame(
                &encode_spinel_last_status_3byte(Iid::Zigbee, tid, status, 0, 0),
                12_000,
            )
            .expect("feed broadcast LAST_STATUS");
        let confirms = extract_af_confirms(&ncp.drain_znp_tx());
        assert_eq!(confirms.len(), 1, "broadcast status {status} confirm");
        assert_eq!(confirms[0].trans_id, 61);
        assert_eq!(confirms[0].status, expected_znp.as_u8());
    }
}

#[test]
fn mg24_reset_during_interpan_scan_reemits_interpan_or_network_channel_cleanly() {
    let mut ncp = build_ready_ncp(true, 15);
    ncp.feed_znp_bytes(
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [20, 0, 0, 0],
            data_len: 1,
        }
        .to_frame()
        .encode(),
        10_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    let _ = ncp
        .feed_spinel_frame(
            &encode_spinel_last_status(Iid::Zigbee, 0, SPINEL_STATUS_RESET_SOFTWARE),
            20_000,
        )
        .expect("reset during interpan");
    let raw = ncp.drain_spinel_tx();
    let last_chan = raw
        .iter()
        .filter_map(|r| {
            let f = decode_spinel_frame(r).ok()?;
            (f.cmd == SpinelCmd::PropValueSet && f.prop == Some(SpinelProp::PhyChan))
                .then(|| f.payload.first().copied())
                .flatten()
        })
        .next_back();
    // MG24 reset recovery intentionally restores the coordinator's home network channel (15)
    // so an unexpected radio reset during an Inter-PAN scan cannot strand the coordinator off-network.
    assert_eq!(
        last_chan,
        Some(15),
        "MG24 reset during Inter-PAN scan must cleanly restore home network channel 15"
    );
}

#[test]
fn on_host_disconnect_clears_pending_af_ack_confirms_without_leaking_to_next_host() {
    let mut ncp = build_ready_ncp(true, TEST_CHANNEL);
    add_router_device(&mut ncp, 0x1234, DEV1_IEEE);

    // Send AF_ACK_REQUEST unicast -> creates PendingAfConfirm.
    send_unicast_af(&mut ncp, 0x1234, 71, 0x10, 50_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Host disconnects before APS ACK or timeout.
    ncp.on_host_disconnect();

    // Advance past 15 s PendingAfConfirm timeout -> must NOT emit stale AF_DATA_CONFIRM(ApsNoAck).
    ncp.tick(20_000_000);
    assert!(
        extract_af_confirms(&ncp.drain_znp_tx()).is_empty(),
        "stale PendingAfConfirm must not fire after on_host_disconnect"
    );
}
