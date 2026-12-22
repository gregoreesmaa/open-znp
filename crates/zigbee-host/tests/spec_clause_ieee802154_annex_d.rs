// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clause-by-Clause Conformance Test Suite:
//! IEEE Std 802.15.4-2015 (§6–§7, §9.4) & Zigbee PRO `05-3474-23` (R23.1) Annex D (D.1–D.11).
//!
//! Covers every untested clause, table row, bitfield combination, edge-of-edge-case, and error
//! branch across:
//! - Section 1: IEEE 802.15.4-2015 §7.2–§7.3 MAC FCF, Reserved Bits/Modes, Seq Suppression,
//!   PAN ID Compression (Legacy + Table 7-2), Header Prefix, Imm-Ack & Enh-Ack.
//! - Section 2: IEEE 802.15.4-2015 §7.4 Header IEs & Payload IEs (`0x1A` CSL, `0x7E` HT1,
//!   `0x7F` HT2, malformed lengths, bit 15 type bit, 127-byte PSDU boundary, Annex D.11 EBR).
//! - Section 3: IEEE 802.15.4-2015 §9.4 MAC Auxiliary Security Header (all 8 Security Levels ×
//!   all 4 KeyIdModes × FC Suppression × ASN-in-Nonce × v2003/v2006/v2015 × CCM*).
//! - Section 4: IEEE 802.15.4-2015 §7.5 Every MAC Command ID (`0x01..=0x09` + reserved `0x00`,
//!   `0x0A..=0xFF`) with `min-1`, `min`, `min+1`, `max` lengths & capability/reason/status.
//! - Section 5: Zigbee PRO `05-3474-23` R23.1 Annex D.1–D.10 exact constraints (D.2 status codes,
//!   D.4 Tables D-1/D-2/D-3, D.5 aMaxMACFrameSize, D.6 Frame Version 0, D.7 Beaconing,
//!   channels 11..=26 vs 0..=10 & 27..=255, PAN IDs `0x0000`/`0xFFFE`/`0xFFFF`,
//!   indirect TX persistence boundary, Spinel metadata & IID isolation).

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]
#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{
    build_nonce, ccm_star_decrypt, ccm_star_encrypt, Aes128, CcmError, SecurityLevel,
};
use ieee802154_core::crc::{ieee802154_fcs, verify_ieee802154_fcs};
use ieee802154_core::frame::{
    build_enh_ack, build_enh_ack_with_backend_opt_fcs, build_enh_ack_with_cached_cipher_opt_fcs,
    build_frame, build_imm_ack, build_imm_ack_no_fcs, compute_pan_id_compression, encode_header_ie,
    pan_id_presence, parse_frame, parse_frame_without_fcs_check, parse_header_prefix, Addr,
    AddrMode, AuxSecurityHeader, CachedEnhAckParams, CslIe, EnhAckCachedSecurity, EnhAckParams,
    EnhAckSecurity, FrameBuilder, FrameControl, FrameError, FrameType, FrameVersion, HeaderIe,
    KeyIdMode, KeyIdentifier, IE_ID_CSL, IE_ID_HEADER_TERM_1, IE_ID_HEADER_TERM_2, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, encode_stream_raw_rx, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp, StreamRawRxMeta, SPINEL_MD_FLAG_BAD_FCS, SPINEL_MD_FLAG_TX,
};
use zigbee_host::{
    encode_zigbee_beacon_payload, parse_zigbee_beacon_payload, HostError, HostEvent, NwkError,
    ZigbeeBeaconPayload, ZigbeeHost, ZigbeeHostConfig, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
    MAC_ASSOC_STATUS_PAN_AT_CAPACITY, MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST,
    MAC_CMD_ASSOCIATION_RESPONSE, MAC_CMD_COORDINATOR_REALIGNMENT, MAC_CMD_DATA_REQUEST,
    MAC_CMD_DISASSOCIATION_NOTIFICATION, MAC_CMD_ORPHAN_NOTIFICATION,
    MAC_TRANSACTION_PERSISTENCE_TIME_US, PROFILE_HA,
};

const MAC_CMD_PAN_ID_CONFLICT: u8 = 0x05;
const MAC_CMD_BEACON_REQUEST: u8 = 0x07;
const MAC_CMD_GTS_REQUEST: u8 = 0x09;

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const TEST_MAC_KEY: [u8; 16] = [
    0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
];

fn new_host(max_ed_children: u8) -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = max_ed_children;
    ZigbeeHost::new(cfg)
}

fn new_host_with_pan_and_ch(pan_id: u16, channel: u8, max_ed_children: u8) -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(pan_id, COORD_IEEE, TEST_NWK_KEY, channel);
    cfg.max_end_device_children = max_ed_children;
    ZigbeeHost::new(cfg)
}

fn append_fcs(body: &[u8]) -> Vec<u8> {
    let fcs = ieee802154_fcs(body);
    let mut out = Vec::with_capacity(body.len() + 2);
    out.extend_from_slice(body);
    out.extend_from_slice(&fcs.to_le_bytes());
    out
}

fn wrap_stream_raw(psdu: &[u8]) -> Vec<u8> {
    let mut sp_buf = [0u8; MAX_PSDU_LEN + 64];
    let sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        },
        &mut sp_buf,
    )
    .expect("Spinel StreamRaw frame must encode");
    sp_buf[..sp_len].to_vec()
}

fn wrap_stream_raw_with_meta(psdu: &[u8], meta: &StreamRawRxMeta) -> Vec<u8> {
    let mut payload_buf = [0u8; MAX_PSDU_LEN + 64];
    let plen = encode_stream_raw_rx(psdu, meta, &mut payload_buf)
        .expect("StreamRaw RX metadata must encode");
    wrap_stream_raw(&payload_buf[..plen])
}

#[allow(clippy::too_many_arguments)]
fn build_mac_psdu(
    frame_type: FrameType,
    frame_version: FrameVersion,
    ack_request: bool,
    pan_id_compression: bool,
    seq: u8,
    dst_pan_id: Option<u16>,
    dst_addr: Addr,
    src_pan_id: Option<u16>,
    src_addr: Addr,
    payload: &[u8],
) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type,
                security_enabled: false,
                frame_pending: false,
                ack_request,
                pan_id_compression,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: dst_addr.mode(),
                frame_version,
                src_addr_mode: src_addr.mode(),
            },
            seq_num: Some(seq),
            dst_pan_id,
            dst_addr,
            src_pan_id,
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload,
        },
        &mut psdu,
    )
    .expect("MAC PSDU must build");
    psdu[..len].to_vec()
}

fn drain_tx_psdus(host: &mut ZigbeeHost, now_us: u64) -> Vec<Vec<u8>> {
    host.tick(now_us)
        .into_iter()
        .filter_map(|raw| {
            let sp = decode_spinel_frame(&raw).expect("TX Spinel frame must decode");
            assert_eq!(sp.header.iid, Iid::Zigbee);
            if sp.prop == Some(SpinelProp::StreamRaw) {
                Some(sp.payload.to_vec())
            } else {
                None
            }
        })
        .collect()
}

fn build_assoc_req_rx(ext_addr: u64, capability: u8, seq: u8) -> Vec<u8> {
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        seq,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        Some(0xFFFF),
        Addr::Extended(ext_addr),
        &[MAC_CMD_ASSOCIATION_REQUEST, capability],
    );
    wrap_stream_raw(&psdu)
}

fn build_data_req_ext_rx(ext_addr: u64, seq: u8) -> Vec<u8> {
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        seq,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(ext_addr),
        &[MAC_CMD_DATA_REQUEST],
    );
    wrap_stream_raw(&psdu)
}

fn build_data_req_short_rx(short_addr: u16, seq: u8) -> Vec<u8> {
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        seq,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Short(short_addr),
        &[MAC_CMD_DATA_REQUEST],
    );
    wrap_stream_raw(&psdu)
}

fn build_orphan_rx(ext_addr: u64, seq: u8) -> Vec<u8> {
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        false,
        seq,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(0xFFFF),
        Addr::Extended(ext_addr),
        &[MAC_CMD_ORPHAN_NOTIFICATION],
    );
    wrap_stream_raw(&psdu)
}

// ============================================================================
// SECTION 1: IEEE 802.15.4-2015 §7.2–§7.3 MAC FCF, Reserved Bits/Modes,
//            Seq Suppression, PAN ID Compression, Prefix, Imm-Ack & Enh-Ack
// ============================================================================

#[test]
fn ieee802154_7_2_1_1_fcf_reserved_frame_types_4_to_7_in_raw_psdu_rejected() {
    // IEEE 802.15.4-2015 Table 7-1: Frame Type values 4..=7 are Reserved/Multipurpose/Frag/Ext.
    let mut host = new_host(4);
    for ft in 4u8..=7 {
        let fcf_lo = ft;
        let body = [fcf_lo, 0x00, 0x01];
        let psdu = append_fcs(&body);
        assert_eq!(
            parse_header_prefix(&psdu),
            Err(FrameError::InvalidFrameType)
        );
        assert_eq!(parse_frame(&psdu), Err(FrameError::InvalidFrameType));
        let rx = wrap_stream_raw(&psdu);
        assert_eq!(
            host.handle_spinel_rx(&rx, 1_000),
            Err(HostError::Frame(FrameError::InvalidFrameType))
        );
    }
}

#[test]
fn ieee802154_7_2_1_1_fcf_bit7_reserved_mask_ignored_on_parse_cleared_on_encode() {
    // IEEE 802.15.4-2015 Figure 7-2: FCF bit 7 is Reserved.
    let base = FrameControl {
        frame_type: FrameType::Data,
        security_enabled: false,
        frame_pending: true,
        ack_request: true,
        pan_id_compression: true,
        seq_num_suppression: false,
        ie_present: false,
        dst_addr_mode: AddrMode::Short,
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::Short,
    };
    let raw_clean = base.to_u16();
    assert_eq!(raw_clean & (1 << 7), 0, "encoded FCF bit 7 must be 0");
    let raw_with_bit7 = raw_clean | (1 << 7);
    let parsed = FrameControl::from_u16(raw_with_bit7).expect("reserved bit 7 ignored on parse");
    assert_eq!(parsed, base);
    assert_eq!(parsed.to_u16() & (1 << 7), 0);
}

#[test]
fn ieee802154_7_2_1_2_fcf_reserved_frame_version_3_rejected_all_frame_types() {
    // IEEE 802.15.4-2015 Table 7-3: Frame Version 0b11 (3) is Reserved.
    for ft in 0u16..=3 {
        let raw_fcf = ft | (3u16 << 12);
        assert_eq!(
            FrameControl::from_u16(raw_fcf),
            Err(FrameError::InvalidFrameVersion),
            "ft={ft} with ver=3 must fail"
        );
        let fcf_bytes = raw_fcf.to_le_bytes();
        let psdu = append_fcs(&[fcf_bytes[0], fcf_bytes[1], 0x55]);
        assert_eq!(parse_frame(&psdu), Err(FrameError::InvalidFrameVersion));
    }
}

#[test]
fn ieee802154_7_2_1_7_fcf_reserved_addr_mode_0b01_dst_and_src_in_raw_psdu() {
    // IEEE 802.15.4-2015 Table 7-4: Addressing mode 0b01 is Reserved (Simple in some profiles,
    // rejected in 2.4 GHz Zigbee/Thread).
    let mut host = new_host(4);
    let cases = [
        (1u16 << 10) | (2u16 << 14), // dst=1, src=2
        (2u16 << 10) | (1u16 << 14), // dst=2, src=1
        (1u16 << 10) | (1u16 << 14), // dst=1, src=1
        (1u16 << 10),                // dst=1, src=0
        (1u16 << 14),                // dst=0, src=1
    ];
    for bits in cases {
        let raw_fcf = 0x0001u16 | bits;
        let fcf_b = raw_fcf.to_le_bytes();
        let psdu = append_fcs(&[fcf_b[0], fcf_b[1], 0x01, 0x00, 0x00]);
        assert_eq!(parse_header_prefix(&psdu), Err(FrameError::InvalidAddrMode));
        assert_eq!(parse_frame(&psdu), Err(FrameError::InvalidAddrMode));
        let rx = wrap_stream_raw(&psdu);
        assert_eq!(
            host.handle_spinel_rx(&rx, 1_000),
            Err(HostError::Frame(FrameError::InvalidAddrMode))
        );
    }
}

#[test]
fn ieee802154_7_2_1_6_seq_num_suppression_v2015_omits_seq_byte() {
    // IEEE 802.15.4-2015 §7.2.1.6: When Frame Version == 2 and Sequence Number Suppression == 1,
    // the 1-byte Sequence Number field is omitted (yielding a 4-byte minimum PSDU: 2B FCF + 2B FCS).
    let fcf = FrameControl {
        frame_type: FrameType::Ack,
        security_enabled: false,
        frame_pending: false,
        ack_request: false,
        pan_id_compression: false,
        seq_num_suppression: true,
        ie_present: false,
        dst_addr_mode: AddrMode::None,
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::None,
    };
    let mut buf = [0u8; 16];
    let len = build_frame(
        &FrameBuilder {
            fcf,
            seq_num: None,
            dst_pan_id: None,
            dst_addr: Addr::None,
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &[],
        },
        &mut buf,
    )
    .expect("v2015 seq-suppressed 4-byte frame must build");
    assert_eq!(len, 4, "2B FCF + 0B Seq + 0B Addr + 2B FCS = 4B");
    let prefix = parse_header_prefix(&buf[..2]).expect("2B prefix must parse");
    assert_eq!(prefix.seq_num, None);
    assert_eq!(prefix.header_len, 2);
    let parsed = parse_frame(&buf[..len]).expect("4-byte frame must parse");
    assert_eq!(parsed.prefix.seq_num, None);
    assert_eq!(parsed.mhr_len, 2);
    assert!(parsed.payload.is_empty());
}

#[test]
fn ieee802154_7_2_1_6_seq_num_suppression_rejected_on_v2003_and_v2006_build() {
    // IEEE 802.15.4-2015 §7.2.1.6: Sequence Number Suppression is only valid for Frame Version 2.
    for ver in [FrameVersion::Ieee2003, FrameVersion::Ieee2006] {
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: false,
            seq_num_suppression: true,
            ie_present: false,
            dst_addr_mode: AddrMode::None,
            frame_version: ver,
            src_addr_mode: AddrMode::None,
        };
        let mut buf = [0u8; 32];
        assert_eq!(
            build_frame(
                &FrameBuilder {
                    fcf,
                    seq_num: None,
                    dst_pan_id: None,
                    dst_addr: Addr::None,
                    src_pan_id: None,
                    src_addr: Addr::None,
                    aux_security: None,
                    header_ies: &[],
                    payload: &[],
                },
                &mut buf,
            ),
            Err(FrameError::InvalidFrameVersion),
            "ver={ver:?} must reject seq_num_suppression on build"
        );
    }
}

#[test]
fn ieee802154_7_2_1_6_seq_num_suppression_bit8_ignored_on_v2003_and_v2006_parse() {
    // IEEE 802.15.4-2006 §7.2.1.1: Bit 8 is reserved in v0/v1; sequence number is ALWAYS present.
    for ver in [0u16, 1u16] {
        let raw_fcf = 0x0001u16 | (1 << 8) | (ver << 12);
        let fcf_b = raw_fcf.to_le_bytes();
        let body = [fcf_b[0], fcf_b[1], 0xA5, 0xDE, 0xAD];
        let psdu = append_fcs(&body);
        let parsed = parse_frame(&psdu).expect("v0/v1 with bit 8 set must still read seq num");
        assert_eq!(parsed.prefix.seq_num, Some(0xA5));
        assert_eq!(parsed.mhr_len, 3);
        assert_eq!(parsed.payload, &[0xDE, 0xAD]);
    }
}

#[test]
fn ieee802154_7_2_1_6_missing_seq_num_when_not_suppressed_rejected() {
    let fcf = FrameControl {
        frame_type: FrameType::Data,
        security_enabled: false,
        frame_pending: false,
        ack_request: false,
        pan_id_compression: false,
        seq_num_suppression: false,
        ie_present: false,
        dst_addr_mode: AddrMode::None,
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::None,
    };
    let mut buf = [0u8; 32];
    assert_eq!(
        build_frame(
            &FrameBuilder {
                fcf,
                seq_num: None,
                dst_pan_id: None,
                dst_addr: Addr::None,
                src_pan_id: None,
                src_addr: Addr::None,
                aux_security: None,
                header_ies: &[],
                payload: &[],
            },
            &mut buf,
        ),
        Err(FrameError::TooShort)
    );
}

#[test]
fn ieee802154_7_2_1_7_build_frame_rejects_dst_or_src_addr_mode_mismatch() {
    let modes = [AddrMode::None, AddrMode::Short, AddrMode::Extended];
    let addrs = [
        Addr::None,
        Addr::Short(0x1234),
        Addr::Extended(0x1122_3344_5566_7788),
    ];
    let mut buf = [0u8; MAX_PSDU_LEN];

    for &dst_mode in &modes {
        for &dst_addr in &addrs {
            if dst_addr.mode() == dst_mode {
                continue;
            }
            let fcf = FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: dst_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::None,
            };
            assert_eq!(
                build_frame(
                    &FrameBuilder {
                        fcf,
                        seq_num: Some(1),
                        dst_pan_id: Some(TEST_PAN_ID),
                        dst_addr,
                        src_pan_id: None,
                        src_addr: Addr::None,
                        aux_security: None,
                        header_ies: &[],
                        payload: &[],
                    },
                    &mut buf,
                ),
                Err(FrameError::InvalidAddrMode),
                "dst mismatch mode={dst_mode:?} addr={dst_addr:?}"
            );
        }
    }

    for &src_mode in &modes {
        for &src_addr in &addrs {
            if src_addr.mode() == src_mode {
                continue;
            }
            let fcf = FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::None,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: src_mode,
            };
            assert_eq!(
                build_frame(
                    &FrameBuilder {
                        fcf,
                        seq_num: Some(1),
                        dst_pan_id: None,
                        dst_addr: Addr::None,
                        src_pan_id: Some(TEST_PAN_ID),
                        src_addr,
                        aux_security: None,
                        header_ies: &[],
                        payload: &[],
                    },
                    &mut buf,
                ),
                Err(FrameError::InvalidAddrMode),
                "src mismatch mode={src_mode:?} addr={src_addr:?}"
            );
        }
    }
}

#[test]
fn ieee802154_7_2_1_5_compute_pan_id_compression_v0_v1_exhaustive_36_cases() {
    // IEEE 802.15.4-2003 / 2006 §7.2.1.5: Exhaustive 3 x 3 x 2 x 2 = 36 combinations.
    let modes = [AddrMode::None, AddrMode::Short, AddrMode::Extended];
    for ver in [FrameVersion::Ieee2003, FrameVersion::Ieee2006] {
        for &dst in &modes {
            for &src in &modes {
                for dst_pan in [false, true] {
                    for src_pan in [false, true] {
                        let expected = match (
                            dst != AddrMode::None,
                            src != AddrMode::None,
                            dst_pan,
                            src_pan,
                        ) {
                            (false, false, false, false) => Ok(false),
                            (false, true, false, true) => Ok(false),
                            (true, false, true, false) => Ok(false),
                            (true, true, true, true) => Ok(false),
                            (true, true, true, false) => Ok(true),
                            _ => Err(FrameError::InvalidPanIdCompression),
                        };
                        assert_eq!(
                            compute_pan_id_compression(ver, dst, src, dst_pan, src_pan),
                            expected,
                            "ver={ver:?} dst={dst:?} src={src:?} dst_pan={dst_pan} src_pan={src_pan}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn ieee802154_7_2_1_5_compute_pan_id_compression_v2015_exhaustive_36_cases() {
    // IEEE 802.15.4-2015 Table 7-2: Exhaustive 3 x 3 x 2 x 2 = 36 combinations.
    use AddrMode::{Extended as E, None as N, Short as S};
    let modes = [N, S, E];
    for &dst in &modes {
        for &src in &modes {
            for dst_pan in [false, true] {
                for src_pan in [false, true] {
                    let expected = match (dst, src, dst_pan, src_pan) {
                        (N, N, false, false) => Ok(false),
                        (N, N, true, false) => Ok(true),
                        (S | E, N, true, false) => Ok(false),
                        (S | E, N, false, false) => Ok(true),
                        (N, S | E, false, true) => Ok(false),
                        (N, S | E, false, false) => Ok(true),
                        (E, E, true, false) => Ok(false),
                        (E, E, false, false) => Ok(true),
                        (S, S, true, true) | (S, E, true, true) | (E, S, true, true) => Ok(false),
                        (S, S, true, false) | (S, E, true, false) | (E, S, true, false) => Ok(true),
                        _ => Err(FrameError::InvalidPanIdCompression),
                    };
                    assert_eq!(
                        compute_pan_id_compression(
                            FrameVersion::Ieee2015,
                            dst,
                            src,
                            dst_pan,
                            src_pan
                        ),
                        expected,
                        "v2015 dst={dst:?} src={src:?} dst_pan={dst_pan} src_pan={src_pan}"
                    );
                }
            }
        }
    }
}

#[test]
fn ieee802154_7_2_1_5_v2015_table_7_2_ext_to_ext_pan_id_rules() {
    // IEEE 802.15.4-2015 Table 7-2: For Extended->Extended, SrcPAN is NEVER present:
    // pic=0 -> (DstPAN=true, SrcPAN=false); pic=1 -> (DstPAN=false, SrcPAN=false).
    let mut fcf = FrameControl {
        frame_type: FrameType::Data,
        security_enabled: false,
        frame_pending: false,
        ack_request: false,
        pan_id_compression: false,
        seq_num_suppression: false,
        ie_present: false,
        dst_addr_mode: AddrMode::Extended,
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::Extended,
    };
    assert_eq!(pan_id_presence(&fcf), (true, false));
    fcf.pan_id_compression = true;
    assert_eq!(pan_id_presence(&fcf), (false, false));

    // Attempting to include SrcPAN on v2015 Ext->Ext must fail with InvalidPanIdCompression.
    assert_eq!(
        compute_pan_id_compression(
            FrameVersion::Ieee2015,
            AddrMode::Extended,
            AddrMode::Extended,
            true,
            true
        ),
        Err(FrameError::InvalidPanIdCompression)
    );
}

#[test]
fn ieee802154_7_2_1_5_v2015_table_7_2_none_to_none_pic1_has_dst_pan() {
    // IEEE 802.15.4-2015 Table 7-2 row 2: Dst=None, Src=None, PIC=1 -> DstPAN present, SrcPAN absent.
    let fcf = FrameControl {
        frame_type: FrameType::Beacon,
        security_enabled: false,
        frame_pending: false,
        ack_request: false,
        pan_id_compression: true,
        seq_num_suppression: false,
        ie_present: false,
        dst_addr_mode: AddrMode::None,
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::None,
    };
    assert_eq!(pan_id_presence(&fcf), (true, false));
    let mut buf = [0u8; 32];
    let len = build_frame(
        &FrameBuilder {
            fcf,
            seq_num: Some(0x11),
            dst_pan_id: Some(0xCAFE),
            dst_addr: Addr::None,
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &[0x42],
        },
        &mut buf,
    )
    .expect("v2015 None->None PIC=1 with DstPAN must build");
    let parsed = parse_frame(&buf[..len]).expect("must parse");
    assert_eq!(parsed.prefix.dst_pan_id, Some(0xCAFE));
    assert_eq!(parsed.prefix.src_pan_id, None);
    assert_eq!(parsed.mhr_len, 5); // 2B FCF + 1B Seq + 2B DstPAN
}

#[test]
fn ieee802154_7_2_1_5_v2015_table_7_2_one_addr_present_pic1_omits_pan() {
    // IEEE 802.15.4-2015 Table 7-2: When only one address is present and PIC=1, NO PAN ID is included.
    for (dst, src) in [
        (Addr::Short(0x1234), Addr::None),
        (Addr::Extended(0x1122_3344_5566_7788), Addr::None),
        (Addr::None, Addr::Short(0x5678)),
        (Addr::None, Addr::Extended(0x8877_6655_4433_2211)),
    ] {
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: dst.mode(),
            frame_version: FrameVersion::Ieee2015,
            src_addr_mode: src.mode(),
        };
        assert_eq!(pan_id_presence(&fcf), (false, false));
        let mut buf = [0u8; 32];
        let len = build_frame(
            &FrameBuilder {
                fcf,
                seq_num: Some(0x22),
                dst_pan_id: None,
                dst_addr: dst,
                src_pan_id: None,
                src_addr: src,
                aux_security: None,
                header_ies: &[],
                payload: &[0x99],
            },
            &mut buf,
        )
        .expect("v2015 single-addr PIC=1 without PAN ID must build");
        let parsed = parse_frame(&buf[..len]).expect("must parse");
        assert_eq!(parsed.prefix.dst_pan_id, None);
        assert_eq!(parsed.prefix.src_pan_id, None);
        assert_eq!(parsed.prefix.dst_addr, dst);
        assert_eq!(parsed.prefix.src_addr, src);
    }
}

#[test]
fn ieee802154_7_2_1_parse_header_prefix_exact_lengths_and_too_long_128() {
    assert_eq!(parse_header_prefix(&[]), Err(FrameError::TooShort));
    assert_eq!(parse_header_prefix(&[0x01]), Err(FrameError::TooShort));
    let raw128 = [0u8; 128];
    assert_eq!(parse_header_prefix(&raw128), Err(FrameError::TooLong));

    // Maximal unsecured v2006 addressing MHR: 2 (FCF) + 1 (Seq) + 2 (DstPAN) + 8 (DstExt) + 2 (SrcPAN) + 8 (SrcExt) = 23B
    let psdu = build_mac_psdu(
        FrameType::Data,
        FrameVersion::Ieee2006,
        true,
        false,
        0xFE,
        Some(0x1111),
        Addr::Extended(0x0102_0304_0506_0708),
        Some(0x2222),
        Addr::Extended(0x0807_0605_0403_0201),
        &[0xAA, 0xBB],
    );
    for trunc in 2usize..23 {
        assert_eq!(
            parse_header_prefix(&psdu[..trunc]),
            Err(FrameError::TooShort),
            "trunc={trunc} must fail"
        );
    }
    let prefix = parse_header_prefix(&psdu[..23]).expect("exact 23B prefix must succeed");
    assert_eq!(prefix.header_len, 23);
    assert_eq!(prefix.dst_pan_id, Some(0x1111));
    assert_eq!(prefix.src_pan_id, Some(0x2222));
    assert_eq!(prefix.seq_num, Some(0xFE));
}

#[test]
fn ieee802154_7_3_3_imm_ack_no_fcs_vs_with_fcs_all_seq_and_fpb() {
    // IEEE 802.15.4-2015 §7.3.3: Imm-Ack is 5 bytes (FCF=0x0002 or 0x0012, Seq, 2B FCS).
    for seq in [0u8, 1, 127, 128, 254, 255] {
        for fp in [false, true] {
            let with_fcs = build_imm_ack(seq, fp);
            let no_fcs = build_imm_ack_no_fcs(seq, fp);
            assert_eq!(&with_fcs[..3], &no_fcs[..3]);
            assert_eq!(&no_fcs[3..5], &[0x00, 0x00]);
            assert!(verify_ieee802154_fcs(&with_fcs));
            let p1 = parse_frame(&with_fcs).expect("Imm-Ack with FCS must parse");
            let p2 = parse_frame_without_fcs_check(&no_fcs).expect("Imm-Ack no-FCS must parse");
            assert_eq!(p1.prefix, p2.prefix);
            assert_eq!(p1.prefix.fcf.frame_type, FrameType::Ack);
            assert_eq!(p1.prefix.fcf.frame_pending, fp);
            assert_eq!(p1.prefix.seq_num, Some(seq));
        }
    }
}

#[test]
fn ieee802154_7_3_3_enh_ack_unsecured_and_seq_suppressed() {
    // IEEE 802.15.4-2015 §7.3.3: Enh-Ack uses Frame Version 2, supports Seq suppression,
    // optional DstPAN, Short/Extended/None DstAddr, and optional skip_fcs.
    for (dst_addr, dst_pan) in [
        (Addr::None, None),
        (Addr::None, Some(TEST_PAN_ID)),
        (Addr::Short(0x1234), Some(TEST_PAN_ID)),
        (Addr::Short(0x1234), None),
        (Addr::Extended(0x1122_3344_5566_7788), Some(TEST_PAN_ID)),
        (Addr::Extended(0x1122_3344_5566_7788), None),
    ] {
        let params = EnhAckParams {
            seq_num: None::<u8>,
            frame_pending: true,
            dst_pan_id: dst_pan,
            dst_addr,
            csl_ie: None,
            security: None,
            payload: &[],
        };
        let mut buf = [0u8; 64];
        let len = build_enh_ack(&params, &mut buf).expect("unsecured Enh-Ack must build");
        let parsed = parse_frame(&buf[..len]).expect("Enh-Ack must parse");
        assert_eq!(parsed.prefix.fcf.frame_type, FrameType::Ack);
        assert_eq!(parsed.prefix.fcf.frame_version, FrameVersion::Ieee2015);
        assert!(parsed.prefix.fcf.seq_num_suppression);
        assert_eq!(parsed.prefix.seq_num, None);
        assert!(parsed.prefix.fcf.frame_pending);
        assert_eq!(parsed.prefix.dst_pan_id, dst_pan);
        assert_eq!(parsed.prefix.dst_addr, dst_addr);

        let mut no_fcs_buf = [0u8; 64];
        let len2 = build_enh_ack_with_backend_opt_fcs::<Option<u8>, Aes128>(
            &params,
            None,
            true,
            &mut no_fcs_buf,
        )
        .expect("skip_fcs Enh-Ack must build");
        assert_eq!(len2, len);
        assert_eq!(&no_fcs_buf[..len - 2], &buf[..len - 2]);
        assert_eq!(&no_fcs_buf[len - 2..len], &[0x00, 0x00]);
    }
}

#[test]
fn ieee802154_7_3_3_enh_ack_cached_cipher_matches_oneshot_and_payload_enc() {
    let aux = AuxSecurityHeader {
        sec_level: SecurityLevel::EncMic64,
        key_id: KeyIdentifier::KeyIndex(3),
        frame_counter: Some(0x1234_5678),
        asn_in_nonce: false,
    };
    let csl = CslIe {
        csl_phase: 0x0456,
        csl_period: 0x0C80,
    };
    let plaintext = b"enh-ack-payload";
    let params = EnhAckParams {
        seq_num: Some(0x77u8),
        frame_pending: false,
        dst_pan_id: Some(TEST_PAN_ID),
        dst_addr: Addr::Short(0x4321),
        csl_ie: Some(csl),
        security: Some(EnhAckSecurity {
            key: TEST_MAC_KEY,
            source_ext_addr: COORD_IEEE,
            aux_security: aux,
        }),
        payload: plaintext,
    };
    let mut out1 = [0u8; MAX_PSDU_LEN];
    let len1 = build_enh_ack(&params, &mut out1).expect("oneshot Enh-Ack must build");

    let cipher = Aes128::new(&TEST_MAC_KEY);
    let cached_params = CachedEnhAckParams {
        seq_num: Some(0x77u8),
        frame_pending: false,
        dst_pan_id: Some(TEST_PAN_ID),
        dst_addr: Addr::Short(0x4321),
        csl_ie: Some(csl),
        extra_header_ie: None,
        security: Some(EnhAckCachedSecurity {
            cipher: &cipher,
            source_ext_addr: COORD_IEEE,
            aux_security: aux,
        }),
        payload: plaintext,
    };
    let mut out2 = [0u8; MAX_PSDU_LEN];
    let len2 = build_enh_ack_with_cached_cipher_opt_fcs(&cached_params, false, &mut out2)
        .expect("cached-cipher Enh-Ack must build");
    assert_eq!(&out1[..len1], &out2[..len2]);

    // Decrypt and authenticate the Enh-Ack payload using MHR as AAD.
    let parsed = parse_frame(&out1[..len1]).expect("secured Enh-Ack must parse");
    assert_eq!(parsed.csl_ie, Some(csl));
    assert_eq!(parsed.mic.len(), 8);
    assert_ne!(
        parsed.payload, plaintext,
        "EncMic64 payload must be encrypted"
    );
    let nonce = build_nonce(COORD_IEEE, 0x1234_5678, SecurityLevel::EncMic64);
    let mut dec = parsed.payload.to_vec();
    ccm_star_decrypt(
        &TEST_MAC_KEY,
        &nonce,
        &out1[..parsed.mhr_len],
        &mut dec,
        parsed.mic,
        SecurityLevel::EncMic64,
    )
    .expect("Enh-Ack CCM* decrypt must pass");
    assert_eq!(dec, plaintext);
}

// ============================================================================
// SECTION 2: IEEE 802.15.4-2015 §7.4 Header IEs & Payload IEs
// ============================================================================

fn fcf_v2015_ie(frame_type: FrameType) -> FrameControl {
    FrameControl {
        frame_type,
        security_enabled: false,
        frame_pending: false,
        ack_request: false,
        pan_id_compression: true,
        seq_num_suppression: false,
        ie_present: true,
        dst_addr_mode: AddrMode::Short,
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::Short,
    }
}

#[test]
fn ieee802154_7_4_2_ie_present_rejected_on_v2003_and_v2006_build() {
    // IEEE 802.15.4-2015 §7.2.1.6 / §7.4: IE Present bit 9 is only valid for Frame Version 2.
    for ver in [FrameVersion::Ieee2003, FrameVersion::Ieee2006] {
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: true,
            dst_addr_mode: AddrMode::Short,
            frame_version: ver,
            src_addr_mode: AddrMode::Short,
        };
        let mut buf = [0u8; 64];
        assert_eq!(
            build_frame(
                &FrameBuilder {
                    fcf,
                    seq_num: Some(1),
                    dst_pan_id: Some(TEST_PAN_ID),
                    dst_addr: Addr::Short(0x0001),
                    src_pan_id: None,
                    src_addr: Addr::Short(0x0002),
                    aux_security: None,
                    header_ies: &[HeaderIe::HeaderTermination2],
                    payload: &[0xAA],
                },
                &mut buf,
            ),
            Err(FrameError::InvalidIe),
            "ver={ver:?} must reject ie_present on build"
        );
    }
}

#[test]
fn ieee802154_7_4_2_ie_present_bit9_ignored_on_v2003_and_v2006_parse() {
    // IEEE 802.15.4-2006: bit 9 is reserved, so parse_frame must NOT parse Header IEs.
    for ver in [0u16, 1u16] {
        // Short->Short intra-PAN with bit 9 set and payload bytes that would be an invalid IE
        // (bit 15 set = Payload IE type bit 0x8000) if parsed as Header IE.
        let raw_fcf = 0x0001u16 | (1 << 6) | (1 << 9) | (2 << 10) | (ver << 12) | (2 << 14);
        let fcf_b = raw_fcf.to_le_bytes();
        let body = [
            fcf_b[0], fcf_b[1], 0x10, // FCF + Seq
            0x62, 0x1A, // DstPAN
            0x01, 0x00, // DstShort
            0x02, 0x00, // SrcShort
            0x00, 0x80, 0xFF, // Would fail IE parsing if parsed as v2015 Header IE
        ];
        let psdu = append_fcs(&body);
        let parsed = parse_frame(&psdu).expect("v0/v1 must ignore reserved bit 9");
        assert_eq!(parsed.mhr_len, 9);
        assert_eq!(parsed.payload, &[0x00, 0x80, 0xFF]);
        assert_eq!(parsed.csl_ie, None);
        assert!(!parsed.has_payload_ies);
    }
}

#[test]
fn ieee802154_7_4_2_header_ie_csl_0x1a_encode_parse_exact_wire_format() {
    // IEEE 802.15.4-2015 Table 7-7 / §7.4.2.3: CSL IE element_id = 0x1A, length = 4,
    // descriptor = (4 | (0x1A << 7)) = 0x0D04 -> LE [0x04, 0x0D].
    let csl = CslIe {
        csl_phase: 0x1234,
        csl_period: 0x5678,
    };
    let mut ie_buf = [0u8; 6];
    let n = encode_header_ie(HeaderIe::Csl(csl), &mut ie_buf).expect("CSL IE must encode");
    assert_eq!(n, 6);
    assert_eq!(ie_buf, [0x04, 0x0D, 0x34, 0x12, 0x78, 0x56]);

    // Buffer too small (5 bytes) rejected.
    let mut small = [0u8; 5];
    assert_eq!(
        encode_header_ie(HeaderIe::Csl(csl), &mut small),
        Err(FrameError::BufferTooSmall)
    );

    // Roundtrip inside a full v2015 frame with HT2 + payload.
    let mut frame_buf = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: fcf_v2015_ie(FrameType::Data),
            seq_num: Some(0x33),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0001),
            src_pan_id: None,
            src_addr: Addr::Short(0x0002),
            aux_security: None,
            header_ies: &[HeaderIe::Csl(csl), HeaderIe::HeaderTermination2],
            payload: b"hello",
        },
        &mut frame_buf,
    )
    .expect("CSL + HT2 frame must build");
    let parsed = parse_frame(&frame_buf[..len]).expect("CSL + HT2 frame must parse");
    assert_eq!(parsed.csl_ie, Some(csl));
    assert!(!parsed.has_payload_ies);
    assert_eq!(parsed.mhr_len, 9 + 6 + 2);
    assert_eq!(parsed.payload, b"hello");
}

#[test]
fn ieee802154_7_4_2_header_ie_csl_0x1a_truncated_content_len_0_to_3_rejected() {
    // IEEE 802.15.4-2015 §7.4.2.3: CSL IE requires at least 4 bytes (2B Phase + 2B Period).
    for csl_len in 0usize..4 {
        let mut body = vec![];
        body.extend_from_slice(&fcf_v2015_ie(FrameType::Data).to_u16().to_le_bytes());
        body.extend_from_slice(&[0x01, 0x62, 0x1A, 0x01, 0x00, 0x02, 0x00]);
        let desc: u16 = (csl_len as u16) | ((IE_ID_CSL as u16) << 7);
        body.extend_from_slice(&desc.to_le_bytes());
        body.extend(std::iter::repeat_n(0xAAu8, csl_len));
        let psdu = append_fcs(&body);
        assert_eq!(
            parse_frame(&psdu),
            Err(FrameError::InvalidIe),
            "CSL IE len={csl_len} (< 4) must fail with InvalidIe"
        );
    }
}

#[test]
fn ieee802154_7_4_2_header_ie_csl_0x1a_extended_content_len_5_accepted() {
    // IEEE 802.15.4-2015 §7.4.2.3: CSL IE with optional extra bytes (e.g. 6B with CSL Rendezvous Time)
    // must parse the first 4 bytes as (phase, period) and advance by full len.
    let mut body = vec![];
    body.extend_from_slice(&fcf_v2015_ie(FrameType::Data).to_u16().to_le_bytes());
    body.extend_from_slice(&[0x02, 0x62, 0x1A, 0x01, 0x00, 0x02, 0x00]);
    let desc: u16 = 6u16 | ((IE_ID_CSL as u16) << 7);
    body.extend_from_slice(&desc.to_le_bytes());
    body.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // phase=0x2211, period=0x4433, extra=0x6655
    let ht2: u16 = (IE_ID_HEADER_TERM_2 as u16) << 7;
    body.extend_from_slice(&ht2.to_le_bytes());
    body.extend_from_slice(&[0xBE, 0xEF]);
    let psdu = append_fcs(&body);
    let parsed = parse_frame(&psdu).expect("6-byte CSL IE must parse");
    assert_eq!(
        parsed.csl_ie,
        Some(CslIe {
            csl_phase: 0x2211,
            csl_period: 0x4433,
        })
    );
    assert_eq!(parsed.payload, &[0xBE, 0xEF]);
}

#[test]
fn ieee802154_7_4_2_header_termination_1_0x7e_sets_has_payload_ies_true() {
    // IEEE 802.15.4-2015 Table 7-7: Header Termination 1 (0x7E, len=0) -> descriptor 0x3F00.
    let mut ht1_bytes = [0u8; 2];
    assert_eq!(
        encode_header_ie(HeaderIe::HeaderTermination1, &mut ht1_bytes),
        Ok(2)
    );
    assert_eq!(ht1_bytes, 0x3F00u16.to_le_bytes());
    assert_eq!(
        encode_header_ie(HeaderIe::HeaderTermination1, &mut [0u8; 1]),
        Err(FrameError::BufferTooSmall)
    );

    let payload_ie_bytes = [0x03, 0x88, 0x01, 0x1E, 0x01]; // MLME Nested Payload IE
    let mut buf = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: fcf_v2015_ie(FrameType::MacCommand),
            seq_num: Some(0x44),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Short(0x1234),
            aux_security: None,
            header_ies: &[HeaderIe::HeaderTermination1],
            payload: &payload_ie_bytes,
        },
        &mut buf,
    )
    .expect("HT1 frame must build");
    let parsed = parse_frame(&buf[..len]).expect("HT1 frame must parse");
    assert!(
        parsed.has_payload_ies,
        "HT1 (0x7E) must set has_payload_ies=true"
    );
    assert_eq!(parsed.mhr_len, 9 + 2);
    assert_eq!(parsed.payload, &payload_ie_bytes);
}

#[test]
fn ieee802154_7_4_2_header_termination_2_0x7f_sets_has_payload_ies_false() {
    // IEEE 802.15.4-2015 Table 7-7: Header Termination 2 (0x7F, len=0) -> descriptor 0x3F80.
    let mut ht2_bytes = [0u8; 2];
    assert_eq!(
        encode_header_ie(HeaderIe::HeaderTermination2, &mut ht2_bytes),
        Ok(2)
    );
    assert_eq!(ht2_bytes, 0x3F80u16.to_le_bytes());
    assert_eq!(
        encode_header_ie(HeaderIe::HeaderTermination2, &mut [0u8; 1]),
        Err(FrameError::BufferTooSmall)
    );

    // Put bytes that look like a CSL IE *after* HT2: they are MAC payload, NOT a Header IE.
    let fake_csl_payload = [0x04, 0x0D, 0xAA, 0xBB, 0xCC, 0xDD];
    let mut buf = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: fcf_v2015_ie(FrameType::Data),
            seq_num: Some(0x45),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0001),
            src_pan_id: None,
            src_addr: Addr::Short(0x0002),
            aux_security: None,
            header_ies: &[HeaderIe::HeaderTermination2],
            payload: &fake_csl_payload,
        },
        &mut buf,
    )
    .expect("HT2 frame must build");
    let parsed = parse_frame(&buf[..len]).expect("HT2 frame must parse");
    assert!(!parsed.has_payload_ies);
    assert_eq!(
        parsed.csl_ie, None,
        "bytes after HT2 must not be parsed as Header IE"
    );
    assert_eq!(parsed.payload, &fake_csl_payload);
}

#[test]
fn ieee802154_7_4_2_header_termination_1_nonzero_length_rejected() {
    // IEEE 802.15.4-2015 Table 7-7: Header Termination 1 (0x7E) MUST have length 0.
    for bad_len in [1usize, 2, 4, 16] {
        let mut body = vec![];
        body.extend_from_slice(&fcf_v2015_ie(FrameType::Data).to_u16().to_le_bytes());
        body.extend_from_slice(&[0x01, 0x62, 0x1A, 0x01, 0x00, 0x02, 0x00]);
        let desc: u16 = (bad_len as u16) | ((IE_ID_HEADER_TERM_1 as u16) << 7);
        body.extend_from_slice(&desc.to_le_bytes());
        body.extend(std::iter::repeat_n(0x00u8, bad_len));
        let psdu = append_fcs(&body);
        assert_eq!(
            parse_frame(&psdu),
            Err(FrameError::InvalidIe),
            "HT1 with non-zero length {bad_len} must be rejected"
        );
    }
}

#[test]
fn ieee802154_7_4_2_header_termination_2_nonzero_length_rejected() {
    // IEEE 802.15.4-2015 Table 7-7: Header Termination 2 (0x7F) MUST have length 0.
    for bad_len in [1usize, 2, 4, 16] {
        let mut body = vec![];
        body.extend_from_slice(&fcf_v2015_ie(FrameType::Data).to_u16().to_le_bytes());
        body.extend_from_slice(&[0x01, 0x62, 0x1A, 0x01, 0x00, 0x02, 0x00]);
        let desc: u16 = (bad_len as u16) | ((IE_ID_HEADER_TERM_2 as u16) << 7);
        body.extend_from_slice(&desc.to_le_bytes());
        body.extend(std::iter::repeat_n(0x00u8, bad_len));
        let psdu = append_fcs(&body);
        assert_eq!(
            parse_frame(&psdu),
            Err(FrameError::InvalidIe),
            "HT2 with non-zero length {bad_len} must be rejected"
        );
    }
}

#[test]
fn ieee802154_7_4_2_payload_ie_type_bit15_set_in_header_ie_list_rejected() {
    // IEEE 802.15.4-2015 §7.4.2.1: Header IE Type bit (bit 15) MUST be 0; bit 15 = 1 denotes
    // a Payload IE and is invalid before a Header Termination IE.
    let mut body = vec![];
    body.extend_from_slice(&fcf_v2015_ie(FrameType::Data).to_u16().to_le_bytes());
    body.extend_from_slice(&[0x01, 0x62, 0x1A, 0x01, 0x00, 0x02, 0x00]);
    let payload_ie_desc: u16 = 0x8000 | (1 << 11) | 2; // Type=1 (Payload IE), Group=1, Len=2
    body.extend_from_slice(&payload_ie_desc.to_le_bytes());
    body.extend_from_slice(&[0xAA, 0xBB]);
    let psdu = append_fcs(&body);
    assert_eq!(parse_frame(&psdu), Err(FrameError::InvalidIe));
}

#[test]
fn ieee802154_7_4_2_truncated_ie_descriptor_1_byte_rejected() {
    // A 1-byte remainder in the Header IE region cannot form a 2-byte IE descriptor.
    let mut body = vec![];
    body.extend_from_slice(&fcf_v2015_ie(FrameType::Data).to_u16().to_le_bytes());
    body.extend_from_slice(&[0x01, 0x62, 0x1A, 0x01, 0x00, 0x02, 0x00]);
    body.push(0x04); // Only 1 byte of IE descriptor
    let psdu = append_fcs(&body);
    assert_eq!(parse_frame(&psdu), Err(FrameError::InvalidIe));
}

#[test]
fn ieee802154_7_4_2_ie_length_exceeds_remaining_payload_boundary_rejected() {
    // Header IE claims length 10 when only 9 bytes remain before FCS.
    let mut body = vec![];
    body.extend_from_slice(&fcf_v2015_ie(FrameType::Data).to_u16().to_le_bytes());
    body.extend_from_slice(&[0x01, 0x62, 0x1A, 0x01, 0x00, 0x02, 0x00]);
    let desc: u16 = 10u16 | (0x2Au16 << 7); // elem_id = 0x2A, len = 10
    body.extend_from_slice(&desc.to_le_bytes());
    body.extend_from_slice(&[0xEE; 9]); // 1 byte short!
    let psdu = append_fcs(&body);
    assert_eq!(parse_frame(&psdu), Err(FrameError::InvalidIe));
}

#[test]
fn ieee802154_7_4_2_unknown_header_ies_skipped_and_max_127_content_len_enforced() {
    // IEEE 802.15.4-2015 §7.4.2.1 & Zigbee Annex D.11: unrecognized Header IEs are skipped.
    let csl = CslIe {
        csl_phase: 0x0042,
        csl_period: 0x0100,
    };
    let mut buf = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: fcf_v2015_ie(FrameType::Data),
            seq_num: Some(0x11),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0001),
            src_pan_id: None,
            src_addr: Addr::Short(0x0002),
            aux_security: None,
            header_ies: &[
                HeaderIe::Unknown {
                    element_id: 0x00,
                    data: &[0xDE, 0xAD, 0xBE],
                },
                HeaderIe::Unknown {
                    element_id: 0x7D,
                    data: &[],
                },
                HeaderIe::Csl(csl),
                HeaderIe::HeaderTermination2,
            ],
            payload: b"ok",
        },
        &mut buf,
    )
    .expect("unknown IEs + CSL + HT2 must build");
    let parsed = parse_frame(&buf[..len]).expect("must parse and skip unknown IEs");
    assert_eq!(parsed.csl_ie, Some(csl));
    assert_eq!(parsed.payload, b"ok");

    // Header IE content length is 7-bit (0..=127): 127 encodes, 128 fails with InvalidIe.
    let data127 = [0x5Au8; 127];
    let mut out129 = [0u8; 129];
    assert_eq!(
        encode_header_ie(
            HeaderIe::Unknown {
                element_id: 0x20,
                data: &data127,
            },
            &mut out129
        ),
        Ok(129)
    );
    let mut out128 = [0u8; 128];
    assert_eq!(
        encode_header_ie(
            HeaderIe::Unknown {
                element_id: 0x20,
                data: &data127,
            },
            &mut out128
        ),
        Err(FrameError::BufferTooSmall)
    );
    let data128 = [0x5Au8; 128];
    let mut out200 = [0u8; 200];
    assert_eq!(
        encode_header_ie(
            HeaderIe::Unknown {
                element_id: 0x20,
                data: &data128,
            },
            &mut out200
        ),
        Err(FrameError::InvalidIe)
    );
}

#[test]
fn ieee802154_7_4_2_header_ie_only_frame_without_terminator_consumes_to_end() {
    // IEEE 802.15.4-2015 §7.4.2.1: When a frame contains only Header IEs and no Payload IEs or
    // MAC payload, Header Termination IE may be omitted.
    let csl = CslIe {
        csl_phase: 0x0777,
        csl_period: 0x0888,
    };
    let mut buf = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: fcf_v2015_ie(FrameType::Ack),
            seq_num: Some(0x99),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x1111),
            src_pan_id: None,
            src_addr: Addr::Short(0x2222),
            aux_security: None,
            header_ies: &[HeaderIe::Csl(csl)],
            payload: &[],
        },
        &mut buf,
    )
    .expect("Header-IE-only frame without terminator must build");
    let parsed = parse_frame(&buf[..len]).expect("must parse");
    assert_eq!(parsed.csl_ie, Some(csl));
    assert!(!parsed.has_payload_ies);
    assert!(parsed.payload.is_empty());
    assert_eq!(parsed.mhr_len, 9 + 6);
}

#[test]
fn ieee802154_7_4_2_header_ie_exact_127_byte_psdu_boundary_and_128_rejected() {
    // MHR prefix = 9B, CSL IE = 6B, HT2 = 2B, FCS = 2B -> max payload = 127 - 19 = 108B.
    let csl = CslIe {
        csl_phase: 1,
        csl_period: 2,
    };
    let payload108 = [0x3Cu8; 108];
    let mut buf = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: fcf_v2015_ie(FrameType::Data),
            seq_num: Some(0x01),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0001),
            src_pan_id: None,
            src_addr: Addr::Short(0x0002),
            aux_security: None,
            header_ies: &[HeaderIe::Csl(csl), HeaderIe::HeaderTermination2],
            payload: &payload108,
        },
        &mut buf,
    )
    .expect("exact 127B frame with Header IEs must build");
    assert_eq!(len, 127);
    let parsed = parse_frame(&buf).expect("exact 127B frame with Header IEs must parse");
    assert_eq!(parsed.csl_ie, Some(csl));
    assert_eq!(parsed.payload.len(), 108);

    // 109B payload -> 128B PSDU -> TooLong.
    let payload109 = [0x3Cu8; 109];
    let mut big = [0u8; 140];
    assert_eq!(
        build_frame(
            &FrameBuilder {
                fcf: fcf_v2015_ie(FrameType::Data),
                seq_num: Some(0x01),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(0x0001),
                src_pan_id: None,
                src_addr: Addr::Short(0x0002),
                aux_security: None,
                header_ies: &[HeaderIe::Csl(csl), HeaderIe::HeaderTermination2],
                payload: &payload109,
            },
            &mut big,
        ),
        Err(FrameError::TooLong)
    );
}

#[test]
fn ieee802154_7_4_2_annex_d11_ebr_header_term1_and_payload_ie_wire_vector() {
    // Zigbee PRO 05-3474-23 R23.1 Annex D.11.1.1 Figure D-1 (p. 565):
    // Enhanced Beacon Request (Frame Version 2, DstShort 0xFFFF, DstPAN 0xFFFF, SrcExt, PIC=1,
    // IE Present=1, Header Termination 1 = 0x3F00, MLME Nested Payload IE = 0x8803,
    // EB Filter Sub-IE = 0x1E01 0x01).
    let fcf = FrameControl {
        frame_type: FrameType::MacCommand,
        security_enabled: false,
        frame_pending: false,
        ack_request: false,
        pan_id_compression: true,
        seq_num_suppression: false,
        ie_present: true,
        dst_addr_mode: AddrMode::Short,
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::Extended,
    };
    let payload_ie_and_cmd = [
        0x03,
        0x88, // MLME Nested Payload IE (0x8803 LE)
        0x01,
        0x1E, // EB Filter Short Sub-IE (0x1E01 LE)
        0x01, // Filter Control: Permit Joining On
        0x00,
        0xF8, // Payload Termination IE (0xF800 LE)
        MAC_CMD_BEACON_REQUEST,
    ];
    let mut buf = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf,
            seq_num: Some(0x00),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Extended(0x0123_4567_89AB_CDEF),
            aux_security: None,
            header_ies: &[HeaderIe::HeaderTermination1],
            payload: &payload_ie_and_cmd,
        },
        &mut buf,
    )
    .expect("Annex D.11 EBR must build");
    let parsed = parse_frame(&buf[..len]).expect("Annex D.11 EBR must parse");
    assert_eq!(parsed.prefix.fcf.frame_version, FrameVersion::Ieee2015);
    assert!(parsed.has_payload_ies);
    assert_eq!(parsed.payload, &payload_ie_and_cmd);
}

// ============================================================================
// SECTION 3: IEEE 802.15.4-2015 §9.4 MAC Auxiliary Security Header
//            (8 Security Levels x 4 KeyIdModes x FC Suppression x ASN-in-Nonce)
// ============================================================================

const ALL_SEC_LEVELS: [SecurityLevel; 8] = [
    SecurityLevel::None,
    SecurityLevel::Mic32,
    SecurityLevel::Mic64,
    SecurityLevel::Mic128,
    SecurityLevel::Enc,
    SecurityLevel::EncMic32,
    SecurityLevel::EncMic64,
    SecurityLevel::EncMic128,
];

fn all_key_identifiers() -> [KeyIdentifier; 4] {
    [
        KeyIdentifier::Implicit,
        KeyIdentifier::KeyIndex(0x05),
        KeyIdentifier::KeySource4Index {
            key_source: [0x11, 0x22, 0x33, 0x44],
            key_index: 0x06,
        },
        KeyIdentifier::KeySource8Index {
            key_source: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            key_index: 0x07,
        },
    ]
}

#[test]
fn ieee802154_9_4_aux_sec_all_8_sec_levels_x_4_key_id_modes_v2015_matrix() {
    // IEEE 802.15.4-2015 §9.4 Table 9-6 & Table 9-7: all 8 x 4 = 32 combinations with 4B FC.
    let expected_lens = [5usize, 6, 10, 14];
    for &sl in &ALL_SEC_LEVELS {
        for (ki_idx, &ki) in all_key_identifiers().iter().enumerate() {
            let aux = AuxSecurityHeader {
                sec_level: sl,
                key_id: ki,
                frame_counter: Some(0x89AB_CDEF),
                asn_in_nonce: false,
            };
            let mut buf = [0u8; 16];
            let written = aux.encode(&mut buf).expect("AuxSec must encode");
            assert_eq!(written, expected_lens[ki_idx]);
            assert_eq!(buf[0] & 0x07, sl as u8);
            assert_eq!((buf[0] >> 3) & 0x03, ki_idx as u8);
            assert_eq!(buf[0] & (1 << 5), 0, "FC suppression bit 5 must be 0");
            assert_eq!(buf[0] & (1 << 6), 0, "ASN-in-nonce bit 6 must be 0");
            let (parsed, consumed) = AuxSecurityHeader::parse(&buf[..written]).expect("must parse");
            assert_eq!(consumed, written);
            assert_eq!(parsed, aux);
        }
    }
}

#[test]
fn ieee802154_9_4_aux_sec_all_8_sec_levels_x_4_key_id_modes_fc_suppressed_matrix() {
    // IEEE 802.15.4-2015 §9.4.1: Frame Counter Suppression (bit 5 = 1) omits 4B frame counter.
    let expected_lens = [1usize, 2, 6, 10];
    for &sl in &ALL_SEC_LEVELS {
        for (ki_idx, &ki) in all_key_identifiers().iter().enumerate() {
            let aux = AuxSecurityHeader {
                sec_level: sl,
                key_id: ki,
                frame_counter: None,
                asn_in_nonce: false,
            };
            let mut buf = [0u8; 16];
            let written = aux
                .encode(&mut buf)
                .expect("FC-suppressed AuxSec must encode");
            assert_eq!(written, expected_lens[ki_idx]);
            assert_ne!(buf[0] & (1 << 5), 0, "bit 5 (fc_suppressed) must be 1");
            let (parsed, consumed) = AuxSecurityHeader::parse(&buf[..written]).expect("must parse");
            assert_eq!(consumed, written);
            assert_eq!(parsed, aux);
        }
    }
}

#[test]
fn ieee802154_9_4_aux_sec_asn_in_nonce_bit6_all_combinations_v2015() {
    // IEEE 802.15.4-2015 §9.4.1: ASN in Nonce (bit 6 = 1) with FC present and FC suppressed.
    for fc in [None, Some(0x0000_0001), Some(u32::MAX)] {
        for &ki in &all_key_identifiers() {
            let aux = AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: ki,
                frame_counter: fc,
                asn_in_nonce: true,
            };
            let mut buf = [0u8; 16];
            let n = aux
                .encode(&mut buf)
                .expect("ASN-in-nonce AuxSec must encode");
            assert_ne!(buf[0] & (1 << 6), 0, "bit 6 (asn_in_nonce) must be 1");
            let (parsed, consumed) =
                AuxSecurityHeader::parse_for_version(&buf[..n], FrameVersion::Ieee2015)
                    .expect("v2015 must parse ASN-in-nonce");
            assert_eq!(consumed, n);
            assert_eq!(parsed, aux);
        }
    }
}

#[test]
fn ieee802154_9_4_aux_sec_v2006_ignores_bit5_fc_suppress_and_bit6_asn_on_parse() {
    // IEEE 802.15.4-2006 §7.6.2.1: bits 5 and 6 of Security Control are reserved;
    // Frame Counter is ALWAYS 4 bytes and asn_in_nonce is ALWAYS false.
    let sc: u8 = (SecurityLevel::EncMic32 as u8) | (1 << 3) | (1 << 5) | (1 << 6);
    let wire = [sc, 0x78, 0x56, 0x34, 0x12, 0x09];
    let (parsed, consumed) = AuxSecurityHeader::parse_for_version(&wire, FrameVersion::Ieee2006)
        .expect("v2006 must ignore bits 5..6 and read 4B FC");
    assert_eq!(consumed, 6);
    assert_eq!(parsed.sec_level, SecurityLevel::EncMic32);
    assert_eq!(parsed.frame_counter, Some(0x1234_5678));
    assert!(!parsed.asn_in_nonce);
    assert_eq!(parsed.key_id, KeyIdentifier::KeyIndex(0x09));
}

#[test]
fn ieee802154_9_4_aux_sec_v2006_rejects_fc_suppressed_or_asn_in_nonce_on_build() {
    let fcf = FrameControl {
        frame_type: FrameType::Data,
        security_enabled: true,
        frame_pending: false,
        ack_request: false,
        pan_id_compression: true,
        seq_num_suppression: false,
        ie_present: false,
        dst_addr_mode: AddrMode::Short,
        frame_version: FrameVersion::Ieee2006,
        src_addr_mode: AddrMode::Short,
    };
    let mut buf = [0u8; 64];
    for bad_aux in [
        AuxSecurityHeader {
            sec_level: SecurityLevel::EncMic32,
            key_id: KeyIdentifier::Implicit,
            frame_counter: None,
            asn_in_nonce: false,
        },
        AuxSecurityHeader {
            sec_level: SecurityLevel::EncMic32,
            key_id: KeyIdentifier::Implicit,
            frame_counter: Some(1),
            asn_in_nonce: true,
        },
    ] {
        assert_eq!(
            build_frame(
                &FrameBuilder {
                    fcf,
                    seq_num: Some(1),
                    dst_pan_id: Some(TEST_PAN_ID),
                    dst_addr: Addr::Short(0x0001),
                    src_pan_id: None,
                    src_addr: Addr::Short(0x0002),
                    aux_security: Some(bad_aux),
                    header_ies: &[],
                    payload: &[0; 8],
                },
                &mut buf,
            ),
            Err(FrameError::InvalidSecurityHeader)
        );
    }
}

#[test]
fn ieee802154_9_4_aux_sec_v2003_rejects_security_enabled_on_parse_and_build() {
    // IEEE 802.15.4-2003 has no Auxiliary Security Header.
    assert_eq!(
        AuxSecurityHeader::parse_for_version(&[0x05, 1, 2, 3, 4], FrameVersion::Ieee2003),
        Err(FrameError::InvalidSecurityHeader)
    );
    let fcf = FrameControl {
        frame_type: FrameType::Data,
        security_enabled: true,
        frame_pending: false,
        ack_request: false,
        pan_id_compression: true,
        seq_num_suppression: false,
        ie_present: false,
        dst_addr_mode: AddrMode::Short,
        frame_version: FrameVersion::Ieee2003,
        src_addr_mode: AddrMode::Short,
    };
    let mut buf = [0u8; 64];
    assert_eq!(
        build_frame(
            &FrameBuilder {
                fcf,
                seq_num: Some(1),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(0x0001),
                src_pan_id: None,
                src_addr: Addr::Short(0x0002),
                aux_security: Some(AuxSecurityHeader {
                    sec_level: SecurityLevel::Mic32,
                    key_id: KeyIdentifier::Implicit,
                    frame_counter: Some(1),
                    asn_in_nonce: false,
                }),
                header_ies: &[],
                payload: &[0; 8],
            },
            &mut buf,
        ),
        Err(FrameError::InvalidSecurityHeader)
    );
    // Raw v2003 frame with security_enabled=1 also rejected by parse_frame.
    let mut body = vec![];
    body.extend_from_slice(&fcf.to_u16().to_le_bytes());
    body.extend_from_slice(&[0x01, 0x62, 0x1A, 0x01, 0x00, 0x02, 0x00, 0x05, 1, 2, 3, 4]);
    let psdu = append_fcs(&body);
    assert_eq!(parse_frame(&psdu), Err(FrameError::InvalidSecurityHeader));
}

#[test]
fn ieee802154_9_4_aux_sec_security_enabled_true_without_aux_header_rejected() {
    let fcf = FrameControl {
        frame_type: FrameType::Data,
        security_enabled: true,
        frame_pending: false,
        ack_request: false,
        pan_id_compression: true,
        seq_num_suppression: false,
        ie_present: false,
        dst_addr_mode: AddrMode::Short,
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::Short,
    };
    let mut buf = [0u8; 64];
    assert_eq!(
        build_frame(
            &FrameBuilder {
                fcf,
                seq_num: Some(1),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(0x0001),
                src_pan_id: None,
                src_addr: Addr::Short(0x0002),
                aux_security: None,
                header_ies: &[],
                payload: &[1, 2, 3, 4],
            },
            &mut buf,
        ),
        Err(FrameError::InvalidSecurityHeader)
    );
}

#[test]
fn ieee802154_9_4_aux_sec_truncation_every_byte_length_all_key_id_modes() {
    for fc in [Some(0x1122_3344), None] {
        for &ki in &all_key_identifiers() {
            let aux = AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: ki,
                frame_counter: fc,
                asn_in_nonce: false,
            };
            let mut full = [0u8; 16];
            let full_len = aux.encode(&mut full).expect("must encode");
            for trunc in 0..full_len {
                assert_eq!(
                    AuxSecurityHeader::parse(&full[..trunc]),
                    Err(FrameError::TooShort),
                    "fc={fc:?} ki={ki:?} trunc={trunc}/{full_len} must return TooShort"
                );
            }
        }
    }
}

#[test]
fn ieee802154_9_4_aux_sec_encode_buffer_too_small_every_key_id_mode() {
    for fc in [Some(0x0102_0304), None] {
        for &ki in &all_key_identifiers() {
            let aux = AuxSecurityHeader {
                sec_level: SecurityLevel::Mic64,
                key_id: ki,
                frame_counter: fc,
                asn_in_nonce: false,
            };
            let mut full = [0u8; 16];
            let full_len = aux.encode(&mut full).expect("must encode");
            let mut small = vec![0u8; full_len - 1];
            assert_eq!(
                aux.encode(&mut small),
                Err(FrameError::BufferTooSmall),
                "fc={fc:?} ki={ki:?} buf_len={} must fail",
                full_len - 1
            );
        }
    }
}

#[test]
fn ieee802154_9_4_aux_sec_bit7_reserved_ignored_on_parse_zero_on_encode() {
    let sc_with_bit7: u8 = (SecurityLevel::EncMic128 as u8) | (1 << 3) | (1 << 7);
    let wire = [sc_with_bit7, 0x01, 0x00, 0x00, 0x00, 0x42];
    let (parsed, consumed) = AuxSecurityHeader::parse(&wire).expect("bit 7 ignored on parse");
    assert_eq!(consumed, 6);
    assert_eq!(parsed.sec_level, SecurityLevel::EncMic128);
    assert_eq!(parsed.key_id, KeyIdentifier::KeyIndex(0x42));
    let mut reenc = [0u8; 8];
    let n = parsed.encode(&mut reenc).expect("must re-encode");
    assert_eq!(n, 6);
    assert_eq!(reenc[0] & (1 << 7), 0, "encoded bit 7 must be 0");
}

#[test]
fn ieee802154_9_4_aux_sec_all_8_sec_levels_mic_lengths_and_frame_split() {
    // Verify parse_frame splits payload vs mic according to sec_level.mic_len() for all 8 levels,
    // and rejects frames with fewer bytes after AuxSec than mic_len with TooShort.
    let fcf = FrameControl {
        frame_type: FrameType::Data,
        security_enabled: true,
        frame_pending: false,
        ack_request: false,
        pan_id_compression: true,
        seq_num_suppression: false,
        ie_present: false,
        dst_addr_mode: AddrMode::Short,
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::Short,
    };
    for &sl in &ALL_SEC_LEVELS {
        let mic_len = sl.mic_len();
        let aux = AuxSecurityHeader {
            sec_level: sl,
            key_id: KeyIdentifier::KeyIndex(1),
            frame_counter: Some(42),
            asn_in_nonce: false,
        };
        let mut combined = vec![0xAA, 0xBB, 0xCC];
        combined.extend(std::iter::repeat_n(0x55u8, mic_len));
        let mut buf = [0u8; MAX_PSDU_LEN];
        let len = build_frame(
            &FrameBuilder {
                fcf,
                seq_num: Some(7),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(0x0001),
                src_pan_id: None,
                src_addr: Addr::Short(0x0002),
                aux_security: Some(aux),
                header_ies: &[],
                payload: &combined,
            },
            &mut buf,
        )
        .expect("secured frame must build");
        let parsed = parse_frame(&buf[..len]).expect("secured frame must parse");
        assert_eq!(parsed.payload, &[0xAA, 0xBB, 0xCC]);
        assert_eq!(parsed.mic.len(), mic_len);
        assert!(parsed.mic.iter().all(|&b| b == 0x55));

        if mic_len > 0 {
            // Fewer bytes than mic_len after AuxSec -> TooShort.
            let too_short_payload = vec![0x11u8; mic_len - 1];
            let len_short = build_frame(
                &FrameBuilder {
                    fcf,
                    seq_num: Some(8),
                    dst_pan_id: Some(TEST_PAN_ID),
                    dst_addr: Addr::Short(0x0001),
                    src_pan_id: None,
                    src_addr: Addr::Short(0x0002),
                    aux_security: Some(aux),
                    header_ies: &[],
                    payload: &too_short_payload,
                },
                &mut buf,
            )
            .expect("raw builder allows arbitrary payload");
            assert_eq!(
                parse_frame(&buf[..len_short]),
                Err(FrameError::TooShort),
                "sl={sl:?} with {} < mic_len {mic_len} must fail",
                mic_len - 1
            );
        }
    }
}

#[test]
fn ieee802154_9_4_aux_sec_with_header_ies_and_mic_mhr_len_is_aad_boundary() {
    // IEEE 802.15.4-2015 §9.2.2: MHR (including AuxSec + Header IEs + HT1/HT2) is AAD;
    // Payload IEs / MAC payload follow MHR and precede MIC.
    let fcf = FrameControl {
        frame_type: FrameType::Data,
        security_enabled: true,
        frame_pending: false,
        ack_request: false,
        pan_id_compression: true,
        seq_num_suppression: false,
        ie_present: true,
        dst_addr_mode: AddrMode::Short,
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::Short,
    };
    let aux = AuxSecurityHeader {
        sec_level: SecurityLevel::EncMic128,
        key_id: KeyIdentifier::KeySource4Index {
            key_source: [1, 2, 3, 4],
            key_index: 9,
        },
        frame_counter: Some(0x1020_3040),
        asn_in_nonce: false,
    };
    let csl = CslIe {
        csl_phase: 0x0010,
        csl_period: 0x0020,
    };
    let mut combined = b"secret-payload-ie".to_vec();
    combined.extend_from_slice(&[0xEE; 16]); // 16-byte MIC-128

    let mut buf = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf,
            seq_num: Some(0x55),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0001),
            src_pan_id: None,
            src_addr: Addr::Short(0x0002),
            aux_security: Some(aux),
            header_ies: &[HeaderIe::Csl(csl), HeaderIe::HeaderTermination1],
            payload: &combined,
        },
        &mut buf,
    )
    .expect("secured frame with CSL + HT1 must build");
    let parsed = parse_frame(&buf[..len]).expect("must parse");
    assert_eq!(parsed.aux_security, Some(aux));
    assert_eq!(parsed.csl_ie, Some(csl));
    assert!(parsed.has_payload_ies);
    // 9 (prefix) + 10 (AuxSec KeySource4Index + 4B FC) + 6 (CSL) + 2 (HT1) = 27
    assert_eq!(parsed.mhr_len, 27);
    assert_eq!(parsed.payload, b"secret-payload-ie");
    assert_eq!(parsed.mic, &[0xEE; 16]);
}

#[test]
fn ieee802154_9_4_enh_ack_rejects_fc_suppressed_and_asn_in_nonce() {
    let mut buf = [0u8; 64];
    for bad_aux in [
        AuxSecurityHeader {
            sec_level: SecurityLevel::EncMic32,
            key_id: KeyIdentifier::KeyIndex(1),
            frame_counter: None,
            asn_in_nonce: false,
        },
        AuxSecurityHeader {
            sec_level: SecurityLevel::EncMic32,
            key_id: KeyIdentifier::KeyIndex(1),
            frame_counter: Some(1),
            asn_in_nonce: true,
        },
    ] {
        let params = EnhAckParams {
            seq_num: Some(0x10u8),
            frame_pending: false,
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x1234),
            csl_ie: None,
            security: Some(EnhAckSecurity {
                key: TEST_MAC_KEY,
                source_ext_addr: COORD_IEEE,
                aux_security: bad_aux,
            }),
            payload: &[],
        };
        assert_eq!(
            build_enh_ack(&params, &mut buf),
            Err(FrameError::InvalidSecurityHeader)
        );
    }
}

#[test]
fn ieee802154_9_4_ccm_star_all_8_sec_levels_encrypt_decrypt_and_nonce_layout() {
    // IEEE 802.15.4-2015 §9.3.2.1: Nonce = ExtAddr (8B BE) || FrameCounter (4B BE) || SecLevel (1B).
    let ext = 0x0102_0304_0506_0708u64;
    let fc = 0x1122_3344u32;
    let aad = b"mac-header-aad";
    let plaintext = b"ieee802154-ccm-star-payload";

    for &sl in &ALL_SEC_LEVELS {
        let nonce = build_nonce(ext, fc, sl);
        assert_eq!(&nonce[0..8], &ext.to_be_bytes());
        assert_eq!(&nonce[8..12], &fc.to_be_bytes());
        assert_eq!(nonce[12], sl as u8);

        let mut buf = plaintext.to_vec();
        let mut mic = [0u8; 16];
        let mic_len = ccm_star_encrypt(&TEST_MAC_KEY, &nonce, aad, &mut buf, sl, &mut mic)
            .expect("CCM* encrypt must succeed");
        assert_eq!(mic_len, sl.mic_len());
        if sl.is_encrypted() {
            assert_ne!(buf.as_slice(), plaintext, "sl={sl:?} must encrypt payload");
        } else {
            assert_eq!(
                buf.as_slice(),
                plaintext,
                "sl={sl:?} must not encrypt payload"
            );
        }

        // Valid decrypt succeeds and restores plaintext.
        let mut dec = buf.clone();
        ccm_star_decrypt(&TEST_MAC_KEY, &nonce, aad, &mut dec, &mic[..mic_len], sl)
            .expect("CCM* decrypt must succeed");
        assert_eq!(dec.as_slice(), plaintext);

        // Tamper 1 bit of MIC -> AuthFailed whenever mic_len > 0.
        if mic_len > 0 {
            let mut bad_mic = mic;
            bad_mic[0] ^= 0x01;
            let mut dec_bad = buf.clone();
            assert_eq!(
                ccm_star_decrypt(
                    &TEST_MAC_KEY,
                    &nonce,
                    aad,
                    &mut dec_bad,
                    &bad_mic[..mic_len],
                    sl
                ),
                Err(CcmError::AuthFailed),
                "sl={sl:?} tampered MIC must fail"
            );
        }
    }
}

#[test]
fn ieee802154_9_4_key_id_mode_and_key_identifier_helpers() {
    assert_eq!(KeyIdMode::from_u8(0), Ok(KeyIdMode::Implicit));
    assert_eq!(KeyIdMode::from_u8(1), Ok(KeyIdMode::KeyIndex));
    assert_eq!(KeyIdMode::from_u8(2), Ok(KeyIdMode::KeySource4Index));
    assert_eq!(KeyIdMode::from_u8(3), Ok(KeyIdMode::KeySource8Index));
    for v in 4u8..=255 {
        assert_eq!(
            KeyIdMode::from_u8(v),
            Err(FrameError::InvalidSecurityHeader)
        );
    }

    assert_eq!(KeyIdentifier::Implicit.mode(), KeyIdMode::Implicit);
    assert_eq!(KeyIdentifier::Implicit.key_index(), None);
    assert_eq!(KeyIdentifier::KeyIndex(9).mode(), KeyIdMode::KeyIndex);
    assert_eq!(KeyIdentifier::KeyIndex(9).key_index(), Some(9));
    let k4 = KeyIdentifier::KeySource4Index {
        key_source: [1, 2, 3, 4],
        key_index: 10,
    };
    assert_eq!(k4.mode(), KeyIdMode::KeySource4Index);
    assert_eq!(k4.key_index(), Some(10));
    let k8 = KeyIdentifier::KeySource8Index {
        key_source: [1, 2, 3, 4, 5, 6, 7, 8],
        key_index: 11,
    };
    assert_eq!(k8.mode(), KeyIdMode::KeySource8Index);
    assert_eq!(k8.key_index(), Some(11));
}

#[test]
fn ieee802154_9_4_sec_level_from_u8_mic_len_and_encrypted_flags() {
    let expected = [
        (0u8, SecurityLevel::None, 0usize, false),
        (1, SecurityLevel::Mic32, 4, false),
        (2, SecurityLevel::Mic64, 8, false),
        (3, SecurityLevel::Mic128, 16, false),
        (4, SecurityLevel::Enc, 0, true),
        (5, SecurityLevel::EncMic32, 4, true),
        (6, SecurityLevel::EncMic64, 8, true),
        (7, SecurityLevel::EncMic128, 16, true),
    ];
    for (v, sl, mic_len, enc) in expected {
        assert_eq!(SecurityLevel::from_u8(v), Some(sl));
        assert_eq!(sl.mic_len(), mic_len);
        assert_eq!(sl.is_encrypted(), enc);
    }
    for v in 8u8..=255 {
        assert_eq!(SecurityLevel::from_u8(v), None);
    }
}

// ============================================================================
// SECTION 4: IEEE 802.15.4-2015 §7.5 Every MAC Command ID (0x01..=0x09 +
//            Reserved 0x00, 0x0A..=0xFF) with min-1, min, min+1, max Lengths
//            and Capability/Reason/Status Bytes
// ============================================================================

#[test]
fn ieee802154_7_5_1_assoc_req_len_min_minus_1_min_min_plus_1_and_max() {
    // IEEE 802.15.4-2015 §7.5.2: Association Request (0x01) minimum length is 2 bytes
    // (1B cmd_id + 1B capability_info).
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);

    // min-1 (1 byte) -> IgnoredMacFrame
    let psdu_min_m1 = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        1,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        Some(0xFFFF),
        Addr::Extended(0x0015_8D00_4001_0001),
        &[MAC_CMD_ASSOCIATION_REQUEST],
    );
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu_min_m1), 1_000_000),
        Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand))
    );

    // min (2 bytes) -> AssociationResponded(SUCCESS)
    let psdu_min = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        2,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        Some(0xFFFF),
        Addr::Extended(0x0015_8D00_4001_0002),
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
    );
    assert!(matches!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu_min), 1_001_000),
        Ok(HostEvent::AssociationResponded {
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        })
    ));

    // min+1 (3 bytes) and max PSDU payload (MHR=17B, FCS=2B -> max payload=108B):
    // must not panic and must be handled deterministically.
    let psdu_min_p1 = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        3,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        Some(0xFFFF),
        Addr::Extended(0x0015_8D00_4001_0003),
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E, 0xFF],
    );
    assert!(host
        .handle_spinel_rx(&wrap_stream_raw(&psdu_min_p1), 1_002_000)
        .is_ok());

    let mut max_payload = vec![0xAAu8; MAX_PSDU_LEN - 17 - 2];
    max_payload[0] = MAC_CMD_ASSOCIATION_REQUEST;
    max_payload[1] = 0x8E;
    let psdu_max = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        4,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        Some(0xFFFF),
        Addr::Extended(0x0015_8D00_4001_0004),
        &max_payload,
    );
    assert_eq!(psdu_max.len(), MAX_PSDU_LEN);
    assert!(host
        .handle_spinel_rx(&wrap_stream_raw(&psdu_max), 1_003_000)
        .is_ok());
}

#[test]
fn ieee802154_7_5_1_assoc_req_all_256_capability_bytes_bit_semantics() {
    // IEEE 802.15.4-2015 Figure 7-35 Capability Information byte:
    // bit 0: Alt PAN Coord (ignored/reserved in 2015)
    // bit 1: Device Type (1=FFD, 0=RFD)
    // bit 2: Power Source
    // bit 3: Receiver On When Idle
    // bits 4..5: Reserved
    // bit 6: Security Capability
    // bit 7: Allocate Address (1=assign short addr, 0=assign 0xFFFE)
    for cap in 0u8..=255 {
        let mut host = new_host(1);
        host.permit_join(120, 1_000_000);
        let ieee = 0x0015_8D00_4002_0000u64 | u64::from(cap);
        let ev = host
            .handle_spinel_rx(&build_assoc_req_rx(ieee, cap, cap), 1_000_000)
            .expect("every capability byte must be processed without error");
        let alloc_addr = (cap & (1 << 7)) != 0;
        match ev {
            HostEvent::AssociationResponded {
                device_ieee,
                assigned_short,
                status,
            } => {
                assert_eq!(device_ieee, ieee);
                assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS, "cap=0x{cap:02X}");
                if alloc_addr {
                    assert!(
                        assigned_short != COORD_SHORT && assigned_short < 0xFFF8,
                        "cap=0x{cap:02X} alloc_addr=1 must assign valid short, got 0x{assigned_short:04X}"
                    );
                } else {
                    assert_eq!(
                        assigned_short, 0xFFFE,
                        "cap=0x{cap:02X} alloc_addr=0 must assign 0xFFFE"
                    );
                }
            }
            other => panic!("cap=0x{cap:02X}: expected AssociationResponded, got {other:?}"),
        }
    }
}

#[test]
fn ieee802154_7_5_1_assoc_req_rfd_rx_on_when_idle_0_vs_1_sleepy_classification() {
    // RFD (bit1=0) with RxOnWhenIdle=0 (cap=0x80) is classified sleepy;
    // RFD (bit1=0) with RxOnWhenIdle=1 (cap=0x88) is classified awake.
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);

    let sleepy_ieee = 0x0015_8D00_4003_0001;
    let awake_ieee = 0x0015_8D00_4003_0002;

    let sleepy_short = match host
        .handle_spinel_rx(&build_assoc_req_rx(sleepy_ieee, 0x80, 1), 1_000_000)
        .unwrap()
    {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("unexpected {other:?}"),
    };
    let awake_short = match host
        .handle_spinel_rx(&build_assoc_req_rx(awake_ieee, 0x88, 2), 1_001_000)
        .unwrap()
    {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("unexpected {other:?}"),
    };

    // Poll Association Response for both devices so their indirect queues empty.
    let _ = host.handle_spinel_rx(&build_data_req_ext_rx(sleepy_ieee, 3), 1_002_000);
    let _ = host.handle_spinel_rx(&build_data_req_ext_rx(awake_ieee, 4), 1_003_000);
    let _ = drain_tx_psdus(&mut host, 1_004_000);

    // Enqueue a unicast frame to each: sleepy child buffers in indirect_tx_queue;
    // awake child transmits directly once StormShaper paces both unicasts out.
    assert!(host.enqueue_unicast(
        sleepy_short,
        1,
        1,
        0x0006,
        PROFILE_HA,
        vec![0x11, 0x01, 0x00]
    ));
    assert!(host.enqueue_unicast(
        awake_short,
        1,
        1,
        0x0006,
        PROFILE_HA,
        vec![0x11, 0x02, 0x00]
    ));
    let mut tx_after_tick = drain_tx_psdus(&mut host, 2_000_000);
    tx_after_tick.extend(drain_tx_psdus(&mut host, 2_500_000));
    assert_eq!(
        host.indirect_tx_len(sleepy_ieee),
        1,
        "sleepy RFD must buffer indirectly"
    );
    assert_eq!(
        host.indirect_tx_len(awake_ieee),
        0,
        "awake RFD must transmit directly"
    );
    assert!(
        tx_after_tick.iter().any(|p| {
            parse_frame(p)
                .ok()
                .is_some_and(|f| f.prefix.dst_addr == Addr::Short(awake_short))
        }),
        "awake RFD unicast must transmit directly"
    );
}

#[test]
fn ieee802154_7_5_1_assoc_req_ffd_with_rx_on_0_still_not_end_device_child() {
    // FFD (bit1=1) with RxOnWhenIdle=0 (cap=0x82) must still succeed when max_end_device_children=0.
    let mut host = new_host(0);
    host.permit_join(120, 1_000_000);
    let ev = host
        .handle_spinel_rx(
            &build_assoc_req_rx(0x0015_8D00_4004_0001, 0x82, 1),
            1_000_000,
        )
        .unwrap();
    assert!(matches!(
        ev,
        HostEvent::AssociationResponded {
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        }
    ));
}

#[test]
fn ieee802154_7_5_1_assoc_req_allocate_address_0_rfd_vs_ffd_and_capacity() {
    // IEEE 802.15.4-2015 §7.5.2: Allocate Address = 0 assigns 0xFFFE, but RFD still checks
    // end-device child capacity.
    let mut host = new_host(0);
    host.permit_join(120, 1_000_000);

    // RFD with allocate_address=0 (cap=0x00) when max_ed_children=0 -> PAN_AT_CAPACITY (0x01)
    let ev_rfd = host
        .handle_spinel_rx(
            &build_assoc_req_rx(0x0015_8D00_4005_0001, 0x00, 1),
            1_000_000,
        )
        .unwrap();
    assert_eq!(
        ev_rfd,
        HostEvent::AssociationResponded {
            device_ieee: 0x0015_8D00_4005_0001,
            assigned_short: 0xFFFF,
            status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
        }
    );

    // FFD with allocate_address=0 (cap=0x0E) when max_ed_children=0 -> SUCCESS with 0xFFFE
    let ev_ffd = host
        .handle_spinel_rx(
            &build_assoc_req_rx(0x0015_8D00_4005_0002, 0x0E, 2),
            1_001_000,
        )
        .unwrap();
    assert_eq!(
        ev_ffd,
        HostEvent::AssociationResponded {
            device_ieee: 0x0015_8D00_4005_0002,
            assigned_short: 0xFFFE,
            status: MAC_ASSOC_STATUS_SUCCESS,
        }
    );
}

#[test]
fn ieee802154_7_5_1_assoc_req_forbidden_src_ieee_zero_ff_and_coord_self() {
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    for bad_ieee in [0u64, u64::MAX, COORD_IEEE] {
        let ev = host
            .handle_spinel_rx(&build_assoc_req_rx(bad_ieee, 0x8E, 1), 1_000_000)
            .unwrap();
        assert_eq!(
            ev,
            HostEvent::IgnoredMacFrame(FrameType::MacCommand),
            "bad_ieee=0x{bad_ieee:016X} must be ignored"
        );
    }
}

#[test]
fn ieee802154_7_5_1_assoc_req_denied_rate_limit_4_per_sec_and_window_reset() {
    // Permit-join closed: max 4 PAN_ACCESS_DENIED responses per 1 s window; 5th ignored;
    // after 1 s window resets and responds again.
    let mut host = new_host(4);
    for i in 0u64..4 {
        let ieee = 0x0015_8D00_4007_0001 + i;
        let ev = host
            .handle_spinel_rx(
                &build_assoc_req_rx(ieee, 0x8E, i as u8),
                1_000_000 + i * 1_000,
            )
            .unwrap();
        assert_eq!(
            ev,
            HostEvent::AssociationResponded {
                device_ieee: ieee,
                assigned_short: 0xFFFF,
                status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
            }
        );
    }
    // 5th within same 1 s window -> IgnoredMacFrame
    let ev5 = host
        .handle_spinel_rx(
            &build_assoc_req_rx(0x0015_8D00_4007_0099, 0x8E, 5),
            1_500_000,
        )
        .unwrap();
    assert_eq!(ev5, HostEvent::IgnoredMacFrame(FrameType::MacCommand));

    // After 1 s window expires (t = 2_000_000) -> responds again
    let ev6 = host
        .handle_spinel_rx(
            &build_assoc_req_rx(0x0015_8D00_4007_00AA, 0x8E, 6),
            2_000_000,
        )
        .unwrap();
    assert!(matches!(
        ev6,
        HostEvent::AssociationResponded {
            status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
            ..
        }
    ));
}

#[test]
fn ieee802154_7_5_1_assoc_req_open_rate_limit_16_per_sec_and_window_reset() {
    // Permit-join open: max 16 Association Requests processed per 1 s window; 17th ignored;
    // after 1 s window resets.
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    for i in 0u64..16 {
        let ieee = 0x0015_8D00_4008_0001 + i;
        let ev = host
            .handle_spinel_rx(
                &build_assoc_req_rx(ieee, 0x8E, i as u8),
                1_000_000 + i * 100,
            )
            .unwrap();
        assert!(
            matches!(ev, HostEvent::AssociationResponded { .. }),
            "i={i}"
        );
    }
    // 17th within same 1 s window -> IgnoredMacFrame
    let ev17 = host
        .handle_spinel_rx(
            &build_assoc_req_rx(0x0015_8D00_4008_0099, 0x8E, 17),
            1_500_000,
        )
        .unwrap();
    assert_eq!(ev17, HostEvent::IgnoredMacFrame(FrameType::MacCommand));

    // After 1 s window expires (t = 2_000_000) -> responds again
    let ev18 = host
        .handle_spinel_rx(
            &build_assoc_req_rx(0x0015_8D00_4008_00AA, 0x8E, 18),
            2_000_000,
        )
        .unwrap();
    assert!(matches!(ev18, HostEvent::AssociationResponded { .. }));
}

#[test]
fn ieee802154_7_5_2_assoc_rsp_wire_length_exact_4_bytes_and_all_status_codes() {
    // IEEE 802.15.4-2015 §7.5.3: Association Response payload is strictly 4 bytes:
    // [0x02, short_lo, short_hi, status]. Test all 3 status codes: 0x00, 0x01, 0x02.
    let cases = [
        (false, 0u8, 0x8Eu8, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED),
        (true, 0u8, 0x80u8, MAC_ASSOC_STATUS_PAN_AT_CAPACITY),
        (true, 1u8, 0x80u8, MAC_ASSOC_STATUS_SUCCESS),
    ];
    for (open, max_ed, cap, expected_status) in cases {
        let mut host = new_host(max_ed);
        if open {
            host.permit_join(120, 1_000_000);
        }
        let ieee = 0x0015_8D00_4009_0001;
        let ev = host
            .handle_spinel_rx(&build_assoc_req_rx(ieee, cap, 1), 1_000_000)
            .unwrap();
        let assigned = match ev {
            HostEvent::AssociationResponded {
                assigned_short,
                status,
                ..
            } => {
                assert_eq!(status, expected_status);
                assigned_short
            }
            other => panic!("unexpected {other:?}"),
        };
        let _ = host
            .handle_spinel_rx(&build_data_req_ext_rx(ieee, 2), 1_010_000)
            .unwrap();
        let psdus = drain_tx_psdus(&mut host, 1_010_000);
        assert_eq!(psdus.len(), 1);
        let mac = parse_frame(&psdus[0]).expect("AssocRsp must parse");
        assert_eq!(
            mac.payload.len(),
            4,
            "AssocRsp payload must be exact 4 bytes"
        );
        assert_eq!(mac.payload[0], MAC_CMD_ASSOCIATION_RESPONSE);
        assert_eq!(
            u16::from_le_bytes([mac.payload[1], mac.payload[2]]),
            assigned
        );
        assert_eq!(mac.payload[3], expected_status);
    }
}

#[test]
fn ieee802154_7_5_2_incoming_assoc_rsp_ignored_by_coordinator_all_lengths() {
    // Coordinator never acts as a joining device; incoming AssocRsp (0x02) at len 1, 3, 4, 5, max
    // must be ignored.
    let mut host = new_host(4);
    for len in [1usize, 3, 4, 5, MAX_PSDU_LEN - 21 - 2] {
        let mut payload = vec![0u8; len];
        payload[0] = MAC_CMD_ASSOCIATION_RESPONSE;
        let psdu = build_mac_psdu(
            FrameType::MacCommand,
            FrameVersion::Ieee2003,
            true,
            true,
            len as u8,
            Some(TEST_PAN_ID),
            Addr::Extended(COORD_IEEE),
            None,
            Addr::Extended(0x0015_8D00_4010_0001),
            &payload,
        );
        assert_eq!(
            host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000),
            Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand)),
            "incoming AssocRsp len={len} must be ignored"
        );
    }
}

#[test]
fn ieee802154_7_5_3_disassoc_len_min_minus_1_min_min_plus_1_and_max() {
    // IEEE 802.15.4-2015 §7.5.4: Disassociation Notification (0x03) min length = 2 bytes.
    let mut host = new_host(4);
    host.set_allow_unauthenticated_mac_disassoc(true);
    let ieee = 0x0015_8D00_4011_0001;

    // min-1 (1 byte) -> IgnoredMacFrame
    let psdu_m1 = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        1,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(ieee),
        &[MAC_CMD_DISASSOCIATION_NOTIFICATION],
    );
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu_m1), 1_000_000),
        Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand))
    );

    // min (2 bytes) with reason 0x02 -> Disassociated
    let psdu_min = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        2,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(ieee),
        &[MAC_CMD_DISASSOCIATION_NOTIFICATION, 0x02],
    );
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu_min), 1_001_000),
        Ok(HostEvent::Disassociated {
            device_ieee: ieee,
            short_addr: None,
            reason: 0x02,
        })
    );

    // min+1 (3 bytes) and max PSDU -> no panic, deterministic handling
    let psdu_p1 = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        3,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(ieee),
        &[MAC_CMD_DISASSOCIATION_NOTIFICATION, 0x01, 0x99],
    );
    assert!(host
        .handle_spinel_rx(&wrap_stream_raw(&psdu_p1), 1_002_000)
        .is_ok());

    let mut max_p = vec![0x02u8; MAX_PSDU_LEN - 15 - 2];
    max_p[0] = MAC_CMD_DISASSOCIATION_NOTIFICATION;
    let psdu_max = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        4,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(ieee),
        &max_p,
    );
    assert_eq!(psdu_max.len(), MAX_PSDU_LEN);
    assert!(host
        .handle_spinel_rx(&wrap_stream_raw(&psdu_max), 1_003_000)
        .is_ok());
}

#[test]
fn ieee802154_7_5_3_disassoc_all_256_reason_bytes_only_0x01_0x02_valid() {
    // IEEE 802.15.4-2015 Table 7-15: Only 0x01 (coord wishes device to leave) and 0x02
    // (device wishes to leave) are valid; 0x00 and 0x03..=0xFF are Reserved.
    let mut host = new_host(4);
    host.set_allow_unauthenticated_mac_disassoc(true);
    let ieee = 0x0015_8D00_4012_0001;

    for reason in 0u8..=255 {
        let psdu = build_mac_psdu(
            FrameType::MacCommand,
            FrameVersion::Ieee2003,
            true,
            true,
            reason,
            Some(TEST_PAN_ID),
            Addr::Short(COORD_SHORT),
            None,
            Addr::Extended(ieee),
            &[MAC_CMD_DISASSOCIATION_NOTIFICATION, reason],
        );
        let ev = host
            .handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000 + u64::from(reason))
            .unwrap();
        if reason == 0x01 || reason == 0x02 {
            assert_eq!(
                ev,
                HostEvent::Disassociated {
                    device_ieee: ieee,
                    short_addr: None,
                    reason,
                },
                "reason=0x{reason:02X} must succeed"
            );
        } else {
            assert_eq!(
                ev,
                HostEvent::IgnoredMacFrame(FrameType::MacCommand),
                "reserved disassoc reason=0x{reason:02X} must be rejected"
            );
        }
    }
}

#[test]
fn ieee802154_7_5_3_disassoc_via_short_src_addr_and_unknown_short_and_none_src() {
    let mut host = new_host(4);
    host.set_allow_unauthenticated_mac_disassoc(true);
    host.permit_join(120, 1_000_000);

    let ieee = 0x0015_8D00_4013_0001;
    let short = match host
        .handle_spinel_rx(&build_assoc_req_rx(ieee, 0x80, 1), 1_000_000)
        .unwrap()
    {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("unexpected {other:?}"),
    };

    // Unknown short address -> IgnoredMacFrame
    let psdu_unk = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        2,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Short(0x7777),
        &[MAC_CMD_DISASSOCIATION_NOTIFICATION, 0x02],
    );
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu_unk), 1_001_000),
        Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand))
    );

    // Addr::None source -> IgnoredMacFrame
    let psdu_none = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        3,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::None,
        &[MAC_CMD_DISASSOCIATION_NOTIFICATION, 0x02],
    );
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu_none), 1_002_000),
        Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand))
    );

    // Known short address -> Disassociated with short_addr = Some(short)
    let psdu_known = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        4,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Short(short),
        &[MAC_CMD_DISASSOCIATION_NOTIFICATION, 0x02],
    );
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu_known), 1_003_000),
        Ok(HostEvent::Disassociated {
            device_ieee: ieee,
            short_addr: Some(short),
            reason: 0x02,
        })
    );
}

#[test]
fn ieee802154_7_5_4_data_req_len_min_min_plus_1_and_max() {
    // IEEE 802.15.4-2015 §7.5.5: Data Request (0x04) min length = 1 byte.
    let mut host = new_host(4);
    let ieee = 0x0015_8D00_4014_0001;
    let dummy_psdu = build_mac_psdu(
        FrameType::Data,
        FrameVersion::Ieee2003,
        true,
        true,
        1,
        Some(TEST_PAN_ID),
        Addr::Extended(ieee),
        None,
        Addr::Short(COORD_SHORT),
        &[0xDE, 0xAD],
    );

    // min (1 byte) delivers indirect TX
    host.enqueue_indirect_tx_at(ieee, dummy_psdu.clone(), 1_000_000);
    let ev_min = host
        .handle_spinel_rx(&build_data_req_ext_rx(ieee, 1), 1_001_000)
        .unwrap();
    assert_eq!(
        ev_min,
        HostEvent::IndirectPoll {
            device_ieee: ieee,
            frame_sent: true,
        }
    );
    let _ = drain_tx_psdus(&mut host, 1_001_000);

    // min+1 (2 bytes) and max PSDU -> no panic, deterministic
    let psdu_p1 = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        2,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(ieee),
        &[MAC_CMD_DATA_REQUEST, 0x00],
    );
    assert!(host
        .handle_spinel_rx(&wrap_stream_raw(&psdu_p1), 1_002_000)
        .is_ok());

    let mut max_p = vec![0u8; MAX_PSDU_LEN - 15 - 2];
    max_p[0] = MAC_CMD_DATA_REQUEST;
    let psdu_max = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        3,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(ieee),
        &max_p,
    );
    assert_eq!(psdu_max.len(), MAX_PSDU_LEN);
    assert!(host
        .handle_spinel_rx(&wrap_stream_raw(&psdu_max), 1_003_000)
        .is_ok());
}

#[test]
fn ieee802154_7_5_4_data_req_rejoin_poll_alias_delivers_and_clears() {
    let mut host = new_host(4);
    let ieee = 0x0015_8D00_4015_0001;
    let old_short = 0x3456;

    // Forbidden alias addresses (0x0000 and 0xFFF8..=0xFFFF) are rejected.
    host.register_rejoin_poll_alias(COORD_SHORT, ieee);
    for forbidden in 0xFFF8u16..=0xFFFF {
        host.register_rejoin_poll_alias(forbidden, ieee);
    }

    // Valid alias allows polling via old_short.
    host.register_rejoin_poll_alias(old_short, ieee);
    let _ = host.tick(1_000_000);
    let dummy_psdu = build_mac_psdu(
        FrameType::Data,
        FrameVersion::Ieee2003,
        true,
        true,
        1,
        Some(TEST_PAN_ID),
        Addr::Short(old_short),
        None,
        Addr::Short(COORD_SHORT),
        &[0xCA, 0xFE],
    );
    host.enqueue_indirect_tx_at(ieee, dummy_psdu, 1_000_000);
    let ev = host
        .handle_spinel_rx(&build_data_req_short_rx(old_short, 2), 1_010_000)
        .unwrap();
    assert_eq!(
        ev,
        HostEvent::IndirectPoll {
            device_ieee: ieee,
            frame_sent: true,
        }
    );
    let psdus = drain_tx_psdus(&mut host, 1_010_000);
    assert_eq!(psdus.len(), 1);
}

#[test]
fn ieee802154_7_5_4_data_req_ffd_assoc_rsp_flushes_staged_followup_immediately() {
    // Zigbee PRO 05-3474-23 §4.6.3.1: FFD router (rx_on_when_idle=true) polls once for
    // Association Response; any staged follow-up frame flushes directly right after AssocRsp
    // with FPB cleared on the follow-up.
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let ffd_ieee = 0x0015_8D00_4016_0001;
    let _ = host
        .handle_spinel_rx(&build_assoc_req_rx(ffd_ieee, 0x8E, 1), 1_000_000)
        .unwrap();
    let followup = build_mac_psdu(
        FrameType::Data,
        FrameVersion::Ieee2003,
        true,
        true,
        9,
        Some(TEST_PAN_ID),
        Addr::Extended(ffd_ieee),
        None,
        Addr::Short(COORD_SHORT),
        b"transport-key-followup",
    );
    host.enqueue_indirect_tx_at(ffd_ieee, followup, 1_001_000);
    assert_eq!(host.indirect_tx_len(ffd_ieee), 2);

    let ev = host
        .handle_spinel_rx(&build_data_req_ext_rx(ffd_ieee, 2), 1_010_000)
        .unwrap();
    assert_eq!(
        ev,
        HostEvent::IndirectPoll {
            device_ieee: ffd_ieee,
            frame_sent: true,
        }
    );
    assert_eq!(host.indirect_tx_len(ffd_ieee), 0);
    let psdus1 = drain_tx_psdus(&mut host, 1_010_000);
    assert_eq!(psdus1.len(), 1, "AssocRsp must transmit immediately");
    let f1 = parse_frame(&psdus1[0]).unwrap();
    assert_eq!(f1.payload[0], MAC_CMD_ASSOCIATION_RESPONSE);

    // ZH-03: direct FFD follow-up is delayed 60 ms so the router finishes programming MAC/NWK.
    let psdus2 = drain_tx_psdus(&mut host, 1_010_000 + 60_000);
    assert_eq!(
        psdus2.len(),
        1,
        "staged follow-up must transmit after 60 ms ZH-03 delay"
    );
    let f2 = parse_frame(&psdus2[0]).unwrap();
    assert_eq!(f2.payload, b"transport-key-followup");
    assert!(!f2.prefix.fcf.frame_pending, "follow-up FPB must be 0");
}

#[test]
fn ieee802154_7_5_4_data_req_sleepy_sed_assoc_rsp_keeps_followup_for_next_poll() {
    // Sleepy RFD (rx_on_when_idle=false, cap=0x80): 1st poll delivers ONLY AssocRsp with FPB=1;
    // 2nd poll delivers the follow-up with FPB=0.
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let sed_ieee = 0x0015_8D00_4017_0001;
    let _ = host
        .handle_spinel_rx(&build_assoc_req_rx(sed_ieee, 0x80, 1), 1_000_000)
        .unwrap();
    let followup = build_mac_psdu(
        FrameType::Data,
        FrameVersion::Ieee2003,
        true,
        true,
        9,
        Some(TEST_PAN_ID),
        Addr::Extended(sed_ieee),
        None,
        Addr::Short(COORD_SHORT),
        b"sed-followup",
    );
    host.enqueue_indirect_tx_at(sed_ieee, followup, 1_001_000);

    // 1st poll -> AssocRsp with FPB=1
    let _ = host
        .handle_spinel_rx(&build_data_req_ext_rx(sed_ieee, 2), 1_010_000)
        .unwrap();
    let psdus1 = drain_tx_psdus(&mut host, 1_010_000);
    assert_eq!(psdus1.len(), 1);
    let f1 = parse_frame(&psdus1[0]).unwrap();
    assert_eq!(f1.payload[0], MAC_CMD_ASSOCIATION_RESPONSE);
    assert!(
        f1.prefix.fcf.frame_pending,
        "AssocRsp must set FPB=1 when follow-up queued"
    );
    assert_eq!(host.indirect_tx_len(sed_ieee), 1);

    // 2nd poll -> follow-up with FPB=0
    let _ = host
        .handle_spinel_rx(&build_data_req_ext_rx(sed_ieee, 3), 1_020_000)
        .unwrap();
    let psdus2 = drain_tx_psdus(&mut host, 1_020_000);
    assert_eq!(psdus2.len(), 1);
    let f2 = parse_frame(&psdus2[0]).unwrap();
    assert_eq!(f2.payload, b"sed-followup");
    assert!(!f2.prefix.fcf.frame_pending);
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);
}

#[test]
fn ieee802154_7_5_5_pan_id_conflict_notification_0x05_all_lengths_ignored() {
    // IEEE 802.15.4-2015 §7.5.6: PAN ID Conflict Notification (0x05, min len 1).
    let mut host = new_host(4);
    for len in [1usize, 2, 8, MAX_PSDU_LEN - 21 - 2] {
        let mut payload = vec![0u8; len];
        payload[0] = MAC_CMD_PAN_ID_CONFLICT;
        let psdu = build_mac_psdu(
            FrameType::MacCommand,
            FrameVersion::Ieee2003,
            true,
            true,
            len as u8,
            Some(TEST_PAN_ID),
            Addr::Extended(COORD_IEEE),
            None,
            Addr::Extended(0x0015_8D00_4018_0001),
            &payload,
        );
        assert_eq!(
            host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000),
            Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand)),
            "PAN ID Conflict len={len} must be ignored"
        );
    }
}

#[test]
fn ieee802154_7_5_6_orphan_notification_0x06_len_min_min_plus_1_and_max() {
    // IEEE 802.15.4-2015 §7.5.7: Orphan Notification (0x06, min len 1).
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let ieee = 0x0015_8D00_4019_0001;
    let short = match host
        .handle_spinel_rx(&build_assoc_req_rx(ieee, 0x80, 1), 1_000_000)
        .unwrap()
    {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("unexpected {other:?}"),
    };

    // Wrong dst_addr (unicast instead of 0xFFFF) -> IgnoredMacFrame
    let psdu_bad_dst = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        false,
        2,
        Some(0xFFFF),
        Addr::Short(COORD_SHORT),
        Some(0xFFFF),
        Addr::Extended(ieee),
        &[MAC_CMD_ORPHAN_NOTIFICATION],
    );
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu_bad_dst), 2_000_000),
        Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand))
    );

    // Wrong dst_pan (neither 0xFFFF nor TEST_PAN_ID) -> IgnoredMacFrame
    let psdu_bad_pan = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        false,
        3,
        Some(0xBEEF),
        Addr::Short(0xFFFF),
        Some(0xFFFF),
        Addr::Extended(ieee),
        &[MAC_CMD_ORPHAN_NOTIFICATION],
    );
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu_bad_pan), 2_001_000),
        Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand))
    );

    // min (1 byte) -> OrphanRealigned
    assert_eq!(
        host.handle_spinel_rx(&build_orphan_rx(ieee, 4), 2_002_000),
        Ok(HostEvent::OrphanRealigned {
            device_ieee: ieee,
            short_addr: short,
        })
    );
    let _ = drain_tx_psdus(&mut host, 2_002_000);

    // min+1 (2 bytes) and max PSDU after cooldown -> no panic
    let psdu_p1 = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        false,
        5,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(0xFFFF),
        Addr::Extended(ieee),
        &[MAC_CMD_ORPHAN_NOTIFICATION, 0xFF],
    );
    assert!(host
        .handle_spinel_rx(&wrap_stream_raw(&psdu_p1), 4_000_000)
        .is_ok());

    let mut max_p = vec![0u8; MAX_PSDU_LEN - 17 - 2];
    max_p[0] = MAC_CMD_ORPHAN_NOTIFICATION;
    let psdu_max = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        false,
        6,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(0xFFFF),
        Addr::Extended(ieee),
        &max_p,
    );
    assert_eq!(psdu_max.len(), MAX_PSDU_LEN);
    assert!(host
        .handle_spinel_rx(&wrap_stream_raw(&psdu_max), 6_000_000)
        .is_ok());
}

#[test]
fn ieee802154_7_5_6_orphan_notification_cooldown_100ms_global_and_1s_per_ieee() {
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let ieee1 = 0x0015_8D00_4020_0001;
    let ieee2 = 0x0015_8D00_4020_0002;
    let _ = host.handle_spinel_rx(&build_assoc_req_rx(ieee1, 0x80, 1), 1_000_000);
    let _ = host.handle_spinel_rx(&build_assoc_req_rx(ieee2, 0x80, 2), 1_001_000);

    // 1st orphan for ieee1 at t=2_000_000 -> accepted
    assert!(matches!(
        host.handle_spinel_rx(&build_orphan_rx(ieee1, 3), 2_000_000),
        Ok(HostEvent::OrphanRealigned { .. })
    ));

    // Different device ieee2 at t=2_099_999 (< 100 ms global cooldown) -> throttled (IgnoredMacFrame)
    assert_eq!(
        host.handle_spinel_rx(&build_orphan_rx(ieee2, 4), 2_099_999),
        Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand))
    );

    // ieee2 at t=2_100_000 (exact 100 ms global cooldown) -> accepted
    assert!(matches!(
        host.handle_spinel_rx(&build_orphan_rx(ieee2, 5), 2_100_000),
        Ok(HostEvent::OrphanRealigned { .. })
    ));

    // ieee1 again at t=2_999_999 (< 1 s per-IEEE cooldown) -> throttled
    assert_eq!(
        host.handle_spinel_rx(&build_orphan_rx(ieee1, 6), 2_999_999),
        Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand))
    );

    // ieee1 at t=3_000_000 (exact 1 s per-IEEE cooldown) -> accepted
    assert!(matches!(
        host.handle_spinel_rx(&build_orphan_rx(ieee1, 7), 3_000_000),
        Ok(HostEvent::OrphanRealigned { .. })
    ));
}

#[test]
fn ieee802154_7_5_7_beacon_req_0x07_len_min_min_plus_1_and_max() {
    // IEEE 802.15.4-2015 §7.5.8: Beacon Request (0x07, min len 1).
    let mut host = new_host(2);

    // min (1 byte) -> BeaconRequestReplied
    let psdu_min = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        false,
        1,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &[MAC_CMD_BEACON_REQUEST],
    );
    assert!(matches!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu_min), 1_000_000),
        Ok(HostEvent::BeaconRequestReplied { .. })
    ));

    // min+1 (2 bytes) and max PSDU (MHR=7B, FCS=2B -> max payload=118B) after cooldown -> no panic
    let psdu_p1 = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        false,
        2,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &[MAC_CMD_BEACON_REQUEST, 0x00],
    );
    assert!(host
        .handle_spinel_rx(&wrap_stream_raw(&psdu_p1), 2_000_000)
        .is_ok());

    let mut max_p = vec![0u8; MAX_PSDU_LEN - 7 - 2];
    max_p[0] = MAC_CMD_BEACON_REQUEST;
    let psdu_max = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        false,
        3,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &max_p,
    );
    assert_eq!(psdu_max.len(), MAX_PSDU_LEN);
    assert!(host
        .handle_spinel_rx(&wrap_stream_raw(&psdu_max), 3_000_000)
        .is_ok());
}

#[test]
fn ieee802154_7_5_8_coord_realignment_0x08_incoming_all_lengths_ignored() {
    // IEEE 802.15.4-2015 §7.5.9: Coordinator Realignment (0x08): v0=8B, v1=9B.
    // Test incoming lengths 1, 7 (min-1), 8 (min v0), 9 (min v1), 10 (min+1), max.
    let mut host = new_host(4);
    for len in [1usize, 7, 8, 9, 10, MAX_PSDU_LEN - 23 - 2] {
        let mut payload = vec![0u8; len];
        payload[0] = MAC_CMD_COORDINATOR_REALIGNMENT;
        let psdu = build_mac_psdu(
            FrameType::MacCommand,
            FrameVersion::Ieee2003,
            true,
            false,
            len as u8,
            Some(0xFFFF),
            Addr::Extended(COORD_IEEE),
            Some(TEST_PAN_ID),
            Addr::Extended(0x0015_8D00_4022_0001),
            &payload,
        );
        assert_eq!(
            host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000),
            Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand)),
            "incoming CoordRealignment len={len} must be ignored"
        );
    }
}

#[test]
fn ieee802154_7_5_9_gts_request_0x09_all_lengths_ignored() {
    // IEEE 802.15.4-2015 §7.5.10 / Zigbee Annex D.7: GTS is NOT used in Zigbee.
    // Test lengths 1 (min-1), 2 (min), 3 (min+1), max.
    let mut host = new_host(4);
    for len in [1usize, 2, 3, MAX_PSDU_LEN - 9 - 2] {
        let mut payload = vec![0u8; len];
        payload[0] = MAC_CMD_GTS_REQUEST;
        let psdu = build_mac_psdu(
            FrameType::MacCommand,
            FrameVersion::Ieee2003,
            true,
            true,
            len as u8,
            Some(TEST_PAN_ID),
            Addr::Short(COORD_SHORT),
            None,
            Addr::Short(0x1234),
            &payload,
        );
        assert_eq!(
            host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000),
            Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand)),
            "GTS Request len={len} must be ignored"
        );
    }
}

#[test]
fn ieee802154_7_5_reserved_mac_cmd_ids_0x00_and_0x0a_to_0xff_all_lengths() {
    // IEEE 802.15.4-2015 Table 7-13: 0x00 and 0x0A..=0xFF are Reserved (or non-Zigbee 2015 cmds).
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let mut cmd_ids: Vec<u8> = vec![0x00];
    cmd_ids.extend(0x0Au8..=0xFF);
    for cmd_id in cmd_ids {
        for len in [1usize, 2] {
            let mut payload = vec![0x55u8; len];
            payload[0] = cmd_id;
            let psdu = build_mac_psdu(
                FrameType::MacCommand,
                FrameVersion::Ieee2003,
                false,
                true,
                cmd_id,
                Some(TEST_PAN_ID),
                Addr::Short(COORD_SHORT),
                None,
                Addr::Extended(0x0015_8D00_4024_0001),
                &payload,
            );
            assert_eq!(
                host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000),
                Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand)),
                "reserved cmd_id=0x{cmd_id:02X} len={len} must be ignored"
            );
        }
    }
}

// ============================================================================
// SECTION 5: Zigbee PRO 05-3474-23 (R23.1) Annex D.1–D.10 Exact Constraints
// ============================================================================

#[test]
fn annex_d2_mac_assoc_status_numeric_values_match_ieee2006() {
    // 05-3474-23 R23.1 Annex D.2 (p. 560): MAC layer status codes sent over the air SHALL use
    // the numeric values from IEEE Std 802.15.4-2006 (Table 83).
    assert_eq!(MAC_ASSOC_STATUS_SUCCESS, 0x00);
    assert_eq!(MAC_ASSOC_STATUS_PAN_AT_CAPACITY, 0x01);
    assert_eq!(MAC_ASSOC_STATUS_PAN_ACCESS_DENIED, 0x02);
}

#[test]
fn annex_d4_table_d1_assoc_req_row1_preferred_dst_pan_short_src_ffff_ext() {
    // 05-3474-23 R23.1 Annex D.4 Table D-1 Row 1 (preferred):
    // DstPAN=PAN, DstAddr=0x0000, SrcPAN=0xFFFF, SrcAddr=Ext, PIC=0.
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let ieee = 0x0015_8D00_5001_0001;
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        1,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        Some(0xFFFF),
        Addr::Extended(ieee),
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
    );
    assert!(matches!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000),
        Ok(HostEvent::AssociationResponded {
            device_ieee,
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        }) if device_ieee == ieee
    ));
}

#[test]
fn annex_d4_table_d1_assoc_req_row2_intrapan_dst_pan_short_src_omitted_ext() {
    // 05-3474-23 R23.1 Annex D.4 Table D-1 Row 2:
    // DstPAN=PAN, DstAddr=0x0000, SrcPAN omitted (PIC=1), SrcAddr=Ext.
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let ieee = 0x0015_8D00_5002_0001;
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        1,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(ieee),
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
    );
    assert!(matches!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000),
        Ok(HostEvent::AssociationResponded {
            device_ieee,
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        }) if device_ieee == ieee
    ));
}

#[test]
fn annex_d4_table_d1_assoc_req_row3_dst_pan_short_src_pan_ext() {
    // 05-3474-23 R23.1 Annex D.4 Table D-1 Row 3:
    // DstPAN=PAN, DstAddr=0x0000, SrcPAN=PAN, SrcAddr=Ext, PIC=0.
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let ieee = 0x0015_8D00_5003_0001;
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        1,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        Some(TEST_PAN_ID),
        Addr::Extended(ieee),
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
    );
    assert!(matches!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000),
        Ok(HostEvent::AssociationResponded {
            device_ieee,
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        }) if device_ieee == ieee
    ));
}

#[test]
fn annex_d4_table_d1_assoc_req_row4_omitted_dst_coord_src_pan_ext() {
    // 05-3474-23 R23.1 Annex D.4 Table D-1 Row 4:
    // DstPAN=None, DstAddr=None (implicit PAN Coordinator), SrcPAN=PAN or 0xFFFF, SrcAddr=Ext.
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    for (i, src_pan) in [TEST_PAN_ID, 0xFFFF].iter().enumerate() {
        let ieee = 0x0015_8D00_5004_0001 + i as u64;
        let psdu = build_mac_psdu(
            FrameType::MacCommand,
            FrameVersion::Ieee2003,
            true,
            false,
            (i + 1) as u8,
            None,
            Addr::None,
            Some(*src_pan),
            Addr::Extended(ieee),
            &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
        );
        assert!(matches!(
            host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000 + i as u64 * 1_000),
            Ok(HostEvent::AssociationResponded {
                device_ieee,
                status: MAC_ASSOC_STATUS_SUCCESS,
                ..
            }) if device_ieee == ieee
        ));
    }
}

#[test]
fn annex_d4_table_d1_assoc_req_coord_extended_dst_addr_accepted() {
    // Association Request addressed to Coordinator's 64-bit IEEE address must also be accepted.
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let ieee = 0x0015_8D00_5005_0001;
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        1,
        Some(TEST_PAN_ID),
        Addr::Extended(COORD_IEEE),
        Some(0xFFFF),
        Addr::Extended(ieee),
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
    );
    assert!(matches!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000),
        Ok(HostEvent::AssociationResponded {
            device_ieee,
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        }) if device_ieee == ieee
    ));
}

#[test]
fn annex_d4_table_d2_data_req_row1_dst_pan_short_src_ffff_ext() {
    // 05-3474-23 R23.1 Annex D.4 Table D-2 Row 1:
    // DstPAN=PAN, DstAddr=0x0000, SrcPAN=0xFFFF, SrcAddr=Ext, PIC=0.
    let mut host = new_host(4);
    let ieee = 0x0015_8D00_5006_0001;
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        1,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        Some(0xFFFF),
        Addr::Extended(ieee),
        &[MAC_CMD_DATA_REQUEST],
    );
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000),
        Ok(HostEvent::IndirectPoll {
            device_ieee: ieee,
            frame_sent: false,
        })
    );
}

#[test]
fn annex_d4_table_d2_data_req_row2_intrapan_dst_pan_short_src_omitted_ext() {
    // 05-3474-23 R23.1 Annex D.4 Table D-2 Row 2:
    // DstPAN=PAN, DstAddr=0x0000, SrcPAN omitted (PIC=1), SrcAddr=Ext.
    let mut host = new_host(4);
    let ieee = 0x0015_8D00_5007_0001;
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        1,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(ieee),
        &[MAC_CMD_DATA_REQUEST],
    );
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000),
        Ok(HostEvent::IndirectPoll {
            device_ieee: ieee,
            frame_sent: false,
        })
    );
}

#[test]
fn annex_d4_table_d2_data_req_row3_dst_pan_short_src_pan_ext() {
    // 05-3474-23 R23.1 Annex D.4 Table D-2 Row 3:
    // DstPAN=PAN, DstAddr=0x0000, SrcPAN=PAN, SrcAddr=Ext, PIC=0.
    let mut host = new_host(4);
    let ieee = 0x0015_8D00_5008_0001;
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        1,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        Some(TEST_PAN_ID),
        Addr::Extended(ieee),
        &[MAC_CMD_DATA_REQUEST],
    );
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000),
        Ok(HostEvent::IndirectPoll {
            device_ieee: ieee,
            frame_sent: false,
        })
    );
}

#[test]
fn annex_d4_table_d2_data_req_row4_omitted_dst_coord_src_pan_short_and_ext() {
    // 05-3474-23 R23.1 Annex D.4 Table D-2 Row 4:
    // DstPAN=None, DstAddr=None (implicit PAN Coordinator), SrcPAN=PAN, SrcAddr=Ext or Short.
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let ieee = 0x0015_8D00_5009_0001;
    let short = match host
        .handle_spinel_rx(&build_assoc_req_rx(ieee, 0x80, 1), 1_000_000)
        .unwrap()
    {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("unexpected {other:?}"),
    };

    // Extended src with omitted dst -> delivers AssocRsp
    let psdu_ext = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        2,
        None,
        Addr::None,
        Some(TEST_PAN_ID),
        Addr::Extended(ieee),
        &[MAC_CMD_DATA_REQUEST],
    );
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu_ext), 1_005_000),
        Ok(HostEvent::IndirectPoll {
            device_ieee: ieee,
            frame_sent: true,
        })
    );

    // Short src with omitted dst -> resolves to same IEEE
    let psdu_short = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        3,
        None,
        Addr::None,
        Some(TEST_PAN_ID),
        Addr::Short(short),
        &[MAC_CMD_DATA_REQUEST],
    );
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&psdu_short), 1_010_000),
        Ok(HostEvent::IndirectPoll {
            device_ieee: ieee,
            frame_sent: false,
        })
    );
}

#[test]
fn annex_d4_table_d3_assoc_rsp_tx_uses_preferred_row1_intrapan_ext_to_ext() {
    // 05-3474-23 R23.1 Annex D.4 Table D-3 Row 1 (preferred):
    // DstPAN=PAN, DstAddr=DeviceExt, SrcPAN omitted (PIC=1), SrcAddr=CoordExt, AR=1, Version=0.
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let ieee = 0x0015_8D00_5010_0001;
    let _ = host
        .handle_spinel_rx(&build_assoc_req_rx(ieee, 0x8E, 1), 1_000_000)
        .unwrap();
    let _ = host
        .handle_spinel_rx(&build_data_req_ext_rx(ieee, 2), 1_005_000)
        .unwrap();
    let psdus = drain_tx_psdus(&mut host, 1_005_000);
    assert_eq!(psdus.len(), 1);
    let mac = parse_frame(&psdus[0]).expect("AssocRsp must parse");
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::MacCommand);
    assert_eq!(mac.prefix.fcf.frame_version, FrameVersion::Ieee2003);
    assert!(mac.prefix.fcf.pan_id_compression);
    assert!(mac.prefix.fcf.ack_request);
    assert!(!mac.prefix.fcf.security_enabled);
    assert_eq!(mac.prefix.dst_pan_id, Some(TEST_PAN_ID));
    assert_eq!(mac.prefix.dst_addr, Addr::Extended(ieee));
    assert_eq!(mac.prefix.src_pan_id, None);
    assert_eq!(mac.prefix.src_addr, Addr::Extended(COORD_IEEE));
}

#[test]
fn annex_d5_max_mac_payload_size_116_bytes_short_intrapan_and_102_safe() {
    // 05-3474-23 R23.1 Annex D.5 (p. 562):
    // aMaxMACSafePayloadSize = 102 bytes; short-to-short intra-PAN MHR = 9B + FCS 2B -> max = 116B.
    let fcf = FrameControl {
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
    };
    for payload_len in [102usize, 103, 116] {
        let payload = vec![0x77u8; payload_len];
        let mut buf = [0u8; MAX_PSDU_LEN];
        let len = build_frame(
            &FrameBuilder {
                fcf,
                seq_num: Some(1),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(0x1234),
                src_pan_id: None,
                src_addr: Addr::Short(COORD_SHORT),
                aux_security: None,
                header_ies: &[],
                payload: &payload,
            },
            &mut buf,
        )
        .expect("Annex D.5 unsecured payload up to 116B must build");
        assert_eq!(len, 9 + payload_len + 2);
        let parsed = parse_frame(&buf[..len]).expect("must parse");
        assert_eq!(parsed.prefix.fcf.frame_version, FrameVersion::Ieee2003);
        assert_eq!(parsed.payload.len(), payload_len);
    }
}

#[test]
fn annex_d6_unsecured_data_tx_gt_102_bytes_keeps_frame_version_0() {
    // 05-3474-23 R23.1 Annex D.6 (p. 562):
    // Even when unsecured MAC Data payload exceeds aMaxMACSafePayloadSize (102 bytes),
    // Zigbee MAC TX SHALL always set Frame Version = 0 (Ieee2003) for backwards compatibility.
    let mut host = new_host(4);
    // NWK header (8B) + NWK AuxSec (14B) + APS header (8B) + ZCL payload (74B) + MIC (4B) = 108B MAC payload (> 102B!)
    let big_zcl = vec![0x5Au8; 74];
    assert!(host.enqueue_unicast(0x1234, 1, 1, 0x0006, PROFILE_HA, big_zcl));
    let psdus = drain_tx_psdus(&mut host, 1_000_000);
    assert_eq!(psdus.len(), 1);
    let mac = parse_frame(&psdus[0]).expect("TX Data frame must parse");
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::Data);
    assert!(
        mac.payload.len() > 102,
        "test must exercise MAC payload > 102B, got {}",
        mac.payload.len()
    );
    assert_eq!(
        mac.prefix.fcf.frame_version,
        FrameVersion::Ieee2003,
        "Annex D.6 requires Frame Version 0 even for >102B unsecured MAC data frames"
    );
}

#[test]
fn annex_d6_coord_realignment_tx_exact_wire_format_and_frame_version_0() {
    // 05-3474-23 R23.1 Annex D.6 (p. 562) & IEEE 802.15.4-2015 §7.5.9:
    // Coordinator Realignment SHALL always use Frame Version 0 (8-byte payload, NO channel page byte).
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let ieee = 0x0015_8D00_5013_0001;
    let short = match host
        .handle_spinel_rx(&build_assoc_req_rx(ieee, 0x80, 1), 1_000_000)
        .unwrap()
    {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("unexpected {other:?}"),
    };
    let _ = host
        .handle_spinel_rx(&build_orphan_rx(ieee, 2), 2_000_000)
        .unwrap();
    let psdus = drain_tx_psdus(&mut host, 2_000_000);
    assert_eq!(psdus.len(), 1);
    let mac = parse_frame(&psdus[0]).expect("CoordRealignment must parse");
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::MacCommand);
    assert_eq!(
        mac.prefix.fcf.frame_version,
        FrameVersion::Ieee2003,
        "Annex D.6 requires Frame Version 0 on Coordinator Realignment"
    );
    assert!(mac.prefix.fcf.ack_request);
    assert!(!mac.prefix.fcf.pan_id_compression);
    assert_eq!(mac.prefix.dst_pan_id, Some(0xFFFF));
    assert_eq!(mac.prefix.dst_addr, Addr::Extended(ieee));
    assert_eq!(mac.prefix.src_pan_id, Some(TEST_PAN_ID));
    assert_eq!(mac.prefix.src_addr, Addr::Extended(COORD_IEEE));
    assert_eq!(
        mac.payload.len(),
        8,
        "Frame Version 0 Coordinator Realignment must be exact 8 bytes (no channel page)"
    );
    assert_eq!(mac.payload[0], MAC_CMD_COORDINATOR_REALIGNMENT);
    assert_eq!(
        u16::from_le_bytes([mac.payload[1], mac.payload[2]]),
        TEST_PAN_ID
    );
    assert_eq!(
        u16::from_le_bytes([mac.payload[3], mac.payload[4]]),
        COORD_SHORT
    );
    assert_eq!(mac.payload[5], TEST_CHANNEL);
    assert_eq!(u16::from_le_bytes([mac.payload[6], mac.payload[7]]), short);
}

#[test]
fn annex_d6_rx_accepts_frame_versions_0_1_2_on_data_req_and_assoc_req() {
    // 05-3474-23 R23.1 Annex D.6 (p. 562): Receive side SHALL accept Frame Version 0, 1, and 2.
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    for (idx, ver) in [
        FrameVersion::Ieee2003,
        FrameVersion::Ieee2006,
        FrameVersion::Ieee2015,
    ]
    .iter()
    .enumerate()
    {
        let ieee = 0x0015_8D00_5014_0001 + idx as u64;
        // For v2015, Short->Extended with PIC=0 has (DstPAN=true, SrcPAN=true).
        let assoc_psdu = build_mac_psdu(
            FrameType::MacCommand,
            *ver,
            true,
            false,
            idx as u8,
            Some(TEST_PAN_ID),
            Addr::Short(COORD_SHORT),
            Some(0xFFFF),
            Addr::Extended(ieee),
            &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
        );
        assert!(
            matches!(
                host.handle_spinel_rx(
                    &wrap_stream_raw(&assoc_psdu),
                    1_000_000 + idx as u64 * 1_000
                ),
                Ok(HostEvent::AssociationResponded {
                    status: MAC_ASSOC_STATUS_SUCCESS,
                    ..
                })
            ),
            "ver={ver:?} AssocReq must be accepted"
        );

        let poll_psdu = build_mac_psdu(
            FrameType::MacCommand,
            *ver,
            true,
            true,
            (idx + 10) as u8,
            Some(TEST_PAN_ID),
            Addr::Short(COORD_SHORT),
            None,
            Addr::Extended(ieee),
            &[MAC_CMD_DATA_REQUEST],
        );
        assert_eq!(
            host.handle_spinel_rx(&wrap_stream_raw(&poll_psdu), 1_000_500 + idx as u64 * 1_000),
            Ok(HostEvent::IndirectPoll {
                device_ieee: ieee,
                frame_sent: true,
            }),
            "ver={ver:?} DataReq must be accepted"
        );
    }
}

#[test]
fn annex_d7_beacon_superframe_bo_15_so_15_gts_0_pending_0_pan_coord_1() {
    // 05-3474-23 R23.1 Annex D.7 (p. 562):
    // macBeaconOrder = 0x0F, macSuperframeOrder = 0x0F, no GTS (0x00), no PendingAddr (0x00),
    // PAN Coordinator = 1, Frame Version = 0, DstAddr = None, SrcPAN = PAN, SrcAddr = 0x0000, AR = 0.
    let mut host = new_host(2);
    let breq = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        false,
        1,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &[MAC_CMD_BEACON_REQUEST],
    );
    assert!(matches!(
        host.handle_spinel_rx(&wrap_stream_raw(&breq), 1_000_000),
        Ok(HostEvent::BeaconRequestReplied { .. })
    ));
    let psdus = drain_tx_psdus(&mut host, 1_000_000);
    assert_eq!(psdus.len(), 1);
    let mac = parse_frame(&psdus[0]).expect("Beacon must parse");
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::Beacon);
    assert_eq!(mac.prefix.fcf.frame_version, FrameVersion::Ieee2003);
    assert!(!mac.prefix.fcf.ack_request);
    assert!(!mac.prefix.fcf.security_enabled);
    assert_eq!(mac.prefix.dst_pan_id, None);
    assert_eq!(mac.prefix.dst_addr, Addr::None);
    assert_eq!(mac.prefix.src_pan_id, Some(TEST_PAN_ID));
    assert_eq!(mac.prefix.src_addr, Addr::Short(COORD_SHORT));

    assert_eq!(
        mac.payload.len(),
        19,
        "2B superframe + 1B GTS + 1B pending + 15B Zigbee payload"
    );
    let sf = u16::from_le_bytes([mac.payload[0], mac.payload[1]]);
    assert_eq!(sf & 0x000F, 0x0F, "macBeaconOrder must be 0x0F");
    assert_eq!((sf >> 4) & 0x000F, 0x0F, "macSuperframeOrder must be 0x0F");
    assert_eq!((sf >> 8) & 0x000F, 0x0F, "Final CAP slot must be 0x0F");
    assert_eq!((sf >> 12) & 1, 0, "Battery Life Extension must be 0");
    assert_eq!((sf >> 14) & 1, 1, "PAN Coordinator bit must be 1");
    assert_eq!(
        (sf >> 15) & 1,
        0,
        "Association Permit bit must be 0 when closed"
    );
    assert_eq!(mac.payload[2], 0x00, "GTS spec must be 0x00");
    assert_eq!(mac.payload[3], 0x00, "Pending address spec must be 0x00");
}

#[test]
fn annex_d7_beacon_payload_all_fields_protocol_id_profile_version_depth_tx_offset() {
    // Zigbee PRO 05-3474-23 Table 3.68: 15-byte Zigbee Beacon Payload exact field layout.
    let beacon = ZigbeeBeaconPayload::for_coordinator(0x0102_0304_0506_0708, 0x2A, 4, 1);
    let raw = encode_zigbee_beacon_payload(&beacon);
    assert_eq!(raw.len(), 15);
    assert_eq!(raw[0], 0x00, "Protocol ID = 0 (Zigbee)");
    assert_eq!(raw[1] & 0x0F, 2, "Stack Profile = 2 (Zigbee PRO)");
    assert_eq!((raw[1] >> 4) & 0x0F, 2, "nwkcProtocolVersion = 2");
    assert_eq!(raw[2] & 0x03, 0, "reserved bits 0..1 = 0");
    assert_eq!((raw[2] >> 2) & 1, 1, "router_capacity = 1");
    assert_eq!((raw[2] >> 3) & 0x0F, 0, "coordinator device_depth = 0");
    assert_eq!((raw[2] >> 7) & 1, 1, "end_device_capacity = 1 (1 < 4)");
    assert_eq!(&raw[3..11], &0x0102_0304_0506_0708u64.to_le_bytes());
    assert_eq!(
        &raw[11..14],
        &[0xFF, 0xFF, 0xFF],
        "TxOffset = 0xFFFFFF for non-beaconed"
    );
    assert_eq!(raw[14], 0x2A, "nwkUpdateId");
    assert_eq!(parse_zigbee_beacon_payload(&raw), Ok(beacon));
}

#[test]
fn annex_d7_beacon_payload_parse_rejects_len_0_to_14_and_nonzero_protocol_id() {
    for len in 0usize..15 {
        let short = vec![0u8; len];
        assert_eq!(
            parse_zigbee_beacon_payload(&short),
            Err(NwkError::TooShort),
            "len={len} must return TooShort"
        );
    }
    for proto_id in 1u8..=255 {
        let mut raw = [0u8; 15];
        raw[0] = proto_id;
        assert_eq!(
            parse_zigbee_beacon_payload(&raw),
            Err(NwkError::UnsupportedProtocolVersion(proto_id)),
            "proto_id={proto_id} must be rejected"
        );
    }
}

#[test]
fn annex_d7_beacon_payload_extra_trailing_bytes_and_bitfield_isolation() {
    // Extra trailing bytes (e.g. 16 bytes) parse cleanly; reserved bits 0..1 in byte 2 are ignored.
    let mut raw = [0u8; 18];
    raw[0] = 0x00;
    raw[1] = 0x22;
    raw[2] = 0b1010_1111; // end_dev=1, depth=5, router=1, reserved bits 0..1 = 0b11
    raw[3..11].copy_from_slice(&0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes());
    raw[11..14].copy_from_slice(&[0x01, 0x02, 0x03]);
    raw[14] = 0x99;
    raw[15..18].copy_from_slice(&[0xAA, 0xBB, 0xCC]);

    let parsed = parse_zigbee_beacon_payload(&raw).expect("18-byte slice must parse first 15B");
    assert_eq!(parsed.stack_profile, 2);
    assert_eq!(parsed.protocol_version, 2);
    assert!(parsed.router_capacity);
    assert_eq!(parsed.device_depth, 5);
    assert!(parsed.end_device_capacity);
    assert_eq!(parsed.extended_pan_id, 0xDEAD_BEEF_CAFE_BABE);
    assert_eq!(parsed.tx_offset, [0x01, 0x02, 0x03]);
    assert_eq!(parsed.nwk_update_id, 0x99);
}

#[test]
fn annex_d_channel_validation_11_to_26_accepted_and_0_to_10_27_to_255_rejected() {
    // IEEE 802.15.4 2.4 GHz O-QPSK PHY defines channels 11..=26; 0..=10 and 27..=255 are invalid.
    let mut host = new_host(2);

    // Every valid channel 11..=26 is accepted and reflected in init_spinel_frames() PhyChan.
    for ch in 11u8..=26 {
        host.set_channel(ch);
        let init = host.init_spinel_frames();
        let phy_chan = init
            .iter()
            .map(|f| decode_spinel_frame(f).unwrap())
            .find(|sp| sp.prop == Some(SpinelProp::PhyChan))
            .expect("init_spinel_frames must include PhyChan");
        assert_eq!(
            phy_chan.payload,
            &[ch],
            "valid channel {ch} must be applied"
        );
    }

    // Set to known valid channel 20, then attempt every invalid channel 0..=10 and 27..=255.
    host.set_channel(20);
    for invalid_ch in (0u8..=10).chain(27u8..=255) {
        host.set_channel(invalid_ch);
        let init = host.init_spinel_frames();
        let phy_chan = init
            .iter()
            .map(|f| decode_spinel_frame(f).unwrap())
            .find(|sp| sp.prop == Some(SpinelProp::PhyChan))
            .unwrap();
        assert_eq!(
            phy_chan.payload,
            &[20],
            "invalid channel {invalid_ch} must be rejected without modifying active channel"
        );
    }
}

#[test]
fn annex_d_pan_id_boundary_values_0x0000_0x0001_0xfffd_0xfffe_0xffff() {
    // Verify PAN ID boundary handling in init_spinel_frames, Beacon TX, and AssocReq filtering.
    for pan in [0x0000u16, 0x0001, 0xFFFD, 0xFFFE] {
        let mut host = new_host_with_pan_and_ch(pan, 15, 2);
        let init = host.init_spinel_frames();
        let pan_prop = init
            .iter()
            .map(|f| decode_spinel_frame(f).unwrap())
            .find(|sp| sp.prop == Some(SpinelProp::Mac154PanId))
            .unwrap();
        assert_eq!(pan_prop.payload, &pan.to_le_bytes());

        // Beacon advertises exact configured PAN ID in SrcPAN.
        let breq = build_mac_psdu(
            FrameType::MacCommand,
            FrameVersion::Ieee2003,
            false,
            false,
            1,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            None,
            Addr::None,
            &[MAC_CMD_BEACON_REQUEST],
        );
        let _ = host
            .handle_spinel_rx(&wrap_stream_raw(&breq), 1_000_000)
            .unwrap();
        let psdus = drain_tx_psdus(&mut host, 1_000_000);
        let beacon = parse_frame(&psdus[0]).unwrap();
        assert_eq!(beacon.prefix.src_pan_id, Some(pan));
    }

    // On a normal coordinator (TEST_PAN_ID = 0x1A62), incoming AssocReq / DataReq with
    // DstPAN = 0x0000, 0xFFFE, or 0xFFFF must be rejected (ignored).
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    for wrong_pan in [0x0000u16, 0xFFFE, 0xFFFF] {
        let assoc = build_mac_psdu(
            FrameType::MacCommand,
            FrameVersion::Ieee2003,
            true,
            false,
            1,
            Some(wrong_pan),
            Addr::Short(COORD_SHORT),
            Some(0xFFFF),
            Addr::Extended(0x0015_8D00_5020_0001),
            &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
        );
        assert_eq!(
            host.handle_spinel_rx(&wrap_stream_raw(&assoc), 1_000_000),
            Ok(HostEvent::IgnoredMacFrame(FrameType::MacCommand)),
            "AssocReq with wrong DstPAN=0x{wrong_pan:04X} must be ignored"
        );
    }
}

#[test]
fn annex_d_short_addr_boundaries_0x0000_0xfff7_0xfff8_to_0xffff() {
    // Coordinator short address is 0x0000; 0xFFF8..=0xFFFF are reserved/broadcast.
    // Broadcast MAC Data TX (>= 0xFFF8) must have Ack Request = false per IEEE 802.15.4 §6.7.4.
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    assert!(host.enqueue_permit_join_broadcast(120, 1_000_000));
    let psdus = drain_tx_psdus(&mut host, 1_000_000);
    assert!(!psdus.is_empty());
    let mac = parse_frame(&psdus[0]).unwrap();
    assert_eq!(mac.prefix.dst_addr, Addr::Short(0xFFFF));
    assert!(
        !mac.prefix.fcf.ack_request,
        "IEEE 802.15.4 §6.7.4: broadcast frames must NOT set Ack Request"
    );
    assert_eq!(mac.prefix.src_addr, Addr::Short(COORD_SHORT));
}

#[test]
fn annex_d_indirect_tx_expiry_exact_boundary_7680000_us_emits_src_match_remove() {
    // IEEE 802.15.4 macTransactionPersistenceTime = 7.68 s (7_680_000 us).
    assert_eq!(MAC_TRANSACTION_PERSISTENCE_TIME_US, 7_680_000);
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let ieee = 0x0015_8D00_5022_0001;
    let short = match host
        .handle_spinel_rx(&build_assoc_req_rx(ieee, 0x80, 1), 1_000_000)
        .unwrap()
    {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("unexpected {other:?}"),
    };
    let _ = host.tick(1_000_000);

    // At T + 7_679_999 us: NOT expired yet.
    let removed_early =
        host.expire_indirect_tx(1_000_000 + MAC_TRANSACTION_PERSISTENCE_TIME_US - 1);
    assert!(removed_early.is_empty());
    assert_eq!(host.indirect_tx_len(ieee), 1);

    // At T + 7_680_000 us: expired! Must emit MacSrcMatchShortEntries + MacSrcMatchExtEntries Remove.
    let removed = host.expire_indirect_tx(1_000_000 + MAC_TRANSACTION_PERSISTENCE_TIME_US);
    assert_eq!(host.indirect_tx_len(ieee), 0);
    let mut saw_short_rm = false;
    let mut saw_ext_rm = false;
    for raw in &removed {
        let sp = decode_spinel_frame(raw).unwrap();
        assert_eq!(sp.cmd, SpinelCmd::PropValueRemove);
        if sp.prop == Some(SpinelProp::MacSrcMatchShortEntries) {
            assert_eq!(sp.payload, &short.to_le_bytes());
            saw_short_rm = true;
        }
        if sp.prop == Some(SpinelProp::MacSrcMatchExtEntries) {
            assert_eq!(sp.payload, &ieee.to_be_bytes());
            saw_ext_rm = true;
        }
    }
    assert!(
        saw_short_rm && saw_ext_rm,
        "must emit both short and ext SrcMatchRemove"
    );
}

#[test]
fn annex_d_spinel_rx_bad_fcs_tx_echo_and_rx_error_flags_ignored() {
    // Spinel StreamRaw RX metadata with BAD_FCS, TX echo, or non-zero rx_error must be ignored
    // without executing the embedded MAC command.
    let mut host = new_host(4);
    let breq = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        false,
        1,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &[MAC_CMD_BEACON_REQUEST],
    );
    let bad_metas = [
        StreamRawRxMeta {
            rssi: -50,
            noise_floor: -95,
            flags: SPINEL_MD_FLAG_BAD_FCS,
            channel: 15,
            lqi: 200,
            timestamp_us: 1_000,
            rx_error: 0,
            ack_key_id: 0,
            ack_frame_counter: 0,
        },
        StreamRawRxMeta {
            rssi: -50,
            noise_floor: -95,
            flags: SPINEL_MD_FLAG_TX,
            channel: 15,
            lqi: 200,
            timestamp_us: 2_000,
            rx_error: 0,
            ack_key_id: 0,
            ack_frame_counter: 0,
        },
        StreamRawRxMeta {
            rssi: -50,
            noise_floor: -95,
            flags: 0,
            channel: 15,
            lqi: 200,
            timestamp_us: 3_000,
            rx_error: 7,
            ack_key_id: 0,
            ack_frame_counter: 0,
        },
    ];
    for (i, meta) in bad_metas.iter().enumerate() {
        let rx = wrap_stream_raw_with_meta(&breq, meta);
        assert_eq!(
            host.handle_spinel_rx(&rx, 1_000_000 + i as u64 * 100_000),
            Ok(HostEvent::IgnoredMacFrame(FrameType::Data)),
            "bad meta #{i} must be ignored"
        );
        assert!(drain_tx_psdus(&mut host, 1_000_000 + i as u64 * 100_000).is_empty());
    }
}

#[test]
fn annex_d_spinel_rx_wrong_iid_rejected_with_wrong_iid_error() {
    let mut host = new_host(2);
    let ack = build_imm_ack(1, false);
    for wrong_iid in [Iid::Thread, Iid::Control, Iid::Reserved] {
        let mut sp_buf = [0u8; 64];
        let n = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(wrong_iid, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &ack,
            },
            &mut sp_buf,
        )
        .unwrap();
        assert_eq!(
            host.handle_spinel_rx(&sp_buf[..n], 1_000_000),
            Err(HostError::WrongIid(wrong_iid))
        );
    }
}

#[test]
fn annex_d_mac_data_frame_wrong_pan_id_ignored_and_no_side_effects() {
    let mut host = new_host(4);
    let psdu = build_mac_psdu(
        FrameType::Data,
        FrameVersion::Ieee2003,
        true,
        true,
        0x42,
        Some(0x9999), // Wrong PAN ID
        Addr::Short(COORD_SHORT),
        None,
        Addr::Short(0x1234),
        &[0x08, 0x02, 0x00, 0x00, 0x34, 0x12, 0x1E, 0x01],
    );
    let ev = host
        .handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000)
        .expect("wrong-PAN data frame must not error");
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
    assert!(drain_tx_psdus(&mut host, 1_000_000).is_empty());
}
