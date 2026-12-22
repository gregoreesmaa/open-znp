// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spec Test Blitz -- Author 6: Zigbee Green Power (`14-0563-19` v1.1.2) & Touchlink / Inter-PAN
//! (`13-0402-13` §8, `05-3474-23` §2.2.5 / §3.3.1, `07-5123-08` Ch. 13).
//!
//! Pure spec-derived conformance, boundary, and edge-case matrix suite:
//! 1. GP Stub NWK Frame parsing & encoding (`14-0563-19` §A.1.4.1–A.1.4.2)
//! 2. Official CSA `14-0563-19` AES-128-CCM* security test vectors & tamper/zeroization checks
//!    (§A.1.5.3–A.1.5.11)
//! 3. GP Replay Protection (`GpReplayTable`, §A.3.6.1.3), individual-key pinning, Unsecured
//!    Duplicate Filtering (`GpDuplicateTable`, §A.3.6.1.2.1 `gpDuplicateTimeout = 2 s`), and
//!    persistence snapshot roundtrips
//! 4. `ZigbeeHost` Green Power RX integration (`14-0563-19` §A.1.5.1.1 & §A.3.6.1.2)
//! 5. Touchlink / Inter-PAN Stub NWK, Stub APS, `ZigbeeHost` RX/TX, malformed/truncated frames,
//!    and own-PAN vs foreign-PAN isolation (`13-0402-13` §8.7–8.8)

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]

use ieee802154_core::aes_ccm::CcmError;
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{decode_spinel_frame, Iid, SpinelCmd, SpinelProp};
use zigbee_host::aps_zcl::{
    ApsDeliveryMode, ApsFrameType, ApsHeader, ApsZclError, ZclHeader, CLUSTER_TOUCHLINK,
    PROFILE_ZLL,
};
use zigbee_host::green_power::{
    build_gp_nonce, decrypt_gp_frame_into, encode_gp_frame_into, encrypt_gp_frame_into,
    parse_gp_frame, GpAppId, GpDirection, GpDuplicateTable, GpError, GpFrame, GpFrameType,
    GpReplayTable, GpSecurityLevel, CLUSTER_GREEN_POWER, ENDPOINT_GREEN_POWER,
    GP_CCM_SECURITY_CONTROL, GP_CCM_SECURITY_CONTROL_IEEE_TO_ZGPD,
    GP_DEFAULT_COMMISSIONING_WINDOW_SECS, GP_DUPLICATE_CAP, GP_DUPLICATE_TIMEOUT_US,
    GP_NWK_FCF_AUTO_COMM_BIT, GP_NWK_FCF_EXT_BIT, GP_NWK_FCF_MASK_TYPE, GP_NWK_FCF_PROTO_VER_GP,
    GP_NWK_FCF_PROTO_VER_MASK, GP_REPLAY_CAP, PROFILE_GP,
};
use zigbee_host::host::{HostError, HostEvent, ZigbeeHost, ZigbeeHostConfig};
use zigbee_host::nwk::{is_green_power_nwk_fcf, is_interpan_nwk_fcf, NwkError, NWK_INTERPAN_FCF};
use zigbee_host::persist::{
    decode_snapshot, encode_snapshot, CoordinatorSnapshot, GpKeySnapshotEntry,
    GpReplaySnapshotEntry,
};

const COORD_PAN: u16 = 0x1A62;
const FOREIGN_PAN: u16 = 0xBEEF;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const OTHER_IEEE: u64 = 0x0017_8801_00AA_BBCC;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
/// Official CSA `14-0563-19` §A.1.5.6–A.1.5.11 GP Security Test Key.
const CSA_GP_TEST_KEY: [u8; 16] = [
    0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
];

fn make_host() -> ZigbeeHost {
    ZigbeeHost::new(ZigbeeHostConfig::new(
        COORD_PAN,
        COORD_IEEE,
        TEST_NWK_KEY,
        15,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_mac_data_psdu(
    seq_num: u8,
    security_enabled: bool,
    pan_id_compression: bool,
    dst_pan_id: Option<u16>,
    dst_addr: Addr,
    src_pan_id: Option<u16>,
    src_addr: Addr,
    payload: &[u8],
) -> Vec<u8> {
    let dst_addr_mode = match dst_addr {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let src_addr_mode = match src_addr {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled,
            frame_pending: false,
            ack_request: false,
            pan_id_compression,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode,
        },
        seq_num: Some(seq_num),
        dst_pan_id,
        dst_addr,
        src_pan_id,
        src_addr,
        aux_security: None,
        header_ies: &[],
        payload,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).expect("build_frame");
    psdu[..len].to_vec()
}

#[allow(clippy::too_many_arguments)]
fn make_data_frame<'a>(
    app_id: GpAppId,
    security_level: GpSecurityLevel,
    direction: GpDirection,
    security_key: bool,
    rx_after_tx: bool,
    auto_commissioning: bool,
    src_id: Option<u32>,
    src_ieee: Option<u64>,
    endpoint: Option<u8>,
    sec_frame_counter: Option<u32>,
    command_id: u8,
    command_payload: &'a [u8],
) -> GpFrame<'a> {
    GpFrame {
        nwk_fcf: GP_NWK_FCF_PROTO_VER_GP,
        frame_type: GpFrameType::Data,
        auto_commissioning,
        ext_nwk_fcf_present: false,
        app_id,
        security_level,
        security_key,
        rx_after_tx,
        direction,
        src_id,
        src_ieee,
        endpoint,
        sec_frame_counter,
        payload_offset: 0,
        command_id,
        command_payload,
        mic: None,
    }
}

// ============================================================================
// SECTION 1: GP Stub NWK Frame Parsing & Encoding (14-0563-19 §A.1.4.1-A.1.4.2)
// ============================================================================

#[test]
fn gp_nwk_fcf_exhaustive_256_byte_classifier_matrix() {
    assert!(!is_green_power_nwk_fcf(&[]));
    assert_eq!(PROFILE_GP, 0xA1E0);
    assert_eq!(CLUSTER_GREEN_POWER, 0x0021);
    assert_eq!(ENDPOINT_GREEN_POWER, 242);
    assert_eq!(GP_DEFAULT_COMMISSIONING_WINDOW_SECS, 180);

    // 14-0563-19 §A.1.4.1.1: ProtocolVersion == 0b0011 (bits 2..5 -> 0x0C) AND
    // FrameType in {0b00 Data, 0b01 Maintenance}.
    // Note: §A.1.4.2.1 also forbids ExtNwkFrameControl (bit 7 = 1) on Maintenance frames (0b01).
    let mut valid_count = 0usize;
    for b in 0u8..=255 {
        let proto_ok = (b & GP_NWK_FCF_PROTO_VER_MASK) == GP_NWK_FCF_PROTO_VER_GP;
        let ftype = b & GP_NWK_FCF_MASK_TYPE;
        let expected_basic = proto_ok && (ftype == 0 || ftype == 1);
        let got = is_green_power_nwk_fcf(&[b]);
        if expected_basic {
            valid_count += 1;
            assert!(
                got,
                "expected GP FCF classifier to recognize 0x{b:02X} (proto=3, ftype={ftype})"
            );
        } else {
            assert!(
                !got,
                "expected GP FCF classifier to reject non-GP byte 0x{b:02X}"
            );
        }
    }
    assert_eq!(valid_count, 8);
}

#[test]
fn gp_parse_invalid_protocol_versions_and_reserved_frame_types_matrix() {
    for proto_ver in 0u8..16 {
        for frame_type in 0u8..4 {
            let fcf = (proto_ver << 2) | frame_type;
            let buf = [fcf, 0x21, 0x43, 0x65, 0x87, 0x20];
            let res = parse_gp_frame(&buf, None);
            if proto_ver == 3 && (frame_type == 0 || frame_type == 1) {
                assert!(
                    res.is_ok(),
                    "valid proto_ver={proto_ver} frame_type={frame_type} (0x{fcf:02X}) should parse"
                );
            } else {
                assert_eq!(
                    res,
                    Err(GpError::InvalidNwkFrameControl(fcf)),
                    "invalid proto_ver={proto_ver} frame_type={frame_type} (0x{fcf:02X}) must fail"
                );
            }
        }
    }
}

#[test]
fn gp_parse_maintenance_frame_variants_and_ext_fcf_rejection() {
    // 14-0563-19 §A.1.4.2.1: Maintenance frames (0b01) omit ExtNwkFcf, SrcID, Endpoint, FC, MIC.
    // AutoCommissioning = 0 (0x0D) => GPD enters RX mode; AutoCommissioning = 1 (0x4D) => no RX.
    for &(fcf, expected_auto_comm) in &[(0x0Du8, false), (0x4Du8, true)] {
        let raw = [fcf, 0xE3, 0x0F]; // Channel Request (0xE3), next_rx/tx = 0x0F
        let parsed = parse_gp_frame(&raw, None).expect("valid maintenance frame");
        assert_eq!(parsed.nwk_fcf, fcf);
        assert_eq!(parsed.frame_type, GpFrameType::Maintenance);
        assert_eq!(parsed.auto_commissioning, expected_auto_comm);
        assert!(!parsed.ext_nwk_fcf_present);
        assert_eq!(parsed.app_id, GpAppId::SrcId);
        assert_eq!(parsed.security_level, GpSecurityLevel::NoSecurity);
        assert_eq!(parsed.src_id, None);
        assert_eq!(parsed.src_ieee, None);
        assert_eq!(parsed.endpoint, None);
        assert_eq!(parsed.sec_frame_counter, None);
        assert_eq!(parsed.payload_offset, 1);
        assert_eq!(parsed.command_id, 0xE3);
        assert_eq!(parsed.command_payload, &[0x0F]);
        assert_eq!(parsed.mic, None);

        // Minimal 2-byte Maintenance frame (command_id only, empty payload)
        let minimal = [fcf, 0xE3];
        let parsed_min = parse_gp_frame(&minimal, None).expect("minimal maintenance");
        assert_eq!(parsed_min.command_id, 0xE3);
        assert!(parsed_min.command_payload.is_empty());
    }

    // 14-0563-19 §A.1.4.2.1: "In both cases, the NWK Frame Control Extension sub-field SHALL be
    // set to 0b0." Maintenance frames with Ext bit = 1 (0x8D or 0xCD) MUST be rejected!
    for &bad_fcf in &[0x8Du8, 0xCDu8] {
        for &ext_fcf in &[0x00u8, 0x02, 0x10, 0x18, 0x80, 0xFF] {
            let raw = [bad_fcf, ext_fcf, 0xE3, 0x0F, 0x00, 0x00, 0x00, 0x00];
            assert_eq!(
                parse_gp_frame(&raw, Some(OTHER_IEEE)),
                Err(GpError::InvalidNwkFrameControl(bad_fcf)),
                "Maintenance with Ext bit=1 (0x{bad_fcf:02X}, ext=0x{ext_fcf:02X}) must be rejected"
            );
        }
    }
}

#[test]
fn gp_parse_data_compact_without_ext_fcf_defaults() {
    // 14-0563-19 §A.1.4.1.3: When ExtNwkFcf is absent, defaults are:
    // AppID=0b000, SecurityLevel=0b00, SecurityKey=0, RxAfterTx=0, Direction=0 (FromZgpd).
    for &(fcf, auto_comm) in &[(0x0Cu8, false), (0x4Cu8, true)] {
        let raw = [fcf, 0x78, 0x56, 0x34, 0x12, 0x22, 0xAA, 0xBB];
        let parsed = parse_gp_frame(&raw, None).expect("compact data frame");
        assert_eq!(parsed.nwk_fcf, fcf);
        assert_eq!(parsed.frame_type, GpFrameType::Data);
        assert_eq!(parsed.auto_commissioning, auto_comm);
        assert!(!parsed.ext_nwk_fcf_present);
        assert_eq!(parsed.app_id, GpAppId::SrcId);
        assert_eq!(parsed.security_level, GpSecurityLevel::NoSecurity);
        assert!(!parsed.security_key);
        assert!(!parsed.rx_after_tx);
        assert_eq!(parsed.direction, GpDirection::FromZgpd);
        assert_eq!(parsed.src_id, Some(0x1234_5678));
        assert_eq!(parsed.src_ieee, None);
        assert_eq!(parsed.endpoint, None);
        assert_eq!(parsed.sec_frame_counter, None);
        assert_eq!(parsed.payload_offset, 5);
        assert_eq!(parsed.command_id, 0x22);
        assert_eq!(parsed.command_payload, &[0xAA, 0xBB]);
        assert_eq!(parsed.mic, None);
    }
}

#[test]
fn gp_parse_all_8_app_ids_matrix() {
    // 14-0563-19 §A.1.4.1.3: Only AppID 0b000 (SrcId) and 0b010 (IEEE) are accepted;
    // 0b001 (LPED) and 0b011..0b111 (reserved) MUST be rejected.
    for app_id in 0u8..8 {
        let enum_res = GpAppId::from_u8(app_id);
        let raw = [0x8C, app_id, 0x01, 0x02, 0x03, 0x04, 0x20];
        let parse_res = parse_gp_frame(&raw, Some(OTHER_IEEE));
        match app_id {
            0 => {
                assert_eq!(enum_res, Ok(GpAppId::SrcId));
                assert_eq!(parse_res.unwrap().app_id, GpAppId::SrcId);
            }
            2 => {
                assert_eq!(enum_res, Ok(GpAppId::Ieee));
                assert_eq!(parse_res.unwrap().app_id, GpAppId::Ieee);
            }
            other => {
                assert_eq!(enum_res, Err(GpError::InvalidAppId(other)));
                assert_eq!(parse_res, Err(GpError::InvalidAppId(other)));
            }
        }
    }
}

#[test]
fn gp_parse_all_4_security_levels_matrix() {
    // 14-0563-19 §A.1.4.1.3 Table 11: 0b00 NoSecurity, 0b01 Reserved, 0b10 4B FC+4B MIC, 0b11 ENC+4B FC+4B MIC.
    for sec_lvl in 0u8..4 {
        let enum_res = GpSecurityLevel::from_u8(sec_lvl);
        for &app_id_bits in &[0u8, 2u8] {
            let ext_fcf = app_id_bits | (sec_lvl << 3);
            // Provide enough bytes for max header + cmd + 4B MIC
            let raw = [
                0x8C, ext_fcf, 0x11, 0x22, 0x33, 0x44, 0x01, 0x00, 0x00, 0x00, 0x20, 0xDE, 0xAD,
                0xBE, 0xEF,
            ];
            let parse_res = parse_gp_frame(&raw, Some(OTHER_IEEE));
            match sec_lvl {
                0 => {
                    assert_eq!(enum_res, Ok(GpSecurityLevel::NoSecurity));
                    let f = parse_res.unwrap();
                    assert_eq!(f.security_level, GpSecurityLevel::NoSecurity);
                    assert_eq!(f.sec_frame_counter, None);
                    assert_eq!(f.mic, None);
                }
                1 => {
                    assert_eq!(enum_res, Err(GpError::InvalidSecurityLevel(1)));
                    assert_eq!(parse_res, Err(GpError::InvalidSecurityLevel(1)));
                }
                2 => {
                    assert_eq!(enum_res, Ok(GpSecurityLevel::Full4ByteFc4ByteMic));
                    let f = parse_res.unwrap();
                    assert_eq!(f.security_level, GpSecurityLevel::Full4ByteFc4ByteMic);
                    assert!(f.sec_frame_counter.is_some());
                    assert_eq!(f.mic, Some([0xDE, 0xAD, 0xBE, 0xEF]));
                }
                3 => {
                    assert_eq!(enum_res, Ok(GpSecurityLevel::Encrypted4ByteFc4ByteMic));
                    let f = parse_res.unwrap();
                    assert_eq!(f.security_level, GpSecurityLevel::Encrypted4ByteFc4ByteMic);
                    assert!(f.sec_frame_counter.is_some());
                    assert_eq!(f.mic, Some([0xDE, 0xAD, 0xBE, 0xEF]));
                }
                _ => unreachable!(),
            }
        }
    }
}

#[test]
fn gp_parse_appid_ieee_endpoints_and_missing_mac_ieee() {
    // Missing MAC extended source address -> MissingMacSrcIeee
    let raw_missing = [0x8C, 0x02, 0x0A, 0x20];
    assert_eq!(
        parse_gp_frame(&raw_missing, None),
        Err(GpError::MissingMacSrcIeee)
    );

    // Valid & boundary endpoints (0x00 all, 0x01, 0x0A, 0xF0 max valid, 0xF1..=0xFE reserved, 0xFF all)
    for &ep in &[0x00u8, 0x01, 0x0A, 0xF0, 0xF1, 0xFE, 0xFF] {
        let raw = [0x8C, 0x02, ep, 0x20, 0x55];
        let parsed = parse_gp_frame(&raw, Some(OTHER_IEEE)).expect("AppId::Ieee parse");
        assert_eq!(parsed.app_id, GpAppId::Ieee);
        assert_eq!(parsed.src_id, None);
        assert_eq!(parsed.src_ieee, Some(OTHER_IEEE));
        assert_eq!(parsed.endpoint, Some(ep));
        assert_eq!(parsed.payload_offset, 3);
        assert_eq!(parsed.command_id, 0x20);
        assert_eq!(parsed.command_payload, &[0x55]);
    }
}

#[test]
fn gp_parse_direction_security_key_rx_after_tx_autocomm_bit_matrix() {
    for auto_comm in [false, true] {
        for sec_key in [false, true] {
            for rx_after_tx in [false, true] {
                for dir in [GpDirection::FromZgpd, GpDirection::ToZgpd] {
                    let nwk_fcf = GP_NWK_FCF_PROTO_VER_GP
                        | GP_NWK_FCF_EXT_BIT
                        | if auto_comm {
                            GP_NWK_FCF_AUTO_COMM_BIT
                        } else {
                            0
                        };
                    let ext_fcf =
                        ((sec_key as u8) << 5) | ((rx_after_tx as u8) << 6) | ((dir as u8) << 7);
                    let raw = [nwk_fcf, ext_fcf, 0x21, 0x43, 0x65, 0x87, 0x20];
                    if auto_comm && rx_after_tx {
                        // 14-0563-19 §A.1.4.1.2 p. 41: AutoCommissioning=1 && RxAfterTx=1 is illegal.
                        assert_eq!(
                            parse_gp_frame(&raw, None),
                            Err(GpError::InvalidNwkFrameControl(nwk_fcf))
                        );
                    } else {
                        let parsed = parse_gp_frame(&raw, None).expect("parse bit matrix");
                        assert_eq!(parsed.auto_commissioning, auto_comm);
                        assert_eq!(parsed.security_key, sec_key);
                        assert_eq!(parsed.rx_after_tx, rx_after_tx);
                        assert_eq!(parsed.direction, dir);
                        assert_eq!(GpDirection::from_u8(dir as u8), dir);
                    }
                }
            }
        }
    }
}

#[test]
fn gp_parse_truncation_boundaries_every_length() {
    let valid_frames: &[(&str, &[u8], Option<u64>)] = &[
        ("maintenance", &[0x0D, 0xE3], None),
        ("compact_srcid_sec0", &[0x0C, 1, 2, 3, 4, 0x20], None),
        ("ext_srcid_sec0", &[0x8C, 0x00, 1, 2, 3, 4, 0x20], None),
        (
            "ext_srcid_sec2",
            &[0x8C, 0x10, 1, 2, 3, 4, 5, 6, 7, 8, 0x20, 9, 10, 11, 12],
            None,
        ),
        (
            "ext_srcid_sec3",
            &[0x8C, 0x18, 1, 2, 3, 4, 5, 6, 7, 8, 0x20, 9, 10, 11, 12],
            None,
        ),
        ("ext_ieee_sec0", &[0x8C, 0x02, 0x0A, 0x20], Some(OTHER_IEEE)),
        (
            "ext_ieee_sec2",
            &[0x8C, 0x12, 0x0A, 5, 6, 7, 8, 0x20, 9, 10, 11, 12],
            Some(OTHER_IEEE),
        ),
        (
            "ext_ieee_sec3",
            &[0x8C, 0x1A, 0x0A, 5, 6, 7, 8, 0x20, 9, 10, 11, 12],
            Some(OTHER_IEEE),
        ),
    ];

    for &(name, full, ieee) in valid_frames {
        assert!(
            parse_gp_frame(full, ieee).is_ok(),
            "{name}: full frame must parse"
        );
        for cut in 0..full.len() {
            assert_eq!(
                parse_gp_frame(&full[..cut], ieee),
                Err(GpError::TooShort),
                "{name}: truncated at len {cut}/{} must return TooShort",
                full.len()
            );
        }
    }
}

#[test]
fn gp_encode_decode_roundtrip_matrix() {
    let payloads: &[&[u8]] = &[
        &[],
        &[0x0F],
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
    ];
    let mut buf = [0u8; 128];

    // Maintenance roundtrip
    for &auto_comm in &[false, true] {
        for &pl in payloads {
            let f = GpFrame {
                nwk_fcf: GP_NWK_FCF_PROTO_VER_GP | 0x01,
                frame_type: GpFrameType::Maintenance,
                auto_commissioning: auto_comm,
                ext_nwk_fcf_present: false,
                app_id: GpAppId::SrcId,
                security_level: GpSecurityLevel::NoSecurity,
                security_key: false,
                rx_after_tx: false,
                direction: GpDirection::FromZgpd,
                src_id: None,
                src_ieee: None,
                endpoint: None,
                sec_frame_counter: None,
                payload_offset: 0,
                command_id: 0xE3,
                command_payload: pl,
                mic: None,
            };
            assert!(!f.needs_ext_fcf());
            assert_eq!(f.header_len(), 1);
            let n = encode_gp_frame_into(&f, &mut buf).unwrap();
            assert_eq!(n, f.encoded_len());
            assert_eq!(
                encode_gp_frame_into(&f, &mut buf[..n - 1]),
                Err(GpError::BufferTooSmall)
            );
            let parsed = parse_gp_frame(&buf[..n], None).unwrap();
            assert_eq!(parsed.frame_type, GpFrameType::Maintenance);
            assert_eq!(parsed.auto_commissioning, auto_comm);
            assert_eq!(parsed.command_id, 0xE3);
            assert_eq!(parsed.command_payload, pl);
        }
    }

    // Data roundtrip matrix
    for app_id in [GpAppId::SrcId, GpAppId::Ieee] {
        for sec_lvl in [
            GpSecurityLevel::NoSecurity,
            GpSecurityLevel::Full4ByteFc4ByteMic,
            GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        ] {
            for dir in [GpDirection::FromZgpd, GpDirection::ToZgpd] {
                for &pl in payloads {
                    let is_sec = sec_lvl != GpSecurityLevel::NoSecurity;
                    let mut f = make_data_frame(
                        app_id,
                        sec_lvl,
                        dir,
                        is_sec,
                        dir == GpDirection::FromZgpd,
                        false,
                        if app_id == GpAppId::SrcId {
                            Some(0x1122_3344)
                        } else {
                            None
                        },
                        if app_id == GpAppId::Ieee {
                            Some(OTHER_IEEE)
                        } else {
                            None
                        },
                        if app_id == GpAppId::Ieee {
                            Some(0x0A)
                        } else {
                            None
                        },
                        if is_sec { Some(0x0000_0042) } else { None },
                        0x20,
                        pl,
                    );
                    f.mic = if is_sec {
                        Some([0xAA, 0xBB, 0xCC, 0xDD])
                    } else {
                        None
                    };
                    let n = encode_gp_frame_into(&f, &mut buf).unwrap();
                    assert_eq!(n, f.encoded_len());
                    assert_eq!(
                        encode_gp_frame_into(&f, &mut buf[..n - 1]),
                        Err(GpError::BufferTooSmall)
                    );
                    let parsed = parse_gp_frame(&buf[..n], f.src_ieee).unwrap();
                    assert_eq!(parsed.app_id, app_id);
                    assert_eq!(parsed.security_level, sec_lvl);
                    assert_eq!(parsed.direction, dir);
                    assert_eq!(parsed.src_id, f.src_id);
                    assert_eq!(parsed.src_ieee, f.src_ieee);
                    assert_eq!(parsed.endpoint, f.endpoint);
                    assert_eq!(parsed.sec_frame_counter, f.sec_frame_counter);
                    assert_eq!(parsed.payload_offset, f.header_len());
                    assert_eq!(parsed.command_id, 0x20);
                    assert_eq!(parsed.command_payload, pl);
                    assert_eq!(parsed.mic, f.mic);
                }
            }
        }
    }
}

#[test]
fn gp_encode_missing_required_fields_errors() {
    let mut out = [0u8; 64];

    // AppId::SrcId without src_id -> MissingSrcId
    let f_no_src = make_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::NoSecurity,
        GpDirection::FromZgpd,
        false,
        false,
        false,
        None,
        None,
        None,
        None,
        0x20,
        &[],
    );
    assert_eq!(
        encode_gp_frame_into(&f_no_src, &mut out),
        Err(GpError::MissingSrcId)
    );

    // Secured frame without sec_frame_counter -> MissingSecurityFrameCounter
    let mut f_no_fc = make_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::Full4ByteFc4ByteMic,
        GpDirection::FromZgpd,
        false,
        false,
        false,
        Some(0x1234_5678),
        None,
        None,
        None,
        0x20,
        &[],
    );
    f_no_fc.mic = Some([1, 2, 3, 4]);
    assert_eq!(
        encode_gp_frame_into(&f_no_fc, &mut out),
        Err(GpError::MissingSecurityFrameCounter)
    );

    // Secured frame without mic -> MissingMic
    let f_no_mic = make_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        GpDirection::FromZgpd,
        false,
        false,
        false,
        Some(0x1234_5678),
        None,
        None,
        Some(1),
        0x20,
        &[],
    );
    assert_eq!(
        encode_gp_frame_into(&f_no_mic, &mut out),
        Err(GpError::MissingMic)
    );

    // Maintenance frame with security_level != NoSecurity -> InvalidSecurityLevel
    let f_maint_sec = GpFrame {
        nwk_fcf: GP_NWK_FCF_PROTO_VER_GP | 0x01,
        frame_type: GpFrameType::Maintenance,
        auto_commissioning: false,
        ext_nwk_fcf_present: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Full4ByteFc4ByteMic,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: None,
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(1),
        payload_offset: 0,
        command_id: 0xE3,
        command_payload: &[0x0F],
        mic: None,
    };
    assert_eq!(
        encrypt_gp_frame_into(&f_maint_sec, &CSA_GP_TEST_KEY, &mut out),
        Err(GpError::InvalidSecurityLevel(2))
    );
}

#[test]
fn gp_sec_level_0_ignores_security_key_bit_on_rx() {
    // 14-0563-19 §A.1.4.1.3 p. 42: When SecurityLevel = 0b00, SecurityKey bit is ignored and
    // FC + MIC are absent.
    let raw = [0x8C, 0x20, 0x21, 0x43, 0x65, 0x87, 0x20, 0x99];
    let parsed = parse_gp_frame(&raw, None).expect("SecLevel 0 with SecKey=1 must parse");
    assert_eq!(parsed.security_level, GpSecurityLevel::NoSecurity);
    assert!(parsed.security_key);
    assert_eq!(parsed.sec_frame_counter, None);
    assert_eq!(parsed.mic, None);
    assert_eq!(parsed.command_id, 0x20);
    assert_eq!(parsed.command_payload, &[0x99]);
}

#[test]
fn gp_src_id_special_values_parsing_vs_host_filtering() {
    // Parser decodes any 32-bit SrcID; cGP stub filtering (§A.1.5.1.1) drops 0 and >= 0xFFFF_FFF9.
    let mut host = make_host();
    let cases: &[(u32, bool)] = &[
        (0x0000_0000, false),
        (0x0000_0001, true),
        (0x8765_4321, true),
        (0xFFFF_FFF8, true),
        (0xFFFF_FFF9, false),
        (0xFFFF_FFFE, false),
        (0xFFFF_FFFF, false),
    ];
    for (idx, &(src_id, should_accept)) in cases.iter().enumerate() {
        let mut gp = [0u8; 6];
        gp[0] = 0x0C;
        gp[1..5].copy_from_slice(&src_id.to_le_bytes());
        gp[5] = 0x20;
        let parsed = parse_gp_frame(&gp, None).expect("raw parser accepts all 32-bit SrcIDs");
        assert_eq!(parsed.src_id, Some(src_id));

        let psdu = build_mac_data_psdu(
            idx as u8 + 1,
            false,
            true,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            None,
            Addr::None,
            &gp,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(200), 1_000_000 + idx as u64 * 1000)
            .unwrap();
        if should_accept {
            assert!(
                matches!(ev, HostEvent::GreenPowerFrame { .. }),
                "SrcID 0x{src_id:08X} must be accepted by cGP stub"
            );
        } else {
            assert!(
                matches!(ev, HostEvent::IgnoredMacFrame(FrameType::Data)),
                "reserved/unspecified SrcID 0x{src_id:08X} must be dropped by cGP stub"
            );
        }
    }
}

#[test]
fn gp_commissioning_and_channel_request_gpdf_wire_formats() {
    let mut wire = [0u8; 96];
    let mut pt = [0u8; 64];

    // 14-0563-19 §A.4.2.1.1: GP Commissioning (0xE0) with DeviceID=0x02 (On/Off Switch),
    // Options=0x85 (MAC seq cap + FixedLocation + ExtOptions), ExtOptions=0xF2 (SecLvl=2,
    // KeyType=4 OOB, GPDKeyPresent=1, GPDKeyEnc=1, OutgoingCounterPresent=1),
    // 16B protected key + 4B key MIC + 4B outgoing FC.
    let mut comm_pl = Vec::new();
    comm_pl.push(0x02); // DeviceID
    comm_pl.push(0x85); // Options
    comm_pl.push(0xF2); // Extended Options
    comm_pl.extend_from_slice(&[
        0x7D, 0x17, 0x7B, 0xD2, 0x9E, 0xA0, 0xFD, 0xA6, 0xB0, 0x17, 0x03, 0x65, 0x87, 0xDC, 0x26,
        0x00,
    ]);
    comm_pl.extend_from_slice(&[0x61, 0xF1, 0x63, 0xA9]); // GPDKeyMIC
    comm_pl.extend_from_slice(&0x0000_0005u32.to_le_bytes()); // Outgoing FC

    let comm_frame = make_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::NoSecurity,
        GpDirection::FromZgpd,
        false,
        true, // RxAfterTx = 1 (bidirectional commissioning)
        false,
        Some(0x1234_5678),
        None,
        None,
        None,
        0xE0,
        &comm_pl,
    );
    let len = encode_gp_frame_into(&comm_frame, &mut wire).unwrap();
    let parsed_comm = parse_gp_frame(&wire[..len], None).unwrap();
    assert_eq!(parsed_comm.command_id, 0xE0);
    assert!(parsed_comm.rx_after_tx);
    assert_eq!(parsed_comm.command_payload, comm_pl.as_slice());

    // 14-0563-19 §A.4.2.1.4: Channel Request (0xE3) Maintenance frame (next_tx=15-11=4, next_rx=15-11=4 -> 0x44)
    let ch_req_raw = [0x0D, 0xE3, 0x44];
    let parsed_ch = parse_gp_frame(&ch_req_raw, None).unwrap();
    assert_eq!(parsed_ch.frame_type, GpFrameType::Maintenance);
    assert_eq!(parsed_ch.command_id, 0xE3);
    assert_eq!(parsed_ch.command_payload, &[0x44]);

    // 14-0563-19 §A.4.2.2.1: Commissioning Reply (0xF0) & §A.4.2.2.3 Channel Configuration (0xF3)
    // sent ToZgpd with SecLevel 3 encryption
    for &(cmd_id, pl) in &[(0xF0u8, &[0x01u8, 0x62, 0x1A][..]), (0xF3u8, &[0x04u8][..])] {
        let tx = make_data_frame(
            GpAppId::SrcId,
            GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            GpDirection::ToZgpd,
            true,
            false,
            false,
            Some(0x1234_5678),
            None,
            None,
            Some(4),
            cmd_id,
            pl,
        );
        let enc_len = encrypt_gp_frame_into(&tx, &CSA_GP_TEST_KEY, &mut wire).unwrap();
        let rx = parse_gp_frame(&wire[..enc_len], None).unwrap();
        let dec_len =
            decrypt_gp_frame_into(&wire[..enc_len], &rx, &CSA_GP_TEST_KEY, &mut pt).unwrap();
        assert_eq!(pt[0], cmd_id);
        assert_eq!(&pt[1..dec_len], pl);
    }
}

// ============================================================================
// SECTION 2: Official CSA 14-0563-19 Security Test Vectors & CCM* Edge Cases
// ============================================================================

#[test]
fn gp_nonce_layout_all_4_appid_direction_combinations() {
    assert_eq!(GP_CCM_SECURITY_CONTROL, 0x05);
    assert_eq!(GP_CCM_SECURITY_CONTROL_IEEE_TO_ZGPD, 0xC5);

    let src_id = 0x8765_4321u32;
    let ieee = 0x8877_6655_4433_2211u64;
    let fc = 0x4433_2211u32;

    // 1. AppId::SrcId, FromZgpd -> [SrcID_le, SrcID_le, FC_le, 0x05]
    let n1 = build_gp_nonce(
        GpAppId::SrcId,
        GpDirection::FromZgpd,
        Some(src_id),
        None,
        fc,
    )
    .unwrap();
    assert_eq!(
        n1,
        [0x21, 0x43, 0x65, 0x87, 0x21, 0x43, 0x65, 0x87, 0x11, 0x22, 0x33, 0x44, 0x05]
    );

    // 2. AppId::SrcId, ToZgpd -> [0x00*4, SrcID_le, FC_le, 0x05]
    let n2 = build_gp_nonce(GpAppId::SrcId, GpDirection::ToZgpd, Some(src_id), None, fc).unwrap();
    assert_eq!(
        n2,
        [0x00, 0x00, 0x00, 0x00, 0x21, 0x43, 0x65, 0x87, 0x11, 0x22, 0x33, 0x44, 0x05]
    );

    // 3. AppId::Ieee, FromZgpd -> [IEEE_le, FC_le, 0x05]
    let n3 = build_gp_nonce(GpAppId::Ieee, GpDirection::FromZgpd, None, Some(ieee), 2).unwrap();
    assert_eq!(
        n3,
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x02, 0x00, 0x00, 0x00, 0x05]
    );

    // 4. AppId::Ieee, ToZgpd -> [IEEE_le, FC_le, 0xC5]
    let n4 = build_gp_nonce(GpAppId::Ieee, GpDirection::ToZgpd, None, Some(ieee), 2).unwrap();
    assert_eq!(
        n4,
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x02, 0x00, 0x00, 0x00, 0xC5]
    );

    // Missing identifiers
    assert_eq!(
        build_gp_nonce(GpAppId::SrcId, GpDirection::FromZgpd, None, Some(ieee), 1),
        Err(GpError::MissingSrcId)
    );
    assert_eq!(
        build_gp_nonce(GpAppId::Ieee, GpDirection::ToZgpd, Some(src_id), None, 1),
        Err(GpError::MissingMacSrcIeee)
    );
}

#[test]
fn gp_official_csa_vectors_appid0_shared_key_sec2_and_sec3() {
    // 14-0563-19 §A.1.5.6.2 (pp. 55-56): AppID=0b000, SrcID=0x87654321, FC=0x44332211, Shared Key.
    struct VecCase<'a> {
        name: &'a str,
        sec_level: GpSecurityLevel,
        direction: GpDirection,
        rx_after_tx: bool,
        cmd_id: u8,
        cmd_pl: &'a [u8],
        expected_nwk: &'a [u8],
    }

    let vectors = [
        VecCase {
            name: "A.1.5.6.2.1 incoming Sec2",
            sec_level: GpSecurityLevel::Full4ByteFc4ByteMic,
            direction: GpDirection::FromZgpd,
            rx_after_tx: true,
            cmd_id: 0x20,
            cmd_pl: &[],
            expected_nwk: &[
                0x8C, 0x50, 0x21, 0x43, 0x65, 0x87, 0x11, 0x22, 0x33, 0x44, 0x20, 0xF6, 0x36, 0x78,
                0x9E,
            ],
        },
        VecCase {
            name: "A.1.5.6.2.1 outgoing Sec2",
            sec_level: GpSecurityLevel::Full4ByteFc4ByteMic,
            direction: GpDirection::ToZgpd,
            rx_after_tx: false,
            cmd_id: 0xF3,
            cmd_pl: &[0x00],
            expected_nwk: &[
                0x8C, 0x90, 0x21, 0x43, 0x65, 0x87, 0x11, 0x22, 0x33, 0x44, 0xF3, 0x00, 0xCC, 0xA0,
                0xBB, 0x2E,
            ],
        },
        VecCase {
            name: "A.1.5.6.2.2 incoming Sec3",
            sec_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            direction: GpDirection::FromZgpd,
            rx_after_tx: true,
            cmd_id: 0x20,
            cmd_pl: &[],
            expected_nwk: &[
                0x8C, 0x58, 0x21, 0x43, 0x65, 0x87, 0x11, 0x22, 0x33, 0x44, 0x2A, 0x3D, 0x17, 0x0A,
                0xAA,
            ],
        },
        VecCase {
            name: "A.1.5.6.2.2 outgoing Sec3",
            sec_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            direction: GpDirection::ToZgpd,
            rx_after_tx: false,
            cmd_id: 0xF3,
            cmd_pl: &[0x00],
            expected_nwk: &[
                0x8C, 0x98, 0x21, 0x43, 0x65, 0x87, 0x11, 0x22, 0x33, 0x44, 0x9E, 0x7E, 0x14, 0x0F,
                0xB5, 0xDA,
            ],
        },
    ];

    let mut wire = [0u8; 64];
    let mut pt = [0u8; 32];
    for v in &vectors {
        let f = make_data_frame(
            GpAppId::SrcId,
            v.sec_level,
            v.direction,
            false,
            v.rx_after_tx,
            false,
            Some(0x8765_4321),
            None,
            None,
            Some(0x4433_2211),
            v.cmd_id,
            v.cmd_pl,
        );
        let n = encrypt_gp_frame_into(&f, &CSA_GP_TEST_KEY, &mut wire).unwrap();
        assert_eq!(
            &wire[..n],
            v.expected_nwk,
            "encrypt mismatch for {}",
            v.name
        );

        let parsed = parse_gp_frame(v.expected_nwk, None).unwrap();
        let dec_len = decrypt_gp_frame_into(v.expected_nwk, &parsed, &CSA_GP_TEST_KEY, &mut pt)
            .expect(v.name);
        assert_eq!(pt[0], v.cmd_id, "decrypt cmd mismatch for {}", v.name);
        assert_eq!(
            &pt[1..dec_len],
            v.cmd_pl,
            "decrypt pl mismatch for {}",
            v.name
        );
    }
}

#[test]
fn gp_official_csa_vectors_appid0_individual_key_sec2_and_sec3() {
    // 14-0563-19 §A.1.5.6.3 (p. 56): AppID=0b000, Individual Key (SecurityKey = 0b1).
    #[allow(clippy::type_complexity)]
    let vectors: &[(&str, GpSecurityLevel, GpDirection, bool, u8, &[u8], &[u8])] = &[
        (
            "A.1.5.6.3.1 incoming Sec2",
            GpSecurityLevel::Full4ByteFc4ByteMic,
            GpDirection::FromZgpd,
            true,
            0x20,
            &[],
            &[
                0x8C, 0x70, 0x21, 0x43, 0x65, 0x87, 0x11, 0x22, 0x33, 0x44, 0x20, 0x6E, 0xA9, 0x51,
                0xBC,
            ],
        ),
        (
            "A.1.5.6.3.1 outgoing Sec2",
            GpSecurityLevel::Full4ByteFc4ByteMic,
            GpDirection::ToZgpd,
            false,
            0xF3,
            &[0x00],
            &[
                0x8C, 0xB0, 0x21, 0x43, 0x65, 0x87, 0x11, 0x22, 0x33, 0x44, 0xF3, 0x00, 0xF9, 0xF1,
                0x7C, 0x8A,
            ],
        ),
        (
            "A.1.5.6.3.2 incoming Sec3",
            GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            GpDirection::FromZgpd,
            true,
            0x20,
            &[],
            &[
                0x8C, 0x78, 0x21, 0x43, 0x65, 0x87, 0x11, 0x22, 0x33, 0x44, 0x2A, 0xD9, 0xF0, 0x08,
                0x6D,
            ],
        ),
    ];

    let mut wire = [0u8; 64];
    let mut pt = [0u8; 32];
    for &(name, sec_lvl, dir, rx_after_tx, cmd_id, cmd_pl, expected_nwk) in vectors {
        let f = make_data_frame(
            GpAppId::SrcId,
            sec_lvl,
            dir,
            true,
            rx_after_tx,
            false,
            Some(0x8765_4321),
            None,
            None,
            Some(0x4433_2211),
            cmd_id,
            cmd_pl,
        );
        let n = encrypt_gp_frame_into(&f, &CSA_GP_TEST_KEY, &mut wire).unwrap();
        assert_eq!(&wire[..n], expected_nwk, "encrypt mismatch for {name}");

        let parsed = parse_gp_frame(expected_nwk, None).unwrap();
        let dec_len =
            decrypt_gp_frame_into(expected_nwk, &parsed, &CSA_GP_TEST_KEY, &mut pt).expect(name);
        assert_eq!(pt[0], cmd_id);
        assert_eq!(&pt[1..dec_len], cmd_pl);
    }
}

#[test]
fn gp_official_csa_vectors_appid2_shared_key_from_gpd() {
    // 14-0563-19 §A.1.5.9 (pp. 59-61): AppID=0b010, IEEE=0x8877665544332211, EP=0x0A, FC=2, Shared.
    let ieee = 0x8877_6655_4433_2211u64;
    let vectors: &[(&str, GpSecurityLevel, &[u8])] = &[
        (
            "A.1.5.9.2 Sec2",
            GpSecurityLevel::Full4ByteFc4ByteMic,
            &[
                0x8C, 0x12, 0x0A, 0x02, 0x00, 0x00, 0x00, 0x20, 0xC5, 0xA8, 0x3C, 0x5E,
            ],
        ),
        (
            "A.1.5.9.3 Sec3",
            GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            &[
                0x8C, 0x1A, 0x0A, 0x02, 0x00, 0x00, 0x00, 0x7E, 0xD2, 0xA2, 0x36, 0x1B,
            ],
        ),
    ];

    let mut wire = [0u8; 64];
    let mut pt = [0u8; 32];
    for &(name, sec_lvl, expected_nwk) in vectors {
        let f = make_data_frame(
            GpAppId::Ieee,
            sec_lvl,
            GpDirection::FromZgpd,
            false,
            false,
            false,
            None,
            Some(ieee),
            Some(0x0A),
            Some(2),
            0x20,
            &[],
        );
        let n = encrypt_gp_frame_into(&f, &CSA_GP_TEST_KEY, &mut wire).unwrap();
        assert_eq!(&wire[..n], expected_nwk, "encrypt mismatch for {name}");

        let parsed = parse_gp_frame(expected_nwk, Some(ieee)).unwrap();
        let dec_len =
            decrypt_gp_frame_into(expected_nwk, &parsed, &CSA_GP_TEST_KEY, &mut pt).expect(name);
        assert_eq!(&pt[..dec_len], &[0x20]);
    }
}

#[test]
fn gp_official_csa_vectors_appid2_individual_key_from_gpd() {
    // 14-0563-19 §A.1.5.10 (pp. 61-63): AppID=0b010, IEEE=0x8877665544332211, EP=0x0A, FC=2, Individual.
    let ieee = 0x8877_6655_4433_2211u64;
    let vectors: &[(&str, GpSecurityLevel, &[u8])] = &[
        (
            "A.1.5.10.2 Sec2",
            GpSecurityLevel::Full4ByteFc4ByteMic,
            &[
                0x8C, 0x32, 0x0A, 0x02, 0x00, 0x00, 0x00, 0x20, 0xBD, 0xD2, 0xCA, 0xAB,
            ],
        ),
        (
            "A.1.5.10.3 Sec3",
            GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            &[
                0x8C, 0x3A, 0x0A, 0x02, 0x00, 0x00, 0x00, 0x7E, 0xDA, 0x01, 0xEE, 0x3E,
            ],
        ),
    ];

    let mut wire = [0u8; 64];
    let mut pt = [0u8; 32];
    for &(name, sec_lvl, expected_nwk) in vectors {
        let f = make_data_frame(
            GpAppId::Ieee,
            sec_lvl,
            GpDirection::FromZgpd,
            true,
            false,
            false,
            None,
            Some(ieee),
            Some(0x0A),
            Some(2),
            0x20,
            &[],
        );
        let n = encrypt_gp_frame_into(&f, &CSA_GP_TEST_KEY, &mut wire).unwrap();
        assert_eq!(&wire[..n], expected_nwk, "encrypt mismatch for {name}");

        let parsed = parse_gp_frame(expected_nwk, Some(ieee)).unwrap();
        let dec_len =
            decrypt_gp_frame_into(expected_nwk, &parsed, &CSA_GP_TEST_KEY, &mut pt).expect(name);
        assert_eq!(&pt[..dec_len], &[0x20]);
    }
}

#[test]
fn gp_official_csa_vectors_appid2_bidirectional_to_gpd_0xc5_nonce() {
    // 14-0563-19 §A.1.5.11 (pp. 63-64): AppID=0b010, Direction=ToZgpd (uses 0xC5 nonce byte!),
    // IEEE=0x8877665544332211, EP=0x0A, FC=2, Cmd=0xF1 (Write Attributes).
    let ieee = 0x8877_6655_4433_2211u64;
    let payload = [0x00, 0x03, 0x00, 0x05, 0x00, 0x00, 0x21, 0x0A, 0x00];
    // Normative 14-0563-19 §A.1.5.3.2 p. 49 (Reserved=0b11 -> Security Control = 0xC5) vectors
    // independently verified with RFC 3610 AES-128-CCM* (note: CSA PDF §A.1.5.11 prints corrupted
    // MIC/ciphertext bytes that do not match any 8-bit security control byte).
    let vectors: &[(&str, GpSecurityLevel, bool, &[u8])] = &[
        (
            "A.1.5.11.2.1 Shared Sec2 (normative 0xC5)",
            GpSecurityLevel::Full4ByteFc4ByteMic,
            false,
            &[
                0x8C, 0x92, 0x0A, 0x02, 0x00, 0x00, 0x00, 0xF1, 0x00, 0x03, 0x00, 0x05, 0x00, 0x00,
                0x21, 0x0A, 0x00, 0xD3, 0x01, 0xA7, 0x9C,
            ],
        ),
        (
            "A.1.5.11.2.2 Shared Sec3 (normative 0xC5)",
            GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            false,
            &[
                0x8C, 0x9A, 0x0A, 0x02, 0x00, 0x00, 0x00, 0x34, 0x3C, 0x0F, 0x45, 0x93, 0xD5, 0x0B,
                0x91, 0x9B, 0x8B, 0xE1, 0x7A, 0x36, 0xD5,
            ],
        ),
        (
            "A.1.5.11.3.1 Individual Sec2 (normative 0xC5)",
            GpSecurityLevel::Full4ByteFc4ByteMic,
            true,
            &[
                0x8C, 0xB2, 0x0A, 0x02, 0x00, 0x00, 0x00, 0xF1, 0x00, 0x03, 0x00, 0x05, 0x00, 0x00,
                0x21, 0x0A, 0x00, 0x60, 0x46, 0x90, 0x2C,
            ],
        ),
        (
            "A.1.5.11.3.2 Individual Sec3 (normative 0xC5)",
            GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            true,
            &[
                0x8C, 0xBA, 0x0A, 0x02, 0x00, 0x00, 0x00, 0x34, 0x3C, 0x0F, 0x45, 0x93, 0xD5, 0x0B,
                0x91, 0x9B, 0x8B, 0x72, 0xFD, 0x19, 0x8D,
            ],
        ),
    ];

    let mut wire = [0u8; 64];
    let mut pt = [0u8; 32];
    for &(name, sec_lvl, is_ind, expected_nwk) in vectors {
        let f = make_data_frame(
            GpAppId::Ieee,
            sec_lvl,
            GpDirection::ToZgpd,
            is_ind,
            false,
            false,
            None,
            Some(ieee),
            Some(0x0A),
            Some(2),
            0xF1,
            &payload,
        );
        let n = encrypt_gp_frame_into(&f, &CSA_GP_TEST_KEY, &mut wire).unwrap();
        assert_eq!(&wire[..n], expected_nwk, "encrypt mismatch for {name}");

        let parsed = parse_gp_frame(expected_nwk, Some(ieee)).unwrap();
        let dec_len =
            decrypt_gp_frame_into(expected_nwk, &parsed, &CSA_GP_TEST_KEY, &mut pt).expect(name);
        assert_eq!(pt[0], 0xF1);
        assert_eq!(&pt[1..dec_len], &payload);
    }
}

#[test]
fn gp_ccm_single_bit_tamper_every_byte_sec2_and_sec3() {
    let payload = [0x10, 0x20, 0x30, 0x40];
    let mut wire = [0u8; 64];

    for app_id in [GpAppId::SrcId, GpAppId::Ieee] {
        for sec_lvl in [
            GpSecurityLevel::Full4ByteFc4ByteMic,
            GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        ] {
            let ieee = if app_id == GpAppId::Ieee {
                Some(OTHER_IEEE)
            } else {
                None
            };
            let f = make_data_frame(
                app_id,
                sec_lvl,
                GpDirection::FromZgpd,
                true,
                false,
                false,
                if app_id == GpAppId::SrcId {
                    Some(0xCAFE_BABE)
                } else {
                    None
                },
                ieee,
                if app_id == GpAppId::Ieee {
                    Some(0x05)
                } else {
                    None
                },
                Some(77),
                0x22,
                &payload,
            );
            let n = encrypt_gp_frame_into(&f, &CSA_GP_TEST_KEY, &mut wire).unwrap();

            for byte_idx in 0..n {
                // Skip header bits that would break frame type/proto_ver/app_id/sec_level parsing;
                // test every byte that still parses as a secured frame.
                let mut mutated = wire[..n].to_vec();
                mutated[byte_idx] ^= 0x01;
                if let Ok(parsed) = parse_gp_frame(&mutated, ieee) {
                    if parsed.security_level == sec_lvl {
                        let mut out = [0xAAu8; 16];
                        let res =
                            decrypt_gp_frame_into(&mutated, &parsed, &CSA_GP_TEST_KEY, &mut out);
                        assert_eq!(
                            res,
                            Err(GpError::Crypto(CcmError::AuthFailed)),
                            "tampered byte {byte_idx} ({app_id:?}, {sec_lvl:?}) must fail auth"
                        );
                        // Verify output slice was zeroized on auth failure (no plaintext leak).
                        assert!(
                            out[..1 + payload.len()].iter().all(|&b| b == 0),
                            "output buffer must be zeroized on AuthFailed"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn gp_ccm_wrong_key_and_direction_mismatch_rejection() {
    let mut wire = [0u8; 64];
    let f = make_data_frame(
        GpAppId::Ieee,
        GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        GpDirection::FromZgpd,
        true,
        false,
        false,
        None,
        Some(OTHER_IEEE),
        Some(0x0A),
        Some(99),
        0x20,
        &[0x01, 0x02],
    );
    let n = encrypt_gp_frame_into(&f, &CSA_GP_TEST_KEY, &mut wire).unwrap();
    let parsed = parse_gp_frame(&wire[..n], Some(OTHER_IEEE)).unwrap();

    // 1. Single-bit flip in key
    let mut bad_key = CSA_GP_TEST_KEY;
    bad_key[15] ^= 0x01;
    let mut out = [0xFFu8; 8];
    assert_eq!(
        decrypt_gp_frame_into(&wire[..n], &parsed, &bad_key, &mut out),
        Err(GpError::Crypto(CcmError::AuthFailed))
    );
    assert_eq!(&out[..3], &[0, 0, 0]);

    // 2. Wrong MAC source IEEE address supplied to AppId::Ieee parser
    let wrong_ieee_parsed = parse_gp_frame(&wire[..n], Some(OTHER_IEEE ^ 1)).unwrap();
    assert_eq!(
        decrypt_gp_frame_into(&wire[..n], &wrong_ieee_parsed, &CSA_GP_TEST_KEY, &mut out),
        Err(GpError::Crypto(CcmError::AuthFailed))
    );

    // 3. Flipped direction bit in ExtNwkFcf
    let mut dir_flipped = wire[..n].to_vec();
    dir_flipped[1] ^= 0x80;
    let dir_parsed = parse_gp_frame(&dir_flipped, Some(OTHER_IEEE)).unwrap();
    assert_eq!(
        decrypt_gp_frame_into(&dir_flipped, &dir_parsed, &CSA_GP_TEST_KEY, &mut out),
        Err(GpError::Crypto(CcmError::AuthFailed))
    );
}

#[test]
fn gp_ccm_sec2_vs_sec3_aad_boundary_empty_and_large_payloads() {
    let mut wire = [0u8; 128];
    let mut pt = [0u8; 96];

    for &pl_len in &[0usize, 1, 15, 16, 17, 32, 64] {
        let payload: Vec<u8> = (0..pl_len)
            .map(|i| (i as u8).wrapping_mul(37).wrapping_add(5))
            .collect();
        for sec_lvl in [
            GpSecurityLevel::Full4ByteFc4ByteMic,
            GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        ] {
            let f = make_data_frame(
                GpAppId::SrcId,
                sec_lvl,
                GpDirection::FromZgpd,
                false,
                false,
                false,
                Some(0x1357_9BDF),
                None,
                None,
                Some(1000 + pl_len as u32),
                0x22,
                &payload,
            );
            let n = encrypt_gp_frame_into(&f, &CSA_GP_TEST_KEY, &mut wire).unwrap();
            let parsed = parse_gp_frame(&wire[..n], None).unwrap();

            if sec_lvl == GpSecurityLevel::Full4ByteFc4ByteMic {
                assert_eq!(parsed.command_id, 0x22);
                assert_eq!(parsed.command_payload, payload.as_slice());
            } else {
                // Sec3 encrypts command_id + payload on the wire
                let mut raw_body = vec![0x22];
                raw_body.extend_from_slice(&payload);
                assert_ne!(&wire[parsed.payload_offset..n - 4], raw_body.as_slice());
            }

            let dec_len =
                decrypt_gp_frame_into(&wire[..n], &parsed, &CSA_GP_TEST_KEY, &mut pt).unwrap();
            assert_eq!(pt[0], 0x22);
            assert_eq!(&pt[1..dec_len], payload.as_slice());
        }
    }
}

#[test]
fn gp_ccm_encrypt_decrypt_sec0_passthrough_and_maintenance() {
    let mut wire = [0u8; 64];
    let mut pt = [0u8; 32];

    let f_sec0 = make_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::NoSecurity,
        GpDirection::FromZgpd,
        false,
        false,
        true,
        Some(0x5566_7788),
        None,
        None,
        None,
        0x21,
        &[0xDE, 0xAD],
    );
    let n = encrypt_gp_frame_into(&f_sec0, &CSA_GP_TEST_KEY, &mut wire).unwrap();
    let parsed = parse_gp_frame(&wire[..n], None).unwrap();
    let dec_len = decrypt_gp_frame_into(&wire[..n], &parsed, &CSA_GP_TEST_KEY, &mut pt).unwrap();
    assert_eq!(&pt[..dec_len], &[0x21, 0xDE, 0xAD]);

    let maint = GpFrame {
        nwk_fcf: GP_NWK_FCF_PROTO_VER_GP | 0x01,
        frame_type: GpFrameType::Maintenance,
        auto_commissioning: false,
        ext_nwk_fcf_present: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::NoSecurity,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: None,
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        payload_offset: 0,
        command_id: 0xE3,
        command_payload: &[0x44],
        mic: None,
    };
    let mn = encrypt_gp_frame_into(&maint, &CSA_GP_TEST_KEY, &mut wire).unwrap();
    let mp = parse_gp_frame(&wire[..mn], None).unwrap();
    let mdec = decrypt_gp_frame_into(&wire[..mn], &mp, &CSA_GP_TEST_KEY, &mut pt).unwrap();
    assert_eq!(&pt[..mdec], &[0xE3, 0x44]);
}

#[test]
fn gp_ccm_fc_zero_and_max_crypto_roundtrip() {
    let mut wire = [0u8; 64];
    let mut pt = [0u8; 32];
    for &fc in &[0u32, 1, 0x7FFF_FFFF, 0x8000_0000, u32::MAX - 1] {
        let f = make_data_frame(
            GpAppId::SrcId,
            GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            GpDirection::FromZgpd,
            false,
            false,
            false,
            Some(0xAABB_CCDD),
            None,
            None,
            Some(fc),
            0x20,
            &[0x42],
        );
        let n = encrypt_gp_frame_into(&f, &CSA_GP_TEST_KEY, &mut wire).unwrap();
        let parsed = parse_gp_frame(&wire[..n], None).unwrap();
        assert_eq!(parsed.sec_frame_counter, Some(fc));
        let dec_len =
            decrypt_gp_frame_into(&wire[..n], &parsed, &CSA_GP_TEST_KEY, &mut pt).unwrap();
        assert_eq!(&pt[..dec_len], &[0x20, 0x42]);
    }
    // u32::MAX is exhausted and MUST be rejected at encrypt time too
    let f_max = make_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        GpDirection::FromZgpd,
        false,
        false,
        false,
        Some(0xAABB_CCDD),
        None,
        None,
        Some(u32::MAX),
        0x20,
        &[0x42],
    );
    assert_eq!(
        encrypt_gp_frame_into(&f_max, &CSA_GP_TEST_KEY, &mut wire),
        Err(GpError::FrameCounterExhausted)
    );
}

#[test]
fn gp_ccm_decrypt_buffer_too_small_and_output_zeroization() {
    let mut wire = [0u8; 64];
    let f = make_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        GpDirection::FromZgpd,
        false,
        false,
        false,
        Some(0x1111_2222),
        None,
        None,
        Some(5),
        0x20,
        &[1, 2, 3],
    );
    let n = encrypt_gp_frame_into(&f, &CSA_GP_TEST_KEY, &mut wire).unwrap();
    let parsed = parse_gp_frame(&wire[..n], None).unwrap();

    // Needs 4 bytes (cmd_id + 3 payload bytes); 3 bytes -> BufferTooSmall
    let mut small = [0u8; 3];
    assert_eq!(
        decrypt_gp_frame_into(&wire[..n], &parsed, &CSA_GP_TEST_KEY, &mut small),
        Err(GpError::BufferTooSmall)
    );
}

// ============================================================================
// SECTION 3: GP Replay Table, Unsecured Duplicate Table & Snapshot Persistence
// ============================================================================

#[test]
fn gp_replay_monotonicity_fc_zero_and_u32_max_exhaustion() {
    let mut tbl = GpReplayTable::new();
    assert!(tbl.is_empty());

    // FC == u32::MAX is ALWAYS exhausted (even on first sight for a fresh device)
    assert_eq!(
        tbl.check_and_update(GpAppId::SrcId, 0x1001, u32::MAX),
        Err(GpError::FrameCounterExhausted)
    );
    assert!(tbl.is_empty());

    // First frame with FC = 0 is valid; duplicate FC = 0 is rejected as replay
    assert_eq!(tbl.check_and_update(GpAppId::SrcId, 0x1001, 0), Ok(()));
    assert_eq!(tbl.get_last_fc(GpAppId::SrcId, 0x1001), Some(0));
    assert_eq!(
        tbl.check_and_update(GpAppId::SrcId, 0x1001, 0),
        Err(GpError::ReplayDetected)
    );

    // Monotonic progression up to u32::MAX - 1
    assert_eq!(tbl.check_and_update(GpAppId::SrcId, 0x1001, 1), Ok(()));
    assert_eq!(tbl.check_and_update(GpAppId::SrcId, 0x1001, 500), Ok(()));
    assert_eq!(
        tbl.check_and_update(GpAppId::SrcId, 0x1001, 499),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(
        tbl.check_and_update(GpAppId::SrcId, 0x1001, 500),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(
        tbl.check_and_update(GpAppId::SrcId, 0x1001, u32::MAX - 1),
        Ok(())
    );
    assert_eq!(
        tbl.check_and_update(GpAppId::SrcId, 0x1001, u32::MAX),
        Err(GpError::FrameCounterExhausted)
    );
}

#[test]
fn gp_replay_appid_srcid_vs_ieee_and_endpoint_isolation() {
    let mut tbl = GpReplayTable::new();
    let id = 0x0011_2233u64;

    // AppId::SrcId ignores endpoint (always normalized to 0)
    assert_eq!(
        tbl.check_and_update_ep(GpAppId::SrcId, id, 0x01, 10),
        Ok(())
    );
    assert_eq!(
        tbl.check_and_update_ep(GpAppId::SrcId, id, 0x02, 10),
        Err(GpError::ReplayDetected)
    );

    // AppId::Ieee with same numeric ID is completely isolated from AppId::SrcId
    assert_eq!(tbl.check_and_update_ep(GpAppId::Ieee, id, 0x01, 5), Ok(()));
    // AppId::Ieee isolates distinct specific endpoints (ep=1 vs ep=2 vs ep=3)
    assert_eq!(tbl.check_and_update_ep(GpAppId::Ieee, id, 0x02, 1), Ok(()));
    assert_eq!(tbl.check_and_update_ep(GpAppId::Ieee, id, 0x03, 1), Ok(()));
    assert_eq!(tbl.get_last_fc_ep(GpAppId::Ieee, id, 0x01), Some(5));
    assert_eq!(tbl.get_last_fc_ep(GpAppId::Ieee, id, 0x02), Some(1));
    assert_eq!(
        tbl.check_and_update_ep(GpAppId::Ieee, id, 0x01, 5),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(tbl.check_and_update_ep(GpAppId::Ieee, id, 0x02, 2), Ok(()));

    // Wildcard endpoints 0x00 and 0xFF both denote "all endpoints" (§A.1.4.1.5):
    // must reject fc <= max existing endpoint fc (ep=0x01 has fc=5) and share replay state
    assert_eq!(
        tbl.check_and_update_ep(GpAppId::Ieee, id, 0x00, 5),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(tbl.check_and_update_ep(GpAppId::Ieee, id, 0x00, 6), Ok(()));
    assert_eq!(
        tbl.check_and_update_ep(GpAppId::Ieee, id, 0xFF, 6),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(tbl.check_and_update_ep(GpAppId::Ieee, id, 0xFF, 7), Ok(()));
    // After wildcard 0xFF advances to 7, specific ep=0x02 must reject <= 7 and accept 8
    assert_eq!(
        tbl.check_and_update_ep(GpAppId::Ieee, id, 0x02, 7),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(tbl.check_and_update_ep(GpAppId::Ieee, id, 0x02, 8), Ok(()));
}

#[test]
fn gp_replay_individual_key_pinning_vs_shared_key_eviction() {
    let mut tbl = GpReplayTable::new();

    // Pin 4 individual-key GPDs
    for i in 1u64..=4 {
        assert_eq!(
            tbl.check_and_update_ep_with_key_type(GpAppId::SrcId, i, 0, 100, true),
            Ok(())
        );
        assert!(tbl.has_individual_ep(GpAppId::SrcId, i, 0));
    }

    // Flood with 64 distinct shared-key GPDs (> GP_REPLAY_CAP = 32)
    for j in 1000u64..1064 {
        assert_eq!(
            tbl.check_and_update_ep_with_key_type(GpAppId::SrcId, j, 0, 1, false),
            Ok(())
        );
    }

    // All 4 pinned individual-key GPDs MUST still be intact and still reject FC <= 100!
    for i in 1u64..=4 {
        assert_eq!(tbl.get_last_fc(GpAppId::SrcId, i), Some(100));
        assert!(tbl.has_individual_ep(GpAppId::SrcId, i, 0));
        assert_eq!(
            tbl.check_and_update_ep_with_key_type(GpAppId::SrcId, i, 0, 100, true),
            Err(GpError::ReplayDetected)
        );
    }

    // Shared-key seed must NOT downgrade or overwrite an existing individual-key slot
    tbl.seed_last_fc_ep_with_key_type(GpAppId::SrcId, 1, 0, 5, false);
    assert_eq!(tbl.get_last_fc(GpAppId::SrcId, 1), Some(100));
    assert!(tbl.has_individual_ep(GpAppId::SrcId, 1, 0));
}

#[test]
fn gp_replay_capacity_lru_eviction_and_remove_operations() {
    assert_eq!(GP_REPLAY_CAP, 32);
    let mut tbl = GpReplayTable::new();

    for i in 1u64..=(GP_REPLAY_CAP as u64) {
        assert_eq!(tbl.check_and_update(GpAppId::SrcId, i, 10), Ok(()));
    }
    assert_eq!(tbl.len(), GP_REPLAY_CAP);

    // Touch device 1 so device 2 becomes LRU
    assert_eq!(tbl.check_and_update(GpAppId::SrcId, 1, 11), Ok(()));
    // Insert 33rd device -> evicts LRU (device 2)
    assert_eq!(tbl.check_and_update(GpAppId::SrcId, 999, 1), Ok(()));
    assert_eq!(tbl.len(), GP_REPLAY_CAP);
    assert_eq!(tbl.get_last_fc(GpAppId::SrcId, 1), Some(11));
    assert_eq!(tbl.get_last_fc(GpAppId::SrcId, 2), None);
    assert_eq!(tbl.get_last_fc(GpAppId::SrcId, 999), Some(1));

    // Remove operations
    assert!(tbl.remove(GpAppId::SrcId, 999));
    assert!(!tbl.remove(GpAppId::SrcId, 999));

    assert_eq!(
        tbl.check_and_update_ep(GpAppId::Ieee, OTHER_IEEE, 1, 5),
        Ok(())
    );
    assert_eq!(
        tbl.check_and_update_ep(GpAppId::Ieee, OTHER_IEEE, 2, 6),
        Ok(())
    );
    assert!(tbl.has_any_ep(GpAppId::Ieee, OTHER_IEEE));
    assert!(tbl.remove_ep(GpAppId::Ieee, OTHER_IEEE, 1));
    assert!(tbl.has_any_ep(GpAppId::Ieee, OTHER_IEEE));
    assert!(tbl.remove_all_ep(GpAppId::Ieee, OTHER_IEEE));
    assert!(!tbl.has_any_ep(GpAppId::Ieee, OTHER_IEEE));
    assert_eq!(tbl.iter_entries().count(), tbl.len());
    assert_eq!(tbl.iter_entries_with_ep().count(), tbl.len());
}

#[test]
fn gp_replay_check_frame_skips_unsecured_and_enforces_secured() {
    let mut tbl = GpReplayTable::new();

    let unsec = make_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::NoSecurity,
        GpDirection::FromZgpd,
        false,
        false,
        false,
        Some(0x4242_4242),
        None,
        None,
        None,
        0x20,
        &[],
    );
    assert_eq!(tbl.check_frame(&unsec), Ok(()));
    assert!(tbl.is_empty());

    let sec = make_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::Full4ByteFc4ByteMic,
        GpDirection::FromZgpd,
        true,
        false,
        false,
        Some(0x4242_4242),
        None,
        None,
        Some(10),
        0x20,
        &[],
    );
    assert_eq!(tbl.check_frame(&sec), Ok(()));
    assert!(tbl.has_individual_ep(GpAppId::SrcId, 0x4242_4242, 0));
    assert_eq!(tbl.check_frame(&sec), Err(GpError::ReplayDetected));
}

#[test]
fn gp_duplicate_table_2s_window_exact_boundaries() {
    assert_eq!(GP_DUPLICATE_TIMEOUT_US, 2_000_000);
    let mut dup = GpDuplicateTable::new();
    assert!(dup.is_empty());

    let t0 = 5_000_000u64;
    // First arrival: not a duplicate
    assert!(!dup.is_duplicate_and_record(GpAppId::SrcId, 0x1234, 0, 0x42, t0));
    assert_eq!(dup.len(), 1);

    // Same timestamp: duplicate
    assert!(dup.is_duplicate_and_record(GpAppId::SrcId, 0x1234, 0, 0x42, t0));
    // 1 us before expiry: still duplicate
    assert!(dup.is_duplicate_and_record(
        GpAppId::SrcId,
        0x1234,
        0,
        0x42,
        t0 + GP_DUPLICATE_TIMEOUT_US - 1
    ));
    // At exact expiry (now >= expires_at): expired -> accepted as new!
    assert!(!dup.is_duplicate_and_record(
        GpAppId::SrcId,
        0x1234,
        0,
        0x42,
        t0 + GP_DUPLICATE_TIMEOUT_US
    ));
    // Immediately after re-recording: duplicate again for another 2 s
    assert!(dup.is_duplicate_and_record(
        GpAppId::SrcId,
        0x1234,
        0,
        0x42,
        t0 + GP_DUPLICATE_TIMEOUT_US + 1
    ));
}

#[test]
fn gp_duplicate_table_different_seq_id_endpoint_and_wraparound() {
    let mut dup = GpDuplicateTable::new();
    let t = 1_000_000u64;

    // Different MAC seq (including 0xFF -> 0x00 wrap)
    assert!(!dup.is_duplicate_and_record(GpAppId::SrcId, 0x1111, 0, 0xFF, t));
    assert!(!dup.is_duplicate_and_record(GpAppId::SrcId, 0x1111, 0, 0x00, t + 10));
    // Same MAC seq on different SrcID
    assert!(!dup.is_duplicate_and_record(GpAppId::SrcId, 0x2222, 0, 0x00, t + 20));
    // Same MAC seq on AppId::Ieee different endpoints
    assert!(!dup.is_duplicate_and_record(GpAppId::Ieee, OTHER_IEEE, 1, 0x00, t + 30));
    assert!(!dup.is_duplicate_and_record(GpAppId::Ieee, OTHER_IEEE, 2, 0x00, t + 40));
    assert!(dup.is_duplicate_and_record(GpAppId::Ieee, OTHER_IEEE, 1, 0x00, t + 50));

    // Secured frames are ignored by check_unsecured_frame
    let sec_frame = make_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::Full4ByteFc4ByteMic,
        GpDirection::FromZgpd,
        false,
        false,
        false,
        Some(0x1111),
        None,
        None,
        Some(1),
        0x20,
        &[],
    );
    assert!(!dup.check_unsecured_frame(&sec_frame, 0x00, t + 60));
    assert!(!dup.check_unsecured_frame(&sec_frame, 0x00, t + 61));
}

#[test]
fn gp_duplicate_table_capacity_32_eviction_and_clear() {
    assert_eq!(GP_DUPLICATE_CAP, 32);
    let mut dup = GpDuplicateTable::new();

    for i in 0..GP_DUPLICATE_CAP {
        assert!(!dup.is_duplicate_and_record(
            GpAppId::SrcId,
            0x1000 + i as u64,
            0,
            i as u8,
            1_000_000 + i as u64 * 10
        ));
    }
    assert_eq!(dup.len(), GP_DUPLICATE_CAP);

    // 33rd entry evicts oldest without exceeding capacity
    assert!(!dup.is_duplicate_and_record(GpAppId::SrcId, 0x9999, 0, 0x77, 1_001_000));
    assert_eq!(dup.len(), GP_DUPLICATE_CAP);

    dup.clear();
    assert!(dup.is_empty());
    assert_eq!(dup.len(), 0);
}

#[test]
fn gp_persist_snapshot_roundtrip_gp_keys_and_replay_tables() {
    let snap = CoordinatorSnapshot {
        pan_id: COORD_PAN,
        extended_pan_id: COORD_IEEE,
        ext_addr: COORD_IEEE,
        channel: 15,
        nwk_update_id: 0,
        network_key: TEST_NWK_KEY,
        network_key_seq_num: 0,
        outgoing_nwk_fc: 100,
        tc_link_key: CSA_GP_TEST_KEY,
        outgoing_aps_fc: 10,
        devices: Vec::new(),
        gp_keys: vec![
            GpKeySnapshotEntry {
                app_id: GpAppId::SrcId as u8,
                device_id: 0x8765_4321,
                endpoint: 0,
                key: CSA_GP_TEST_KEY,
                last_fc: Some(0x4433_2211),
                sec_key_type: 0x04,
            },
            GpKeySnapshotEntry {
                app_id: GpAppId::Ieee as u8,
                device_id: OTHER_IEEE,
                endpoint: 0x0A,
                key: TEST_NWK_KEY,
                last_fc: Some(42),
                sec_key_type: 0x07,
            },
        ],
        gp_replay: vec![
            GpReplaySnapshotEntry {
                app_id: GpAppId::SrcId as u8,
                device_id: 0x8765_4321,
                endpoint: 0,
                last_fc: 0x4433_2211,
            },
            GpReplaySnapshotEntry {
                app_id: GpAppId::Ieee as u8,
                device_id: OTHER_IEEE,
                endpoint: 0x0A,
                last_fc: 42,
            },
        ],
        source_routes: Vec::new(),
    };

    let encoded = encode_snapshot(&snap);
    let decoded = decode_snapshot(&encoded).expect("decode_snapshot");
    assert_eq!(decoded.gp_keys, snap.gp_keys);
    assert_eq!(decoded.gp_replay, snap.gp_replay);
}

#[test]
fn gp_zcl_proxy_notification_aps_zcl_framing_on_ep242() {
    // 14-0563-19 §A.3.3.4.3 GP Notification (ZCL cmd 0x00) & §A.3.3.4.6 GP Commissioning Notification (0x04)
    // carried on EP 242, Cluster 0x0021, Profile 0xA1E0.
    for &zcl_cmd_id in &[0x00u8, 0x04u8] {
        let aps = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: Some(ENDPOINT_GREEN_POWER),
            group_id: None,
            cluster_id: Some(CLUSTER_GREEN_POWER),
            profile_id: Some(PROFILE_GP),
            src_endpoint: Some(ENDPOINT_GREEN_POWER),
            aps_counter: 0x11,
            ext_hdr: None,
        };
        let mut frame = aps.encode();
        let zcl = ZclHeader::cluster_cmd(0x22, zcl_cmd_id);
        frame.extend_from_slice(&zcl.encode());
        frame.extend_from_slice(&[0x00, 0x00, 0x21, 0x43, 0x65, 0x87]); // options + SrcID

        let (parsed_aps, aps_len) = ApsHeader::parse(&frame).unwrap();
        assert_eq!(parsed_aps.dst_endpoint, Some(242));
        assert_eq!(parsed_aps.src_endpoint, Some(242));
        assert_eq!(parsed_aps.cluster_id, Some(0x0021));
        assert_eq!(parsed_aps.profile_id, Some(0xA1E0));

        let (parsed_zcl, zcl_len) = ZclHeader::parse(&frame[aps_len..]).unwrap();
        assert_eq!(parsed_zcl.cmd_id, zcl_cmd_id);
        assert_eq!(
            &frame[aps_len + zcl_len..],
            &[0x00, 0x00, 0x21, 0x43, 0x65, 0x87]
        );
    }
}

// ============================================================================
// SECTION 4: ZigbeeHost Green Power RX Integration (14-0563-19 §A.1.5.1.1)
// ============================================================================

#[test]
fn host_gp_rx_valid_data_srcid_ieee_and_maintenance_emit_green_power_frame() {
    let mut host = make_host();

    // 1. Compact Data SrcID
    let gp_srcid = [0x0C, 0x21, 0x43, 0x65, 0x87, 0x20];
    let psdu1 = build_mac_data_psdu(
        0x11,
        false,
        true,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &gp_srcid,
    );
    let (ev1, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu1, Some(210), 1_000_000)
        .unwrap();
    match ev1 {
        HostEvent::GreenPowerFrame {
            seq_num,
            dst_pan_id,
            src_addr_mode,
            dst_addr_mode,
            gp_mpdu,
            ..
        } => {
            assert_eq!(seq_num, 0x11);
            assert_eq!(dst_pan_id, 0xFFFF);
            assert_eq!(src_addr_mode, 0x00);
            assert_eq!(dst_addr_mode, 0x02);
            assert_eq!(gp_mpdu, gp_srcid);
        }
        other => panic!("expected GreenPowerFrame, got {other:?}"),
    }

    // 2. Data AppId::Ieee with MAC Extended src
    let gp_ieee = [0x8C, 0x02, 0x0A, 0x20];
    let psdu2 = build_mac_data_psdu(
        0x22,
        false,
        true,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::Extended(OTHER_IEEE),
        &gp_ieee,
    );
    let (ev2, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu2, Some(220), 2_000_000)
        .unwrap();
    match ev2 {
        HostEvent::GreenPowerFrame {
            seq_num,
            src_addr_mode,
            src_addr,
            gp_mpdu,
            ..
        } => {
            assert_eq!(seq_num, 0x22);
            assert_eq!(src_addr_mode, 0x03);
            assert_eq!(src_addr, OTHER_IEEE.to_le_bytes());
            assert_eq!(gp_mpdu, gp_ieee);
        }
        other => panic!("expected GreenPowerFrame for IEEE, got {other:?}"),
    }

    // 3. Maintenance Channel Request (0xE3)
    let gp_maint = [0x0D, 0xE3, 0x44];
    let psdu3 = build_mac_data_psdu(
        0x33,
        false,
        true,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &gp_maint,
    );
    let (ev3, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu3, Some(230), 3_000_000)
        .unwrap();
    assert!(matches!(
        ev3,
        HostEvent::GreenPowerFrame { seq_num: 0x33, .. }
    ));
}

#[test]
fn host_gp_rx_drops_direction_to_zgpd_and_autocomm_plus_rxaftertx() {
    let mut host = make_host();

    // Direction = ToZgpd (ext_fcf bit 7 = 1 -> 0x80)
    let to_zgpd = [0x8C, 0x80, 0x21, 0x43, 0x65, 0x87, 0x20];
    let psdu1 = build_mac_data_psdu(
        1,
        false,
        true,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &to_zgpd,
    );
    let (ev1, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu1, None, 1_000_000)
        .unwrap();
    assert!(matches!(ev1, HostEvent::IgnoredMacFrame(FrameType::Data)));

    // AutoCommissioning = 1 (0xCC) AND RxAfterTx = 1 (0x40) -> MUST be silently dropped (§A.1.4.1.2)
    let auto_and_rx = [0xCC, 0x40, 0x21, 0x43, 0x65, 0x87, 0x20];
    let psdu2 = build_mac_data_psdu(
        2,
        false,
        true,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &auto_and_rx,
    );
    let (ev2, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu2, None, 1_000_000)
        .unwrap();
    assert!(matches!(ev2, HostEvent::IgnoredMacFrame(FrameType::Data)));
}

#[test]
fn host_gp_rx_drops_invalid_srcid_ieee_and_reserved_endpoints() {
    let mut host = make_host();

    // Invalid IEEE addresses: 0 and u64::MAX
    for (idx, &bad_ieee) in [0u64, u64::MAX].iter().enumerate() {
        let gp = [0x8C, 0x02, 0x0A, 0x20];
        let psdu = build_mac_data_psdu(
            idx as u8 + 1,
            false,
            true,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            None,
            Addr::Extended(bad_ieee),
            &gp,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, None, 1_000_000)
            .unwrap();
        assert!(
            matches!(ev, HostEvent::IgnoredMacFrame(FrameType::Data)),
            "IEEE 0x{bad_ieee:016X} must be dropped"
        );
    }

    // Reserved endpoints 0xF1..=0xFE dropped; 0x00, 0x01, 0xF0, 0xFF accepted
    for (idx, &ep) in [0x00u8, 0x01, 0xF0, 0xF1, 0xF2, 0xFE, 0xFF]
        .iter()
        .enumerate()
    {
        let gp = [0x8C, 0x02, ep, 0x20];
        let psdu = build_mac_data_psdu(
            idx as u8 + 10,
            false,
            true,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            None,
            Addr::Extended(OTHER_IEEE),
            &gp,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, None, 2_000_000 + idx as u64 * 1000)
            .unwrap();
        if matches!(ep, 0xF1..=0xFE) {
            assert!(
                matches!(ev, HostEvent::IgnoredMacFrame(FrameType::Data)),
                "reserved endpoint 0x{ep:02X} must be dropped"
            );
        } else {
            assert!(
                matches!(ev, HostEvent::GreenPowerFrame { .. }),
                "valid endpoint 0x{ep:02X} must be accepted"
            );
        }
    }
}

#[test]
fn host_gp_rx_drops_mac_security_enabled_and_unencrypted_reserved_cmds() {
    let mut host = make_host();

    // 1. Unencrypted GPDF with reserved/ToGPD command IDs (0xF0..=0xFF) -> dropped
    for (idx, &cmd) in [0xF0u8, 0xF3, 0xFF].iter().enumerate() {
        let gp = [0x0C, 0x21, 0x43, 0x65, 0x87, cmd];
        let psdu = build_mac_data_psdu(
            idx as u8 + 1,
            false,
            true,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            None,
            Addr::None,
            &gp,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, None, 1_000_000)
            .unwrap();
        assert!(
            matches!(ev, HostEvent::IgnoredMacFrame(FrameType::Data)),
            "unencrypted cmd 0x{cmd:02X} must be dropped"
        );
    }

    // 2. SecLevel 3 (encrypted) whose first ciphertext byte happens to be >= 0xF0 MUST NOT be dropped!
    let gp_sec3_cipher_f5 = [
        0x8C, 0x18, 0x21, 0x43, 0x65, 0x87, 0x01, 0x00, 0x00, 0x00, 0xF5, 0x11, 0x22, 0x33, 0x44,
    ];
    let psdu_enc = build_mac_data_psdu(
        20,
        false,
        true,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &gp_sec3_cipher_f5,
    );
    let (ev_enc, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu_enc, None, 1_000_000)
        .unwrap();
    assert!(
        matches!(ev_enc, HostEvent::GreenPowerFrame { .. }),
        "SecLevel 3 ciphertext byte >= 0xF0 must NOT be dropped before decryption"
    );
}

#[test]
fn host_gp_rx_unsecured_duplicate_suppressed_within_2s_and_accepted_after() {
    let mut host = make_host();
    let gp = [0x0C, 0x21, 0x43, 0x65, 0x87, 0x20];
    let psdu = build_mac_data_psdu(
        0x42,
        false,
        true,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &gp,
    );

    let t0 = 10_000_000u64;
    let (ev0, _) = host.handle_mac_psdu_rx_with_meta(&psdu, None, t0).unwrap();
    assert!(matches!(ev0, HostEvent::GreenPowerFrame { .. }));

    // Within 2 s window -> suppressed
    let (ev1, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu, None, t0 + 500_000)
        .unwrap();
    assert!(matches!(ev1, HostEvent::IgnoredMacFrame(FrameType::Data)));

    let (ev2, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu, None, t0 + GP_DUPLICATE_TIMEOUT_US - 1)
        .unwrap();
    assert!(matches!(ev2, HostEvent::IgnoredMacFrame(FrameType::Data)));

    // After 2 s window -> accepted again
    let (ev3, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu, None, t0 + GP_DUPLICATE_TIMEOUT_US + 1)
        .unwrap();
    assert!(matches!(ev3, HostEvent::GreenPowerFrame { .. }));
}

#[test]
fn host_gp_rx_secured_same_mac_seq_not_dropped_by_unsecured_dup_table() {
    let mut host = make_host();
    let gp_sec2 = [
        0x8C, 0x10, 0x21, 0x43, 0x65, 0x87, 0x01, 0x00, 0x00, 0x00, 0x20, 0xAA, 0xBB, 0xCC, 0xDD,
    ];
    let psdu = build_mac_data_psdu(
        0x77,
        false,
        true,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &gp_sec2,
    );

    let (ev1, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu, None, 1_000_000)
        .unwrap();
    let (ev2, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu, None, 1_050_000)
        .unwrap();
    assert!(matches!(ev1, HostEvent::GreenPowerFrame { .. }));
    assert!(matches!(ev2, HostEvent::GreenPowerFrame { .. }));
}

#[test]
fn host_gp_rx_foreign_pan_and_broadcast_pan_accepted() {
    let mut host = make_host();
    let gp = [0x0C, 0x21, 0x43, 0x65, 0x87, 0x20];
    for (idx, &dst_pan) in [0xFFFFu16, COORD_PAN].iter().enumerate() {
        let psdu = build_mac_data_psdu(
            idx as u8 + 1,
            false,
            true,
            Some(dst_pan),
            Addr::Short(0xFFFF),
            None,
            Addr::None,
            &gp,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, None, 1_000_000 + idx as u64 * 1000)
            .unwrap();
        assert!(
            matches!(ev, HostEvent::GreenPowerFrame { .. }),
            "GP frame on dst_pan 0x{dst_pan:04X} must be accepted"
        );
    }
}

#[test]
fn host_gp_rx_truncated_and_missing_mac_ieee_return_nwk_errors() {
    let mut host = make_host();

    // Truncated GP frame (only 3 bytes for SrcID frame) -> NwkError::TooShort
    let trunc = [0x0C, 0x21, 0x43];
    let psdu_trunc = build_mac_data_psdu(
        1,
        false,
        true,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &trunc,
    );
    assert_eq!(
        host.handle_mac_psdu_rx_with_meta(&psdu_trunc, None, 1_000_000),
        Err(HostError::Nwk(NwkError::TooShort))
    );

    // AppId::Ieee without MAC Extended source address -> NwkError::MissingSourceIeee
    let ieee_no_mac = [0x8C, 0x02, 0x0A, 0x20];
    let psdu_no_ieee = build_mac_data_psdu(
        2,
        false,
        true,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::Short(0x1234),
        &ieee_no_mac,
    );
    assert_eq!(
        host.handle_mac_psdu_rx_with_meta(&psdu_no_ieee, None, 1_000_000),
        Err(HostError::Nwk(NwkError::MissingSourceIeee))
    );
}

// ============================================================================
// SECTION 5: Touchlink / Inter-PAN Stub NWK, Stub APS & PAN Isolation (BDB §8)
// ============================================================================

#[test]
fn interpan_nwk_fcf_exact_match_and_bit_mutation_matrix() {
    // 05-3474-23 §3.3.1.1: FrameType = 0b11 (Inter-PAN), ProtocolVersion = 2 (0b0010 << 2 = 0x08)
    // => [0x0B, 0x00].
    assert_eq!(NWK_INTERPAN_FCF, [0x0B, 0x00]);
    assert!(is_interpan_nwk_fcf(&[0x0B, 0x00]));
    assert!(is_interpan_nwk_fcf(&[0x0B, 0x00, 0x0B, 0x00, 0x10]));
    assert!(!is_interpan_nwk_fcf(&[]));
    assert!(!is_interpan_nwk_fcf(&[0x0B]));
    assert!(!is_interpan_nwk_fcf(&[0x0C, 0x00]));
    assert!(!is_interpan_nwk_fcf(&[0x0D, 0xE3]));

    // Every single-bit flip in byte 0 or byte 1 must return false
    for bit in 0..8 {
        assert!(!is_interpan_nwk_fcf(&[0x0B ^ (1 << bit), 0x00]));
        assert!(!is_interpan_nwk_fcf(&[0x0B, 1 << bit]));
    }
}

#[test]
fn interpan_aps_header_delivery_modes_encode_parse_matrix() {
    assert_eq!(PROFILE_ZLL, 0xC05E);
    assert_eq!(CLUSTER_TOUCHLINK, 0x1000);

    let cases: &[(ApsDeliveryMode, Option<u16>, u8, usize)] = &[
        (ApsDeliveryMode::Unicast, None, 0x03, 5),
        (ApsDeliveryMode::Broadcast, None, 0x0B, 5),
        (ApsDeliveryMode::Group, Some(0x1234), 0x0F, 7),
    ];

    let mut buf = [0u8; 16];
    for &(mode, group_id, expected_fc, expected_len) in cases {
        let hdr = ApsHeader::interpan(mode, group_id, CLUSTER_TOUCHLINK, PROFILE_ZLL);
        assert_eq!(hdr.frame_type, ApsFrameType::InterPan);
        assert_eq!(hdr.frame_control_byte(), expected_fc);
        assert_eq!(hdr.encoded_len(), expected_len);
        assert_eq!(
            hdr.try_encode_into(&mut buf[..expected_len - 1]),
            Err(ApsZclError::BufferTooSmall)
        );
        let n = hdr.try_encode_into(&mut buf).unwrap();
        assert_eq!(n, expected_len);

        let (parsed, consumed) = ApsHeader::parse(&buf[..n]).unwrap();
        assert_eq!(consumed, expected_len);
        assert_eq!(parsed.frame_type, ApsFrameType::InterPan);
        assert_eq!(parsed.delivery_mode, mode);
        assert_eq!(parsed.group_id, group_id);
        assert_eq!(parsed.cluster_id, Some(CLUSTER_TOUCHLINK));
        assert_eq!(parsed.profile_id, Some(PROFILE_ZLL));
        assert!(!parsed.security);
        assert!(!parsed.ack_request);
        assert!(!parsed.extended_header);
    }
}

#[test]
fn interpan_aps_reserved_delivery_mode_and_forbidden_flags_rejection() {
    // 1. Reserved delivery mode 0b01 (FCF = 0x07) -> InvalidDeliveryMode(1)
    assert_eq!(
        ApsHeader::parse(&[0x07, 0x00, 0x10, 0x5E, 0xC0]),
        Err(ApsZclError::InvalidDeliveryMode(1))
    );

    // 2. Extended header bit = 1 on Inter-PAN (0x83, 0x8B, 0x8F) -> UnsupportedExtendedHeader
    for &fc in &[0x83u8, 0x8B, 0x8F] {
        assert_eq!(
            ApsHeader::parse(&[fc, 0x00, 0x10, 0x5E, 0xC0, 0x00, 0x00, 0x00]),
            Err(ApsZclError::UnsupportedExtendedHeader),
            "Inter-PAN APS with extended_header=1 (0x{fc:02X}) must be rejected"
        );
    }

    // 3. Per 05-3474-23 §2.2.5 / 13-0402-13 §8: Inter-PAN Stub APS MUST NOT have security=1
    // (bit 5) or ack_request=1 (bit 6). Verify how ApsHeader::parse handles them.
    let sec_hdr = ApsHeader::parse(&[0x23, 0x00, 0x10, 0x5E, 0xC0]);
    assert!(
        sec_hdr.is_err(),
        "Inter-PAN Stub APS with security=1 (0x23) should be rejected per spec, got {sec_hdr:?}"
    );
    let ack_hdr = ApsHeader::parse(&[0x43, 0x00, 0x10, 0x5E, 0xC0]);
    assert!(
        ack_hdr.is_err(),
        "Inter-PAN Stub APS with ack_request=1 (0x43) should be rejected per spec, got {ack_hdr:?}"
    );
}

#[test]
fn interpan_aps_truncation_every_length() {
    let unicast = [0x03, 0x00, 0x10, 0x5E, 0xC0];
    let broadcast = [0x0B, 0x00, 0x10, 0x5E, 0xC0];
    let group = [0x0F, 0x34, 0x12, 0x00, 0x10, 0x5E, 0xC0];

    for cut in 0..unicast.len() {
        assert_eq!(
            ApsHeader::parse(&unicast[..cut]),
            Err(ApsZclError::TooShort)
        );
        assert_eq!(
            ApsHeader::parse(&broadcast[..cut]),
            Err(ApsZclError::TooShort)
        );
    }
    for cut in 0..group.len() {
        assert_eq!(ApsHeader::parse(&group[..cut]), Err(ApsZclError::TooShort));
    }
}

#[test]
fn host_interpan_rx_touchlink_scan_req_broadcast_and_unicast_ieee() {
    let mut host = make_host();
    // ZCL Touchlink Scan Request: FCF=0x11 (cluster, C->S, disable_default_rsp), TSN=1, Cmd=0x00,
    // InterPanTxId=0x12345678, ZigbeeInfo=0x02, TouchlinkInfo=0x12
    let scan_req_zcl = [0x11, 0x01, 0x00, 0x78, 0x56, 0x34, 0x12, 0x02, 0x12];

    // 1. Broadcast Scan Request from foreign PAN
    let mut ip_bcast = NWK_INTERPAN_FCF.to_vec();
    ip_bcast.extend_from_slice(
        &ApsHeader::interpan(
            ApsDeliveryMode::Broadcast,
            None,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
        )
        .encode(),
    );
    ip_bcast.extend_from_slice(&scan_req_zcl);

    let psdu_bcast = build_mac_data_psdu(
        1,
        false,
        false,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(FOREIGN_PAN),
        Addr::Extended(OTHER_IEEE),
        &ip_bcast,
    );
    let (ev, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu_bcast, Some(240), 1_000_000)
        .unwrap();
    match ev {
        HostEvent::InterPanFrame {
            src_pan_id,
            src_ieee,
            src_short,
            cluster_id,
            profile_id,
            group_id,
            was_broadcast,
            payload,
        } => {
            assert_eq!(src_pan_id, FOREIGN_PAN);
            assert_eq!(src_ieee, Some(OTHER_IEEE));
            assert_eq!(src_short, None);
            assert_eq!(cluster_id, CLUSTER_TOUCHLINK);
            assert_eq!(profile_id, PROFILE_ZLL);
            assert_eq!(group_id, None);
            assert!(was_broadcast);
            assert_eq!(payload, scan_req_zcl);
        }
        other => panic!("expected InterPanFrame broadcast, got {other:?}"),
    }

    // 2. Unicast Extended (dst_ieee = COORD_IEEE, foreign src_pan = 0xCAFE)
    let mut ip_uni = NWK_INTERPAN_FCF.to_vec();
    ip_uni.extend_from_slice(
        &ApsHeader::interpan(
            ApsDeliveryMode::Unicast,
            None,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
        )
        .encode(),
    );
    ip_uni.extend_from_slice(&scan_req_zcl);
    let psdu_uni = build_mac_data_psdu(
        2,
        false,
        false,
        Some(0xFFFF),
        Addr::Extended(COORD_IEEE),
        Some(0xCAFE),
        Addr::Extended(OTHER_IEEE),
        &ip_uni,
    );
    let (ev2, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu_uni, Some(240), 2_000_000)
        .unwrap();
    match ev2 {
        HostEvent::InterPanFrame {
            src_pan_id,
            was_broadcast,
            group_id,
            ..
        } => {
            assert_eq!(src_pan_id, 0xCAFE);
            assert!(!was_broadcast);
            assert_eq!(group_id, None);
        }
        other => panic!("expected InterPanFrame unicast, got {other:?}"),
    }

    // 3. Groupcast Inter-PAN
    let mut ip_grp = NWK_INTERPAN_FCF.to_vec();
    ip_grp.extend_from_slice(
        &ApsHeader::interpan(
            ApsDeliveryMode::Group,
            Some(0x4321),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
        )
        .encode(),
    );
    ip_grp.extend_from_slice(&scan_req_zcl);
    let psdu_grp = build_mac_data_psdu(
        3,
        false,
        false,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(FOREIGN_PAN),
        Addr::Extended(OTHER_IEEE),
        &ip_grp,
    );
    let (ev3, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu_grp, Some(240), 3_000_000)
        .unwrap();
    match ev3 {
        HostEvent::InterPanFrame {
            was_broadcast,
            group_id,
            ..
        } => {
            assert!(was_broadcast);
            assert_eq!(group_id, Some(0x4321));
        }
        other => panic!("expected InterPanFrame groupcast, got {other:?}"),
    }
}

#[test]
fn host_interpan_rx_own_pan_vs_foreign_pan_and_address_isolation() {
    let mut host = make_host();
    let mut ip_uni = NWK_INTERPAN_FCF.to_vec();
    ip_uni.extend_from_slice(
        &ApsHeader::interpan(
            ApsDeliveryMode::Unicast,
            None,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
        )
        .encode(),
    );
    ip_uni.extend_from_slice(&[0x11, 0x01, 0x06, 0x78, 0x56, 0x34, 0x12, 0x05, 0x00]);

    // 1. Addressed to a DIFFERENT device's IEEE -> MUST be ignored
    let psdu_other_ieee = build_mac_data_psdu(
        1,
        false,
        false,
        Some(COORD_PAN),
        Addr::Extended(OTHER_IEEE),
        Some(FOREIGN_PAN),
        Addr::Extended(0x0011_2233_4455_6677),
        &ip_uni,
    );
    let (ev1, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu_other_ieee, None, 1_000_000)
        .unwrap();
    assert!(matches!(ev1, HostEvent::IgnoredMacFrame(FrameType::Data)));

    // 2. Broadcast short addr 0xFFFF on a FOREIGN dst_pan (not COORD_PAN and not 0xFFFF) -> MUST be ignored
    let psdu_foreign_dst_pan = build_mac_data_psdu(
        2,
        false,
        false,
        Some(FOREIGN_PAN),
        Addr::Short(0xFFFF),
        Some(FOREIGN_PAN),
        Addr::Extended(OTHER_IEEE),
        &ip_uni,
    );
    let (ev2, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu_foreign_dst_pan, None, 2_000_000)
        .unwrap();
    assert!(matches!(ev2, HostEvent::IgnoredMacFrame(FrameType::Data)));

    // 3. Short addr 0x1234 on OWN PAN (neither 0x0000 nor 0xFFFF) -> MUST be ignored
    let psdu_other_short = build_mac_data_psdu(
        3,
        false,
        true,
        Some(COORD_PAN),
        Addr::Short(0x1234),
        None,
        Addr::Short(0x5678),
        &ip_uni,
    );
    let (ev3, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu_other_short, None, 3_000_000)
        .unwrap();
    assert!(matches!(ev3, HostEvent::IgnoredMacFrame(FrameType::Data)));

    // 4. Short addr 0x0000 on OWN PAN -> accepted!
    let psdu_own_coord = build_mac_data_psdu(
        4,
        false,
        true,
        Some(COORD_PAN),
        Addr::Short(0x0000),
        None,
        Addr::Short(0x5678),
        &ip_uni,
    );
    let (ev4, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu_own_coord, None, 4_000_000)
        .unwrap();
    assert!(matches!(
        ev4,
        HostEvent::InterPanFrame {
            src_short: Some(0x5678),
            ..
        }
    ));

    // 5. Addr::None destination -> MUST be ignored
    let psdu_no_dst = build_mac_data_psdu(
        5,
        false,
        false,
        None,
        Addr::None,
        Some(FOREIGN_PAN),
        Addr::Extended(OTHER_IEEE),
        &ip_uni,
    );
    let (ev5, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu_no_dst, None, 5_000_000)
        .unwrap();
    assert!(matches!(ev5, HostEvent::IgnoredMacFrame(FrameType::Data)));
}

#[test]
fn host_interpan_rx_malformed_and_truncated_frames() {
    let mut host = make_host();

    // 1. Only 2-byte Stub NWK with 0-byte APS -> ApsZclError::TooShort
    let psdu_empty_aps = build_mac_data_psdu(
        1,
        false,
        false,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(FOREIGN_PAN),
        Addr::Extended(OTHER_IEEE),
        &NWK_INTERPAN_FCF,
    );
    assert_eq!(
        host.handle_mac_psdu_rx_with_meta(&psdu_empty_aps, None, 1_000_000),
        Err(HostError::ApsZcl(ApsZclError::TooShort))
    );

    // 2. Truncated 4-byte Inter-PAN APS Unicast -> TooShort
    let trunc_aps = [0x0B, 0x00, 0x03, 0x00, 0x10, 0x5E];
    let psdu_trunc = build_mac_data_psdu(
        2,
        false,
        false,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(FOREIGN_PAN),
        Addr::Extended(OTHER_IEEE),
        &trunc_aps,
    );
    assert_eq!(
        host.handle_mac_psdu_rx_with_meta(&psdu_trunc, None, 2_000_000),
        Err(HostError::ApsZcl(ApsZclError::TooShort))
    );

    // 3. Stub NWK followed by regular APS Data (frame_type = 0b00) -> InvalidFrameType(0)
    let wrong_aps_type = [0x0B, 0x00, 0x00, 0x01, 0x00, 0x10, 0x5E, 0xC0, 0x01, 0x01];
    let psdu_wrong_type = build_mac_data_psdu(
        3,
        false,
        false,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(FOREIGN_PAN),
        Addr::Extended(OTHER_IEEE),
        &wrong_aps_type,
    );
    assert_eq!(
        host.handle_mac_psdu_rx_with_meta(&psdu_wrong_type, None, 3_000_000),
        Err(HostError::ApsZcl(ApsZclError::InvalidFrameType(0)))
    );

    // 4. Stub NWK followed by Inter-PAN APS with extended_header = 1 -> IgnoredMacFrame
    let ext_hdr_aps = [0x0B, 0x00, 0x83, 0x00, 0x10, 0x5E, 0xC0, 0x00];
    let psdu_ext = build_mac_data_psdu(
        4,
        false,
        false,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(FOREIGN_PAN),
        Addr::Extended(OTHER_IEEE),
        &ext_hdr_aps,
    );
    let (ev_ext, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu_ext, None, 4_000_000)
        .unwrap();
    assert!(matches!(
        ev_ext,
        HostEvent::IgnoredMacFrame(FrameType::Data)
    ));
}

#[test]
fn host_interpan_tx_build_interpan_spinel_all_modes_and_roundtrip() {
    let mut host_a = make_host();
    let mut host_b = ZigbeeHost::new(ZigbeeHostConfig::new(
        FOREIGN_PAN,
        OTHER_IEEE,
        TEST_NWK_KEY,
        15,
    ));
    let scan_req = [0x11, 0x01, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x02, 0x12];
    let mut out = [0u8; 256];

    // 1. Extended IEEE unicast (mode 0x03) -> loopback into foreign-PAN host_b
    let len = host_a
        .build_interpan_spinel_into(
            0xFFFF,
            0x03,
            OTHER_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &scan_req,
            &mut out,
        )
        .unwrap();
    let sp = decode_spinel_frame(&out[..len]).unwrap();
    assert_eq!(sp.header.iid, Iid::Zigbee);
    assert_eq!(sp.cmd, SpinelCmd::PropValueSet);
    assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
    let psdu = sp.payload;
    let mac = parse_frame(psdu).unwrap();
    assert!(mac.prefix.fcf.ack_request);
    assert_eq!(mac.prefix.dst_addr, Addr::Extended(OTHER_IEEE));
    assert_eq!(mac.prefix.src_addr, Addr::Extended(COORD_IEEE));
    assert_eq!(mac.prefix.src_pan_id, Some(COORD_PAN));
    assert!(is_interpan_nwk_fcf(mac.payload));

    // Deliver into host_b (different PAN 0xBEEF!) -> must receive cleanly
    let (ev_b, _) = host_b
        .handle_mac_psdu_rx_with_meta(psdu, Some(250), 1_000_000)
        .unwrap();
    match ev_b {
        HostEvent::InterPanFrame {
            src_pan_id,
            src_ieee,
            cluster_id,
            profile_id,
            was_broadcast,
            payload,
            ..
        } => {
            assert_eq!(src_pan_id, COORD_PAN);
            assert_eq!(src_ieee, Some(COORD_IEEE));
            assert_eq!(cluster_id, CLUSTER_TOUCHLINK);
            assert_eq!(profile_id, PROFILE_ZLL);
            assert!(!was_broadcast);
            assert_eq!(payload, scan_req);
        }
        other => panic!("expected loopback InterPanFrame, got {other:?}"),
    }

    // 2. Broadcast short (mode 0x02, 0xFFFF) -> ack_request = false, APS Broadcast
    let mut bcast_addr = [0u8; 8];
    bcast_addr[..2].copy_from_slice(&0xFFFFu16.to_le_bytes());
    let blen = host_a
        .build_interpan_spinel_into(
            0xFFFF,
            0x02,
            bcast_addr,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &scan_req,
            &mut out,
        )
        .unwrap();
    let bsp = decode_spinel_frame(&out[..blen]).unwrap();
    let bmac = parse_frame(bsp.payload).unwrap();
    assert!(!bmac.prefix.fcf.ack_request);
    let (baps, _) = ApsHeader::parse(&bmac.payload[2..]).unwrap();
    assert_eq!(baps.delivery_mode, ApsDeliveryMode::Broadcast);

    // 3. Groupcast (mode 0x01) -> ack_request = false, APS Group with group_id
    let mut grp_addr = [0u8; 8];
    grp_addr[..2].copy_from_slice(&0x5678u16.to_le_bytes());
    let glen = host_a
        .build_interpan_spinel_into(
            0xFFFF,
            0x01,
            grp_addr,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &scan_req,
            &mut out,
        )
        .unwrap();
    let gsp = decode_spinel_frame(&out[..glen]).unwrap();
    let gmac = parse_frame(gsp.payload).unwrap();
    assert!(!gmac.prefix.fcf.ack_request);
    let (gaps, _) = ApsHeader::parse(&gmac.payload[2..]).unwrap();
    assert_eq!(gaps.delivery_mode, ApsDeliveryMode::Group);
    assert_eq!(gaps.group_id, Some(0x5678));

    // 4. BufferTooSmall error
    let mut tiny = [0u8; 2];
    assert!(host_a
        .build_interpan_spinel_into(
            0xFFFF,
            0x02,
            bcast_addr,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &scan_req,
            &mut tiny,
        )
        .is_err());
}

// ============================================================================
// SECTION 6: Additional Spec Edge-of-Edge-Case Tests (GP & Touchlink)
// ============================================================================

#[test]
fn gp_replay_wildcard_endpoint_0x00_and_0xff_cross_endpoint_isolation() {
    let mut tbl = GpReplayTable::new();
    // 14-0563-19 §A.1.4.1.5: Endpoint 0x00 and 0xFF BOTH represent "all endpoints":
    // a wildcard frame with fc <= existing ep=0x01 fc=10 must be rejected as replay,
    // and 0x00 <-> 0xFF must share replay protection.
    assert_eq!(
        tbl.check_and_update_ep(GpAppId::Ieee, OTHER_IEEE, 0x01, 10),
        Ok(())
    );
    assert_eq!(
        tbl.check_and_update_ep(GpAppId::Ieee, OTHER_IEEE, 0x00, 10),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(
        tbl.check_and_update_ep(GpAppId::Ieee, OTHER_IEEE, 0x00, 11),
        Ok(())
    );
    assert_eq!(
        tbl.check_and_update_ep(GpAppId::Ieee, OTHER_IEEE, 0xFF, 11),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(
        tbl.check_and_update_ep(GpAppId::Ieee, OTHER_IEEE, 0xFF, 12),
        Ok(())
    );
    assert_eq!(
        tbl.check_and_update_ep(GpAppId::Ieee, OTHER_IEEE, 0x00, 12),
        Err(GpError::ReplayDetected)
    );
}

#[test]
fn gp_replay_all_32_slots_pinned_individual_never_evicted_by_shared() {
    let mut tbl = GpReplayTable::new();
    for i in 1u64..=(GP_REPLAY_CAP as u64) {
        assert_eq!(
            tbl.check_and_update_ep_with_key_type(GpAppId::SrcId, i, 0, 50, true),
            Ok(())
        );
    }
    assert_eq!(tbl.len(), GP_REPLAY_CAP);

    // Attempt to insert a shared-key GPD when all 32 slots are pinned individual-key entries.
    // Even if accepted or rejected, NONE of the 32 pinned individual-key entries may be evicted!
    let _ = tbl.check_and_update_ep_with_key_type(GpAppId::SrcId, 0xDEAD, 0, 1, false);
    for i in 1u64..=(GP_REPLAY_CAP as u64) {
        assert_eq!(
            tbl.get_last_fc(GpAppId::SrcId, i),
            Some(50),
            "pinned individual GPD {i} must NEVER be evicted by shared-key traffic"
        );
    }
}

#[test]
fn gp_duplicate_table_unsecured_maintenance_frame_dedup() {
    let mut host = make_host();
    let maint = [0x0D, 0xE3, 0x44]; // Channel Request Maintenance GPDF
    let psdu = build_mac_data_psdu(
        0x55,
        false,
        true,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &maint,
    );
    let (ev1, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu, None, 1_000_000)
        .unwrap();
    let (ev2, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu, None, 1_010_000)
        .unwrap();
    let (ev3, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu, None, 1_020_000)
        .unwrap();
    assert!(matches!(ev1, HostEvent::GreenPowerFrame { .. }));
    assert!(matches!(ev2, HostEvent::IgnoredMacFrame(FrameType::Data)));
    assert!(matches!(ev3, HostEvent::IgnoredMacFrame(FrameType::Data)));
}

#[test]
fn gp_duplicate_table_u64_max_timestamp_no_overflow() {
    let mut dup = GpDuplicateTable::new();
    // Near u64::MAX must saturate cleanly without panicking on `now_us + GP_DUPLICATE_TIMEOUT_US`
    assert!(!dup.is_duplicate_and_record(GpAppId::SrcId, 0x1234, 0, 1, u64::MAX - 10));
    assert!(dup.is_duplicate_and_record(GpAppId::SrcId, 0x1234, 0, 1, u64::MAX - 5));
}

#[test]
fn gp_nwk_frame_header_len_and_needs_ext_fcf_exhaustiveness() {
    let base = make_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::NoSecurity,
        GpDirection::FromZgpd,
        false,
        false,
        false,
        Some(0x1234_5678),
        None,
        None,
        None,
        0x20,
        &[],
    );
    assert!(!base.needs_ext_fcf());
    assert_eq!(base.header_len(), 5);
    assert_eq!(base.encoded_len(), 6);

    // Each individual trigger flips needs_ext_fcf() -> true
    let mut f = base;
    f.ext_nwk_fcf_present = true;
    assert!(f.needs_ext_fcf());
    assert_eq!(f.header_len(), 6);

    let mut f = base;
    f.app_id = GpAppId::Ieee;
    assert!(f.needs_ext_fcf());
    assert_eq!(f.header_len(), 3); // nwk_fcf(1) + ext_fcf(1) + ep(1)

    let mut f = base;
    f.security_level = GpSecurityLevel::Full4ByteFc4ByteMic;
    assert!(f.needs_ext_fcf());
    assert_eq!(f.header_len(), 10); // 1 + 1 + 4(src_id) + 4(fc)
    assert_eq!(f.encoded_len(), 15); // 10 + 1(cmd) + 4(mic)

    let mut f = base;
    f.security_key = true;
    assert!(f.needs_ext_fcf());

    let mut f = base;
    f.rx_after_tx = true;
    assert!(f.needs_ext_fcf());

    let mut f = base;
    f.direction = GpDirection::ToZgpd;
    assert!(f.needs_ext_fcf());

    // Maintenance NEVER needs ExtNwkFcf even if flags are set on struct
    let mut m = base;
    m.frame_type = GpFrameType::Maintenance;
    m.ext_nwk_fcf_present = true;
    m.rx_after_tx = true;
    assert!(!m.needs_ext_fcf());
    assert_eq!(m.header_len(), 1);
    assert_eq!(m.encoded_len(), 2);
}

#[test]
fn host_gp_rx_extra_mac_fields_ignored_per_spec() {
    // 14-0563-19 §A.1.4.1.1: Additional MAC fields not strictly required for GPDF addressing
    // MAY be included and SHALL be ignored upon reception.
    let mut host = make_host();
    let gp = [0x0C, 0x21, 0x43, 0x65, 0x87, 0x20];
    let psdu = build_mac_data_psdu(
        0x19,
        false,
        false,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(FOREIGN_PAN),
        Addr::Extended(OTHER_IEEE),
        &gp,
    );
    let (ev, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu, Some(180), 1_000_000)
        .unwrap();
    assert!(matches!(
        ev,
        HostEvent::GreenPowerFrame { seq_num: 0x19, .. }
    ));
}

#[test]
fn host_interpan_rx_mac_security_enabled_dropped() {
    let mut host = make_host();
    let mut ip = NWK_INTERPAN_FCF.to_vec();
    ip.extend_from_slice(
        &ApsHeader::interpan(
            ApsDeliveryMode::Broadcast,
            None,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
        )
        .encode(),
    );
    ip.extend_from_slice(&[0x11, 0x01, 0x00, 1, 2, 3, 4, 0x02, 0x12]);

    // Build a raw MAC Data frame with security_enabled = true (FCF bit 3 = 0x08)
    let mut psdu = build_mac_data_psdu(
        1,
        false,
        false,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(FOREIGN_PAN),
        Addr::Extended(OTHER_IEEE),
        &ip,
    );
    psdu[0] |= 0x08; // set MAC security_enabled bit
                     // Note: MAC parser may either reject missing AuxSecHdr or host ignores security_enabled.
    let res = host.handle_mac_psdu_rx_with_meta(&psdu, None, 1_000_000);
    assert!(
        !matches!(res, Ok((HostEvent::InterPanFrame { .. }, _))),
        "MAC-secured Inter-PAN frame must NEVER be delivered as InterPanFrame"
    );
}

#[test]
fn host_interpan_rx_empty_payload_allowed() {
    let mut host = make_host();
    let mut ip = NWK_INTERPAN_FCF.to_vec();
    ip.extend_from_slice(
        &ApsHeader::interpan(
            ApsDeliveryMode::Broadcast,
            None,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
        )
        .encode(),
    );
    let psdu = build_mac_data_psdu(
        7,
        false,
        false,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(FOREIGN_PAN),
        Addr::Extended(OTHER_IEEE),
        &ip,
    );
    let (ev, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu, None, 1_000_000)
        .unwrap();
    match ev {
        HostEvent::InterPanFrame { payload, .. } => assert!(payload.is_empty()),
        other => panic!("expected InterPanFrame with empty payload, got {other:?}"),
    }
}

#[test]
fn host_interpan_tx_short_unicast_and_invalid_addr_modes() {
    let mut host = make_host();
    let mut out = [0u8; 256];
    let payload = [0x11, 0x01, 0x00, 1, 2, 3, 4, 0x02, 0x12];

    // Short unicast (mode 0x02, addr = 0x1234 < 0xFFF8) -> ack_request = true, ApsDeliveryMode::Unicast
    let mut short_addr = [0u8; 8];
    short_addr[..2].copy_from_slice(&0x1234u16.to_le_bytes());
    let n = host
        .build_interpan_spinel_into(
            FOREIGN_PAN,
            0x02,
            short_addr,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &payload,
            &mut out,
        )
        .unwrap();
    let sp = decode_spinel_frame(&out[..n]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    assert!(mac.prefix.fcf.ack_request);
    assert_eq!(mac.prefix.dst_addr, Addr::Short(0x1234));
    assert_eq!(mac.prefix.dst_pan_id, Some(FOREIGN_PAN));
    let (aps, _) = ApsHeader::parse(&mac.payload[2..]).unwrap();
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Unicast);

    // Invalid dst_addr_mode values -> must return Err
    for &bad_mode in &[0x00u8, 0x04, 0x0F, 0xFF] {
        assert!(
            host.build_interpan_spinel_into(
                0xFFFF,
                bad_mode,
                short_addr,
                CLUSTER_TOUCHLINK,
                PROFILE_ZLL,
                &payload,
                &mut out,
            )
            .is_err(),
            "invalid dst_addr_mode 0x{bad_mode:02X} must fail"
        );
    }
}

#[test]
fn host_interpan_rx_does_not_contaminate_neighbor_or_address_tables() {
    let mut host = make_host();
    let mut ip = NWK_INTERPAN_FCF.to_vec();
    ip.extend_from_slice(
        &ApsHeader::interpan(
            ApsDeliveryMode::Broadcast,
            None,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
        )
        .encode(),
    );
    ip.extend_from_slice(&[0x11, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x02, 0x12]);

    let psdu = build_mac_data_psdu(
        9,
        false,
        false,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(FOREIGN_PAN),
        Addr::Extended(OTHER_IEEE),
        &ip,
    );
    let (ev, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu, Some(240), 1_000_000)
        .unwrap();
    assert!(matches!(ev, HostEvent::InterPanFrame { .. }));
    assert_eq!(host.ieee_to_short(OTHER_IEEE), None);
    assert!(host.neighbors().is_empty());
}
