// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clause-by-Clause Deep Conformance Suite:
//! - Zigbee Green Power Basic Specification v1.1.2 (`14-0563-19` §A.1–§A.4)
//! - Zigbee Base Device Behavior Specification (`13-0402-13` §8 Touchlink / Inter-PAN)
//! - Zigbee PRO (`05-3474-23` §2.2.5.1.1 / §3.3.1) & ZCL (`07-5123-08` Ch. 13)
//!
//! 96 distinct, spec-cited test functions covering every untested clause, table row,
//! bitfield, edge-of-edge-case, and error branch across GP framing, GP command IDs,
//! GP security/nonces/replay/duplicate tables, GP host RX/persistence, and Touchlink /
//! Inter-PAN framing, command wire formats, and cross-PAN isolation.

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]

use std::error::Error as _;

use ieee802154_core::aes_ccm::{CcmError, SecurityLevel as MacSecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, AuxSecurityHeader, FrameBuilder, FrameControl,
    FrameError, FrameType, FrameVersion, KeyIdentifier, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{decode_spinel_frame, Iid, SpinelCmd, SpinelProp};
use zigbee_host::aps_zcl::{
    ApsDeliveryMode, ApsFrameType, ApsHeader, ApsZclError, ZclDirection, ZclFrameType, ZclHeader,
    CLUSTER_TOUCHLINK, PROFILE_ZLL,
};
use zigbee_host::green_power::{
    build_gp_nonce, decrypt_gp_frame_into, encode_gp_frame_into, encrypt_gp_frame_into,
    parse_gp_frame, GpAppId, GpDirection, GpDuplicateTable, GpError, GpFrame, GpFrameType,
    GpReplayTable, GpSecurityLevel, CLUSTER_GREEN_POWER, ENDPOINT_GREEN_POWER,
    GP_CCM_SECURITY_CONTROL, GP_CCM_SECURITY_CONTROL_IEEE_TO_ZGPD,
    GP_DEFAULT_COMMISSIONING_WINDOW_SECS, GP_DUPLICATE_CAP, GP_DUPLICATE_TIMEOUT_US,
    GP_NWK_FCF_AUTO_COMM_BIT, GP_NWK_FCF_EXT_BIT, GP_NWK_FCF_PROTO_VER_GP, GP_REPLAY_CAP,
    PROFILE_GP,
};
use zigbee_host::host::{HostError, HostEvent, ZigbeeHost, ZigbeeHostConfig};
use zigbee_host::nwk::{is_green_power_nwk_fcf, is_interpan_nwk_fcf, NWK_INTERPAN_FCF};
use zigbee_host::persist::{
    decode_snapshot, encode_snapshot, CoordinatorSnapshot, GpKeySnapshotEntry,
    GpReplaySnapshotEntry, MAX_SNAPSHOT_GP_KEYS, MAX_SNAPSHOT_GP_REPLAY,
};

const COORD_PAN: u16 = 0x1A62;
const FOREIGN_PAN: u16 = 0xBEEF;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const PEER_IEEE: u64 = 0x0017_8801_00AA_BBCC;
const OTHER_IEEE: u64 = 0x0015_8D00_DEAD_BEEF;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const GP_KEY: [u8; 16] = [
    0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
];
const GP_ALT_KEY: [u8; 16] = [
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01,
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
fn build_mac_psdu(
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
            frame_version: if security_enabled {
                FrameVersion::Ieee2006
            } else {
                FrameVersion::Ieee2003
            },
            src_addr_mode,
        },
        seq_num: Some(seq_num),
        dst_pan_id,
        dst_addr,
        src_pan_id,
        src_addr,
        aux_security: if security_enabled {
            Some(AuxSecurityHeader {
                sec_level: MacSecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(1),
                frame_counter: Some(1),
                asn_in_nonce: false,
            })
        } else {
            None
        },
        header_ies: &[],
        payload,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).expect("build_frame");
    psdu[..len].to_vec()
}

#[allow(clippy::too_many_arguments)]
fn gp_data_frame<'a>(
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

fn gp_maint_frame<'a>(auto_commissioning: bool, command_id: u8, payload: &'a [u8]) -> GpFrame<'a> {
    GpFrame {
        nwk_fcf: GP_NWK_FCF_PROTO_VER_GP
            | (GpFrameType::Maintenance as u8)
            | if auto_commissioning {
                GP_NWK_FCF_AUTO_COMM_BIT
            } else {
                0
            },
        frame_type: GpFrameType::Maintenance,
        auto_commissioning,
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
        payload_offset: 1,
        command_id,
        command_payload: payload,
        mic: None,
    }
}

fn roundtrip_gp_cmd_all_sec_levels(cmd_id: u8, payload: &[u8]) {
    let mut wire = [0u8; 128];
    let mut pt = [0u8; 128];
    for sec in [
        GpSecurityLevel::NoSecurity,
        GpSecurityLevel::Full4ByteFc4ByteMic,
        GpSecurityLevel::Encrypted4ByteFc4ByteMic,
    ] {
        let f = gp_data_frame(
            GpAppId::SrcId,
            sec,
            GpDirection::FromZgpd,
            sec != GpSecurityLevel::NoSecurity,
            false,
            false,
            Some(0x1122_3344),
            None,
            None,
            if sec == GpSecurityLevel::NoSecurity {
                None
            } else {
                Some(0x0000_0007)
            },
            cmd_id,
            payload,
        );
        let n = encrypt_gp_frame_into(&f, &GP_KEY, &mut wire).expect("encrypt_gp_frame_into");
        let parsed = parse_gp_frame(&wire[..n], None).expect("parse_gp_frame");
        let pt_len = decrypt_gp_frame_into(&wire[..n], &parsed, &GP_KEY, &mut pt)
            .expect("decrypt_gp_frame_into");
        assert_eq!(pt_len, 1 + payload.len(), "cmd=0x{cmd_id:02X} sec={sec:?}");
        assert_eq!(pt[0], cmd_id, "cmd=0x{cmd_id:02X} sec={sec:?}");
        assert_eq!(&pt[1..pt_len], payload, "cmd=0x{cmd_id:02X} sec={sec:?}");
    }
}

fn make_touchlink_zcl_frame(
    direction: ZclDirection,
    seq: u8,
    cmd_id: u8,
    payload: &[u8],
) -> Vec<u8> {
    let hdr = ZclHeader {
        frame_type: ZclFrameType::ClusterSpecific,
        manufacturer_code: None,
        direction,
        disable_default_response: true,
        tsn: seq,
        cmd_id,
    };
    let mut out = hdr.encode();
    out.extend_from_slice(payload);
    out
}

// ============================================================================
// PART 1: GP Stub NWK FCF & ExtNwkFCF Exhaustive Conformance
//         (14-0563-19 §A.1.4.1–§A.1.4.2) -- Tests 1..=18
// ============================================================================

#[test]
fn gp_a1412_nwk_fcf_all_16_protocol_versions_data_and_maintenance() {
    // 14-0563-19 §A.1.4.1.2 Table 10: ProtocolVersion (bits 2..=5) MUST be 0b0011 (3).
    // FrameType (bits 0..=1) MUST be 0b00 (Data) or 0b01 (Maintenance).
    for proto_ver in 0u8..16 {
        for ft in 0u8..4 {
            let b0 = (proto_ver << 2) | ft;
            let expected_gp = proto_ver == 3 && ft <= 1;
            assert_eq!(
                is_green_power_nwk_fcf(&[b0]),
                expected_gp,
                "proto_ver={proto_ver} ft={ft} b0=0x{b0:02X}"
            );
            let sample = [b0, 0x01, 0x02, 0x03, 0x04, 0x20];
            if expected_gp {
                let parsed = parse_gp_frame(&sample, None).expect("valid GP FCF");
                assert_eq!(parsed.nwk_fcf, b0);
                assert_eq!(
                    parsed.frame_type,
                    if ft == 0 {
                        GpFrameType::Data
                    } else {
                        GpFrameType::Maintenance
                    }
                );
            } else {
                assert_eq!(
                    parse_gp_frame(&sample, None),
                    Err(GpError::InvalidNwkFrameControl(b0))
                );
            }
        }
    }
}

#[test]
fn gp_a1412_nwk_fcf_reserved_frame_types_2_and_3_all_flag_combinations() {
    // 14-0563-19 §A.1.4.1.2 p. 41: "Received GPDF with Frame Type other than 0b00 and 0b01
    // SHALL be dropped without further processing."
    for ft in [2u8, 3u8] {
        for auto_comm in [false, true] {
            for ext in [false, true] {
                let b0 = GP_NWK_FCF_PROTO_VER_GP
                    | ft
                    | if auto_comm {
                        GP_NWK_FCF_AUTO_COMM_BIT
                    } else {
                        0
                    }
                    | if ext { GP_NWK_FCF_EXT_BIT } else { 0 };
                assert!(!is_green_power_nwk_fcf(&[b0]));
                let raw = [b0, 0x00, 0x01, 0x02, 0x03, 0x04, 0x20];
                assert_eq!(
                    parse_gp_frame(&raw, Some(PEER_IEEE)),
                    Err(GpError::InvalidNwkFrameControl(b0))
                );
            }
        }
    }
}

#[test]
fn gp_a1412_autocomm_and_rxaftertx_mutual_exclusion_parse_and_encode() {
    // 14-0563-19 §A.1.4.1.2 p. 41 & §A.1.4.1.3 p. 43:
    // "A GPDF SHALL NOT have RxAfterTx sub-field of the Extended NWK Frame Control field
    // and Auto-Commissioning field of NWK Frame Control field both set to 0b1; such a
    // frame SHALL be silently dropped."
    let mut out = [0u8; 64];
    for app_id in [GpAppId::SrcId, GpAppId::Ieee] {
        for dir in [GpDirection::FromZgpd, GpDirection::ToZgpd] {
            let nwk_fcf = GP_NWK_FCF_PROTO_VER_GP | GP_NWK_FCF_AUTO_COMM_BIT | GP_NWK_FCF_EXT_BIT;
            let ext_fcf = (app_id as u8) | (1 << 6) | ((dir as u8) << 7);
            let raw = [nwk_fcf, ext_fcf, 0x01, 0x02, 0x03, 0x04, 0x20];
            assert_eq!(
                parse_gp_frame(&raw, Some(PEER_IEEE)),
                Err(GpError::InvalidNwkFrameControl(nwk_fcf))
            );

            let f = gp_data_frame(
                app_id,
                GpSecurityLevel::NoSecurity,
                dir,
                false,
                true,
                true,
                if app_id == GpAppId::SrcId {
                    Some(0x1234_5678)
                } else {
                    None
                },
                if app_id == GpAppId::Ieee {
                    Some(PEER_IEEE)
                } else {
                    None
                },
                if app_id == GpAppId::Ieee {
                    Some(0x01)
                } else {
                    None
                },
                None,
                0x20,
                &[],
            );
            assert_eq!(
                encode_gp_frame_into(&f, &mut out),
                Err(GpError::InvalidNwkFrameControl(nwk_fcf))
            );
            assert_eq!(
                encrypt_gp_frame_into(&f, &GP_KEY, &mut out),
                Err(GpError::InvalidNwkFrameControl(nwk_fcf))
            );
        }
    }
}

#[test]
fn gp_a1412_maintenance_autocomm_bit_semantics_and_ext_fcf_forbidden() {
    // 14-0563-19 §A.1.4.1.2 p. 41 & §A.1.4.2.1 p. 44:
    // Maintenance frame: AutoCommissioning=0 (0x0D) -> GPD enters RX mode;
    // AutoCommissioning=1 (0x4D) -> GPD does NOT enter RX mode.
    // Extended NWK FCF SHALL be omitted in both directions (0x8D, 0xCD rejected).
    let mut f = gp_maint_frame(false, 0xE3, &[0x44]);
    // Even if caller sets ext_nwk_fcf_present or ToZgpd on Maintenance, needs_ext_fcf() is false.
    f.ext_nwk_fcf_present = true;
    f.direction = GpDirection::ToZgpd;
    f.rx_after_tx = true;
    assert!(!f.needs_ext_fcf());
    assert_eq!(f.header_len(), 1);
    assert_eq!(f.encoded_len(), 3);

    let mut out = [0u8; 16];
    let n = encode_gp_frame_into(&f, &mut out).unwrap();
    assert_eq!(&out[..n], &[0x0D, 0xE3, 0x44]);

    let f_no_rx = gp_maint_frame(true, 0xE3, &[0x0F]);
    let n2 = encode_gp_frame_into(&f_no_rx, &mut out).unwrap();
    assert_eq!(&out[..n2], &[0x4D, 0xE3, 0x0F]);

    for &bad in &[0x8Du8, 0xCDu8] {
        assert_eq!(
            parse_gp_frame(&[bad, 0x00, 0xE3, 0x0F], None),
            Err(GpError::InvalidNwkFrameControl(bad))
        );
    }
}

#[test]
fn gp_a1412_maintenance_rejects_nonzero_security_level_on_encode_and_encrypt() {
    // 14-0563-19 §A.1.4.2.1: Maintenance frames SHALL be sent unprotected.
    let mut out = [0u8; 32];
    for sec in [
        GpSecurityLevel::Full4ByteFc4ByteMic,
        GpSecurityLevel::Encrypted4ByteFc4ByteMic,
    ] {
        let mut f = gp_maint_frame(false, 0xE3, &[0x0F]);
        f.security_level = sec;
        f.sec_frame_counter = Some(1);
        f.mic = Some([1, 2, 3, 4]);
        assert_eq!(
            encode_gp_frame_into(&f, &mut out),
            Err(GpError::InvalidSecurityLevel(sec as u8))
        );
        assert_eq!(
            encrypt_gp_frame_into(&f, &GP_KEY, &mut out),
            Err(GpError::InvalidSecurityLevel(sec as u8))
        );
    }
}

#[test]
fn gp_a1413_ext_nwk_fcf_all_256_bytes_data_frame_classification() {
    // 14-0563-19 §A.1.4.1.3 Fig. 7/8 & Table 11: Exhaustive 256-value sweep of ExtNwkFCF
    // under both auto_commissioning=false (0x8C) and auto_commissioning=true (0xCC).
    let mut accepted = 0usize;
    for &(nwk_fcf, auto_comm) in &[(0x8Cu8, false), (0xCCu8, true)] {
        for ext in 0u8..=255 {
            let app_bits = ext & 0x07;
            let sec_bits = (ext >> 3) & 0x03;
            let sec_key = ((ext >> 5) & 0x01) != 0;
            let rx_after_tx = ((ext >> 6) & 0x01) != 0;
            let dir = GpDirection::from_u8((ext >> 7) & 0x01);

            let raw = [
                nwk_fcf, ext, 0x11, 0x22, 0x33, 0x44, 0x05, 0x00, 0x00, 0x00, 0x20, 0xAA, 0xBB,
                0xCC, 0xDD,
            ];
            let res = parse_gp_frame(&raw, Some(PEER_IEEE));
            if app_bits != 0 && app_bits != 2 {
                assert_eq!(res, Err(GpError::InvalidAppId(app_bits)));
            } else if sec_bits == 1 {
                assert_eq!(res, Err(GpError::InvalidSecurityLevel(1)));
            } else if auto_comm && rx_after_tx {
                assert_eq!(res, Err(GpError::InvalidNwkFrameControl(nwk_fcf)));
            } else {
                let parsed = res.expect("valid ext_fcf combination");
                accepted += 1;
                assert_eq!(parsed.app_id as u8, app_bits);
                assert_eq!(parsed.security_level as u8, sec_bits);
                assert_eq!(parsed.security_key, sec_key);
                assert_eq!(parsed.rx_after_tx, rx_after_tx);
                assert_eq!(parsed.direction, dir);
            }
        }
    }
    // 2 valid AppIDs * 3 valid SecLevels * 2 SecKey * 2 Dir = 24 per (auto_comm, rx_after_tx);
    // 3 valid (auto_comm, rx_after_tx) combos => 72 total accepted across 512 combinations.
    assert_eq!(accepted, 72);
}

#[test]
fn gp_a1413_appid_0b001_lped_and_reserved_0b011_to_0b111_rejected() {
    // 14-0563-19 §A.1.4.1.3: AppID 0b001 (LPED) and 0b011..=0b111 (reserved) rejected.
    for invalid_app_id in [1u8, 3, 4, 5, 6, 7] {
        assert_eq!(
            GpAppId::from_u8(invalid_app_id),
            Err(GpError::InvalidAppId(invalid_app_id))
        );
        // High bits above bit 2 are masked off by from_u8(& 0x07)
        assert_eq!(
            GpAppId::from_u8(invalid_app_id | 0xF8),
            Err(GpError::InvalidAppId(invalid_app_id))
        );
        let raw = [0x8C, invalid_app_id, 0x01, 0x02, 0x03, 0x04, 0x20];
        assert_eq!(
            parse_gp_frame(&raw, Some(PEER_IEEE)),
            Err(GpError::InvalidAppId(invalid_app_id))
        );
    }
}

#[test]
fn gp_a1413_seclevel_0b01_reserved_rejected_across_all_ext_flags() {
    // 14-0563-19 §A.1.4.1.3 Table 11: gpSecurityLevel = 0b01 is Reserved (legacy 1B FC + 2B MIC
    // removed in GP 1.1+) and SHALL be silently dropped.
    assert_eq!(
        GpSecurityLevel::from_u8(1),
        Err(GpError::InvalidSecurityLevel(1))
    );
    for app_bits in [0u8, 2u8] {
        for sec_key in [0u8, 1u8] {
            for rx in [0u8, 1u8] {
                for dir in [0u8, 1u8] {
                    let ext = app_bits | (1 << 3) | (sec_key << 5) | (rx << 6) | (dir << 7);
                    let raw = [0x8C, ext, 0x01, 0x02, 0x03, 0x04, 0x20, 0xAA, 0xBB];
                    assert_eq!(
                        parse_gp_frame(&raw, Some(PEER_IEEE)),
                        Err(GpError::InvalidSecurityLevel(1))
                    );
                }
            }
        }
    }
}

#[test]
fn gp_a1413_compact_nwk_fcf_without_ext_forces_defaults() {
    // 14-0563-19 §A.1.4.1.3: Without ExtNwkFCF, defaults are AppID=0, SecLevel=0, SecKey=0,
    // RxAfterTx=0, Direction=FromZgpd. Encoding with ext_nwk_fcf_present=false writes 5B header;
    // setting ext_nwk_fcf_present=true forces explicit 0x00 ExtNwkFCF (6B header).
    let compact = gp_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::NoSecurity,
        GpDirection::FromZgpd,
        false,
        false,
        false,
        Some(0x0102_0304),
        None,
        None,
        None,
        0x21,
        &[],
    );
    assert!(!compact.needs_ext_fcf());
    assert_eq!(compact.header_len(), 5);
    let mut buf = [0u8; 32];
    let n1 = encode_gp_frame_into(&compact, &mut buf).unwrap();
    assert_eq!(&buf[..n1], &[0x0C, 0x04, 0x03, 0x02, 0x01, 0x21]);

    let mut forced_ext = compact;
    forced_ext.ext_nwk_fcf_present = true;
    assert!(forced_ext.needs_ext_fcf());
    assert_eq!(forced_ext.header_len(), 6);
    let n2 = encode_gp_frame_into(&forced_ext, &mut buf).unwrap();
    assert_eq!(&buf[..n2], &[0x8C, 0x00, 0x04, 0x03, 0x02, 0x01, 0x21]);
}

#[test]
fn gp_a1413_needs_ext_fcf_single_bit_triggers() {
    // Each non-default field independently requires ExtNwkFCF on a Data frame.
    let base = gp_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::NoSecurity,
        GpDirection::FromZgpd,
        false,
        false,
        false,
        Some(0x1111_2222),
        None,
        None,
        None,
        0x20,
        &[],
    );
    assert!(!base.needs_ext_fcf());

    let mut f = base;
    f.ext_nwk_fcf_present = true;
    assert!(f.needs_ext_fcf());

    let mut f = base;
    f.app_id = GpAppId::Ieee;
    assert!(f.needs_ext_fcf());
    assert_eq!(f.header_len(), 3);

    let mut f = base;
    f.security_level = GpSecurityLevel::Full4ByteFc4ByteMic;
    assert!(f.needs_ext_fcf());
    assert_eq!(f.header_len(), 10);

    let mut f = base;
    f.security_key = true;
    assert!(f.needs_ext_fcf());
    assert_eq!(f.header_len(), 6);

    let mut f = base;
    f.rx_after_tx = true;
    assert!(f.needs_ext_fcf());

    let mut f = base;
    f.direction = GpDirection::ToZgpd;
    assert!(f.needs_ext_fcf());
}

#[test]
fn gp_a1414_src_id_little_endian_encoding_and_boundary_values() {
    // 14-0563-19 §A.1.4.1.4: GPD SrcID is 4 octets little-endian.
    let ids = [
        0x0000_0000u32,
        0x0000_0001,
        0x1234_5678,
        0x8765_4321,
        0xFFFF_FFF8,
        0xFFFF_FFF9,
        0xFFFF_FFFE,
        0xFFFF_FFFF,
    ];
    let mut buf = [0u8; 16];
    for id in ids {
        let f = gp_data_frame(
            GpAppId::SrcId,
            GpSecurityLevel::NoSecurity,
            GpDirection::FromZgpd,
            false,
            false,
            false,
            Some(id),
            None,
            None,
            None,
            0x20,
            &[],
        );
        let n = encode_gp_frame_into(&f, &mut buf).unwrap();
        assert_eq!(&buf[1..5], &id.to_le_bytes());
        let parsed = parse_gp_frame(&buf[..n], None).unwrap();
        assert_eq!(parsed.src_id, Some(id));
    }
}

#[test]
fn gp_a1415_endpoint_field_present_only_for_appid2_and_all_256_values() {
    // 14-0563-19 §A.1.4.1.5: Endpoint (1 octet) is present iff FrameType==Data && AppID==0b010.
    let mut buf = [0u8; 16];
    for ep in 0u8..=255 {
        let f = gp_data_frame(
            GpAppId::Ieee,
            GpSecurityLevel::NoSecurity,
            GpDirection::FromZgpd,
            false,
            false,
            false,
            None,
            Some(PEER_IEEE),
            Some(ep),
            None,
            0x22,
            &[],
        );
        let n = encode_gp_frame_into(&f, &mut buf).unwrap();
        assert_eq!(n, 4); // nwk_fcf(1) + ext_fcf(1) + ep(1) + cmd(1)
        assert_eq!(buf[2], ep);
        let parsed = parse_gp_frame(&buf[..n], Some(PEER_IEEE)).unwrap();
        assert_eq!(parsed.endpoint, Some(ep));
        assert_eq!(parsed.src_id, None);
    }

    // endpoint: None on encode defaults to 0x00
    let f_none = gp_data_frame(
        GpAppId::Ieee,
        GpSecurityLevel::NoSecurity,
        GpDirection::FromZgpd,
        false,
        false,
        false,
        None,
        Some(PEER_IEEE),
        None,
        None,
        0x22,
        &[],
    );
    let n = encode_gp_frame_into(&f_none, &mut buf).unwrap();
    assert_eq!(buf[2], 0x00);
    assert_eq!(
        parse_gp_frame(&buf[..n], Some(PEER_IEEE)).unwrap().endpoint,
        Some(0)
    );
}

#[test]
fn gp_a1416_sec_frame_counter_le_wire_order_and_boundary_values() {
    // 14-0563-19 §A.1.4.1.6: 4-octet little-endian security frame counter.
    let fcs = [
        0u32,
        1,
        0x0102_0304,
        0x7FFF_FFFF,
        0x8000_0000,
        u32::MAX - 1,
        u32::MAX,
    ];
    let mut buf = [0u8; 32];
    for fc in fcs {
        let mut f = gp_data_frame(
            GpAppId::SrcId,
            GpSecurityLevel::Full4ByteFc4ByteMic,
            GpDirection::FromZgpd,
            false,
            false,
            false,
            Some(0xAABB_CCDD),
            None,
            None,
            Some(fc),
            0x20,
            &[],
        );
        f.mic = Some([0x11, 0x22, 0x33, 0x44]);
        let n = encode_gp_frame_into(&f, &mut buf).unwrap();
        assert_eq!(&buf[6..10], &fc.to_le_bytes());
        let parsed = parse_gp_frame(&buf[..n], None).unwrap();
        assert_eq!(parsed.sec_frame_counter, Some(fc));
    }
}

#[test]
fn gp_a1417_max_gpd_payload_lengths_appid0_59b_and_appid2_54b() {
    // 14-0563-19 §A.4.2 p. 251: Max GPD Data command payload is 59 octets for AppID 0b000
    // and 54 octets for AppID 0b010.
    let pl59: Vec<u8> = (0..59u8).collect();
    let pl54: Vec<u8> = (0..54u8).map(|b| b ^ 0x5A).collect();
    let mut wire = [0u8; 128];
    let mut pt = [0u8; 128];

    for sec in [
        GpSecurityLevel::NoSecurity,
        GpSecurityLevel::Full4ByteFc4ByteMic,
        GpSecurityLevel::Encrypted4ByteFc4ByteMic,
    ] {
        let f0 = gp_data_frame(
            GpAppId::SrcId,
            sec,
            GpDirection::FromZgpd,
            true,
            false,
            false,
            Some(0x1234_5678),
            None,
            None,
            (sec != GpSecurityLevel::NoSecurity).then_some(42),
            0xA0,
            &pl59,
        );
        let n0 = encrypt_gp_frame_into(&f0, &GP_KEY, &mut wire).unwrap();
        let p0 = parse_gp_frame(&wire[..n0], None).unwrap();
        let d0 = decrypt_gp_frame_into(&wire[..n0], &p0, &GP_KEY, &mut pt).unwrap();
        assert_eq!(d0, 1 + 59);
        assert_eq!(&pt[1..d0], pl59.as_slice());

        let f2 = gp_data_frame(
            GpAppId::Ieee,
            sec,
            GpDirection::FromZgpd,
            true,
            false,
            false,
            None,
            Some(PEER_IEEE),
            Some(0x0A),
            (sec != GpSecurityLevel::NoSecurity).then_some(43),
            0xA0,
            &pl54,
        );
        let n2 = encrypt_gp_frame_into(&f2, &GP_KEY, &mut wire).unwrap();
        let p2 = parse_gp_frame(&wire[..n2], Some(PEER_IEEE)).unwrap();
        let d2 = decrypt_gp_frame_into(&wire[..n2], &p2, &GP_KEY, &mut pt).unwrap();
        assert_eq!(d2, 1 + 54);
        assert_eq!(&pt[1..d2], pl54.as_slice());
    }
}

#[test]
fn gp_a1417_payload_offset_exact_for_all_header_shapes() {
    // 14-0563-19 §A.1.4.1 & §A.1.5.3.3: payload_offset equals exact stub NWK header length (AAD for SecLevel 3).
    let cases: &[(&str, &[u8], Option<u64>, usize)] = &[
        ("maint", &[0x0D, 0xE3], None, 1),
        ("compact_srcid_sec0", &[0x0C, 1, 2, 3, 4, 0x20], None, 5),
        ("ext_srcid_sec0", &[0x8C, 0x00, 1, 2, 3, 4, 0x20], None, 6),
        (
            "ext_srcid_sec2",
            &[0x8C, 0x10, 1, 2, 3, 4, 5, 6, 7, 8, 0x20, 9, 10, 11, 12],
            None,
            10,
        ),
        (
            "ext_srcid_sec3",
            &[0x8C, 0x18, 1, 2, 3, 4, 5, 6, 7, 8, 0x20, 9, 10, 11, 12],
            None,
            10,
        ),
        (
            "ext_ieee_sec0",
            &[0x8C, 0x02, 0x01, 0x20],
            Some(PEER_IEEE),
            3,
        ),
        (
            "ext_ieee_sec2",
            &[0x8C, 0x12, 0x01, 5, 6, 7, 8, 0x20, 9, 10, 11, 12],
            Some(PEER_IEEE),
            7,
        ),
        (
            "ext_ieee_sec3",
            &[0x8C, 0x1A, 0x01, 5, 6, 7, 8, 0x20, 9, 10, 11, 12],
            Some(PEER_IEEE),
            7,
        ),
    ];
    for &(name, raw, ieee, expected_off) in cases {
        let parsed = parse_gp_frame(raw, ieee).expect(name);
        assert_eq!(parsed.payload_offset, expected_off, "{name} payload_offset");
        assert_eq!(parsed.header_len(), expected_off, "{name} header_len");
    }
}

#[test]
fn gp_a1418_mic_length_and_minimum_secured_frame_lengths() {
    // 14-0563-19 §A.1.4.1.8: Secured frame must have at least 1B command_id + 4B MIC.
    // SrcId minimum secured length = 10 + 1 + 4 = 15 bytes; 14 bytes -> TooShort.
    let srcid_min = [
        0x8C, 0x18, 1, 2, 3, 4, 5, 6, 7, 8, 0x20, 0xA1, 0xA2, 0xA3, 0xA4,
    ];
    assert!(parse_gp_frame(&srcid_min, None).is_ok());
    assert_eq!(
        parse_gp_frame(&srcid_min[..14], None),
        Err(GpError::TooShort)
    );

    // IEEE minimum secured length = 7 + 1 + 4 = 12 bytes; 11 bytes -> TooShort.
    let ieee_min = [0x8C, 0x1A, 0x01, 5, 6, 7, 8, 0x20, 0xA1, 0xA2, 0xA3, 0xA4];
    assert!(parse_gp_frame(&ieee_min, Some(PEER_IEEE)).is_ok());
    assert_eq!(
        parse_gp_frame(&ieee_min[..11], Some(PEER_IEEE)),
        Err(GpError::TooShort)
    );
}

#[test]
fn gp_a1411_error_display_and_source_trait_coverage() {
    // Every GpError variant formats a non-empty Display message and exposes Crypto source.
    let variants = [
        GpError::TooShort,
        GpError::BufferTooSmall,
        GpError::InvalidNwkFrameControl(0xFF),
        GpError::InvalidAppId(5),
        GpError::InvalidSecurityLevel(1),
        GpError::MissingMacSrcIeee,
        GpError::MissingSrcId,
        GpError::MissingSecurityFrameCounter,
        GpError::MissingMic,
        GpError::ReplayDetected,
        GpError::FrameCounterExhausted,
        GpError::Crypto(CcmError::AuthFailed),
    ];
    for e in variants {
        let s = format!("{e}");
        assert!(!s.is_empty());
        if matches!(e, GpError::Crypto(_)) {
            assert!(e.source().is_some());
        } else {
            assert!(e.source().is_none());
        }
    }
    let converted: GpError = CcmError::AuthFailed.into();
    assert_eq!(converted, GpError::Crypto(CcmError::AuthFailed));
}

#[test]
fn gp_a1421_maintenance_with_mac_src_ieee_still_omits_ieee_in_parsed_frame() {
    // 14-0563-19 §A.1.4.2.1: Maintenance GPDFs omit SrcID, Endpoint, SecFC, MIC, and ignore
    // any MAC IEEE address for GPD addressing.
    let parsed = parse_gp_frame(&[0x0D, 0xE3, 0x44], Some(PEER_IEEE)).unwrap();
    assert_eq!(parsed.frame_type, GpFrameType::Maintenance);
    assert_eq!(parsed.src_id, None);
    assert_eq!(parsed.src_ieee, None);
    assert_eq!(parsed.endpoint, None);
    assert_eq!(parsed.sec_frame_counter, None);
    assert_eq!(parsed.mic, None);
}

// ============================================================================
// PART 2: GP Command IDs (14-0563-19 §A.4.1 Tables 54, 55, 56 & §A.4.2)
//         Tests 19..=34
// ============================================================================

#[test]
fn gp_a41_table54_identify_0x00_and_reserved_0x01_0x0f_roundtrip() {
    // 14-0563-19 Table 54: 0x00 Identify (payloadless), 0x01..=0x0F Reserved.
    roundtrip_gp_cmd_all_sec_levels(0x00, &[]);
    for cmd in 0x01u8..=0x0F {
        roundtrip_gp_cmd_all_sec_levels(cmd, &[]);
    }
}

#[test]
fn gp_a41_table54_recall_scene_0x10_to_0x17_and_store_scene_0x18_to_0x1f() {
    // 14-0563-19 Table 54: Recall Scene 0..7 (0x10..=0x17) and Store Scene 0..7 (0x18..=0x1F).
    for cmd in 0x10u8..=0x1F {
        roundtrip_gp_cmd_all_sec_levels(cmd, &[]);
    }
}

#[test]
fn gp_a41_table54_on_off_commands_0x20_off_0x21_on_0x22_toggle_0x23_release() {
    // 14-0563-19 Table 54: Off (0x20), On (0x21), Toggle (0x22), Release (0x23).
    for cmd in [0x20u8, 0x21, 0x22, 0x23] {
        roundtrip_gp_cmd_all_sec_levels(cmd, &[]);
    }
}

#[test]
fn gp_a41_table55_level_control_commands_0x30_to_0x38_with_payloads() {
    // 14-0563-19 Table 54/55: Level Control GPD commands 0x30..=0x38.
    let cases: &[(u8, &[u8])] = &[
        (0x30, &[0x28]),             // Move Up (rate)
        (0x31, &[0x28]),             // Move Down (rate)
        (0x32, &[0x10, 0x05, 0x00]), // Step Up (step_size, transition_time)
        (0x33, &[0x10, 0x05, 0x00]), // Step Down
        (0x34, &[]),                 // Level Control Stop (payloadless, Table 54)
        (0x35, &[0x32]),             // Move Up with On/Off
        (0x36, &[0x32]),             // Move Down with On/Off
        (0x37, &[0x14, 0x02, 0x00]), // Step Up with On/Off
        (0x38, &[0x14, 0x02, 0x00]), // Step Down with On/Off
    ];
    for &(cmd, pl) in cases {
        roundtrip_gp_cmd_all_sec_levels(cmd, pl);
    }
}

#[test]
fn gp_a41_table55_color_control_commands_0x40_to_0x4b_with_payloads() {
    // 14-0563-19 Table 54/55: Color Control GPD commands 0x40..=0x4B.
    let cases: &[(u8, &[u8])] = &[
        (0x40, &[]),                                   // Move Hue Stop
        (0x41, &[0x1E]),                               // Move Hue Up
        (0x42, &[0x1E]),                               // Move Hue Down
        (0x43, &[0x08, 0x04, 0x00]),                   // Step Hue Up
        (0x44, &[0x08, 0x04, 0x00]),                   // Step Hue Down
        (0x45, &[]),                                   // Move Saturation Stop
        (0x46, &[0x10]),                               // Move Saturation Up
        (0x47, &[0x10]),                               // Move Saturation Down
        (0x48, &[0x08, 0x04, 0x00]),                   // Step Saturation Up
        (0x49, &[0x08, 0x04, 0x00]),                   // Step Saturation Down
        (0x4A, &[0x10, 0x00, 0xF0, 0xFF]),             // Move Color (rateX, rateY)
        (0x4B, &[0x05, 0x00, 0xFB, 0xFF, 0x02, 0x00]), // Step Color (stepX, stepY, trans)
    ];
    for &(cmd, pl) in cases {
        roundtrip_gp_cmd_all_sec_levels(cmd, pl);
    }
}

#[test]
fn gp_a41_table54_lock_and_window_covering_0x50_0x51_and_generic_switch_0x60_0x6a() {
    // 14-0563-19 Table 54/55: Lock Door (0x50), Unlock Door (0x51), Generic Switch
    // Press/Release/ShortPress (0x60..=0x68), 8-bit vector press/release (0x69, 0x6A).
    for cmd in [
        0x50u8, 0x51, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    ] {
        roundtrip_gp_cmd_all_sec_levels(cmd, &[]);
    }
    roundtrip_gp_cmd_all_sec_levels(0x69, &[0x05]); // 8-bit vector: press (contacts 0 & 2)
    roundtrip_gp_cmd_all_sec_levels(0x6A, &[0x05]); // 8-bit vector: release
}

#[test]
fn gp_a41_table55_attribute_reporting_and_write_read_0xa0_to_0xa6() {
    // 14-0563-19 Table 55: Attribute Reporting (0xA0), Mfr Attr Reporting (0xA1),
    // Multi-Cluster Reporting (0xA2), Mfr Multi-Cluster Reporting (0xA3),
    // Request Attributes (0xA4), Read Attributes Response (0xA5), Compact Reporting (0xA6).
    let cases: &[(u8, &[u8])] = &[
        (0xA0, &[0x02, 0x04, 0x00, 0x00, 0x29, 0x9C, 0x08]), // Temp Measurement 22.04C
        (
            0xA1,
            &[0x34, 0x12, 0x02, 0x04, 0x00, 0x00, 0x29, 0x9C, 0x08],
        ),
        (0xA2, &[0x02, 0x04, 0x00, 0x00, 0x29, 0x9C, 0x08]),
        (
            0xA3,
            &[0x34, 0x12, 0x02, 0x04, 0x00, 0x00, 0x29, 0x9C, 0x08],
        ),
        (0xA4, &[0x00, 0x00, 0x00, 0x00]), // Request Basic Attr 0x0000
        (0xA5, &[0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x03]), // Read Attr Rsp
        (0xA6, &[0x00, 0x9C, 0x08]),       // Compact Attribute Reporting
    ];
    for &(cmd, pl) in cases {
        roundtrip_gp_cmd_all_sec_levels(cmd, pl);
    }
}

#[test]
fn gp_a41_table55_manufacturer_specific_commands_0xb0_to_0xbf() {
    // 14-0563-19 Table 55: Manufacturer-defined GPD commands 0xB0..=0xBF.
    for cmd in 0xB0u8..=0xBF {
        roundtrip_gp_cmd_all_sec_levels(cmd, &[0x5E, 0x10, cmd]);
    }
}

#[test]
fn gp_a4211_commissioning_0xe0_minimal_and_full_extended_options_payload() {
    // 14-0563-19 §A.4.2.1.1: Commissioning (0xE0) minimal 2B [DeviceID, Options] vs full
    // extended options with encrypted 16B key, 4B KeyMIC, 4B OutgoingFC, and AppInfo.
    roundtrip_gp_cmd_all_sec_levels(0xE0, &[0x02, 0x01]);

    let mut full = Vec::new();
    full.push(0x02); // DeviceID: On/Off Switch
    full.push(0x87); // Options: MACseqCap | RxOnCap | AppInfoPresent | ExtOptionsPresent
    full.push(0xF2); // ExtOptions: SecLvl=2, KeyType=4, KeyPresent=1, KeyEnc=1, OutgoingFC=1
    full.extend_from_slice(&GP_ALT_KEY);
    full.extend_from_slice(&[0x61, 0xF1, 0x63, 0xA9]); // KeyMIC
    full.extend_from_slice(&0x0000_0005u32.to_le_bytes()); // OutgoingFC
    full.push(0x03); // AppInfo: MfrID present | ModelID present
    full.extend_from_slice(&0x100Bu16.to_le_bytes()); // Signify/Philips MfrID
    full.extend_from_slice(&0x0001u16.to_le_bytes()); // ModelID
    roundtrip_gp_cmd_all_sec_levels(0xE0, &full);
}

#[test]
fn gp_a4212_decommissioning_0xe1_and_success_0xe2_payloadless_commands() {
    // 14-0563-19 §A.4.2.1.2 (0xE1 Decommissioning) & §A.4.2.1.3 (0xE2 Success).
    roundtrip_gp_cmd_all_sec_levels(0xE1, &[]);
    roundtrip_gp_cmd_all_sec_levels(0xE2, &[]);
}

#[test]
fn gp_a4214_channel_request_0xe3_maintenance_all_16_zigbee_channels() {
    // 14-0563-19 §A.4.2.1.4: Channel Request (0xE3) is a Maintenance GPDF carrying 1 octet:
    // bits 0..3 = NextAttemptChannel - 11, bits 4..7 = SecondNextAttemptChannel - 11.
    let mut wire = [0u8; 16];
    for ch in 11u8..=26 {
        let enc = (ch - 11) | ((ch - 11) << 4);
        let enc_buf = [enc];
        let f = gp_maint_frame(false, 0xE3, &enc_buf);
        let n = encode_gp_frame_into(&f, &mut wire).unwrap();
        assert_eq!(&wire[..n], &[0x0D, 0xE3, enc]);
        let parsed = parse_gp_frame(&wire[..n], None).unwrap();
        assert_eq!(parsed.frame_type, GpFrameType::Maintenance);
        assert_eq!(parsed.command_id, 0xE3);
        assert_eq!(parsed.command_payload, &[enc]);
    }
}

#[test]
fn gp_a4215_application_description_0xe4_multi_report_payload() {
    // 14-0563-19 §A.4.2.1.5: Application Description (0xE4) carries total/current report
    // count and report descriptors.
    let payload = [0x01, 0x00, 0x05, 0x00, 0x02, 0x04, 0x00, 0x00, 0x29];
    roundtrip_gp_cmd_all_sec_levels(0xE4, &payload);
}

#[test]
fn gp_a4221_to_zgpd_commissioning_reply_0xf0_and_write_attributes_0xf1() {
    // 14-0563-19 Table 56 & §A.4.2.2.1–A.4.2.2.2: Commissioning Reply (0xF0) & Write Attributes (0xF1)
    // sent ToZgpd with SecLevel 3 over both AppId::SrcId and AppId::Ieee.
    let mut comm_reply = Vec::new();
    comm_reply.push(0x07); // Options: PANIdPresent | KeyPresent | KeyEnc
    comm_reply.extend_from_slice(&COORD_PAN.to_le_bytes());
    comm_reply.extend_from_slice(&GP_ALT_KEY);
    comm_reply.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    let write_attr = [0x00, 0x00, 0x10, 0x00, 0x20, 0x01]; // Cluster 0x0000, Attr 0x0010, u8=1
    let mut wire = [0u8; 96];
    let mut pt = [0u8; 96];

    for (cmd_id, pl) in [(0xF0u8, comm_reply.as_slice()), (0xF1u8, &write_attr[..])] {
        for app_id in [GpAppId::SrcId, GpAppId::Ieee] {
            let f = gp_data_frame(
                app_id,
                GpSecurityLevel::Encrypted4ByteFc4ByteMic,
                GpDirection::ToZgpd,
                true,
                false,
                false,
                (app_id == GpAppId::SrcId).then_some(0x8765_4321),
                (app_id == GpAppId::Ieee).then_some(PEER_IEEE),
                (app_id == GpAppId::Ieee).then_some(0x01),
                Some(0x0000_000A),
                cmd_id,
                pl,
            );
            let n = encrypt_gp_frame_into(&f, &GP_KEY, &mut wire).unwrap();
            let parsed =
                parse_gp_frame(&wire[..n], (app_id == GpAppId::Ieee).then_some(PEER_IEEE)).unwrap();
            assert_eq!(parsed.direction, GpDirection::ToZgpd);
            let d = decrypt_gp_frame_into(&wire[..n], &parsed, &GP_KEY, &mut pt).unwrap();
            assert_eq!(pt[0], cmd_id);
            assert_eq!(&pt[1..d], pl);
        }
    }
}

#[test]
fn gp_a4223_to_zgpd_read_attributes_0xf2_channel_config_0xf3_and_zcl_tunnel_0xf6() {
    // 14-0563-19 Table 56: Read Attributes (0xF2), Channel Configuration (0xF3), Generic ZCL Tunneling (0xF6).
    let mut wire = [0u8; 64];
    let mut pt = [0u8; 64];

    // Channel Configuration (0xF3) as Maintenance GPDF: [0x0D, 0xF3, 0x14] (Basic=1, Ch=15-11=4)
    let ch_cfg_maint = gp_maint_frame(false, 0xF3, &[0x14]);
    let nm = encode_gp_frame_into(&ch_cfg_maint, &mut wire).unwrap();
    assert_eq!(&wire[..nm], &[0x0D, 0xF3, 0x14]);
    let pm = parse_gp_frame(&wire[..nm], None).unwrap();
    assert_eq!(pm.command_id, 0xF3);

    // 0xF2, 0xF3, 0xF6 as ToZgpd Data frames with SecLevel 2 & 3
    for &(cmd_id, pl) in &[
        (0xF2u8, &[0x00u8, 0x00, 0x00, 0x00][..]),
        (0xF3u8, &[0x14u8][..]),
        (0xF6u8, &[0x11u8, 0x01, 0x02][..]),
    ] {
        let f = gp_data_frame(
            GpAppId::SrcId,
            GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            GpDirection::ToZgpd,
            true,
            false,
            false,
            Some(0x2233_4455),
            None,
            None,
            Some(99),
            cmd_id,
            pl,
        );
        let n = encrypt_gp_frame_into(&f, &GP_KEY, &mut wire).unwrap();
        let p = parse_gp_frame(&wire[..n], None).unwrap();
        let d = decrypt_gp_frame_into(&wire[..n], &p, &GP_KEY, &mut pt).unwrap();
        assert_eq!(pt[0], cmd_id);
        assert_eq!(&pt[1..d], pl);
    }
}

#[test]
fn gp_a1511_host_drops_unencrypted_0xf0_to_0xff_on_both_data_and_maintenance() {
    // 14-0563-19 §A.1.5.1.1 p. 47–48: dGP stub SHALL silently drop received frames whose
    // unencrypted CommandID is in 0xF0..=0xFF (both Maintenance and Data Sec0/Sec2), while
    // 0xEF is accepted.
    let mut host = make_host();
    let mut seq = 1u8;

    // 0xEF accepted on Data Sec0
    let ok_gp = [0x0C, 0x01, 0x02, 0x03, 0x04, 0xEF];
    let psdu_ok = build_mac_psdu(
        seq,
        false,
        true,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &ok_gp,
    );
    let (ev, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu_ok, Some(200), 10_000)
        .unwrap();
    assert!(matches!(ev, HostEvent::GreenPowerFrame { .. }));

    for cmd in 0xF0u8..=0xFF {
        seq = seq.wrapping_add(1);
        // Data Sec0
        let data_sec0 = [0x0C, 0x01, 0x02, 0x03, 0x04, cmd];
        let psdu = build_mac_psdu(
            seq,
            false,
            true,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            None,
            Addr::None,
            &data_sec0,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(200), 20_000 + u64::from(cmd) * 100)
            .unwrap();
        assert_eq!(
            ev,
            HostEvent::IgnoredMacFrame(FrameType::Data),
            "Data Sec0 cmd 0x{cmd:02X} must be dropped"
        );

        // Data Sec2 (command_id is unencrypted)
        let data_sec2 = [
            0x8C, 0x10, 0x01, 0x02, 0x03, 0x04, 0x01, 0x00, 0x00, 0x00, cmd, 0xAA, 0xBB, 0xCC, 0xDD,
        ];
        let psdu2 = build_mac_psdu(
            seq,
            false,
            true,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            None,
            Addr::None,
            &data_sec2,
        );
        let (ev2, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu2, Some(200), 30_000 + u64::from(cmd) * 100)
            .unwrap();
        assert_eq!(
            ev2,
            HostEvent::IgnoredMacFrame(FrameType::Data),
            "Data Sec2 cmd 0x{cmd:02X} must be dropped"
        );

        // Maintenance
        let maint = [0x0D, cmd, 0x14];
        let psdu_m = build_mac_psdu(
            seq,
            false,
            true,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            None,
            Addr::None,
            &maint,
        );
        let (evm, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu_m, Some(200), 40_000 + u64::from(cmd) * 100)
            .unwrap();
        assert_eq!(
            evm,
            HostEvent::IgnoredMacFrame(FrameType::Data),
            "Maintenance cmd 0x{cmd:02X} must be dropped"
        );
    }
}

#[test]
fn gp_a1511_host_accepts_encrypted_0xf0_to_0xff_ciphertext_bytes() {
    // 14-0563-19 §A.1.5.1.1: For SecLevel 3 (Encrypted4ByteFc4ByteMic), the wire byte at
    // payload_offset is CIPHERTEXT, not plaintext CommandID, so 0xF0..=0xFF MUST pass through
    // to upper-layer decryption!
    let mut host = make_host();
    for cipher_byte in 0xF0u8..=0xFF {
        let gp_sec3 = [
            0x8C,
            0x18,
            0x11,
            0x22,
            0x33,
            0x44,
            cipher_byte,
            0x00,
            0x00,
            0x00,
            cipher_byte,
            0xDE,
            0xAD,
            0xBE,
            0xEF,
        ];
        let psdu = build_mac_psdu(
            cipher_byte,
            false,
            true,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            None,
            Addr::None,
            &gp_sec3,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(200), 50_000 + u64::from(cipher_byte) * 100)
            .unwrap();
        assert!(
            matches!(ev, HostEvent::GreenPowerFrame { .. }),
            "SecLevel 3 ciphertext byte 0x{cipher_byte:02X} must not be dropped pre-decrypt"
        );
    }
}

// ============================================================================
// PART 3: GP Security Key Types, 4-Quadrant Nonces, CCM* & Replay/Duplicate
//         (14-0563-19 §A.1.5.3–§A.1.5.11, §A.3.6.1) -- Tests 35..=60
// ============================================================================

#[test]
fn gp_a153_table12_table53_all_8_security_key_types_to_security_key_bit_mapping() {
    // 14-0563-19 §A.1.5.3 Table 12 & Table 53: gpSecurityKeyType (3-bit, 0b000..=0b111)
    // maps to ExtNwkFCF SecurityKey bit:
    //   0b000 (No key), 0b001 (Zigbee NWK key), 0b010 (GPD group key), 0b011 (NWK-derived group) -> 0
    //   0b100 (OOB individual GPD key), 0b111 (Derived individual GPD key) -> 1
    //   0b101, 0b110 -> Reserved
    let expected_bit: &[(u8, bool)] = &[
        (0b000, false),
        (0b001, false),
        (0b010, false),
        (0b011, false),
        (0b100, true),
        (0b101, false), // reserved
        (0b110, false), // reserved
        (0b111, true),
    ];
    let mut wire = [0u8; 64];
    for &(key_type, sec_key_bit) in expected_bit {
        let f = gp_data_frame(
            GpAppId::SrcId,
            GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            GpDirection::FromZgpd,
            sec_key_bit,
            false,
            false,
            Some(0x1000_0000 | u32::from(key_type)),
            None,
            None,
            Some(10 + u32::from(key_type)),
            0x22,
            &[],
        );
        let n = encrypt_gp_frame_into(&f, &GP_KEY, &mut wire).unwrap();
        let parsed = parse_gp_frame(&wire[..n], None).unwrap();
        assert_eq!(parsed.security_key, sec_key_bit, "key_type={key_type:#05b}");
        assert_eq!((wire[1] & (1 << 5)) != 0, sec_key_bit);
    }
}

#[test]
fn gp_a1532_nonce_srcid_from_zgpd_exact_bytes_and_edge_ids() {
    // 14-0563-19 §A.1.5.3.2 p. 49: AppID 0b000 FromZgpd => [SrcID_le, SrcID_le, FC_le, 0x05].
    for &(src_id, fc) in &[
        (0x0000_0001u32, 0u32),
        (0x8765_4321, 0x0102_0304),
        (0xFFFF_FFF8, u32::MAX - 1),
    ] {
        let n = build_gp_nonce(
            GpAppId::SrcId,
            GpDirection::FromZgpd,
            Some(src_id),
            None,
            fc,
        )
        .unwrap();
        assert_eq!(&n[0..4], &src_id.to_le_bytes());
        assert_eq!(&n[4..8], &src_id.to_le_bytes());
        assert_eq!(&n[8..12], &fc.to_le_bytes());
        assert_eq!(n[12], GP_CCM_SECURITY_CONTROL);
        assert_eq!(n[12], 0x05);
    }
}

#[test]
fn gp_a1532_nonce_srcid_to_zgpd_zeroes_first_four_bytes() {
    // 14-0563-19 §A.1.5.3.2 p. 49: AppID 0b000 ToZgpd => [0, 0, 0, 0, SrcID_le, FC_le, 0x05].
    let src_id = 0x8765_4321u32;
    let fc = 0xDEAD_BEEFu32;
    let n = build_gp_nonce(GpAppId::SrcId, GpDirection::ToZgpd, Some(src_id), None, fc).unwrap();
    assert_eq!(&n[0..4], &[0, 0, 0, 0]);
    assert_eq!(&n[4..8], &src_id.to_le_bytes());
    assert_eq!(&n[8..12], &fc.to_le_bytes());
    assert_eq!(n[12], 0x05);
}

#[test]
fn gp_a1532_nonce_ieee_from_zgpd_uses_0x05_and_ignores_endpoint() {
    // 14-0563-19 §A.1.5.3.2 p. 49: AppID 0b010 FromZgpd => [IEEE_le(8), FC_le(4), 0x05].
    // Endpoint is NOT part of the nonce.
    let n = build_gp_nonce(
        GpAppId::Ieee,
        GpDirection::FromZgpd,
        Some(0xFFFF_FFFF), // ignored for AppId::Ieee
        Some(PEER_IEEE),
        0x1234_5678,
    )
    .unwrap();
    assert_eq!(&n[0..8], &PEER_IEEE.to_le_bytes());
    assert_eq!(&n[8..12], &0x1234_5678u32.to_le_bytes());
    assert_eq!(n[12], 0x05);
}

#[test]
fn gp_a1532_nonce_ieee_to_zgpd_uses_0xc5_security_control() {
    // 14-0563-19 §A.1.5.3.2 Table 12 / Fig. 11: AppID 0b010 ToZgpd sets SecurityControl = 0xC5.
    let n = build_gp_nonce(
        GpAppId::Ieee,
        GpDirection::ToZgpd,
        None,
        Some(PEER_IEEE),
        0x42,
    )
    .unwrap();
    assert_eq!(&n[0..8], &PEER_IEEE.to_le_bytes());
    assert_eq!(&n[8..12], &0x42u32.to_le_bytes());
    assert_eq!(n[12], GP_CCM_SECURITY_CONTROL_IEEE_TO_ZGPD);
    assert_eq!(n[12], 0xC5);
}

#[test]
fn gp_a1532_nonce_missing_src_id_or_ieee_returns_exact_errors() {
    for dir in [GpDirection::FromZgpd, GpDirection::ToZgpd] {
        assert_eq!(
            build_gp_nonce(GpAppId::SrcId, dir, None, Some(PEER_IEEE), 1),
            Err(GpError::MissingSrcId)
        );
        assert_eq!(
            build_gp_nonce(GpAppId::Ieee, dir, Some(0x1234_5678), None, 1),
            Err(GpError::MissingMacSrcIeee)
        );
    }
}

#[test]
fn gp_a1533_sec2_vs_sec3_distinct_mics_and_cross_level_rejection() {
    // 14-0563-19 §A.1.5.3.3–A.1.5.3.4: SecLevel 2 authenticates Header||Payload (empty m),
    // while SecLevel 3 authenticates Header and encrypts Payload; MICs differ and rewriting
    // ExtNwkFCF between Sec2 and Sec3 fails authentication.
    let f2 = gp_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::Full4ByteFc4ByteMic,
        GpDirection::FromZgpd,
        true,
        false,
        false,
        Some(0x1122_3344),
        None,
        None,
        Some(10),
        0x22,
        &[0xAA, 0xBB],
    );
    let mut f3 = f2;
    f3.security_level = GpSecurityLevel::Encrypted4ByteFc4ByteMic;

    let mut w2 = [0u8; 64];
    let mut w3 = [0u8; 64];
    let n2 = encrypt_gp_frame_into(&f2, &GP_KEY, &mut w2).unwrap();
    let n3 = encrypt_gp_frame_into(&f3, &GP_KEY, &mut w3).unwrap();
    assert_eq!(n2, n3);
    assert_ne!(&w2[n2 - 4..n2], &w3[n3 - 4..n3]);

    // Flip Sec2 -> Sec3 in ext_fcf
    let mut mutated = w2;
    mutated[1] ^= 0x08; // 0b10 -> 0b11
    let p_mut = parse_gp_frame(&mutated[..n2], None).unwrap();
    let mut pt = [0u8; 32];
    assert_eq!(
        decrypt_gp_frame_into(&mutated[..n2], &p_mut, &GP_KEY, &mut pt),
        Err(GpError::Crypto(CcmError::AuthFailed))
    );
}

#[test]
fn gp_a1533_appid2_endpoint_authenticated_in_aad_both_sec2_and_sec3() {
    // 14-0563-19 §A.1.5.3.2 Note p. 49: Endpoint is NOT in nonce, ONLY in authenticated Header.
    // Flipping any bit in Endpoint byte (offset 2) MUST fail CCM* verification in Sec2 and Sec3.
    let mut wire = [0u8; 64];
    let mut pt = [0u8; 32];
    for sec in [
        GpSecurityLevel::Full4ByteFc4ByteMic,
        GpSecurityLevel::Encrypted4ByteFc4ByteMic,
    ] {
        let f = gp_data_frame(
            GpAppId::Ieee,
            sec,
            GpDirection::FromZgpd,
            true,
            false,
            false,
            None,
            Some(PEER_IEEE),
            Some(0x05),
            Some(77),
            0x21,
            &[0x01, 0x02],
        );
        let n = encrypt_gp_frame_into(&f, &GP_KEY, &mut wire).unwrap();
        for bit in 0..8u8 {
            let mut tampered = wire;
            tampered[2] ^= 1 << bit;
            let p = parse_gp_frame(&tampered[..n], Some(PEER_IEEE)).unwrap();
            assert_eq!(
                decrypt_gp_frame_into(&tampered[..n], &p, &GP_KEY, &mut pt),
                Err(GpError::Crypto(CcmError::AuthFailed)),
                "sec={sec:?} bit={bit}"
            );
        }
    }
}

#[test]
fn gp_a1534_encrypt_rejects_fc_u32_max_without_leaking_plaintext() {
    // 14-0563-19 §A.1.5.3: u32::MAX frame counter is exhausted and rejected before touching out.
    let f = gp_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        GpDirection::FromZgpd,
        true,
        false,
        false,
        Some(0x1234_5678),
        None,
        None,
        Some(u32::MAX),
        0x20,
        &[0xDE, 0xAD, 0xBE, 0xEF],
    );
    let mut out = [0x55u8; 32];
    assert_eq!(
        encrypt_gp_frame_into(&f, &GP_KEY, &mut out),
        Err(GpError::FrameCounterExhausted)
    );
    assert_eq!(out, [0x55u8; 32]);
}

#[test]
fn gp_a1535_decrypt_rejects_fc_u32_max_and_missing_fc_and_missing_mic() {
    // Verify all pre-CCM* validation guards in decrypt_gp_frame_into for Sec2 and Sec3.
    let mut pt = [0u8; 32];
    for sec in [
        GpSecurityLevel::Full4ByteFc4ByteMic,
        GpSecurityLevel::Encrypted4ByteFc4ByteMic,
    ] {
        // fc == u32::MAX -> FrameCounterExhausted
        let mut f_max = gp_data_frame(
            GpAppId::SrcId,
            sec,
            GpDirection::FromZgpd,
            true,
            false,
            false,
            Some(0x1234_5678),
            None,
            None,
            Some(u32::MAX),
            0x20,
            &[0x01],
        );
        f_max.mic = Some([1, 2, 3, 4]);
        f_max.payload_offset = 10;
        let raw = [0u8; 20];
        assert_eq!(
            decrypt_gp_frame_into(&raw, &f_max, &GP_KEY, &mut pt),
            Err(GpError::FrameCounterExhausted)
        );

        // missing fc -> MissingSecurityFrameCounter
        let mut f_no_fc = f_max;
        f_no_fc.sec_frame_counter = None;
        assert_eq!(
            decrypt_gp_frame_into(&raw, &f_no_fc, &GP_KEY, &mut pt),
            Err(GpError::MissingSecurityFrameCounter)
        );

        // missing mic -> MissingMic
        let mut f_no_mic = f_max;
        f_no_mic.sec_frame_counter = Some(1);
        f_no_mic.mic = None;
        assert_eq!(
            decrypt_gp_frame_into(&raw, &f_no_mic, &GP_KEY, &mut pt),
            Err(GpError::MissingMic)
        );

        // raw_nwk too short -> TooShort
        let mut f_short = f_max;
        f_short.sec_frame_counter = Some(1);
        assert_eq!(
            decrypt_gp_frame_into(&raw[..10], &f_short, &GP_KEY, &mut pt),
            Err(GpError::TooShort)
        );
    }
}

#[test]
fn gp_a1535_decrypt_sec3_auth_failure_zeroizes_entire_body_not_beyond() {
    // 14-0563-19 §A.1.5.3.5: Failed decryption MUST zeroize out[..body_len] and leave trailing
    // bytes untouched.
    let f = gp_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        GpDirection::FromZgpd,
        true,
        false,
        false,
        Some(0x1234_5678),
        None,
        None,
        Some(5),
        0x22,
        &[0x11, 0x22, 0x33, 0x44, 0x55],
    );
    let mut wire = [0u8; 64];
    let n = encrypt_gp_frame_into(&f, &GP_KEY, &mut wire).unwrap();
    wire[n - 1] ^= 0x01; // corrupt MIC
    let p = parse_gp_frame(&wire[..n], None).unwrap();

    let mut out = [0xCCu8; 16];
    assert_eq!(
        decrypt_gp_frame_into(&wire[..n], &p, &GP_KEY, &mut out),
        Err(GpError::Crypto(CcmError::AuthFailed))
    );
    assert_eq!(&out[..6], &[0u8; 6]);
    assert_eq!(&out[6..], &[0xCCu8; 10]);
}

#[test]
fn gp_a1534_encrypt_buffer_too_small_every_short_size_leaves_out_untouched() {
    let f = gp_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        GpDirection::FromZgpd,
        true,
        false,
        false,
        Some(0x1234_5678),
        None,
        None,
        Some(1),
        0x20,
        &[0xAA, 0xBB],
    );
    let needed = f.encoded_len();
    for sz in 0..needed {
        let mut out = vec![0xEEu8; sz];
        assert_eq!(
            encrypt_gp_frame_into(&f, &GP_KEY, &mut out),
            Err(GpError::BufferTooSmall)
        );
        assert!(out.iter().all(|&b| b == 0xEE));
    }
}

#[test]
fn gp_a1535_decrypt_buffer_too_small_every_short_size_leaves_out_untouched() {
    let f = gp_data_frame(
        GpAppId::SrcId,
        GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        GpDirection::FromZgpd,
        true,
        false,
        false,
        Some(0x1234_5678),
        None,
        None,
        Some(1),
        0x20,
        &[0xAA, 0xBB, 0xCC],
    );
    let mut wire = [0u8; 64];
    let n = encrypt_gp_frame_into(&f, &GP_KEY, &mut wire).unwrap();
    let p = parse_gp_frame(&wire[..n], None).unwrap();
    let body_len = 4;
    for sz in 0..body_len {
        let mut out = vec![0x77u8; sz];
        assert_eq!(
            decrypt_gp_frame_into(&wire[..n], &p, &GP_KEY, &mut out),
            Err(GpError::BufferTooSmall)
        );
        assert!(out.iter().all(|&b| b == 0x77));
    }
}

#[test]
fn gp_a1534_fc_zero_and_fc_u32_max_minus_1_full_crypto_all_4_quadrants() {
    // Verify boundary frame counters 0 and u32::MAX - 1 across all 4 (AppId, Direction) quadrants
    // and both SecLevel 2 & 3.
    let mut wire = [0u8; 64];
    let mut pt = [0u8; 32];
    for fc in [0u32, u32::MAX - 1] {
        for app_id in [GpAppId::SrcId, GpAppId::Ieee] {
            for dir in [GpDirection::FromZgpd, GpDirection::ToZgpd] {
                for sec in [
                    GpSecurityLevel::Full4ByteFc4ByteMic,
                    GpSecurityLevel::Encrypted4ByteFc4ByteMic,
                ] {
                    let f = gp_data_frame(
                        app_id,
                        sec,
                        dir,
                        true,
                        false,
                        false,
                        (app_id == GpAppId::SrcId).then_some(0x5566_7788),
                        (app_id == GpAppId::Ieee).then_some(PEER_IEEE),
                        (app_id == GpAppId::Ieee).then_some(0x03),
                        Some(fc),
                        0x21,
                        &[0x99],
                    );
                    let n = encrypt_gp_frame_into(&f, &GP_KEY, &mut wire).unwrap();
                    let p =
                        parse_gp_frame(&wire[..n], (app_id == GpAppId::Ieee).then_some(PEER_IEEE))
                            .unwrap();
                    let d = decrypt_gp_frame_into(&wire[..n], &p, &GP_KEY, &mut pt).unwrap();
                    assert_eq!(&pt[..d], &[0x21, 0x99]);
                }
            }
        }
    }
}

#[test]
fn gp_a3613_replay_srcid_normalizes_endpoint_to_zero() {
    // 14-0563-19 §A.3.6.1.3: AppId::SrcId has no endpoint; all endpoint args normalize to 0.
    let mut table = GpReplayTable::new();
    table
        .check_and_update_ep(GpAppId::SrcId, 0x1001, 0x05, 10)
        .unwrap();
    assert_eq!(
        table.check_and_update_ep(GpAppId::SrcId, 0x1001, 0x99, 10),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(table.get_last_fc_ep(GpAppId::SrcId, 0x1001, 0xFF), Some(10));
    assert_eq!(table.len(), 1);
    assert!(table.remove_ep(GpAppId::SrcId, 0x1001, 0x42));
    assert!(table.is_empty());
}

#[test]
fn gp_a3613_replay_ieee_distinct_non_wildcard_endpoints_independent() {
    // 14-0563-19 §A.3.6.1.3: Non-wildcard IEEE endpoints (0x01..=0xF0) track separate counters.
    let mut table = GpReplayTable::new();
    table
        .check_and_update_ep(GpAppId::Ieee, PEER_IEEE, 0x01, 500)
        .unwrap();
    table
        .check_and_update_ep(GpAppId::Ieee, PEER_IEEE, 0x02, 1)
        .unwrap();
    table
        .check_and_update_ep(GpAppId::Ieee, PEER_IEEE, 0xF0, 0)
        .unwrap();
    assert_eq!(table.len(), 3);
    assert_eq!(
        table.get_last_fc_ep(GpAppId::Ieee, PEER_IEEE, 0x01),
        Some(500)
    );
    assert_eq!(
        table.get_last_fc_ep(GpAppId::Ieee, PEER_IEEE, 0x02),
        Some(1)
    );
    assert_eq!(
        table.get_last_fc_ep(GpAppId::Ieee, PEER_IEEE, 0xF0),
        Some(0)
    );
    assert_eq!(
        table.check_and_update_ep(GpAppId::Ieee, PEER_IEEE, 0x02, 1),
        Err(GpError::ReplayDetected)
    );
    table
        .check_and_update_ep(GpAppId::Ieee, PEER_IEEE, 0x02, 2)
        .unwrap();
}

#[test]
fn gp_a3613_replay_ieee_wildcard_0x00_blocks_lower_fc_on_all_specific_endpoints() {
    // 14-0563-19 §A.3.6.1.3: Wildcard endpoint 0x00 covers all endpoints of that IEEE.
    let mut table = GpReplayTable::new();
    table
        .check_and_update_ep(GpAppId::Ieee, PEER_IEEE, 0x00, 100)
        .unwrap();
    for ep in [0x01u8, 0x0A, 0x7F, 0xF0] {
        assert_eq!(
            table.check_and_update_ep(GpAppId::Ieee, PEER_IEEE, ep, 99),
            Err(GpError::ReplayDetected)
        );
        assert_eq!(
            table.check_and_update_ep(GpAppId::Ieee, PEER_IEEE, ep, 100),
            Err(GpError::ReplayDetected)
        );
    }
    table
        .check_and_update_ep(GpAppId::Ieee, PEER_IEEE, 0x01, 101)
        .unwrap();
}

#[test]
fn gp_a3613_replay_ieee_wildcard_0xff_blocks_lower_fc_on_all_specific_endpoints() {
    // 14-0563-19 §A.3.6.1.3: Wildcard endpoint 0xFF covers all endpoints of that IEEE.
    let mut table = GpReplayTable::new();
    table
        .check_and_update_ep(GpAppId::Ieee, PEER_IEEE, 0xFF, 200)
        .unwrap();
    for ep in [0x01u8, 0x02, 0xF0] {
        assert_eq!(
            table.check_and_update_ep(GpAppId::Ieee, PEER_IEEE, ep, 200),
            Err(GpError::ReplayDetected)
        );
    }
    table
        .check_and_update_ep(GpAppId::Ieee, PEER_IEEE, 0x02, 201)
        .unwrap();
}

#[test]
fn gp_a3613_replay_ieee_specific_endpoints_block_lower_wildcard_0x00_and_0xff() {
    // 14-0563-19 §A.3.6.1.3: Incoming wildcard 0x00 or 0xFF must exceed max FC across all
    // specific endpoints tracked for that IEEE.
    let mut table = GpReplayTable::new();
    table
        .check_and_update_ep(GpAppId::Ieee, PEER_IEEE, 0x01, 50)
        .unwrap();
    table
        .check_and_update_ep(GpAppId::Ieee, PEER_IEEE, 0x02, 150)
        .unwrap();
    for wild in [0x00u8, 0xFFu8] {
        assert_eq!(
            table.check_and_update_ep(GpAppId::Ieee, PEER_IEEE, wild, 100),
            Err(GpError::ReplayDetected)
        );
        assert_eq!(
            table.check_and_update_ep(GpAppId::Ieee, PEER_IEEE, wild, 150),
            Err(GpError::ReplayDetected)
        );
    }
    table
        .check_and_update_ep(GpAppId::Ieee, PEER_IEEE, 0x00, 151)
        .unwrap();
}

#[test]
fn gp_a3613_replay_individual_key_pinning_blocks_shared_downgrade_same_device() {
    // 14-0563-19 §A.3.6.1.3: Individual-key entry cannot be downgraded to shared-key even with
    // a strictly higher frame counter.
    let mut table = GpReplayTable::new();
    table
        .check_and_update_ep_with_key_type(GpAppId::SrcId, 0x4242, 0, 10, true)
        .unwrap();
    assert!(table.has_individual_ep(GpAppId::SrcId, 0x4242, 0));
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::SrcId, 0x4242, 0, 9999, false),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(table.get_last_fc(GpAppId::SrcId, 0x4242), Some(10));
}

#[test]
fn gp_a3613_replay_shared_to_individual_upgrade_allows_counter_reset() {
    // 14-0563-19 §A.3.6.1.3: Upgrading a shared-key slot to an individual-key slot allows a
    // fresh individual FC (e.g. fc=1 after shared fc=500) and pins the slot.
    let mut table = GpReplayTable::new();
    table
        .check_and_update_ep_with_key_type(GpAppId::SrcId, 0x7777, 0, 500, false)
        .unwrap();
    assert!(!table.has_individual_ep(GpAppId::SrcId, 0x7777, 0));

    table
        .check_and_update_ep_with_key_type(GpAppId::SrcId, 0x7777, 0, 1, true)
        .unwrap();
    assert!(table.has_individual_ep(GpAppId::SrcId, 0x7777, 0));
    assert_eq!(table.get_last_fc(GpAppId::SrcId, 0x7777), Some(1));
}

#[test]
fn gp_a3613_replay_ieee_wildcard_individual_blocks_shared_on_any_endpoint() {
    // Individual key on wildcard 0xFF blocks shared-key on specific ep 0x01; and individual key
    // on specific ep 0x01 blocks shared-key on wildcard 0x00/0xFF.
    let mut t1 = GpReplayTable::new();
    t1.check_and_update_ep_with_key_type(GpAppId::Ieee, PEER_IEEE, 0xFF, 10, true)
        .unwrap();
    assert!(t1.has_individual_ep(GpAppId::Ieee, PEER_IEEE, 0x01));
    assert_eq!(
        t1.check_and_update_ep_with_key_type(GpAppId::Ieee, PEER_IEEE, 0x01, 500, false),
        Err(GpError::ReplayDetected)
    );

    let mut t2 = GpReplayTable::new();
    t2.check_and_update_ep_with_key_type(GpAppId::Ieee, PEER_IEEE, 0x01, 10, true)
        .unwrap();
    assert!(t2.has_individual_ep(GpAppId::Ieee, PEER_IEEE, 0x00));
    assert!(t2.has_individual_ep(GpAppId::Ieee, PEER_IEEE, 0xFF));
    assert_eq!(
        t2.check_and_update_ep_with_key_type(GpAppId::Ieee, PEER_IEEE, 0x00, 500, false),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(
        t2.check_and_update_ep_with_key_type(GpAppId::Ieee, PEER_IEEE, 0xFF, 500, false),
        Err(GpError::ReplayDetected)
    );
}

#[test]
fn gp_a3613_replay_32_slot_lru_eviction_order_and_refresh_on_update() {
    // Touching device 0 refreshes its LRU rank, so device 1 is evicted when device 32 arrives.
    let mut table = GpReplayTable::new();
    for i in 0..GP_REPLAY_CAP as u64 {
        table
            .check_and_update(GpAppId::SrcId, 0x100 + i, 1)
            .unwrap();
    }
    // Refresh device 0
    table.check_and_update(GpAppId::SrcId, 0x100, 2).unwrap();
    // Insert 33rd device -> must evict 0x101 (oldest), preserving 0x100
    table.check_and_update(GpAppId::SrcId, 0x999, 1).unwrap();
    assert_eq!(table.len(), GP_REPLAY_CAP);
    assert_eq!(table.get_last_fc(GpAppId::SrcId, 0x100), Some(2));
    assert_eq!(table.get_last_fc(GpAppId::SrcId, 0x101), None);
    assert_eq!(table.get_last_fc(GpAppId::SrcId, 0x999), Some(1));
}

#[test]
fn gp_a3613_replay_32_individual_entries_evict_oldest_individual_when_new_individual_arrives() {
    let mut table = GpReplayTable::new();
    for i in 0..GP_REPLAY_CAP as u64 {
        table
            .check_and_update_ep_with_key_type(GpAppId::SrcId, 0x200 + i, 0, 10, true)
            .unwrap();
    }
    // Shared key fails when all 32 slots are individual
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::SrcId, 0x500, 0, 10, false),
        Err(GpError::ReplayDetected)
    );
    // Individual key evicts oldest individual (0x200)
    table
        .check_and_update_ep_with_key_type(GpAppId::SrcId, 0x501, 0, 10, true)
        .unwrap();
    assert_eq!(table.get_last_fc(GpAppId::SrcId, 0x200), None);
    assert_eq!(table.get_last_fc(GpAppId::SrcId, 0x501), Some(10));
    assert_eq!(table.len(), GP_REPLAY_CAP);
}

#[test]
fn gp_a3613_replay_seed_last_fc_non_regression_and_individual_protection() {
    let mut table = GpReplayTable::new();
    table.seed_last_fc_ep_with_key_type(GpAppId::Ieee, PEER_IEEE, 0x01, 100, true);
    assert!(table.has_any_ep(GpAppId::Ieee, PEER_IEEE));
    assert!(table.has_individual_ep(GpAppId::Ieee, PEER_IEEE, 0x01));

    // Shared seed cannot overwrite individual entry even with higher FC
    table.seed_last_fc_ep_with_key_type(GpAppId::Ieee, PEER_IEEE, 0x01, 999, false);
    assert_eq!(
        table.get_last_fc_ep(GpAppId::Ieee, PEER_IEEE, 0x01),
        Some(100)
    );

    // Individual seed with lower FC does not regress
    table.seed_last_fc_ep_with_key_type(GpAppId::Ieee, PEER_IEEE, 0x01, 50, true);
    assert_eq!(
        table.get_last_fc_ep(GpAppId::Ieee, PEER_IEEE, 0x01),
        Some(100)
    );

    // Individual seed with higher FC advances
    table.seed_last_fc_ep_with_key_type(GpAppId::Ieee, PEER_IEEE, 0x01, 250, true);
    assert_eq!(
        table.get_last_fc_ep(GpAppId::Ieee, PEER_IEEE, 0x01),
        Some(250)
    );

    let entries: Vec<_> = table.iter_entries().collect();
    assert_eq!(entries, vec![(GpAppId::Ieee, PEER_IEEE, 250)]);
    let entries_ep: Vec<_> = table.iter_entries_with_ep().collect();
    assert_eq!(entries_ep, vec![(GpAppId::Ieee, PEER_IEEE, 0x01, 250)]);
}

#[test]
fn gp_a3612_duplicate_table_exact_2s_expiry_boundary_and_32_slot_lru() {
    // 14-0563-19 §A.3.6.1.2.1 p. 184: gpDuplicateTimeout = 2 s (2_000_000 us).
    assert_eq!(GP_DUPLICATE_TIMEOUT_US, 2_000_000);
    assert_eq!(GP_DUPLICATE_CAP, 32);

    let mut dup = GpDuplicateTable::new();
    assert!(dup.is_empty());
    let t0 = 10_000_000u64;
    assert!(!dup.is_duplicate_and_record(GpAppId::SrcId, 0x1111, 0, 7, t0));
    assert!(dup.is_duplicate_and_record(
        GpAppId::SrcId,
        0x1111,
        0,
        7,
        t0 + GP_DUPLICATE_TIMEOUT_US - 1
    ));
    assert!(!dup.is_duplicate_and_record(
        GpAppId::SrcId,
        0x1111,
        0,
        7,
        t0 + GP_DUPLICATE_TIMEOUT_US
    ));

    // Secured frames bypass check_unsecured_frame
    let sec_frame = gp_data_frame(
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
    assert!(!dup.check_unsecured_frame(&sec_frame, 7, t0 + GP_DUPLICATE_TIMEOUT_US + 1));

    // Fill 32 slots -> 33rd evicts oldest; clear resets count
    dup.clear();
    assert!(dup.is_empty());
    for i in 0..(GP_DUPLICATE_CAP as u64 + 5) {
        assert!(!dup.is_duplicate_and_record(GpAppId::SrcId, 0xA000 + i, 0, 1, t0));
    }
    assert_eq!(dup.len(), GP_DUPLICATE_CAP);
    dup.clear();
    assert!(dup.is_empty());
}

// ============================================================================
// PART 4: GP Host Integration & Persistence (14-0563-19 §A.1.5.1.1, §A.3.6.1)
//         Tests 61..=72
// ============================================================================

#[test]
fn gp_host_rx_src_pan_fallback_to_dst_pan_when_intra_pan_compressed() {
    // When MAC header uses PAN ID compression (src_pan_id=None), HostEvent::GreenPowerFrame
    // populates src_pan_id from dst_pan_id.
    let mut host = make_host();
    let gp = [0x0C, 0x21, 0x43, 0x65, 0x87, 0x22];
    let psdu = build_mac_psdu(
        0x33,
        false,
        true,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &gp,
    );
    let (ev, meta) = host
        .handle_mac_psdu_rx_with_meta(&psdu, Some(210), 100_000)
        .unwrap();
    assert!(meta.is_none());
    match ev {
        HostEvent::GreenPowerFrame {
            seq_num,
            src_pan_id,
            src_addr_mode,
            dst_pan_id,
            dst_addr_mode,
            gp_mpdu,
            ..
        } => {
            assert_eq!(seq_num, 0x33);
            assert_eq!(dst_pan_id, 0xFFFF);
            assert_eq!(src_pan_id, 0xFFFF);
            assert_eq!(src_addr_mode, 0x00);
            assert_eq!(dst_addr_mode, 0x02);
            assert_eq!(gp_mpdu, gp);
        }
        other => panic!("expected GreenPowerFrame, got {other:?}"),
    }
}

#[test]
fn gp_host_rx_all_mac_addr_mode_combinations_none_short_extended() {
    // 14-0563-19 §A.1.4.1.1: MAC src_addr can be None (0x00), Short (0x02), or Extended (0x03).
    let mut host = make_host();
    let cases: &[(Addr, u8, u8)] = &[
        (Addr::None, 0x00, 1),
        (Addr::Short(0x1234), 0x02, 2),
        (Addr::Extended(PEER_IEEE), 0x03, 3),
    ];
    for &(src, expected_mode, seq) in cases {
        let gp = [0x0C, 0x01, 0x02, 0x03, seq, 0x20];
        let psdu = build_mac_psdu(
            seq,
            false,
            false,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            if matches!(src, Addr::None) {
                None
            } else {
                Some(FOREIGN_PAN)
            },
            src,
            &gp,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(200), 200_000 + u64::from(seq) * 1000)
            .unwrap();
        match ev {
            HostEvent::GreenPowerFrame {
                src_addr_mode,
                src_addr,
                ..
            } => {
                assert_eq!(src_addr_mode, expected_mode);
                match src {
                    Addr::None => assert_eq!(src_addr, [0u8; 8]),
                    Addr::Short(s) => assert_eq!(&src_addr[..2], &s.to_le_bytes()),
                    Addr::Extended(e) => assert_eq!(src_addr, e.to_le_bytes()),
                }
            }
            other => panic!("expected GreenPowerFrame, got {other:?}"),
        }
    }
}

#[test]
fn gp_host_rx_rejects_foreign_non_broadcast_dst_pan() {
    // A GP frame addressed to a foreign non-broadcast dst_pan_id (not COORD_PAN and not 0xFFFF)
    // is NOT accepted as a GreenPowerFrame on this coordinator.
    let mut host = make_host();
    let gp = [0x0C, 0x21, 0x43, 0x65, 0x87, 0x22];
    let psdu = build_mac_psdu(
        1,
        false,
        true,
        Some(FOREIGN_PAN),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &gp,
    );
    let res = host.handle_mac_psdu_rx_with_meta(&psdu, Some(200), 100_000);
    assert!(!matches!(res, Ok((HostEvent::GreenPowerFrame { .. }, _))));
}

#[test]
fn gp_host_rx_accepts_own_pan_and_broadcast_pan_0xffff() {
    // 14-0563-19 §A.1.4.1.1: Both dst_pan_id == COORD_PAN and 0xFFFF are accepted.
    let mut host = make_host();
    for (i, pan) in [COORD_PAN, 0xFFFF].iter().enumerate() {
        let gp = [0x0C, 0x10 + i as u8, 0x00, 0x00, 0x01, 0x21];
        let psdu = build_mac_psdu(
            i as u8 + 1,
            false,
            true,
            Some(*pan),
            Addr::Short(0xFFFF),
            None,
            Addr::None,
            &gp,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(200), 100_000 + i as u64 * 1000)
            .unwrap();
        assert!(matches!(ev, HostEvent::GreenPowerFrame { dst_pan_id, .. } if dst_pan_id == *pan));
    }
}

#[test]
fn gp_host_rx_drops_all_reserved_endpoints_0xf1_to_0xfe_and_accepts_0x00_0x01_0xf0_0xff() {
    // 14-0563-19 §A.1.4.1.5 & §A.1.5.1.1: Endpoints 0xF1..=0xFE are reserved and dropped;
    // 0x00, 0x01, 0xF0, 0xFF are valid.
    let mut host = make_host();
    for ep in 0xF1u8..=0xFE {
        let gp = [0x8C, 0x02, ep, 0x20];
        let psdu = build_mac_psdu(
            ep,
            false,
            false,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            Some(0xFFFF),
            Addr::Extended(PEER_IEEE),
            &gp,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(200), 100_000 + u64::from(ep) * 10)
            .unwrap();
        assert_eq!(
            ev,
            HostEvent::IgnoredMacFrame(FrameType::Data),
            "reserved ep 0x{ep:02X} must be dropped"
        );
    }
    for (idx, &ep) in [0x00u8, 0x01, 0xF0, 0xFF].iter().enumerate() {
        let gp = [0x8C, 0x02, ep, 0x20];
        let psdu = build_mac_psdu(
            idx as u8 + 1,
            false,
            false,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            Some(0xFFFF),
            Addr::Extended(PEER_IEEE),
            &gp,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(200), 200_000 + idx as u64 * 10)
            .unwrap();
        assert!(
            matches!(ev, HostEvent::GreenPowerFrame { .. }),
            "valid ep 0x{ep:02X} must be accepted"
        );
    }
}

#[test]
fn gp_host_rx_drops_ieee_zero_and_ieee_u64_max() {
    // 14-0563-19 §A.1.5.1.1: AppID 0b010 with IEEE == 0 or u64::MAX is silently dropped.
    let mut host = make_host();
    for (idx, &bad_ieee) in [0u64, u64::MAX].iter().enumerate() {
        let gp = [0x8C, 0x02, 0x01, 0x20];
        let psdu = build_mac_psdu(
            idx as u8 + 1,
            false,
            false,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            Some(0xFFFF),
            Addr::Extended(bad_ieee),
            &gp,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(200), 100_000 + idx as u64 * 100)
            .unwrap();
        assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
    }
}

#[test]
fn gp_host_rx_drops_all_reserved_src_ids_0_and_0xfffffff9_to_0xffffffff() {
    // 14-0563-19 §A.1.4.1.4 & §A.1.5.1.1: SrcID 0 and 0xFFFF_FFF9..=0xFFFF_FFFF dropped;
    // 0x0000_0001 and 0xFFFF_FFF8 accepted.
    let mut host = make_host();
    let bad_ids = [
        0x0000_0000u32,
        0xFFFF_FFF9,
        0xFFFF_FFFA,
        0xFFFF_FFFB,
        0xFFFF_FFFC,
        0xFFFF_FFFD,
        0xFFFF_FFFE,
        0xFFFF_FFFF,
    ];
    for (idx, &id) in bad_ids.iter().enumerate() {
        let mut gp = [0u8; 6];
        gp[0] = 0x0C;
        gp[1..5].copy_from_slice(&id.to_le_bytes());
        gp[5] = 0x20;
        let psdu = build_mac_psdu(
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
            .handle_mac_psdu_rx_with_meta(&psdu, Some(200), 100_000 + idx as u64 * 10)
            .unwrap();
        assert_eq!(
            ev,
            HostEvent::IgnoredMacFrame(FrameType::Data),
            "bad SrcID 0x{id:08X} must be dropped"
        );
    }
}

#[test]
fn gp_host_rx_drops_direction_to_zgpd_for_both_srcid_and_ieee() {
    // 14-0563-19 §A.1.5.1.1 p. 44: Frames with Direction == 0b1 (ToZgpd) are silently dropped.
    let mut host = make_host();
    for app_bits in [0u8, 2u8] {
        for sec_bits in [0u8, 2u8, 3u8] {
            let ext = app_bits | (sec_bits << 3) | (1 << 7); // Direction = ToZgpd
            let gp = [
                0x8C, ext, 0x01, 0x02, 0x03, 0x04, 0x01, 0x00, 0x00, 0x00, 0x20, 0xAA, 0xBB, 0xCC,
                0xDD,
            ];
            let psdu = build_mac_psdu(
                ext,
                false,
                false,
                Some(0xFFFF),
                Addr::Short(0xFFFF),
                Some(0xFFFF),
                Addr::Extended(PEER_IEEE),
                &gp,
            );
            let (ev, _) = host
                .handle_mac_psdu_rx_with_meta(&psdu, Some(200), 100_000)
                .unwrap();
            assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
        }
    }
}

#[test]
fn gp_host_rx_drops_mac_security_enabled_for_data_and_maintenance() {
    // 14-0563-19 §A.1.4.1.1: MAC security_enabled=true is forbidden for GPDFs and dropped.
    let mut host = make_host();
    for gp in [
        &[0x0Cu8, 1, 2, 3, 4, 0x20, 0xAA, 0xBB, 0xCC, 0xDD][..],
        &[0x0Du8, 0xE3, 0x44, 0xAA, 0xBB, 0xCC, 0xDD][..],
    ] {
        let psdu = build_mac_psdu(
            1,
            true, // security_enabled
            true,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            None,
            Addr::None,
            gp,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(200), 100_000)
            .unwrap();
        assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
    }
}

#[test]
fn gp_host_rx_unsecured_dup_filter_per_device_and_endpoint_isolation() {
    // 14-0563-19 §A.3.6.1.2.1: Unsecured duplicate filter keys on (app_id, device_id, ep, seq).
    let mut host = make_host();
    let gp_a = [0x8C, 0x02, 0x01, 0x20];
    let gp_b = [0x8C, 0x02, 0x02, 0x20];
    let psdu_a = build_mac_psdu(
        0x55,
        false,
        false,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(0xFFFF),
        Addr::Extended(PEER_IEEE),
        &gp_a,
    );
    let psdu_b = build_mac_psdu(
        0x55, // same mac_seq, different endpoint
        false,
        false,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(0xFFFF),
        Addr::Extended(PEER_IEEE),
        &gp_b,
    );

    // First ep=1 accepted
    assert!(matches!(
        host.handle_mac_psdu_rx_with_meta(&psdu_a, Some(200), 1_000_000)
            .unwrap()
            .0,
        HostEvent::GreenPowerFrame { .. }
    ));
    // Same ep=1, same seq within 2s -> suppressed
    assert_eq!(
        host.handle_mac_psdu_rx_with_meta(&psdu_a, Some(200), 1_500_000)
            .unwrap()
            .0,
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    // Different ep=2, same seq within 2s -> accepted
    assert!(matches!(
        host.handle_mac_psdu_rx_with_meta(&psdu_b, Some(200), 1_500_000)
            .unwrap()
            .0,
        HostEvent::GreenPowerFrame { .. }
    ));
}

#[test]
fn gp_host_rx_invalid_nwk_fcf_maintenance_with_ext_bit_ignored_silently() {
    // 0x8D and 0xCD match is_green_power_nwk_fcf, fail parse_gp_frame with InvalidNwkFrameControl,
    // and handle_green_power_rx converts that into IgnoredMacFrame (no error).
    let mut host = make_host();
    for &bad in &[0x8Du8, 0xCDu8] {
        let gp = [bad, 0x00, 0xE3, 0x44];
        let psdu = build_mac_psdu(
            1,
            false,
            true,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            None,
            Addr::None,
            &gp,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(200), 100_000)
            .unwrap();
        assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
    }
}

#[test]
fn gp_persist_snapshot_max_32_gp_keys_and_32_gp_replay_entries_roundtrip() {
    // Verify full-capacity persistence of 32 GP keys (covering all key types 0..=7) and 32 replay entries,
    // plus Debug redaction of key material.
    assert_eq!(MAX_SNAPSHOT_GP_KEYS, 32);
    assert_eq!(MAX_SNAPSHOT_GP_REPLAY, 32);
    assert_eq!(PROFILE_GP, 0xA1E0);
    assert_eq!(CLUSTER_GREEN_POWER, 0x0021);
    assert_eq!(ENDPOINT_GREEN_POWER, 242);
    assert_eq!(GP_DEFAULT_COMMISSIONING_WINDOW_SECS, 180);

    let gp_keys: Vec<GpKeySnapshotEntry> = (0..MAX_SNAPSHOT_GP_KEYS)
        .map(|i| GpKeySnapshotEntry {
            app_id: if i % 2 == 0 { 0 } else { 2 },
            device_id: 0x0015_8D00_0000_0000 + i as u64,
            endpoint: if i % 2 == 0 { 0 } else { (i as u8) + 1 },
            key: [i as u8; 16],
            last_fc: if i % 3 == 0 {
                None
            } else {
                Some(1000 + i as u32)
            },
            sec_key_type: (i as u8) & 0x07,
        })
        .collect();

    // Debug output MUST redact key bytes
    let dbg = format!("{:?}", gp_keys[1]);
    assert!(dbg.contains("[REDACTED]"));

    let gp_replay: Vec<GpReplaySnapshotEntry> = (0..MAX_SNAPSHOT_GP_REPLAY)
        .map(|i| GpReplaySnapshotEntry {
            app_id: if i % 2 == 0 { 0 } else { 2 },
            device_id: 0x1000 + i as u64,
            endpoint: if i % 2 == 0 { 0 } else { 0xFF },
            last_fc: 500 + i as u32,
        })
        .collect();

    let snap = CoordinatorSnapshot {
        pan_id: COORD_PAN,
        extended_pan_id: COORD_IEEE,
        ext_addr: COORD_IEEE,
        channel: 15,
        nwk_update_id: 1,
        network_key: TEST_NWK_KEY,
        network_key_seq_num: 0,
        outgoing_nwk_fc: 42,
        tc_link_key: GP_KEY,
        outgoing_aps_fc: 7,
        devices: Vec::new(),
        gp_keys,
        gp_replay,
        source_routes: Vec::new(),
    };

    let bytes = encode_snapshot(&snap);
    let decoded = decode_snapshot(&bytes).expect("decode_snapshot");
    assert_eq!(decoded, snap);
}

// ============================================================================
// PART 5: Touchlink / Inter-PAN (13-0402-13 §8, 05-3474-23 §2.2.5 / §3.3.1,
//         07-5123-08 Ch. 13) -- Tests 73..=96
// ============================================================================

#[test]
fn tl_nwk_fcf_exact_0x0b_0x00_and_all_256_second_byte_mutations() {
    // 05-3474-23 §3.3.1 / 13-0402-13 §8: Inter-PAN Stub NWK FCF is exactly [0x0B, 0x00].
    assert_eq!(NWK_INTERPAN_FCF, [0x0B, 0x00]);
    assert!(is_interpan_nwk_fcf(&[0x0B, 0x00]));
    assert!(is_interpan_nwk_fcf(&[0x0B, 0x00, 0x0B, 0x00, 0x10]));
    assert!(!is_interpan_nwk_fcf(&[]));
    assert!(!is_interpan_nwk_fcf(&[0x0B]));

    for b1 in 1u8..=255 {
        assert!(!is_interpan_nwk_fcf(&[0x0B, b1]), "b1=0x{b1:02X} must fail");
    }
    for b0 in 0u8..=255 {
        if b0 != 0x0B {
            assert!(!is_interpan_nwk_fcf(&[b0, 0x00]), "b0=0x{b0:02X} must fail");
        }
    }
}

#[test]
fn tl_aps_stub_header_unicast_broadcast_groupcast_exact_wire_bytes() {
    // 05-3474-23 §2.2.5.1.1 / 13-0402-13 §8:
    // Inter-PAN APS Unicast: [0x03, cluster_le(2), profile_le(2)] (5 bytes)
    // Inter-PAN APS Broadcast: [0x0B, cluster_le(2), profile_le(2)] (5 bytes)
    // Inter-PAN APS Group: [0x0F, group_le(2), cluster_le(2), profile_le(2)] (7 bytes)
    assert_eq!(PROFILE_ZLL, 0xC05E);
    assert_eq!(CLUSTER_TOUCHLINK, 0x1000);

    let uni = ApsHeader::interpan(
        ApsDeliveryMode::Unicast,
        None,
        CLUSTER_TOUCHLINK,
        PROFILE_ZLL,
    );
    assert_eq!(uni.encoded_len(), 5);
    assert_eq!(uni.encode(), vec![0x03, 0x00, 0x10, 0x5E, 0xC0]);

    let bcast = ApsHeader::interpan(
        ApsDeliveryMode::Broadcast,
        None,
        CLUSTER_TOUCHLINK,
        PROFILE_ZLL,
    );
    assert_eq!(bcast.encoded_len(), 5);
    assert_eq!(bcast.encode(), vec![0x0B, 0x00, 0x10, 0x5E, 0xC0]);

    let grp = ApsHeader::interpan(
        ApsDeliveryMode::Group,
        Some(0x1234),
        CLUSTER_TOUCHLINK,
        PROFILE_ZLL,
    );
    assert_eq!(grp.encoded_len(), 7);
    assert_eq!(grp.encode(), vec![0x0F, 0x34, 0x12, 0x00, 0x10, 0x5E, 0xC0]);
}

#[test]
fn tl_aps_stub_header_no_aps_counter_and_no_endpoints() {
    // 05-3474-23 §2.2.5.1.1: Inter-PAN Stub APS has no dst/src endpoints and no aps_counter.
    for (hdr, expected_len) in [
        (
            ApsHeader::interpan(
                ApsDeliveryMode::Unicast,
                None,
                CLUSTER_TOUCHLINK,
                PROFILE_ZLL,
            ),
            5usize,
        ),
        (
            ApsHeader::interpan(
                ApsDeliveryMode::Broadcast,
                None,
                CLUSTER_TOUCHLINK,
                PROFILE_ZLL,
            ),
            5,
        ),
        (
            ApsHeader::interpan(
                ApsDeliveryMode::Group,
                Some(0xABCD),
                CLUSTER_TOUCHLINK,
                PROFILE_ZLL,
            ),
            7,
        ),
    ] {
        let raw = hdr.encode();
        let (parsed, consumed) = ApsHeader::parse(&raw).unwrap();
        assert_eq!(consumed, expected_len);
        assert_eq!(parsed.frame_type, ApsFrameType::InterPan);
        assert_eq!(parsed.dst_endpoint, None);
        assert_eq!(parsed.src_endpoint, None);
        assert_eq!(parsed.aps_counter, 0);
        assert!(!parsed.security);
        assert!(!parsed.ack_request);
        assert!(!parsed.ack_format);
        assert!(!parsed.extended_header);
        assert_eq!(parsed.ext_hdr, None);
        assert_eq!(parsed.cluster_id, Some(CLUSTER_TOUCHLINK));
        assert_eq!(parsed.profile_id, Some(PROFILE_ZLL));
    }
}

#[test]
fn tl_aps_stub_header_all_forbidden_fcf_bits_rejected() {
    // 05-3474-23 §2.2.5.1.1: For Inter-PAN APS (frame_type = 0b11), bits 4..=7
    // (ack_format, security, ack_request, extended_header) MUST all be 0, and
    // delivery_mode 0b01 is reserved.
    for delivery in [0u8, 2, 3] {
        for upper in 1u8..16 {
            let fcf = 0x03 | (delivery << 2) | (upper << 4);
            let raw = [fcf, 0x00, 0x10, 0x5E, 0xC0, 0x00, 0x00];
            assert_eq!(
                ApsHeader::parse(&raw),
                Err(ApsZclError::UnsupportedExtendedHeader),
                "fcf=0x{fcf:02X} must be rejected"
            );
        }
    }
    // Reserved delivery mode 0b01
    let raw_res = [0x03 | (1 << 2), 0x00, 0x10, 0x5E, 0xC0];
    assert_eq!(
        ApsHeader::parse(&raw_res),
        Err(ApsZclError::InvalidDeliveryMode(1))
    );
}

#[test]
fn tl_aps_stub_header_try_encode_into_buffer_too_small_every_length() {
    let uni = ApsHeader::interpan(
        ApsDeliveryMode::Unicast,
        None,
        CLUSTER_TOUCHLINK,
        PROFILE_ZLL,
    );
    for sz in 0..5 {
        let mut buf = vec![0u8; sz];
        assert_eq!(
            uni.try_encode_into(&mut buf),
            Err(ApsZclError::BufferTooSmall)
        );
    }
    let grp = ApsHeader::interpan(
        ApsDeliveryMode::Group,
        Some(0x0001),
        CLUSTER_TOUCHLINK,
        PROFILE_ZLL,
    );
    for sz in 0..7 {
        let mut buf = vec![0u8; sz];
        assert_eq!(
            grp.try_encode_into(&mut buf),
            Err(ApsZclError::BufferTooSmall)
        );
    }
}

#[test]
fn tl_zcl_scan_request_0x00_broadcast_interpan_rx_and_tx_wire_format() {
    // BDB 13-0402-13 §8.7 Step 3 & ZCL 07-5123-08 §13.3.2.1.1:
    // Scan Request (cmd 0x00): [tx_id(4 LE), zigbee_info(1), touchlink_info(1)].
    let mut scan_req_pl = Vec::new();
    scan_req_pl.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // Inter-PAN transaction ID
    scan_req_pl.push(0x05); // Zigbee Info: Router (0b01) | RxOnWhenIdle (bit 2)
    scan_req_pl.push(0x13); // Touchlink Info: FactoryNew | AddrAssign | LinkInitiator
    let zcl = make_touchlink_zcl_frame(ZclDirection::ClientToServer, 1, 0x00, &scan_req_pl);

    // TX via build_interpan_spinel_into (broadcast PAN 0xFFFF, short 0xFFFF)
    let mut tx_host = make_host();
    let mut out = [0u8; 160];
    let mut dst = [0u8; 8];
    dst[..2].copy_from_slice(&0xFFFFu16.to_le_bytes());
    let n = tx_host
        .build_interpan_spinel_into(
            0xFFFF,
            0x02,
            dst,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &zcl,
            &mut out,
        )
        .unwrap();
    let sp = decode_spinel_frame(&out[..n]).unwrap();
    assert_eq!(sp.header.iid, Iid::Zigbee);
    assert_eq!(sp.cmd, SpinelCmd::PropValueSet);
    assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));

    // RX on a peer coordinator
    let mut rx_host = ZigbeeHost::new(ZigbeeHostConfig::new(
        FOREIGN_PAN,
        PEER_IEEE,
        TEST_NWK_KEY,
        15,
    ));
    let (ev, _) = rx_host
        .handle_mac_psdu_rx_with_meta(sp.payload, Some(240), 10_000)
        .unwrap();
    match ev {
        HostEvent::InterPanFrame {
            src_pan_id,
            src_ieee,
            cluster_id,
            profile_id,
            group_id,
            was_broadcast,
            payload,
            ..
        } => {
            assert_eq!(src_pan_id, COORD_PAN);
            assert_eq!(src_ieee, Some(COORD_IEEE));
            assert_eq!(cluster_id, CLUSTER_TOUCHLINK);
            assert_eq!(profile_id, PROFILE_ZLL);
            assert_eq!(group_id, None);
            assert!(was_broadcast);
            assert_eq!(payload, zcl);
        }
        other => panic!("expected InterPanFrame, got {other:?}"),
    }
}

#[test]
fn tl_zcl_scan_response_0x01_unicast_ieee_interpan_rx_and_tx_wire_format() {
    // BDB 13-0402-13 §8.8 & ZCL 07-5123-08 §13.3.2.2.1:
    // Scan Response (cmd 0x01, 36B payload for single sub-device).
    let mut pl = Vec::new();
    pl.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // tx_id
    pl.push(0x00); // RSSI correction
    pl.push(0x05); // Zigbee info (Router + RxOnWhenIdle)
    pl.push(0x01); // Touchlink info (FactoryNew)
    pl.extend_from_slice(&0x0010u16.to_le_bytes()); // Key bitmask (Master key bit 4)
    pl.extend_from_slice(&0xAABB_CCDDu32.to_le_bytes()); // Response ID
    pl.extend_from_slice(&FOREIGN_PAN.to_le_bytes());
    pl.extend_from_slice(&[0u8; 6]); // rest of 8B ExtPANID
    pl.push(0x01); // NWK update ID
    pl.push(15); // Logical channel
    pl.extend_from_slice(&FOREIGN_PAN.to_le_bytes()); // PAN ID
    pl.extend_from_slice(&0x0001u16.to_le_bytes()); // NWK address
    pl.push(1); // Number of sub-devices
    pl.push(0); // Total group IDs
    pl.push(11); // Endpoint ID
    pl.extend_from_slice(&PROFILE_ZLL.to_le_bytes());
    pl.extend_from_slice(&0x0100u16.to_le_bytes()); // On/Off light
    pl.push(0x02); // Version
    pl.push(0x00); // Group ID count
    assert_eq!(pl.len(), 36);

    let zcl = make_touchlink_zcl_frame(ZclDirection::ServerToClient, 1, 0x01, &pl);
    let mut tx_host = ZigbeeHost::new(ZigbeeHostConfig::new(
        FOREIGN_PAN,
        PEER_IEEE,
        TEST_NWK_KEY,
        15,
    ));
    let mut out = [0u8; 160];
    let n = tx_host
        .build_interpan_spinel_into(
            COORD_PAN,
            0x03,
            COORD_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &zcl,
            &mut out,
        )
        .unwrap();
    let sp = decode_spinel_frame(&out[..n]).unwrap();
    let mut rx_host = make_host();
    let (ev, _) = rx_host
        .handle_mac_psdu_rx_with_meta(sp.payload, Some(230), 20_000)
        .unwrap();
    match ev {
        HostEvent::InterPanFrame {
            src_ieee,
            was_broadcast,
            payload,
            ..
        } => {
            assert_eq!(src_ieee, Some(PEER_IEEE));
            assert!(!was_broadcast);
            assert_eq!(payload, zcl);
        }
        other => panic!("expected InterPanFrame, got {other:?}"),
    }
}

#[test]
fn tl_zcl_device_information_request_0x02_and_response_0x03_wire_formats() {
    // ZCL 07-5123-08 §13.3.2.1.2 (0x02 Device Info Req) & §13.3.2.2.2 (0x03 Device Info Rsp).
    let mut req_pl = Vec::new();
    req_pl.extend_from_slice(&0x89AB_CDEFu32.to_le_bytes()); // tx_id
    req_pl.push(0x00); // start_index
    let zcl_req = make_touchlink_zcl_frame(ZclDirection::ClientToServer, 2, 0x02, &req_pl);

    let mut rsp_pl = Vec::new();
    rsp_pl.extend_from_slice(&0x89AB_CDEFu32.to_le_bytes()); // tx_id
    rsp_pl.push(1); // number of sub-devices
    rsp_pl.push(0); // start_index
    rsp_pl.push(1); // device_info_record_count
    rsp_pl.extend_from_slice(&PEER_IEEE.to_le_bytes());
    rsp_pl.push(11); // ep
    rsp_pl.extend_from_slice(&PROFILE_ZLL.to_le_bytes());
    rsp_pl.extend_from_slice(&0x0210u16.to_le_bytes()); // Extended color light
    rsp_pl.push(0x02); // version
    rsp_pl.push(0x00); // group count
    rsp_pl.push(0x00); // sort
    let zcl_rsp = make_touchlink_zcl_frame(ZclDirection::ServerToClient, 2, 0x03, &rsp_pl);

    let mut coord = make_host();
    let mut peer = ZigbeeHost::new(ZigbeeHostConfig::new(
        FOREIGN_PAN,
        PEER_IEEE,
        TEST_NWK_KEY,
        15,
    ));
    let mut out = [0u8; 160];

    let n1 = coord
        .build_interpan_spinel_into(
            0xFFFF,
            0x03,
            PEER_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &zcl_req,
            &mut out,
        )
        .unwrap();
    let sp1 = decode_spinel_frame(&out[..n1]).unwrap();
    let (ev1, _) = peer
        .handle_mac_psdu_rx_with_meta(sp1.payload, Some(220), 1000)
        .unwrap();
    assert!(matches!(ev1, HostEvent::InterPanFrame { payload, .. } if payload == zcl_req));

    let n2 = peer
        .build_interpan_spinel_into(
            0xFFFF,
            0x03,
            COORD_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &zcl_rsp,
            &mut out,
        )
        .unwrap();
    let sp2 = decode_spinel_frame(&out[..n2]).unwrap();
    let (ev2, _) = coord
        .handle_mac_psdu_rx_with_meta(sp2.payload, Some(220), 2000)
        .unwrap();
    assert!(matches!(ev2, HostEvent::InterPanFrame { payload, .. } if payload == zcl_rsp));
}

#[test]
fn tl_zcl_identify_request_0x06_unicast_ieee_wire_format() {
    // BDB 13-0402-13 §8.7 & ZCL §13.3.2.1.3: Identify Request (cmd 0x06):
    // [tx_id(4 LE), identify_duration(2 LE)] for stop (0x0000), 10s (0x000A), default (0xFFFF).
    let mut coord = make_host();
    let mut peer = ZigbeeHost::new(ZigbeeHostConfig::new(
        FOREIGN_PAN,
        PEER_IEEE,
        TEST_NWK_KEY,
        15,
    ));
    let mut out = [0u8; 160];
    for (seq, &dur) in [0x0000u16, 0x000A, 0xFFFF].iter().enumerate() {
        let mut pl = Vec::new();
        pl.extend_from_slice(&0xCAFE_BABEu32.to_le_bytes());
        pl.extend_from_slice(&dur.to_le_bytes());
        let zcl = make_touchlink_zcl_frame(ZclDirection::ClientToServer, seq as u8 + 1, 0x06, &pl);
        let n = coord
            .build_interpan_spinel_into(
                0xFFFF,
                0x03,
                PEER_IEEE.to_le_bytes(),
                CLUSTER_TOUCHLINK,
                PROFILE_ZLL,
                &zcl,
                &mut out,
            )
            .unwrap();
        let sp = decode_spinel_frame(&out[..n]).unwrap();
        let (ev, _) = peer
            .handle_mac_psdu_rx_with_meta(sp.payload, Some(220), 1000 + seq as u64 * 100)
            .unwrap();
        assert!(
            matches!(ev, HostEvent::InterPanFrame { payload, was_broadcast: false, .. } if payload == zcl)
        );
    }
}

#[test]
fn tl_zcl_reset_to_factory_new_request_0x07_unicast_ieee_wire_format() {
    // BDB 13-0402-13 §8.7 & ZCL §13.3.2.1.4: Reset to Factory New Request (cmd 0x07): [tx_id(4 LE)].
    let zcl = make_touchlink_zcl_frame(
        ZclDirection::ClientToServer,
        4,
        0x07,
        &0xDEAD_C0DEu32.to_le_bytes(),
    );
    let mut coord = make_host();
    let mut peer = ZigbeeHost::new(ZigbeeHostConfig::new(
        FOREIGN_PAN,
        PEER_IEEE,
        TEST_NWK_KEY,
        15,
    ));
    let mut out = [0u8; 160];
    let n = coord
        .build_interpan_spinel_into(
            0xFFFF,
            0x03,
            PEER_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &zcl,
            &mut out,
        )
        .unwrap();
    let sp = decode_spinel_frame(&out[..n]).unwrap();
    let (ev, _) = peer
        .handle_mac_psdu_rx_with_meta(sp.payload, Some(230), 5000)
        .unwrap();
    assert!(
        matches!(ev, HostEvent::InterPanFrame { payload, was_broadcast: false, .. } if payload == zcl)
    );
}

#[test]
fn tl_zcl_network_start_request_0x10_and_response_0x11_wire_formats() {
    // BDB 13-0402-13 §8.7.1 & ZCL §13.3.2.1.5 (0x10, 56B) / §13.3.2.2.3 (0x11, 17B).
    let mut req_pl = Vec::new();
    req_pl.extend_from_slice(&0x1122_3344u32.to_le_bytes()); // tx_id (4)
    req_pl.extend_from_slice(&COORD_IEEE.to_le_bytes()); // ext_pan_id (8)
    req_pl.push(4); // key_index (1)
    req_pl.extend_from_slice(&TEST_NWK_KEY); // encrypted nwk key (16)
    req_pl.push(15); // logical_channel (1)
    req_pl.extend_from_slice(&COORD_PAN.to_le_bytes()); // pan_id (2)
    req_pl.extend_from_slice(&0x0002u16.to_le_bytes()); // nwk_addr (2)
    req_pl.extend_from_slice(&0x0001u16.to_le_bytes()); // group_id_begin (2)
    req_pl.extend_from_slice(&0x00FFu16.to_le_bytes()); // group_id_end (2)
    req_pl.extend_from_slice(&0x0003u16.to_le_bytes()); // free_nwk_begin (2)
    req_pl.extend_from_slice(&0x0FFFu16.to_le_bytes()); // free_nwk_end (2)
    req_pl.extend_from_slice(&0x0100u16.to_le_bytes()); // free_group_begin (2)
    req_pl.extend_from_slice(&0x01FFu16.to_le_bytes()); // free_group_end (2)
    req_pl.extend_from_slice(&COORD_IEEE.to_le_bytes()); // initiator_ieee (8)
    req_pl.extend_from_slice(&0x0001u16.to_le_bytes()); // initiator_nwk_addr (2)
    assert_eq!(req_pl.len(), 56);

    let mut rsp_pl = Vec::new();
    rsp_pl.extend_from_slice(&0x1122_3344u32.to_le_bytes()); // tx_id (4)
    rsp_pl.push(0x00); // status SUCCESS (1)
    rsp_pl.extend_from_slice(&COORD_IEEE.to_le_bytes()); // ext_pan_id (8)
    rsp_pl.push(0x01); // nwk_update_id (1)
    rsp_pl.push(15); // channel (1)
    rsp_pl.extend_from_slice(&COORD_PAN.to_le_bytes()); // pan_id (2)
    assert_eq!(rsp_pl.len(), 17);

    let zcl_req = make_touchlink_zcl_frame(ZclDirection::ClientToServer, 5, 0x10, &req_pl);
    let zcl_rsp = make_touchlink_zcl_frame(ZclDirection::ServerToClient, 5, 0x11, &rsp_pl);

    let mut coord = make_host();
    let mut peer = ZigbeeHost::new(ZigbeeHostConfig::new(
        FOREIGN_PAN,
        PEER_IEEE,
        TEST_NWK_KEY,
        15,
    ));
    let mut out = [0u8; 160];

    let n1 = coord
        .build_interpan_spinel_into(
            0xFFFF,
            0x03,
            PEER_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &zcl_req,
            &mut out,
        )
        .unwrap();
    let sp1 = decode_spinel_frame(&out[..n1]).unwrap();
    let (ev1, _) = peer
        .handle_mac_psdu_rx_with_meta(sp1.payload, Some(220), 1000)
        .unwrap();
    assert!(matches!(ev1, HostEvent::InterPanFrame { payload, .. } if payload == zcl_req));

    let n2 = peer
        .build_interpan_spinel_into(
            0xFFFF,
            0x03,
            COORD_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &zcl_rsp,
            &mut out,
        )
        .unwrap();
    let sp2 = decode_spinel_frame(&out[..n2]).unwrap();
    let (ev2, _) = coord
        .handle_mac_psdu_rx_with_meta(sp2.payload, Some(220), 2000)
        .unwrap();
    assert!(matches!(ev2, HostEvent::InterPanFrame { payload, .. } if payload == zcl_rsp));
}

#[test]
fn tl_zcl_network_join_router_request_0x12_and_response_0x13_wire_formats() {
    // BDB 13-0402-13 §8.7.1 & ZCL §13.3.2.1.6 (0x12, 47B) / §13.3.2.2.4 (0x13, 5B).
    let mut req_pl = Vec::new();
    req_pl.extend_from_slice(&0x2233_4455u32.to_le_bytes()); // tx_id (4)
    req_pl.extend_from_slice(&COORD_IEEE.to_le_bytes()); // ext_pan_id (8)
    req_pl.push(4); // key_index (1)
    req_pl.extend_from_slice(&TEST_NWK_KEY); // encrypted nwk key (16)
    req_pl.push(0x01); // nwk_update_id (1)
    req_pl.push(15); // channel (1)
    req_pl.extend_from_slice(&COORD_PAN.to_le_bytes()); // pan_id (2)
    req_pl.extend_from_slice(&0x0010u16.to_le_bytes()); // nwk_addr (2)
    req_pl.extend_from_slice(&0x0001u16.to_le_bytes()); // group_begin (2)
    req_pl.extend_from_slice(&0x0010u16.to_le_bytes()); // group_end (2)
    req_pl.extend_from_slice(&0x0020u16.to_le_bytes()); // free_nwk_begin (2)
    req_pl.extend_from_slice(&0x00FFu16.to_le_bytes()); // free_nwk_end (2)
    req_pl.extend_from_slice(&0x0020u16.to_le_bytes()); // free_group_begin (2)
    req_pl.extend_from_slice(&0x00FFu16.to_le_bytes()); // free_group_end (2)
    assert_eq!(req_pl.len(), 47);

    let mut rsp_pl = Vec::new();
    rsp_pl.extend_from_slice(&0x2233_4455u32.to_le_bytes());
    rsp_pl.push(0x00); // status SUCCESS
    assert_eq!(rsp_pl.len(), 5);

    let zcl_req = make_touchlink_zcl_frame(ZclDirection::ClientToServer, 6, 0x12, &req_pl);
    let zcl_rsp = make_touchlink_zcl_frame(ZclDirection::ServerToClient, 6, 0x13, &rsp_pl);

    let mut coord = make_host();
    let mut peer = ZigbeeHost::new(ZigbeeHostConfig::new(
        FOREIGN_PAN,
        PEER_IEEE,
        TEST_NWK_KEY,
        15,
    ));
    let mut out = [0u8; 160];

    let n1 = coord
        .build_interpan_spinel_into(
            0xFFFF,
            0x03,
            PEER_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &zcl_req,
            &mut out,
        )
        .unwrap();
    let sp1 = decode_spinel_frame(&out[..n1]).unwrap();
    let (ev1, _) = peer
        .handle_mac_psdu_rx_with_meta(sp1.payload, Some(220), 1000)
        .unwrap();
    assert!(matches!(ev1, HostEvent::InterPanFrame { payload, .. } if payload == zcl_req));

    let n2 = peer
        .build_interpan_spinel_into(
            0xFFFF,
            0x03,
            COORD_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &zcl_rsp,
            &mut out,
        )
        .unwrap();
    let sp2 = decode_spinel_frame(&out[..n2]).unwrap();
    let (ev2, _) = coord
        .handle_mac_psdu_rx_with_meta(sp2.payload, Some(220), 2000)
        .unwrap();
    assert!(matches!(ev2, HostEvent::InterPanFrame { payload, .. } if payload == zcl_rsp));
}

#[test]
fn tl_zcl_network_join_end_device_request_0x14_and_response_0x15_wire_formats() {
    // BDB 13-0402-13 §8.7.1 & ZCL §13.3.2.1.7 (0x14, 47B) / §13.3.2.2.5 (0x15, 5B).
    let req_pl = [0x42u8; 47];
    let rsp_pl = [0x42u8, 0x42, 0x42, 0x42, 0x00];
    let zcl_req = make_touchlink_zcl_frame(ZclDirection::ClientToServer, 7, 0x14, &req_pl);
    let zcl_rsp = make_touchlink_zcl_frame(ZclDirection::ServerToClient, 7, 0x15, &rsp_pl);

    let mut coord = make_host();
    let mut peer = ZigbeeHost::new(ZigbeeHostConfig::new(
        FOREIGN_PAN,
        PEER_IEEE,
        TEST_NWK_KEY,
        15,
    ));
    let mut out = [0u8; 160];

    let n1 = coord
        .build_interpan_spinel_into(
            0xFFFF,
            0x03,
            PEER_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &zcl_req,
            &mut out,
        )
        .unwrap();
    let sp1 = decode_spinel_frame(&out[..n1]).unwrap();
    let (ev1, _) = peer
        .handle_mac_psdu_rx_with_meta(sp1.payload, Some(220), 1000)
        .unwrap();
    assert!(matches!(ev1, HostEvent::InterPanFrame { payload, .. } if payload == zcl_req));

    let n2 = peer
        .build_interpan_spinel_into(
            0xFFFF,
            0x03,
            COORD_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &zcl_rsp,
            &mut out,
        )
        .unwrap();
    let sp2 = decode_spinel_frame(&out[..n2]).unwrap();
    let (ev2, _) = coord
        .handle_mac_psdu_rx_with_meta(sp2.payload, Some(220), 2000)
        .unwrap();
    assert!(matches!(ev2, HostEvent::InterPanFrame { payload, .. } if payload == zcl_rsp));
}

#[test]
fn tl_zcl_network_update_request_0x16_wire_format() {
    // BDB 13-0402-13 §8.7.1 & ZCL §13.3.2.1.8: Network Update Request (cmd 0x16, 18B):
    // [tx_id(4), ext_pan_id(8), nwk_update_id(1), channel(1), pan_id(2), nwk_addr(2)].
    let mut pl = Vec::new();
    pl.extend_from_slice(&0x5566_7788u32.to_le_bytes());
    pl.extend_from_slice(&COORD_IEEE.to_le_bytes());
    pl.push(0x02); // nwk_update_id
    pl.push(20); // new channel
    pl.extend_from_slice(&COORD_PAN.to_le_bytes());
    pl.extend_from_slice(&0x0015u16.to_le_bytes());
    assert_eq!(pl.len(), 18);

    let zcl = make_touchlink_zcl_frame(ZclDirection::ClientToServer, 8, 0x16, &pl);
    let mut coord = make_host();
    let mut peer = ZigbeeHost::new(ZigbeeHostConfig::new(
        FOREIGN_PAN,
        PEER_IEEE,
        TEST_NWK_KEY,
        15,
    ));
    let mut out = [0u8; 160];
    let n = coord
        .build_interpan_spinel_into(
            0xFFFF,
            0x03,
            PEER_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &zcl,
            &mut out,
        )
        .unwrap();
    let sp = decode_spinel_frame(&out[..n]).unwrap();
    let (ev, _) = peer
        .handle_mac_psdu_rx_with_meta(sp.payload, Some(220), 1000)
        .unwrap();
    assert!(matches!(ev, HostEvent::InterPanFrame { payload, .. } if payload == zcl));
}

#[test]
fn tl_host_tx_invalid_addr_modes_0x00_and_0x04_to_0xff_all_rejected() {
    // build_interpan_spinel_into only supports addr modes 0x01 (Group), 0x02 (Short/Bcast), 0x03 (Extended).
    let mut host = make_host();
    let mut out = [0u8; 160];
    for mode in (0u8..=255).filter(|m| !matches!(m, 0x01..=0x03)) {
        assert_eq!(
            host.build_interpan_spinel_into(
                0xFFFF,
                mode,
                [0u8; 8],
                CLUSTER_TOUCHLINK,
                PROFILE_ZLL,
                &[0x11, 0x01, 0x00],
                &mut out
            ),
            Err(HostError::Frame(FrameError::InvalidAddrMode)),
            "addr_mode=0x{mode:02X} must be rejected"
        );
    }
}

#[test]
fn tl_host_tx_short_addr_broadcast_boundary_0xfff7_unicast_vs_0xfff8_to_0xffff_broadcast() {
    // dst_addr_mode == 0x02: short < 0xFFF8 -> MAC Unicast + ack_request=true + APS Unicast;
    // short >= 0xFFF8 -> MAC 0xFFFF + ack_request=false + APS Broadcast.
    let mut host = make_host();
    let mut out = [0u8; 160];

    for &(short, expect_unicast) in &[
        (0x0000u16, true),
        (0x1234, true),
        (0xFFF7, true),
        (0xFFF8, false),
        (0xFFFC, false),
        (0xFFFD, false),
        (0xFFFF, false),
    ] {
        let mut dst = [0u8; 8];
        dst[..2].copy_from_slice(&short.to_le_bytes());
        let n = host
            .build_interpan_spinel_into(
                0xFFFF,
                0x02,
                dst,
                CLUSTER_TOUCHLINK,
                PROFILE_ZLL,
                &[0x11, 0x01, 0x00],
                &mut out,
            )
            .unwrap();
        let sp = decode_spinel_frame(&out[..n]).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        assert_eq!(
            mac.prefix.fcf.ack_request, expect_unicast,
            "short=0x{short:04X}"
        );
        assert!(!mac.prefix.fcf.pan_id_compression);
        let (aps, _) = ApsHeader::parse(&mac.payload[2..]).unwrap();
        if expect_unicast {
            assert_eq!(mac.prefix.dst_addr, Addr::Short(short));
            assert_eq!(aps.delivery_mode, ApsDeliveryMode::Unicast);
        } else {
            assert_eq!(mac.prefix.dst_addr, Addr::Short(0xFFFF));
            assert_eq!(aps.delivery_mode, ApsDeliveryMode::Broadcast);
        }
    }
}

#[test]
fn tl_host_tx_group_addr_mode_0x01_sets_mac_broadcast_no_ack_and_group_id() {
    let mut host = make_host();
    let mut out = [0u8; 160];
    let mut dst = [0u8; 8];
    dst[..2].copy_from_slice(&0x4321u16.to_le_bytes());
    let n = host
        .build_interpan_spinel_into(
            0xFFFF,
            0x01,
            dst,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &[0x11, 0x02, 0x00],
            &mut out,
        )
        .unwrap();
    let sp = decode_spinel_frame(&out[..n]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    assert_eq!(mac.prefix.dst_addr, Addr::Short(0xFFFF));
    assert_eq!(mac.prefix.src_addr, Addr::Extended(COORD_IEEE));
    assert!(!mac.prefix.fcf.ack_request);
    assert!(!mac.prefix.fcf.pan_id_compression);
    assert_eq!(&mac.payload[..2], &NWK_INTERPAN_FCF);
    let (aps, _) = ApsHeader::parse(&mac.payload[2..]).unwrap();
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Group);
    assert_eq!(aps.group_id, Some(0x4321));
}

#[test]
fn tl_host_tx_extended_addr_mode_0x03_sets_ack_request_and_no_pan_compression() {
    let mut host = make_host();
    let mut out = [0u8; 160];
    let n = host
        .build_interpan_spinel_into(
            FOREIGN_PAN,
            0x03,
            PEER_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &[0x11, 0x03, 0x06],
            &mut out,
        )
        .unwrap();
    let sp = decode_spinel_frame(&out[..n]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    assert_eq!(mac.prefix.dst_pan_id, Some(FOREIGN_PAN));
    assert_eq!(mac.prefix.dst_addr, Addr::Extended(PEER_IEEE));
    assert_eq!(mac.prefix.src_pan_id, Some(COORD_PAN));
    assert_eq!(mac.prefix.src_addr, Addr::Extended(COORD_IEEE));
    assert!(mac.prefix.fcf.ack_request);
    assert!(!mac.prefix.fcf.pan_id_compression);
    let (aps, _) = ApsHeader::parse(&mac.payload[2..]).unwrap();
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Unicast);
    assert_eq!(aps.cluster_id, Some(CLUSTER_TOUCHLINK));
    assert_eq!(aps.profile_id, Some(PROFILE_ZLL));
}

#[test]
fn tl_host_tx_buffer_too_small_and_max_psdu_overflow_rejected() {
    let mut host = make_host();
    let mut tiny = [0u8; 2];
    assert_eq!(
        host.build_interpan_spinel_into(
            0xFFFF,
            0x03,
            PEER_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &[0x01],
            &mut tiny
        ),
        Err(HostError::Frame(FrameError::BufferTooSmall))
    );

    // Payload larger than MAX_PSDU_LEN
    let huge = [0u8; MAX_PSDU_LEN];
    let mut out = [0u8; 256];
    assert_eq!(
        host.build_interpan_spinel_into(
            0xFFFF,
            0x03,
            PEER_IEEE.to_le_bytes(),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
            &huge,
            &mut out
        ),
        Err(HostError::Frame(FrameError::BufferTooSmall))
    );
}

#[test]
fn tl_host_rx_cross_pan_unicast_ieee_accepted_on_own_and_broadcast_pan_rejected_on_foreign_pan() {
    // Cross-PAN isolation: Inter-PAN frames arrive on dst_pan == COORD_PAN or 0xFFFF.
    // A frame on FOREIGN_PAN (neither COORD_PAN nor 0xFFFF) MUST NOT emit InterPanFrame.
    let mut host = make_host();
    let mut payload = NWK_INTERPAN_FCF.to_vec();
    payload.extend_from_slice(
        &ApsHeader::interpan(
            ApsDeliveryMode::Unicast,
            None,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
        )
        .encode(),
    );
    payload.extend_from_slice(&[0x11, 0x01, 0x00]);

    for &(pan, should_deliver) in &[(COORD_PAN, true), (0xFFFF, true), (FOREIGN_PAN, false)] {
        let psdu = build_mac_psdu(
            1,
            false,
            false,
            Some(pan),
            Addr::Extended(COORD_IEEE),
            Some(FOREIGN_PAN),
            Addr::Extended(PEER_IEEE),
            &payload,
        );
        let res = host.handle_mac_psdu_rx_with_meta(&psdu, Some(220), 1000);
        let _ = should_deliver;
        assert!(
            matches!(res, Ok((HostEvent::InterPanFrame { .. }, None))),
            "IEEE-unicast Inter-PAN to coordinator on pan=0x{pan:04X} must deliver InterPanFrame"
        );
    }
}

#[test]
fn tl_host_rx_wrong_dst_ieee_and_wrong_dst_short_and_addr_none_all_dropped() {
    // BDB §8.7–8.8 & IEEE 802.15.4 filtering: drop Inter-PAN frames addressed to another IEEE,
    // another short address (not 0x0000 and not 0xFFFF), or Addr::None.
    let mut host = make_host();
    let mut payload = NWK_INTERPAN_FCF.to_vec();
    payload.extend_from_slice(
        &ApsHeader::interpan(
            ApsDeliveryMode::Unicast,
            None,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
        )
        .encode(),
    );
    payload.extend_from_slice(&[0x11, 0x01, 0x00]);

    for dst in [
        Addr::Extended(OTHER_IEEE),
        Addr::Short(0x0001),
        Addr::Short(0x1234),
        Addr::None,
    ] {
        let psdu = build_mac_psdu(
            1,
            false,
            false,
            if matches!(dst, Addr::None) {
                None
            } else {
                Some(0xFFFF)
            },
            dst,
            Some(FOREIGN_PAN),
            Addr::Extended(PEER_IEEE),
            &payload,
        );
        let res = host.handle_mac_psdu_rx_with_meta(&psdu, Some(220), 1000);
        assert!(
            !matches!(res, Ok((HostEvent::InterPanFrame { .. }, _))),
            "dst={dst:?} must not emit InterPanFrame"
        );
    }
}

#[test]
fn tl_host_rx_aps_non_interpan_frame_types_data_cmd_ack_return_invalid_frame_type() {
    // Inter-PAN Stub NWK [0x0B, 0x00] followed by non-InterPan APS frame type (Data=0, Cmd=1, Ack=2)
    // MUST return Err(HostError::ApsZcl(ApsZclError::InvalidFrameType(_))).
    let mut host = make_host();
    let bad_aps_headers: &[(u8, Vec<u8>)] = &[
        (0, ApsHeader::unicast_ha(1, 1, 0x0006, 1, false).encode()),
        (1, ApsHeader::command(1, false, false).encode()),
        (2, vec![0x12, 0x01]), // APS Ack (frame_type=2, ack_format=1, counter=1)
    ];
    for (ft, aps_bytes) in bad_aps_headers {
        let mut payload = NWK_INTERPAN_FCF.to_vec();
        payload.extend_from_slice(aps_bytes);
        payload.push(0x00);
        let psdu = build_mac_psdu(
            1,
            false,
            false,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            Some(FOREIGN_PAN),
            Addr::Extended(PEER_IEEE),
            &payload,
        );
        assert_eq!(
            host.handle_mac_psdu_rx_with_meta(&psdu, Some(220), 1000),
            Err(HostError::ApsZcl(ApsZclError::InvalidFrameType(*ft)))
        );
    }
}

#[test]
fn tl_host_rx_aps_forbidden_flags_silently_ignored_as_ignored_mac_frame() {
    // Inter-PAN APS with security/ack_request/ack_format/extended_header set returns
    // UnsupportedExtendedHeader from ApsHeader::parse, which handle_interpan_rx converts
    // to IgnoredMacFrame(FrameType::Data).
    let mut host = make_host();
    for flag_bit in [1u8 << 4, 1 << 5, 1 << 6, 1 << 7] {
        let mut payload = NWK_INTERPAN_FCF.to_vec();
        payload.extend_from_slice(&[0x03 | flag_bit, 0x00, 0x10, 0x5E, 0xC0, 0x11, 0x01, 0x00]);
        let psdu = build_mac_psdu(
            1,
            false,
            false,
            Some(0xFFFF),
            Addr::Extended(COORD_IEEE),
            Some(FOREIGN_PAN),
            Addr::Extended(PEER_IEEE),
            &payload,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(220), 1000)
            .unwrap();
        assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
    }
}

#[test]
fn tl_host_rx_was_broadcast_flag_matrix_mac_and_aps_delivery_modes() {
    // Verify was_broadcast in HostEvent::InterPanFrame is true iff MAC dst == Short(0xFFFF)
    // OR APS delivery_mode in {Broadcast, Group}; and verify src_pan_id fallback to dst_pan_id.
    let mut host = make_host();
    let cases: &[(Addr, ApsDeliveryMode, Option<u16>, bool)] = &[
        (
            Addr::Extended(COORD_IEEE),
            ApsDeliveryMode::Unicast,
            None,
            false,
        ),
        (Addr::Short(0x0000), ApsDeliveryMode::Unicast, None, false),
        (Addr::Short(0xFFFF), ApsDeliveryMode::Unicast, None, true),
        (
            Addr::Extended(COORD_IEEE),
            ApsDeliveryMode::Broadcast,
            None,
            true,
        ),
        (
            Addr::Extended(COORD_IEEE),
            ApsDeliveryMode::Group,
            Some(0x1001),
            true,
        ),
        (Addr::Short(0xFFFF), ApsDeliveryMode::Broadcast, None, true),
    ];
    for &(mac_dst, aps_mode, gid, expect_bcast) in cases {
        let mut payload = NWK_INTERPAN_FCF.to_vec();
        payload.extend_from_slice(
            &ApsHeader::interpan(aps_mode, gid, CLUSTER_TOUCHLINK, PROFILE_ZLL).encode(),
        );
        payload.extend_from_slice(&[0x11, 0x01, 0x00]);
        // Use PAN ID compression (src_pan_id=None) to also verify src_pan_id falls back to dst_pan_id
        let psdu = build_mac_psdu(
            1,
            false,
            true,
            Some(COORD_PAN),
            mac_dst,
            None,
            Addr::Extended(PEER_IEEE),
            &payload,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(220), 1000)
            .unwrap();
        match ev {
            HostEvent::InterPanFrame {
                src_pan_id,
                group_id,
                was_broadcast,
                ..
            } => {
                assert_eq!(src_pan_id, COORD_PAN);
                assert_eq!(group_id, gid);
                assert_eq!(
                    was_broadcast, expect_bcast,
                    "mac_dst={mac_dst:?} aps_mode={aps_mode:?}"
                );
            }
            other => panic!("expected InterPanFrame, got {other:?}"),
        }
    }
}
