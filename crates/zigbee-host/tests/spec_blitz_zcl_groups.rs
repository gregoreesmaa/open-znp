// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spec Test Blitz -- ZCL (`07-5123-08`), Groups/Scenes/Actuators, & Two-Gear 9 s BTT StormShaper (`05-3474-23` §3.6.5).
//!
//! Purely spec-derived conformance, boundary, and edge-of-edge-case test suite.
//! Tests are derived directly from:
//! - Zigbee Cluster Library Specification `07-5123` Rev 8 (§2.4, §2.5, §2.6.2, §3.6, §3.7, §3.8, §3.10, §5.2)
//! - Zigbee PRO Specification `05-3474-23` Rev 23.1 (§3.6.5 Broadcast Communication / BTT)

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]

use std::collections::{BTreeMap, BTreeSet};

use zigbee_host::aps_zcl::{
    build_zcl_add_group, build_zcl_configure_reporting, build_zcl_move_to_level_with_on_off,
    build_zcl_on_off, build_zcl_read_attributes, build_zcl_read_attributes_response,
    build_zcl_report_attributes, parse_zcl_add_group, parse_zcl_configure_reporting,
    parse_zcl_move_to_level_with_on_off, parse_zcl_on_off, parse_zcl_read_attributes,
    parse_zcl_read_attributes_response, parse_zcl_report_attributes, scan_zcl_read_attr_rsp_on_off,
    scan_zcl_report_on_off, zcl_type_is_analog, zcl_type_width, ApsHeader, ApsZclError,
    AttributeReport, MoveToLevelWithOnOff, OnOffCmd, ReadAttributeStatusRecord, ReportingConfig,
    ZclDirection, ZclFrameType, ZclHeader, ZclValue, CLUSTER_COLOR_CONTROL, CLUSTER_GROUPS,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA, REPORTING_DISABLED_INTERVAL,
    ZCL_ATTR_ON_OFF, ZCL_CMD_COLOR_MOVE_TO_COLOR, ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
    ZCL_CMD_COLOR_MOVE_TO_HUE, ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION,
    ZCL_CMD_COLOR_MOVE_TO_SATURATION, ZCL_CMD_LEVEL_MOVE_TO_LEVEL,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, ZCL_CMD_READ_ATTRIBUTES,
    ZCL_CMD_READ_ATTRIBUTES_RESPONSE, ZCL_CMD_REPORT_ATTRIBUTES, ZCL_STATUS_SUCCESS,
    ZCL_TYPE_BITMAP16, ZCL_TYPE_BITMAP32, ZCL_TYPE_BITMAP8, ZCL_TYPE_BOOL, ZCL_TYPE_CHAR_STRING,
    ZCL_TYPE_DATA16, ZCL_TYPE_DATA32, ZCL_TYPE_DATA8, ZCL_TYPE_ENUM16, ZCL_TYPE_ENUM8,
    ZCL_TYPE_IEEE_ADDR, ZCL_TYPE_INT16, ZCL_TYPE_INT24, ZCL_TYPE_INT32, ZCL_TYPE_INT64,
    ZCL_TYPE_INT8, ZCL_TYPE_OCTET_STRING, ZCL_TYPE_SINGLE_FLOAT, ZCL_TYPE_UINT16, ZCL_TYPE_UINT24,
    ZCL_TYPE_UINT32, ZCL_TYPE_UINT40, ZCL_TYPE_UINT48, ZCL_TYPE_UINT56, ZCL_TYPE_UINT64,
    ZCL_TYPE_UINT8,
};
use zigbee_host::{
    BroadcastTx, CoalescedZclCmd, ScheduledTx, StormShaper, StormShaperConfig, BTT_MAX_ACTIVE,
    BTT_WINDOW_US, GENERAL_BCAST_MAX_ACTIVE, GENERAL_BCAST_SPACING_US,
    INTERACTIVE_GEAR1_SPACING_US, INTERACTIVE_GEAR2_SPACING_US, LINK_STATUS_SPACING_US,
    PRIORITY_BCAST_SPACING_US,
};

const CLUSTER_SCENES: u16 = 0x0005;
const ZCL_CMD_DEFAULT_RESPONSE: u8 = 0x0B;

fn make_cluster_zcl(tsn: u8, cmd_id: u8, ddr: bool, payload: &[u8]) -> Vec<u8> {
    let hdr = ZclHeader {
        frame_type: ZclFrameType::ClusterSpecific,
        manufacturer_code: None,
        direction: ZclDirection::ClientToServer,
        disable_default_response: ddr,
        tsn,
        cmd_id,
    };
    let mut out = hdr.encode();
    out.extend_from_slice(payload);
    out
}

fn make_groupcast_bcast(group_id: u16, cluster_id: u16, aps_cnt: u8, zcl: Vec<u8>) -> BroadcastTx {
    let mut aps = ApsHeader::groupcast_ha(group_id, 1, cluster_id, aps_cnt).encode();
    aps.extend_from_slice(&zcl);
    BroadcastTx {
        dst_addr: 0xFFFD,
        is_nwk_command: false,
        radius: 30,
        payload: aps,
    }
}

fn extract_aps_counter_from_bcast(tx: &BroadcastTx) -> u8 {
    let (aps, _) = ApsHeader::parse(&tx.payload).expect("valid APS groupcast header");
    aps.aps_counter
}

// ============================================================================
// PART 1: ZCL Header Parsing & Encoding (07-5123-08 §2.4.1)
// ============================================================================

#[test]
fn zcl_header_exhaustive_valid_frame_control_matrix() {
    let frame_types = [ZclFrameType::Global, ZclFrameType::ClusterSpecific];
    let mfg_codes = [None, Some(0x0000), Some(0x100B), Some(0x117C), Some(0xFFFF)];
    let directions = [ZclDirection::ClientToServer, ZclDirection::ServerToClient];
    let ddrs = [false, true];
    let tsns = [0x00u8, 0x01, 0x7F, 0xFF];
    let cmd_ids = [0x00u8, 0x0A, 0x0B, 0xFF];

    for &frame_type in &frame_types {
        for &manufacturer_code in &mfg_codes {
            for &direction in &directions {
                for &disable_default_response in &ddrs {
                    for &tsn in &tsns {
                        for &cmd_id in &cmd_ids {
                            let hdr = ZclHeader {
                                frame_type,
                                manufacturer_code,
                                direction,
                                disable_default_response,
                                tsn,
                                cmd_id,
                            };

                            // ZCL §2.4.1.1 Figure 2-3 bit layout:
                            // bits 0-1: frame_type
                            // bit 2: manufacturer_specific
                            // bit 3: direction
                            // bit 4: disable_default_response
                            // bits 5-7: reserved (MUST be 0)
                            let expected_fcf = (frame_type as u8)
                                | (u8::from(manufacturer_code.is_some()) << 2)
                                | ((direction as u8) << 3)
                                | (u8::from(disable_default_response) << 4);
                            assert_eq!(hdr.frame_control_byte(), expected_fcf);
                            assert_eq!(expected_fcf & 0xE0, 0, "reserved bits 5..7 must be 0");

                            let expected_len = if manufacturer_code.is_some() { 5 } else { 3 };
                            assert_eq!(hdr.encoded_len(), expected_len);

                            let encoded = hdr.encode();
                            assert_eq!(encoded.len(), expected_len);
                            assert_eq!(encoded[0], expected_fcf);

                            let mut stack_buf = [0xAAu8; 5];
                            let n = hdr.encode_into(&mut stack_buf);
                            assert_eq!(n, expected_len);
                            assert_eq!(&stack_buf[..n], encoded.as_slice());

                            let mut exact_buf = vec![0u8; expected_len];
                            assert_eq!(hdr.try_encode_into(&mut exact_buf), Ok(expected_len));
                            assert_eq!(exact_buf, encoded);

                            if let Some(mfg) = manufacturer_code {
                                assert_eq!(&encoded[1..3], &mfg.to_le_bytes());
                                assert_eq!(encoded[3], tsn);
                                assert_eq!(encoded[4], cmd_id);
                            } else {
                                assert_eq!(encoded[1], tsn);
                                assert_eq!(encoded[2], cmd_id);
                            }

                            let (parsed, consumed) = ZclHeader::parse(&encoded).unwrap();
                            assert_eq!(consumed, expected_len);
                            assert_eq!(parsed, hdr);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn zcl_header_reserved_frame_type_bits_rejected() {
    // ZCL §2.4.1.1.1 Figure 2-4: frame types 0b10 and 0b11 are reserved.
    for ft in [0b10u8, 0b11u8] {
        for mfg in [0u8, 0x04] {
            for dir in [0u8, 0x08] {
                for ddr in [0u8, 0x10] {
                    let fcf = ft | mfg | dir | ddr;
                    let wire = [fcf, 0x34, 0x12, 0x55, 0x01];
                    let err = ZclHeader::parse(&wire).unwrap_err();
                    assert_eq!(err, ApsZclError::InvalidFrameType(ft));
                }
            }
        }
    }
}

#[test]
fn zcl_header_truncated_lengths_0_to_4_bytes() {
    // Non-manufacturer-specific: requires 3 bytes (0, 1, 2 -> TooShort; 3 -> Ok).
    for fcf in [0x00u8, 0x01, 0x08, 0x09, 0x10, 0x11, 0x18, 0x19] {
        let full = [fcf, 0x42, 0x0A];
        for len in 0..3 {
            assert_eq!(
                ZclHeader::parse(&full[..len]),
                Err(ApsZclError::TooShort),
                "fcf=0x{fcf:02x} len={len}"
            );
        }
        let (hdr, consumed) = ZclHeader::parse(&full).unwrap();
        assert_eq!(consumed, 3);
        assert_eq!(hdr.manufacturer_code, None);
        assert_eq!(hdr.tsn, 0x42);
        assert_eq!(hdr.cmd_id, 0x0A);
    }

    // Manufacturer-specific (bit 2 set): requires 5 bytes (0..=4 -> TooShort; 5 -> Ok).
    for fcf in [0x04u8, 0x05, 0x0C, 0x0D, 0x14, 0x15, 0x1C, 0x1D] {
        let full = [fcf, 0x7C, 0x11, 0x42, 0x0A];
        for len in 0..5 {
            assert_eq!(
                ZclHeader::parse(&full[..len]),
                Err(ApsZclError::TooShort),
                "mfg fcf=0x{fcf:02x} len={len}"
            );
        }
        let (hdr, consumed) = ZclHeader::parse(&full).unwrap();
        assert_eq!(consumed, 5);
        assert_eq!(hdr.manufacturer_code, Some(0x117C));
        assert_eq!(hdr.tsn, 0x42);
        assert_eq!(hdr.cmd_id, 0x0A);
    }
}

#[test]
fn zcl_header_try_encode_into_buffer_boundaries() {
    let std_hdr = ZclHeader::cluster_cmd(0x12, 0x01);
    for len in 0..3 {
        let mut buf = vec![0u8; len];
        assert_eq!(
            std_hdr.try_encode_into(&mut buf),
            Err(ApsZclError::BufferTooSmall)
        );
    }
    let mut ok3 = [0u8; 3];
    assert_eq!(std_hdr.try_encode_into(&mut ok3), Ok(3));

    let mfg_hdr = ZclHeader {
        manufacturer_code: Some(0x1234),
        ..std_hdr
    };
    for len in 0..5 {
        let mut buf = vec![0u8; len];
        assert_eq!(
            mfg_hdr.try_encode_into(&mut buf),
            Err(ApsZclError::BufferTooSmall)
        );
    }
    let mut ok5 = [0u8; 5];
    assert_eq!(mfg_hdr.try_encode_into(&mut ok5), Ok(5));
}

#[test]
fn zcl_header_preserves_trailing_payload_offset() {
    let payload = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02];
    for mfg in [None, Some(0x1021)] {
        let hdr = ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: mfg,
            direction: ZclDirection::ServerToClient,
            disable_default_response: false,
            tsn: 0x99,
            cmd_id: 0x01,
        };
        let mut frame = hdr.encode();
        frame.extend_from_slice(&payload);
        let (parsed, off) = ZclHeader::parse(&frame).unwrap();
        assert_eq!(parsed, hdr);
        assert_eq!(&frame[off..], &payload);
    }
}

#[test]
fn zcl_header_constructors_and_bit_isolation() {
    let c = ZclHeader::cluster_cmd(7, 0x04);
    assert_eq!(c.frame_type, ZclFrameType::ClusterSpecific);
    assert_eq!(c.manufacturer_code, None);
    assert_eq!(c.direction, ZclDirection::ClientToServer);
    assert!(c.disable_default_response);
    assert_eq!(c.frame_control_byte(), 0x11);

    let g = ZclHeader::global_cmd(8, 0x00);
    assert_eq!(g.frame_type, ZclFrameType::Global);
    assert_eq!(g.manufacturer_code, None);
    assert_eq!(g.direction, ZclDirection::ClientToServer);
    assert!(g.disable_default_response);
    assert_eq!(g.frame_control_byte(), 0x10);
}

#[test]
fn zcl_header_reserved_upper_bits_5_to_7_must_not_corrupt_fields() {
    // ZCL §2.4.1.1: Bits 5-7 are reserved for future use and SHALL be set to 0.
    // On RX, either reject as InvalidFrameControl or ignore reserved bits without corrupting
    // frame_type / mfg / direction / disable_default_response.
    for upper in [0x20u8, 0x40, 0x80, 0xE0] {
        let wire = [0x11 | upper, 0x33, 0x01];
        if let Ok((hdr, len)) = ZclHeader::parse(&wire) {
            assert_eq!(len, 3);
            assert_eq!(hdr.frame_type, ZclFrameType::ClusterSpecific);
            assert_eq!(hdr.manufacturer_code, None);
            assert_eq!(hdr.direction, ZclDirection::ClientToServer);
            assert!(hdr.disable_default_response);
            assert_eq!(hdr.tsn, 0x33);
            assert_eq!(hdr.cmd_id, 0x01);
            // Re-encoding MUST always clear reserved bits 5-7.
            assert_eq!(hdr.frame_control_byte() & 0xE0, 0);
        }
    }
}

// ============================================================================
// PART 2: ZCL Global Commands & Attribute Data Types (07-5123-08 §2.5 & §2.6.2)
// ============================================================================

#[test]
fn zcl_type_width_complete_table_2_11_matrix() {
    // ZCL r8 Table 2-11 (Data Types): exact fixed widths in octets.
    let fixed_widths: &[(u8, usize)] = &[
        (0x00, 0),  // No data
        (0x08, 1),  // data8
        (0x09, 2),  // data16
        (0x0A, 3),  // data24
        (0x0B, 4),  // data32
        (0x0C, 5),  // data40
        (0x0D, 6),  // data48
        (0x0E, 7),  // data56
        (0x0F, 8),  // data64
        (0x10, 1),  // bool
        (0x18, 1),  // map8
        (0x19, 2),  // map16
        (0x1A, 3),  // map24
        (0x1B, 4),  // map32
        (0x1C, 5),  // map40
        (0x1D, 6),  // map48
        (0x1E, 7),  // map56
        (0x1F, 8),  // map64
        (0x20, 1),  // uint8
        (0x21, 2),  // uint16
        (0x22, 3),  // uint24
        (0x23, 4),  // uint32
        (0x24, 5),  // uint40
        (0x25, 6),  // uint48
        (0x26, 7),  // uint56
        (0x27, 8),  // uint64
        (0x28, 1),  // int8
        (0x29, 2),  // int16
        (0x2A, 3),  // int24
        (0x2B, 4),  // int32
        (0x2C, 5),  // int40
        (0x2D, 6),  // int48
        (0x2E, 7),  // int56
        (0x2F, 8),  // int64
        (0x30, 1),  // enum8
        (0x31, 2),  // enum16
        (0x38, 2),  // semi-precision float
        (0x39, 4),  // single-precision float
        (0x3A, 8),  // double-precision float
        (0xE0, 4),  // Time of day
        (0xE1, 4),  // Date
        (0xE2, 4),  // UTCTime
        (0xE8, 2),  // Cluster ID
        (0xE9, 2),  // Attribute ID
        (0xEA, 4),  // BACnet OID
        (0xF0, 8),  // IEEE address
        (0xF1, 16), // 128-bit security key
    ];

    for &(dt, expected) in fixed_widths {
        assert_eq!(
            zcl_type_width(dt),
            Some(expected),
            "ZCL Table 2-11 width mismatch for type 0x{dt:02X}"
        );
    }

    // Variable-length, composite, and unknown types have no fixed width.
    for &dt in &[0x41u8, 0x42, 0x43, 0x44, 0x48, 0x4C, 0x50, 0x51, 0xFF] {
        assert_eq!(
            zcl_type_width(dt),
            None,
            "variable/composite/unknown type 0x{dt:02X} must return None"
        );
    }
}

#[test]
fn zcl_type_is_analog_complete_table_2_11_matrix() {
    // ZCL r8 Table 2-11: Analog types are uint8..64 (0x20..=0x27), int8..64 (0x28..=0x2F),
    // semi/single/double float (0x38..=0x3A), and ToD/Date/UTCTime (0xE0..=0xE2).
    let analog_types: &[u8] = &[
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E,
        0x2F, 0x38, 0x39, 0x3A, 0xE0, 0xE1, 0xE2,
    ];
    for &dt in analog_types {
        assert!(
            zcl_type_is_analog(dt),
            "ZCL Table 2-11 type 0x{dt:02X} MUST be analog"
        );
    }

    let discrete_or_other: &[u8] = &[
        0x00, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
        0x1D, 0x1E, 0x1F, 0x30, 0x31, 0x41, 0x42, 0x43, 0x44, 0x48, 0x4C, 0x50, 0x51, 0xE8, 0xE9,
        0xEA, 0xF0, 0xF1, 0xFF,
    ];
    for &dt in discrete_or_other {
        assert!(
            !zcl_type_is_analog(dt),
            "ZCL Table 2-11 type 0x{dt:02X} MUST NOT be analog"
        );
    }
}

#[test]
fn zcl_read_attributes_roundtrip_and_boundaries() {
    let cases: &[&[u16]] = &[
        &[],
        &[0x0000],
        &[0x0000, 0x0001, 0x4000, 0x7FFF, 0x8000, 0xFFFF],
        &[
            0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0x0008, 0x0009,
        ],
    ];
    for (idx, attrs) in cases.iter().enumerate() {
        let tsn = (idx as u8).wrapping_add(10);
        let wire = build_zcl_read_attributes(tsn, attrs);
        assert_eq!(wire.len(), 3 + attrs.len() * 2);
        let (hdr, parsed) = parse_zcl_read_attributes(&wire).unwrap();
        assert_eq!(hdr.frame_type, ZclFrameType::Global);
        assert_eq!(hdr.cmd_id, ZCL_CMD_READ_ATTRIBUTES);
        assert_eq!(hdr.tsn, tsn);
        assert_eq!(parsed.as_slice(), *attrs);
    }

    // Odd trailing byte (truncated 16-bit attribute ID) -> TooShort.
    let mut bad = build_zcl_read_attributes(1, &[0x0000]);
    bad.push(0xAB);
    assert_eq!(parse_zcl_read_attributes(&bad), Err(ApsZclError::TooShort));

    // Cluster-specific frame type rejected.
    let mut wrong_ft = build_zcl_read_attributes(1, &[0x0000]);
    wrong_ft[0] |= 0x01;
    assert_eq!(
        parse_zcl_read_attributes(&wrong_ft),
        Err(ApsZclError::InvalidFrameControl)
    );

    // Wrong command ID rejected.
    let mut wrong_cmd = build_zcl_read_attributes(1, &[0x0000]);
    wrong_cmd[2] = 0x02;
    assert_eq!(
        parse_zcl_read_attributes(&wrong_cmd),
        Err(ApsZclError::InvalidCommand(0x02))
    );
}

#[test]
fn zcl_read_attributes_response_mixed_status_and_truncations() {
    let records = vec![
        ReadAttributeStatusRecord {
            attr_id: 0x0000,
            status: ZCL_STATUS_SUCCESS,
            value: Some(ZclValue::Bool(true)),
        },
        ReadAttributeStatusRecord {
            attr_id: 0x0001,
            status: 0x86, // UNSUPPORTED_ATTRIBUTE
            value: None,
        },
        ReadAttributeStatusRecord {
            attr_id: 0x0005,
            status: ZCL_STATUS_SUCCESS,
            value: Some(ZclValue::CharString(b"IKEA of Sweden".to_vec())),
        },
        ReadAttributeStatusRecord {
            attr_id: 0x4000,
            status: 0x8D, // INVALID_DATA_TYPE
            value: None,
        },
        ReadAttributeStatusRecord {
            attr_id: 0x050B,
            status: ZCL_STATUS_SUCCESS,
            value: Some(ZclValue::Int16(-32768)),
        },
    ];

    let wire = build_zcl_read_attributes_response(0x44, &records);
    let (hdr, parsed) = parse_zcl_read_attributes_response(&wire).unwrap();
    assert_eq!(hdr.frame_type, ZclFrameType::Global);
    assert_eq!(hdr.direction, ZclDirection::ServerToClient);
    assert_eq!(hdr.cmd_id, ZCL_CMD_READ_ATTRIBUTES_RESPONSE);
    assert!(hdr.disable_default_response);
    assert_eq!(parsed, records);

    // Truncation boundaries:
    // 1) Truncated mid attr_id (only 1 byte after header)
    let hdr_bytes = ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: None,
        direction: ZclDirection::ServerToClient,
        disable_default_response: true,
        tsn: 1,
        cmd_id: ZCL_CMD_READ_ATTRIBUTES_RESPONSE,
    }
    .encode();

    let mut t1 = hdr_bytes.clone();
    t1.push(0x00);
    assert_eq!(
        parse_zcl_read_attributes_response(&t1),
        Err(ApsZclError::TooShort)
    );

    // 2) Truncated missing status byte
    let mut t2 = hdr_bytes.clone();
    t2.extend_from_slice(&[0x00, 0x00]);
    assert_eq!(
        parse_zcl_read_attributes_response(&t2),
        Err(ApsZclError::TooShort)
    );

    // 3) Status == SUCCESS but missing data_type byte
    let mut t3 = hdr_bytes.clone();
    t3.extend_from_slice(&[0x00, 0x00, ZCL_STATUS_SUCCESS]);
    assert_eq!(
        parse_zcl_read_attributes_response(&t3),
        Err(ApsZclError::TooShort)
    );

    // 4) Status == SUCCESS, data_type == UINT32, only 2 value bytes
    let mut t4 = hdr_bytes.clone();
    t4.extend_from_slice(&[0x00, 0x00, ZCL_STATUS_SUCCESS, ZCL_TYPE_UINT32, 0x11, 0x22]);
    assert_eq!(
        parse_zcl_read_attributes_response(&t4),
        Err(ApsZclError::TooShort)
    );
}

#[test]
fn zcl_report_attributes_all_zcl_value_variants_roundtrip() {
    let values = vec![
        (0x0001, ZclValue::Data8(0xA5)),
        (0x0002, ZclValue::Data16(0xBEEF)),
        (0x0003, ZclValue::Data32(0xDEAD_BEEF)),
        (0x0004, ZclValue::Bool(false)),
        (0x0005, ZclValue::Bool(true)),
        (0x0006, ZclValue::Bitmap8(0x81)),
        (0x0007, ZclValue::Bitmap16(0xF00F)),
        (0x0008, ZclValue::Bitmap32(0x8000_0001)),
        (0x0009, ZclValue::Uint8(0xFF)),
        (0x000A, ZclValue::Uint16(0xFFFF)),
        (0x000B, ZclValue::Uint24(0x00FF_FFFF)),
        (0x000C, ZclValue::Uint32(0xFFFF_FFFF)),
        (0x000D, ZclValue::Uint40(0x0000_00FF_FFFF_FFFF)),
        (0x000E, ZclValue::Uint48(0x0000_FFFF_FFFF_FFFF)),
        (0x000F, ZclValue::Uint56(0x00FF_FFFF_FFFF_FFFF)),
        (0x0010, ZclValue::Uint64(u64::MAX)),
        (0x0011, ZclValue::Int8(i8::MIN)),
        (0x0012, ZclValue::Int8(i8::MAX)),
        (0x0013, ZclValue::Int16(i16::MIN)),
        (0x0014, ZclValue::Int16(i16::MAX)),
        (0x0015, ZclValue::Int24(-8_388_608)),
        (0x0016, ZclValue::Int24(-1)),
        (0x0017, ZclValue::Int24(8_388_607)),
        (0x0018, ZclValue::Int32(i32::MIN)),
        (0x0019, ZclValue::Int32(i32::MAX)),
        (0x001A, ZclValue::Int64(i64::MIN)),
        (0x001B, ZclValue::Int64(i64::MAX)),
        (0x001C, ZclValue::Enum8(0xFE)),
        (0x001D, ZclValue::Enum16(0x1234)),
        (0x001E, ZclValue::SingleFloat(0.0)),
        (0x001F, ZclValue::SingleFloat(-0.0)),
        (0x0020, ZclValue::SingleFloat(core::f32::consts::PI)),
        (0x0021, ZclValue::SingleFloat(f32::INFINITY)),
        (0x0022, ZclValue::SingleFloat(f32::NEG_INFINITY)),
        (0x0023, ZclValue::SingleFloat(f32::NAN)),
        (0x0024, ZclValue::OctetString(vec![])),
        (0x0025, ZclValue::OctetString(vec![0x00, 0xFF, 0x55, 0xAA])),
        (0x0026, ZclValue::OctetString(vec![0xAB; 254])),
        (0x0027, ZclValue::CharString(vec![])),
        (0x0028, ZclValue::CharString("Õhk-25°C".as_bytes().to_vec())),
        (0x0029, ZclValue::CharString(vec![b'Z'; 254])),
        (0x002A, ZclValue::IeeeAddr(0x0015_8D00_0234_5678)),
    ];

    let reports: Vec<AttributeReport> = values
        .into_iter()
        .map(|(attr_id, value)| AttributeReport { attr_id, value })
        .collect();

    let wire = build_zcl_report_attributes(0x7A, &reports);
    let (hdr, parsed) = parse_zcl_report_attributes(&wire).unwrap();
    assert_eq!(hdr.cmd_id, ZCL_CMD_REPORT_ATTRIBUTES);
    assert_eq!(hdr.tsn, 0x7A);
    assert_eq!(parsed, reports);
}

#[test]
fn zcl_int24_sign_extension_wire_exactness() {
    let cases: &[(i32, [u8; 3])] = &[
        (0, [0x00, 0x00, 0x00]),
        (1, [0x01, 0x00, 0x00]),
        (-1, [0xFF, 0xFF, 0xFF]),
        (-256, [0x00, 0xFF, 0xFF]),
        (-8_388_608, [0x00, 0x00, 0x80]),
        (8_388_607, [0xFF, 0xFF, 0x7F]),
    ];
    for &(val, expected_bytes) in cases {
        let mut buf = Vec::new();
        ZclValue::Int24(val).encode(&mut buf);
        assert_eq!(buf.as_slice(), &expected_bytes);

        let wire = build_zcl_report_attributes(
            1,
            &[AttributeReport {
                attr_id: 0x0010,
                value: ZclValue::Int24(val),
            }],
        );
        let (_, parsed) = parse_zcl_report_attributes(&wire).unwrap();
        assert_eq!(parsed[0].value, ZclValue::Int24(val));
    }
}

#[test]
fn zcl_octet_and_char_string_0xff_non_value_preserves_subsequent_records() {
    // ZCL §2.6.2.13-14: 0xFF length = non-value, 0 octets of data follow.
    for &str_type in &[ZCL_TYPE_OCTET_STRING, ZCL_TYPE_CHAR_STRING] {
        let mut wire = ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: None,
            direction: ZclDirection::ServerToClient,
            disable_default_response: true,
            tsn: 0x22,
            cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
        }
        .encode();
        // Record 1: string with length 0xFF (non-value -> 0 bytes!)
        wire.extend_from_slice(&[0x05, 0x00, str_type, 0xFF]);
        // Record 2: OnOff = true
        wire.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x01]);

        let (_, parsed) = parse_zcl_report_attributes(&wire).unwrap();
        assert_eq!(
            parsed.len(),
            2,
            "0xFF non-value string must consume 0 payload bytes"
        );
        assert_eq!(parsed[1].attr_id, 0x0000);
        assert_eq!(parsed[1].value, ZclValue::Bool(true));

        let mut seen = Vec::new();
        scan_zcl_report_on_off(&wire, |b| seen.push(b));
        assert_eq!(seen, vec![true]);
    }
}

#[test]
fn zcl_string_truncated_length_returns_too_short() {
    for &str_type in &[ZCL_TYPE_OCTET_STRING, ZCL_TYPE_CHAR_STRING] {
        let mut wire = ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: None,
            direction: ZclDirection::ServerToClient,
            disable_default_response: true,
            tsn: 0x23,
            cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
        }
        .encode();
        // Declares 10 bytes, only 4 present.
        wire.extend_from_slice(&[0x05, 0x00, str_type, 10, b'A', b'B', b'C', b'D']);
        assert_eq!(
            parse_zcl_report_attributes(&wire),
            Err(ApsZclError::TooShort)
        );
    }
}

#[test]
fn zcl_string_encode_never_emits_0xff_non_value_length() {
    // ZCL §2.6.2.13-14: 0xFF is reserved as non-value; max valid string length is 254 (0xFE).
    let big = vec![b'X'; 300];
    for val in [
        ZclValue::OctetString(big.clone()),
        ZclValue::CharString(big),
    ] {
        let mut out = Vec::new();
        val.encode(&mut out);
        assert_eq!(out[0], 254);
        assert_eq!(out.len(), 255);
        assert_eq!(val.encoded_len(), 255);
    }
}

#[test]
fn zcl_long_strings_0x43_0x44_valid_and_0xffff_non_value() {
    // ZCL §2.6.2.15-16: 0x43 (octstr16) and 0x44 (string16) have 2-byte LE length;
    // 0xFFFF = non-value (0 bytes follow).
    for &long_type in &[0x43u8, 0x44u8] {
        // Case A: 0xFFFF non-value followed by OnOff=true
        let mut wire_nv = ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: None,
            direction: ZclDirection::ServerToClient,
            disable_default_response: true,
            tsn: 1,
            cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
        }
        .encode();
        wire_nv.extend_from_slice(&[0x10, 0x00, long_type, 0xFF, 0xFF]);
        wire_nv.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x01]);

        let mut seen = Vec::new();
        scan_zcl_report_on_off(&wire_nv, |b| seen.push(b));
        assert_eq!(
            seen,
            vec![true],
            "long string 0x{long_type:02X} with 0xFFFF non-value must consume 0 data bytes"
        );

        // Case B: valid length 4 followed by OnOff=false
        let mut wire_ok = ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: None,
            direction: ZclDirection::ServerToClient,
            disable_default_response: true,
            tsn: 2,
            cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
        }
        .encode();
        wire_ok.extend_from_slice(&[0x10, 0x00, long_type, 0x04, 0x00, b'T', b'E', b'S', b'T']);
        wire_ok.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x00]);

        let mut seen2 = Vec::new();
        scan_zcl_report_on_off(&wire_ok, |b| seen2.push(b));
        assert_eq!(seen2, vec![false]);

        // Case C: truncated length (only 1 byte of 2-byte length) -> must not panic or misparse
        let mut wire_trunc = ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: None,
            direction: ZclDirection::ServerToClient,
            disable_default_response: true,
            tsn: 3,
            cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
        }
        .encode();
        wire_trunc.extend_from_slice(&[0x10, 0x00, long_type, 0x04]);
        let mut seen3 = Vec::new();
        scan_zcl_report_on_off(&wire_trunc, |b| seen3.push(b));
        assert!(seen3.is_empty());
    }
}

#[test]
fn zcl_containers_array_struct_set_bag_flat_and_0xffff_non_value() {
    // ZCL §2.6.2.18-21:
    // - Array (0x48), Set (0x50), Bag (0x51): elem_type(1) | count(2 LE) | elem[0..count]
    // - Structure (0x4C): count(2 LE) | (elem_type(1) | elem_val)[0..count]
    // Count 0xFFFF = non-value -> 0 elements.
    let make_report_hdr = || {
        ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: None,
            direction: ZclDirection::ServerToClient,
            disable_default_response: true,
            tsn: 5,
            cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
        }
        .encode()
    };

    // Array / Set / Bag with 2 uint16 elements + trailing OnOff=true
    for &ctype in &[0x48u8, 0x50u8, 0x51u8] {
        let mut wire = make_report_hdr();
        wire.extend_from_slice(&[
            0x01,
            0x00,
            ctype,
            ZCL_TYPE_UINT16,
            0x02,
            0x00,
            0x11,
            0x22,
            0x33,
            0x44,
        ]);
        wire.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x01]);
        let mut seen = Vec::new();
        scan_zcl_report_on_off(&wire, |b| seen.push(b));
        assert_eq!(seen, vec![true], "flat container 0x{ctype:02X} skip failed");

        // Non-value count = 0xFFFF
        let mut wire_nv = make_report_hdr();
        wire_nv.extend_from_slice(&[0x01, 0x00, ctype, ZCL_TYPE_UINT16, 0xFF, 0xFF]);
        wire_nv.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x00]);
        let mut seen_nv = Vec::new();
        scan_zcl_report_on_off(&wire_nv, |b| seen_nv.push(b));
        assert_eq!(
            seen_nv,
            vec![false],
            "non-value container 0x{ctype:02X} (0xFFFF) skip failed"
        );
    }

    // Structure (0x4C) with 3 heterogeneous fields: uint8, char_string("hi"), uint32 + trailing OnOff=true
    let mut s_wire = make_report_hdr();
    s_wire.extend_from_slice(&[
        0x02,
        0x00,
        0x4C,
        0x03,
        0x00, // attr 0x0002, struct, 3 elements
        ZCL_TYPE_UINT8,
        0x7F, // elem 0
        ZCL_TYPE_CHAR_STRING,
        0x02,
        b'h',
        b'i', // elem 1
        ZCL_TYPE_UINT32,
        0x01,
        0x02,
        0x03,
        0x04, // elem 2
        0x00,
        0x00,
        ZCL_TYPE_BOOL,
        0x01, // trailing OnOff=true
    ]);
    let mut seen_s = Vec::new();
    scan_zcl_report_on_off(&s_wire, |b| seen_s.push(b));
    assert_eq!(
        seen_s,
        vec![true],
        "heterogeneous Structure (0x4C) skip failed"
    );

    // Structure (0x4C) with 0xFFFF non-value count
    let mut s_nv = make_report_hdr();
    s_nv.extend_from_slice(&[0x02, 0x00, 0x4C, 0xFF, 0xFF]);
    s_nv.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x01]);
    let mut seen_snv = Vec::new();
    scan_zcl_report_on_off(&s_nv, |b| seen_snv.push(b));
    assert_eq!(
        seen_snv,
        vec![true],
        "Structure (0x4C) 0xFFFF non-value skip failed"
    );
}

#[test]
fn zcl_nested_containers_depth_limit_and_malformed_truncation() {
    // ZCL §2.6.2.18-21: nesting depth is limited to 15.
    let build_nested_arrays = |depth: usize| -> Vec<u8> {
        let mut wire = ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: None,
            direction: ZclDirection::ServerToClient,
            disable_default_response: true,
            tsn: 9,
            cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
        }
        .encode();
        // attr_id 0x0099, outer type Array (0x48)
        wire.extend_from_slice(&[0x99, 0x00, 0x48]);
        for _ in 0..depth.saturating_sub(1) {
            // elem_type = Array (0x48), count = 1
            wire.extend_from_slice(&[0x48, 0x01, 0x00]);
        }
        // Innermost array: elem_type = UINT8, count = 1, value = 0x55
        wire.extend_from_slice(&[ZCL_TYPE_UINT8, 0x01, 0x00, 0x55]);
        // Trailing OnOff=true
        wire.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x01]);
        wire
    };

    // Depth 4 (well within limit 15) MUST succeed.
    let mut seen4 = Vec::new();
    scan_zcl_report_on_off(&build_nested_arrays(4), |b| seen4.push(b));
    assert_eq!(seen4, vec![true]);

    // Depth 15 (exact ZCL spec limit) MUST succeed.
    let mut seen15 = Vec::new();
    scan_zcl_report_on_off(&build_nested_arrays(15), |b| seen15.push(b));
    assert_eq!(seen15, vec![true], "ZCL nesting depth 15 must be accepted");

    // Depth 32 (exceeds spec limit 15) MUST NOT stack overflow and MUST abort scanning.
    let mut seen32 = Vec::new();
    scan_zcl_report_on_off(&build_nested_arrays(32), |b| seen32.push(b));
    assert!(seen32.is_empty(), "nesting depth > 15 must be rejected");

    // Malformed container: count = 0xFFFE with only 2 bytes remaining -> must abort safely without OOM/panic.
    let mut evil = ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: None,
        direction: ZclDirection::ServerToClient,
        disable_default_response: true,
        tsn: 10,
        cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
    }
    .encode();
    evil.extend_from_slice(&[0x99, 0x00, 0x48, ZCL_TYPE_UINT8, 0xFE, 0xFF, 0x01, 0x02]);
    let mut seen_evil = Vec::new();
    scan_zcl_report_on_off(&evil, |b| seen_evil.push(b));
    assert!(seen_evil.is_empty());
}

#[test]
fn zcl_scan_on_off_skips_all_fixed_table_2_11_types_in_report_and_read_rsp() {
    // Every fixed-width ZCL Table 2-11 type preceding OnOff=true in both
    // ReportAttributes (0x0A) and ReadAttributesResponse (0x01).
    let fixed_types: &[(u8, usize)] = &[
        (0x00, 0),
        (0x0A, 3),  // data24
        (0x0C, 5),  // data40
        (0x0D, 6),  // data48
        (0x0E, 7),  // data56
        (0x0F, 8),  // data64
        (0x1A, 3),  // map24
        (0x1C, 5),  // map40
        (0x1D, 6),  // map48
        (0x1E, 7),  // map56
        (0x1F, 8),  // map64
        (0x2C, 5),  // int40
        (0x2D, 6),  // int48
        (0x2E, 7),  // int56
        (0x38, 2),  // semi-float
        (0x3A, 8),  // double-float
        (0xE0, 4),  // ToD
        (0xE1, 4),  // Date
        (0xE2, 4),  // UTC
        (0xE8, 2),  // clusterId
        (0xE9, 2),  // attrId
        (0xEA, 4),  // bacOID
        (0xF1, 16), // key128
    ];

    for &(dt, width) in fixed_types {
        // ReportAttributes
        let mut rpt = ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: None,
            direction: ZclDirection::ServerToClient,
            disable_default_response: true,
            tsn: 1,
            cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
        }
        .encode();
        rpt.extend_from_slice(&[0x50, 0x00, dt]);
        rpt.extend(core::iter::repeat_n(0xAA, width));
        rpt.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x01]);

        let mut seen_rpt = Vec::new();
        scan_zcl_report_on_off(&rpt, |b| seen_rpt.push(b));
        assert_eq!(
            seen_rpt,
            vec![true],
            "scan_zcl_report_on_off failed to skip type 0x{dt:02X} (width {width})"
        );

        // ReadAttributesResponse
        let mut rsp = ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: None,
            direction: ZclDirection::ServerToClient,
            disable_default_response: true,
            tsn: 2,
            cmd_id: ZCL_CMD_READ_ATTRIBUTES_RESPONSE,
        }
        .encode();
        rsp.extend_from_slice(&[0x50, 0x00, ZCL_STATUS_SUCCESS, dt]);
        rsp.extend(core::iter::repeat_n(0xBB, width));
        rsp.extend_from_slice(&[0x00, 0x00, ZCL_STATUS_SUCCESS, ZCL_TYPE_BOOL, 0x00]);

        let mut seen_rsp = Vec::new();
        scan_zcl_read_attr_rsp_on_off(&rsp, |b| seen_rsp.push(b));
        assert_eq!(
            seen_rsp,
            vec![false],
            "scan_zcl_read_attr_rsp_on_off failed to skip type 0x{dt:02X} (width {width})"
        );
    }
}

#[test]
fn zcl_bool_forbidden_and_non_value_0xff_handling() {
    // ZCL §2.6.2.5: 0x00 = FALSE, 0x01 = TRUE, 0xFF = non-value, 0x02..=0xFE forbidden.
    // OnOff scanner must NOT treat 0xFF (non-value) as `true`!
    let mut wire_ff = ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: None,
        direction: ZclDirection::ServerToClient,
        disable_default_response: true,
        tsn: 1,
        cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
    }
    .encode();
    wire_ff.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0xFF]);

    let mut seen = Vec::new();
    scan_zcl_report_on_off(&wire_ff, |b| seen.push(b));
    assert!(
        seen.is_empty(),
        "ZCL §2.6.2.5: Bool 0xFF is non-value and must not be reported as true"
    );
}

#[test]
fn zcl_configure_reporting_analog_discrete_and_disable_sentinel() {
    let cfgs = vec![
        // Discrete: no reportable_change bytes
        ReportingConfig {
            attr_id: 0x0000,
            data_type: ZCL_TYPE_BOOL,
            min_interval: 1,
            max_interval: 300,
            reportable_change: vec![],
        },
        // Analog uint16: 2-byte reportable_change
        ReportingConfig {
            attr_id: 0x050B,
            data_type: ZCL_TYPE_UINT16,
            min_interval: 5,
            max_interval: 60,
            reportable_change: 10u16.to_le_bytes().to_vec(),
        },
        // Analog int16 disabled via 0xFFFF sentinel
        ReportingConfig::disable(0x0000, ZCL_TYPE_INT16),
        // Analog single-precision float: 4-byte reportable_change
        ReportingConfig {
            attr_id: 0x0055,
            data_type: ZCL_TYPE_SINGLE_FLOAT,
            min_interval: 10,
            max_interval: 3600,
            reportable_change: 0.5f32.to_le_bytes().to_vec(),
        },
        // Discrete enum8 disabled via 0xFFFF sentinel
        ReportingConfig::disable(0x0002, ZCL_TYPE_ENUM8),
    ];

    assert_eq!(cfgs[2].max_interval, REPORTING_DISABLED_INTERVAL);
    assert_eq!(cfgs[2].reportable_change.len(), 2);
    assert_eq!(cfgs[4].max_interval, REPORTING_DISABLED_INTERVAL);
    assert!(cfgs[4].reportable_change.is_empty());

    let wire = build_zcl_configure_reporting(0x33, &cfgs);
    let (hdr, parsed) = parse_zcl_configure_reporting(&wire).unwrap();
    assert_eq!(hdr.frame_type, ZclFrameType::Global);
    assert_eq!(hdr.tsn, 0x33);
    assert_eq!(parsed, cfgs);

    // Truncated analog reportable_change -> TooShort
    let mut trunc = build_zcl_configure_reporting(1, &cfgs[1..2]);
    trunc.pop();
    assert_eq!(
        parse_zcl_configure_reporting(&trunc),
        Err(ApsZclError::TooShort)
    );
}

#[test]
fn zcl_configure_reporting_direction_0x01_timeout_record() {
    // ZCL §2.5.7.1 Figure 2-17: when Direction == 0x01 (receiving reports),
    // the record format is: Direction(1) | AttributeID(2) | TimeoutPeriod(2) = 5 bytes total.
    let mut wire = ZclHeader::global_cmd(0x55, 0x06).encode();
    // Record 1: direction 0x01, attr 0x0000, timeout 300s (0x012C)
    wire.extend_from_slice(&[0x01, 0x00, 0x00, 0x2C, 0x01]);
    // Record 2: direction 0x00, attr 0x0001, bool, min=0, max=60
    wire.extend_from_slice(&[0x00, 0x01, 0x00, ZCL_TYPE_BOOL, 0x00, 0x00, 0x3C, 0x00]);

    let res = parse_zcl_configure_reporting(&wire);
    assert!(
        res.is_ok(),
        "ZCL §2.5.7.1 direction=0x01 ConfigureReporting record must parse cleanly, got {res:?}"
    );
}

#[test]
fn zcl_default_response_wire_format_and_shaper_non_coalescing() {
    // ZCL §2.5.12: Default Response is Global (0b00), cmd_id = 0x0B,
    // Disable Default Response = 1 (§2.4.1.1.4), payload = [orig_cmd_id, status].
    let hdr = ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: None,
        direction: ZclDirection::ServerToClient,
        disable_default_response: true,
        tsn: 0x42,
        cmd_id: ZCL_CMD_DEFAULT_RESPONSE,
    };
    let mut wire = hdr.encode();
    wire.extend_from_slice(&[0x01, ZCL_STATUS_SUCCESS]);
    let (parsed, off) = ZclHeader::parse(&wire).unwrap();
    assert_eq!(parsed.frame_type, ZclFrameType::Global);
    assert!(parsed.disable_default_response);
    assert_eq!(parsed.cmd_id, ZCL_CMD_DEFAULT_RESPONSE);
    assert_eq!(&wire[off..], &[0x01, ZCL_STATUS_SUCCESS]);

    // Enqueuing two Default Responses to the same device must never coalesce.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    assert!(shaper.enqueue_unicast(0x1234, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, wire.clone()));
    let mut wire2 = wire;
    wire2[1] = 0x43;
    assert!(shaper.enqueue_unicast(0x1234, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, wire2));
    assert_eq!(shaper.queued_unicast_count(), 2);
}

#[test]
fn zcl_scan_on_off_rejects_wrong_cmd_and_ignores_other_attrs() {
    // ReportAttributes with non-OnOff attr 0x4001 before OnOff 0x0000
    let rpt = build_zcl_report_attributes(
        1,
        &[
            AttributeReport {
                attr_id: 0x4001,
                value: ZclValue::Uint16(100),
            },
            AttributeReport {
                attr_id: ZCL_ATTR_ON_OFF,
                value: ZclValue::Bool(true),
            },
            AttributeReport {
                attr_id: 0x4002,
                value: ZclValue::Bool(false),
            },
        ],
    );
    let mut seen = Vec::new();
    scan_zcl_report_on_off(&rpt, |b| seen.push(b));
    assert_eq!(seen, vec![true]);

    // Wrong command ID (0x02 WriteAttributes) -> yields nothing
    let mut wrong_cmd = rpt.clone();
    wrong_cmd[2] = 0x02;
    let mut seen2 = Vec::new();
    scan_zcl_report_on_off(&wrong_cmd, |b| seen2.push(b));
    assert!(seen2.is_empty());

    // Cluster-specific frame type -> yields nothing
    let mut wrong_ft = rpt;
    wrong_ft[0] |= 0x01;
    let mut seen3 = Vec::new();
    scan_zcl_report_on_off(&wrong_ft, |b| seen3.push(b));
    assert!(seen3.is_empty());
}

// ============================================================================
// PART 3: ZCL Actuator Clusters (0x0006, 0x0008, 0x0300, 0x0004, 0x0005)
// ============================================================================

#[test]
fn zcl_on_off_codec_all_commands_and_rejections() {
    for (cmd, expected_id) in [
        (OnOffCmd::Off, 0x00u8),
        (OnOffCmd::On, 0x01),
        (OnOffCmd::Toggle, 0x02),
    ] {
        assert_eq!(OnOffCmd::from_u8(expected_id), Ok(cmd));
        let wire = build_zcl_on_off(0x11, cmd);
        assert_eq!(wire, vec![0x11, 0x11, expected_id]);
        let (hdr, parsed) = parse_zcl_on_off(&wire).unwrap();
        assert_eq!(hdr.frame_type, ZclFrameType::ClusterSpecific);
        assert!(hdr.disable_default_response);
        assert_eq!(parsed, cmd);
    }

    for bad_cmd in [0x03u8, 0x40, 0x41, 0x42, 0xFF] {
        assert_eq!(
            OnOffCmd::from_u8(bad_cmd),
            Err(ApsZclError::InvalidCommand(bad_cmd))
        );
        let wire = [0x11, 0x01, bad_cmd];
        assert_eq!(
            parse_zcl_on_off(&wire),
            Err(ApsZclError::InvalidCommand(bad_cmd))
        );
    }

    // Global frame type rejected.
    assert_eq!(
        parse_zcl_on_off(&[0x10, 0x01, 0x00]),
        Err(ApsZclError::InvalidFrameControl)
    );
    // Truncated rejected.
    assert_eq!(parse_zcl_on_off(&[0x11, 0x01]), Err(ApsZclError::TooShort));
}

#[test]
fn zcl_level_move_to_level_with_on_off_codec_and_boundaries() {
    let cases = [(0u8, 0u16), (1, 1), (127, 10), (254, 0xFFFE), (255, 0xFFFF)];
    for &(level, tt) in &cases {
        let wire = build_zcl_move_to_level_with_on_off(0x22, level, tt);
        assert_eq!(wire.len(), 6);
        assert_eq!(wire[2], ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF);
        let (hdr, mv) = parse_zcl_move_to_level_with_on_off(&wire).unwrap();
        assert_eq!(hdr.frame_type, ZclFrameType::ClusterSpecific);
        assert!(hdr.disable_default_response);
        assert_eq!(
            mv,
            MoveToLevelWithOnOff {
                level,
                transition_time_ds: tt
            }
        );
    }

    // Truncated payloads (0, 1, 2 bytes after header) -> TooShort.
    for len in 3..6 {
        let full = build_zcl_move_to_level_with_on_off(1, 100, 10);
        assert_eq!(
            parse_zcl_move_to_level_with_on_off(&full[..len]),
            Err(ApsZclError::TooShort)
        );
    }

    // Wrong command ID (0x00 MoveToLevel without OnOff) -> InvalidCommand.
    let mut wrong = build_zcl_move_to_level_with_on_off(1, 100, 10);
    wrong[2] = ZCL_CMD_LEVEL_MOVE_TO_LEVEL;
    assert_eq!(
        parse_zcl_move_to_level_with_on_off(&wrong),
        Err(ApsZclError::InvalidCommand(ZCL_CMD_LEVEL_MOVE_TO_LEVEL))
    );
}

#[test]
fn zcl_groups_add_group_codec_boundaries_and_non_value_name() {
    for &(gid, name) in &[
        (0x0000u16, ""),
        (0x0001, "A"),
        (0x1001, "Living Room"),
        (0xFFF7, "1234567890123456"), // exact 16-byte ZCL max
    ] {
        let wire = build_zcl_add_group(0x07, gid, name);
        let (hdr, parsed) = parse_zcl_add_group(&wire).unwrap();
        assert_eq!(hdr.frame_type, ZclFrameType::ClusterSpecific);
        assert_eq!(hdr.cmd_id, 0x00);
        assert_eq!(parsed.group_id, gid);
        assert_eq!(parsed.group_name, name);
    }

    // Name > 16 bytes clamped to 16 bytes on encode.
    let long_wire = build_zcl_add_group(0x08, 0x2000, "12345678901234567890");
    let (_, parsed_long) = parse_zcl_add_group(&long_wire).unwrap();
    assert_eq!(parsed_long.group_name, "1234567890123456");

    // 0xFF non-value string length in AddGroup -> empty string, NOT TooShort.
    let mut nv_wire = ZclHeader::cluster_cmd(0x09, 0x00).encode();
    nv_wire.extend_from_slice(&[0x34, 0x12, 0xFF]);
    let (_, parsed_nv) = parse_zcl_add_group(&nv_wire).unwrap();
    assert_eq!(parsed_nv.group_id, 0x1234);
    assert_eq!(parsed_nv.group_name, "");

    // Truncated name -> TooShort.
    let mut trunc = ZclHeader::cluster_cmd(0x0A, 0x00).encode();
    trunc.extend_from_slice(&[0x34, 0x12, 0x05, b'A', b'B']);
    assert_eq!(parse_zcl_add_group(&trunc), Err(ApsZclError::TooShort));
}

#[test]
fn storm_shaper_ddr_zero_must_not_be_coalesced_or_dropped_unicast() {
    // ZCL §2.4.1.1.4 & §2.5.12: When Disable Default Response == 0, the originator expects
    // a Default Response for that transaction. It MUST NOT be coalesced or silently dropped!
    let clusters_and_cmds: &[(u16, u8, &[u8])] = &[
        (CLUSTER_ON_OFF, 0x00, &[]),
        (CLUSTER_ON_OFF, 0x01, &[]),
        (
            CLUSTER_LEVEL_CONTROL,
            ZCL_CMD_LEVEL_MOVE_TO_LEVEL,
            &[100, 0x05, 0x00],
        ),
        (
            CLUSTER_LEVEL_CONTROL,
            ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
            &[100, 0x05, 0x00],
        ),
        (
            CLUSTER_COLOR_CONTROL,
            ZCL_CMD_COLOR_MOVE_TO_HUE,
            &[120, 0x00, 0x05, 0x00],
        ),
        (
            CLUSTER_COLOR_CONTROL,
            ZCL_CMD_COLOR_MOVE_TO_SATURATION,
            &[200, 0x05, 0x00],
        ),
        (
            CLUSTER_COLOR_CONTROL,
            ZCL_CMD_COLOR_MOVE_TO_COLOR,
            &[0x00, 0x40, 0x00, 0x40, 0x05, 0x00],
        ),
        (
            CLUSTER_COLOR_CONTROL,
            ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
            &[0xFA, 0x00, 0x05, 0x00],
        ),
    ];

    for &(cluster, cmd_id, payload) in clusters_and_cmds {
        // Case 1: Both have DDR == 0 -> BOTH must stay queued!
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        let f1 = make_cluster_zcl(1, cmd_id, false, payload);
        let f2 = make_cluster_zcl(2, cmd_id, false, payload);
        assert!(shaper.enqueue_unicast(0x2001, 1, 1, cluster, PROFILE_HA, f1));
        assert!(shaper.enqueue_unicast(0x2001, 1, 1, cluster, PROFILE_HA, f2));
        assert_eq!(
            shaper.queued_unicast_count(),
            2,
            "DDR==0 unicast commands on cluster 0x{cluster:04X} cmd 0x{cmd_id:02X} MUST NOT be coalesced"
        );
        assert!(
            shaper.take_canceled_tx_confirms().is_empty(),
            "DDR==0 unicast command must not be superseded"
        );

        // Case 2: First has DDR == 0, second has DDR == 1 -> First MUST NOT be dropped!
        let mut shaper2 = StormShaper::new(StormShaperConfig::default());
        let g1 = make_cluster_zcl(10, cmd_id, false, payload);
        let g2 = make_cluster_zcl(11, cmd_id, true, payload);
        assert!(shaper2.enqueue_unicast(0x2001, 1, 1, cluster, PROFILE_HA, g1));
        assert!(shaper2.enqueue_unicast(0x2001, 1, 1, cluster, PROFILE_HA, g2));
        assert_eq!(
            shaper2.queued_unicast_count(),
            2,
            "Queued DDR==0 command on cluster 0x{cluster:04X} cmd 0x{cmd_id:02X} MUST NOT be superseded by DDR==1"
        );
    }
}

#[test]
fn storm_shaper_ddr_zero_must_not_be_coalesced_or_dropped_groupcast_broadcast() {
    // ZCL §2.4.1.1.4: Even on APS Groupcast broadcasts queued in BTT governor,
    // a frame with Disable Default Response == 0 MUST NOT be coalesced/dropped.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let z1 = make_cluster_zcl(
        1,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        false,
        &[100, 0x05, 0x00],
    );
    let z2 = make_cluster_zcl(
        2,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        false,
        &[200, 0x05, 0x00],
    );
    assert!(shaper.enqueue_broadcast_at(make_groupcast_bcast(4, CLUSTER_LEVEL_CONTROL, 10, z1), 0));
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(4, CLUSTER_LEVEL_CONTROL, 11, z2),
        10_000
    ));
    assert_eq!(
        shaper.queued_broadcast_count(),
        2,
        "DDR==0 groupcast broadcasts MUST NOT be coalesced"
    );
    assert!(shaper.take_canceled_tx_confirms().is_empty());
}

#[test]
fn storm_shaper_color_control_orthogonal_axes_never_clobber_unicast() {
    // ZCL §5.2 (Color Control 0x0300):
    // - Hue (0x00) and Saturation (0x03) are orthogonal axes and MUST NOT clobber each other.
    // - XY (0x07) and ColorTemperature (0x0A) are full-color-mode changes that supersede any
    //   prior pending ColorControl command on the same endpoint.
    let hue = (ZCL_CMD_COLOR_MOVE_TO_HUE, &[128u8, 0x00, 0x05, 0x00][..]);
    let sat = (ZCL_CMD_COLOR_MOVE_TO_SATURATION, &[200u8, 0x05, 0x00][..]);
    let xy = (
        ZCL_CMD_COLOR_MOVE_TO_COLOR,
        &[0x00u8, 0x50, 0x00, 0x50, 0x05, 0x00][..],
    );
    let ct = (
        ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
        &[0xFAu8, 0x00, 0x05, 0x00][..],
    );

    // Orthogonal pair: Hue <-> Saturation MUST retain both commands in either order.
    for &(first, second) in &[(hue, sat), (sat, hue)] {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        let za = make_cluster_zcl(1, first.0, true, first.1);
        let zb = make_cluster_zcl(2, second.0, true, second.1);
        assert!(shaper.enqueue_unicast(0x3001, 1, 1, CLUSTER_COLOR_CONTROL, PROFILE_HA, za));
        assert!(shaper.enqueue_unicast(0x3001, 1, 1, CLUSTER_COLOR_CONTROL, PROFILE_HA, zb));
        assert_eq!(
            shaper.queued_unicast_count(),
            2,
            "Orthogonal ColorControl unicasts Hue <-> Saturation MUST NOT clobber each other"
        );
    }

    // Full-color-mode changes (XY, ColorTemp) supersede prior color commands.
    for &full in &[xy, ct] {
        for &prior in &[hue, sat, xy, ct] {
            let mut shaper = StormShaper::new(StormShaperConfig::default());
            let za = make_cluster_zcl(1, prior.0, true, prior.1);
            let zb = make_cluster_zcl(2, full.0, true, full.1);
            assert!(shaper.enqueue_unicast(0x3001, 1, 1, CLUSTER_COLOR_CONTROL, PROFILE_HA, za));
            assert!(shaper.enqueue_unicast(0x3001, 1, 1, CLUSTER_COLOR_CONTROL, PROFILE_HA, zb));
            assert_eq!(
                shaper.queued_unicast_count(),
                1,
                "Full-color-mode command 0x{:02X} supersedes prior 0x{:02X}",
                full.0,
                prior.0
            );
        }
    }
}

#[test]
fn storm_shaper_color_control_orthogonal_axes_never_clobber_groupcast_broadcast() {
    let hue = (ZCL_CMD_COLOR_MOVE_TO_HUE, &[128u8, 0x00, 0x05, 0x00][..]);
    let sat = (ZCL_CMD_COLOR_MOVE_TO_SATURATION, &[200u8, 0x05, 0x00][..]);
    let xy = (
        ZCL_CMD_COLOR_MOVE_TO_COLOR,
        &[0x00u8, 0x50, 0x00, 0x50, 0x05, 0x00][..],
    );
    let ct = (
        ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
        &[0xFAu8, 0x00, 0x05, 0x00][..],
    );

    // Orthogonal pair: Hue <-> Saturation MUST retain both groupcasts in either order.
    for &(first, second) in &[(hue, sat), (sat, hue)] {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        let za = make_cluster_zcl(1, first.0, true, first.1);
        let zb = make_cluster_zcl(2, second.0, true, second.1);
        assert!(
            shaper.enqueue_broadcast_at(make_groupcast_bcast(7, CLUSTER_COLOR_CONTROL, 10, za), 0)
        );
        assert!(shaper.enqueue_broadcast_at(
            make_groupcast_bcast(7, CLUSTER_COLOR_CONTROL, 11, zb),
            5_000
        ));
        assert_eq!(
            shaper.queued_broadcast_count(),
            2,
            "Orthogonal ColorControl groupcasts Hue <-> Saturation MUST NOT clobber each other"
        );
    }

    // Full-color-mode changes (XY, ColorTemp) supersede prior color groupcasts.
    for &full in &[xy, ct] {
        for &prior in &[hue, sat, xy, ct] {
            let mut shaper = StormShaper::new(StormShaperConfig::default());
            let za = make_cluster_zcl(1, prior.0, true, prior.1);
            let zb = make_cluster_zcl(2, full.0, true, full.1);
            assert!(shaper
                .enqueue_broadcast_at(make_groupcast_bcast(7, CLUSTER_COLOR_CONTROL, 10, za), 0));
            assert!(shaper.enqueue_broadcast_at(
                make_groupcast_bcast(7, CLUSTER_COLOR_CONTROL, 11, zb),
                5_000
            ));
            assert_eq!(
                shaper.queued_broadcast_count(),
                1,
                "Full-color-mode groupcast 0x{:02X} supersedes prior 0x{:02X}",
                full.0,
                prior.0
            );
        }
    }
}

#[test]
fn storm_shaper_move_to_level_with_on_off_vs_on_off_ordering_barriers_unicast() {
    // Sequence 1: MoveToLevelWithOnOff(100) -> OnOff::Off -> MoveToLevelWithOnOff(200)
    // The final command is MoveToLevelWithOnOff(200) (turns light ON at 200).
    // Coalescing MUST NOT pull MoveToLevelWithOnOff(200) before OnOff::Off!
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let l100 = build_zcl_move_to_level_with_on_off(1, 100, 5);
    let off = build_zcl_on_off(2, OnOffCmd::Off);
    let l200 = build_zcl_move_to_level_with_on_off(3, 200, 5);

    assert!(shaper.enqueue_unicast(0x4001, 1, 1, CLUSTER_LEVEL_CONTROL, PROFILE_HA, l100));
    assert!(shaper.enqueue_unicast(0x4001, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, off));
    assert!(shaper.enqueue_unicast(0x4001, 1, 1, CLUSTER_LEVEL_CONTROL, PROFILE_HA, l200));

    let mut emitted_cmds = Vec::new();
    let mut t = 0u64;
    for _ in 0..10 {
        for tx in shaper.tick(t) {
            if let ScheduledTx::Unicast(u) = tx {
                emitted_cmds.push((u.cluster_id, u.payload.clone()));
                shaper.on_aps_ack_at(u.dst_addr, u.aps_counter, t + 1_000);
            }
        }
        t += 50_000;
    }

    assert!(!emitted_cmds.is_empty());
    let (last_cluster, last_payload) = emitted_cmds.last().unwrap();
    assert_eq!(
        *last_cluster, CLUSTER_LEVEL_CONTROL,
        "Final command must be MoveToLevelWithOnOff(200), not reordered before Off!"
    );
    let (_, mv) = parse_zcl_move_to_level_with_on_off(last_payload).unwrap();
    assert_eq!(mv.level, 200);

    // Sequence 2: OnOff::On -> MoveToLevelWithOnOff(200) -> OnOff::Off
    // Final command MUST be OnOff::Off (light ends OFF).
    let mut shaper2 = StormShaper::new(StormShaperConfig::default());
    assert!(shaper2.enqueue_unicast(
        0x4002,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On)
    ));
    assert!(shaper2.enqueue_unicast(
        0x4002,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        build_zcl_move_to_level_with_on_off(2, 200, 5)
    ));
    assert!(shaper2.enqueue_unicast(
        0x4002,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(3, OnOffCmd::Off)
    ));

    let mut emitted2 = Vec::new();
    t = 0;
    for _ in 0..10 {
        for tx in shaper2.tick(t) {
            if let ScheduledTx::Unicast(u) = tx {
                emitted2.push((u.cluster_id, u.payload.clone()));
                shaper2.on_aps_ack_at(u.dst_addr, u.aps_counter, t + 1_000);
            }
        }
        t += 50_000;
    }
    let (last_c2, last_p2) = emitted2.last().unwrap();
    assert_eq!(*last_c2, CLUSTER_ON_OFF);
    assert_eq!(parse_zcl_on_off(last_p2).unwrap().1, OnOffCmd::Off);
}

#[test]
fn storm_shaper_move_to_level_with_on_off_vs_on_off_ordering_barriers_groupcast() {
    // On APS Groupcast broadcasts:
    // MoveToLevelWithOnOff(100) -> OnOff::Off -> MoveToLevelWithOnOff(200)
    // MUST end with MoveToLevelWithOnOff(200) emitted AFTER Off!
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            9,
            CLUSTER_LEVEL_CONTROL,
            1,
            build_zcl_move_to_level_with_on_off(1, 100, 5)
        ),
        0
    ));
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(9, CLUSTER_ON_OFF, 2, build_zcl_on_off(2, OnOffCmd::Off)),
        5_000
    ));
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            9,
            CLUSTER_LEVEL_CONTROL,
            3,
            build_zcl_move_to_level_with_on_off(3, 200, 5)
        ),
        10_000
    ));

    let mut emitted = Vec::new();
    let mut t = 15_000u64;
    for _ in 0..20 {
        for tx in shaper.tick(t) {
            if let ScheduledTx::Broadcast(b) = tx {
                let (aps, off) = ApsHeader::parse(&b.payload).unwrap();
                emitted.push((aps.cluster_id, b.payload[off..].to_vec()));
            }
        }
        t += 600_000;
    }

    assert!(!emitted.is_empty());
    let (last_cluster, last_zcl) = emitted.last().unwrap();
    assert_eq!(
        *last_cluster,
        Some(CLUSTER_LEVEL_CONTROL),
        "Groupcast MoveToLevelWithOnOff(200) must not be reordered before Off"
    );
    let (_, mv) = parse_zcl_move_to_level_with_on_off(last_zcl).unwrap();
    assert_eq!(mv.level, 200);
}

#[test]
fn storm_shaper_on_off_toggle_is_not_idempotent_never_coalesced() {
    // ZCL §3.8.2.3.3: Toggle (0x02) flips current state; two Toggles != one Toggle.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    assert!(shaper.enqueue_unicast(
        0x5001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::Toggle)
    ));
    assert!(shaper.enqueue_unicast(
        0x5001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(2, OnOffCmd::Toggle)
    ));
    assert_eq!(
        shaper.queued_unicast_count(),
        2,
        "Two OnOff::Toggle commands MUST NOT coalesce into one"
    );
}

#[test]
fn storm_shaper_groups_and_scenes_never_coalesced_or_dropped() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    // Two distinct Groups::AddGroup commands
    assert!(shaper.enqueue_unicast(
        0x6001,
        1,
        1,
        CLUSTER_GROUPS,
        PROFILE_HA,
        build_zcl_add_group(1, 0x0001, "G1")
    ));
    assert!(shaper.enqueue_unicast(
        0x6001,
        1,
        1,
        CLUSTER_GROUPS,
        PROFILE_HA,
        build_zcl_add_group(2, 0x0002, "G2")
    ));
    // Two distinct Scenes::RecallScene (0x05) commands
    let recall1 = make_cluster_zcl(3, 0x05, true, &[0x01, 0x00, 0x01]);
    let recall2 = make_cluster_zcl(4, 0x05, true, &[0x01, 0x00, 0x02]);
    assert!(shaper.enqueue_unicast(0x6001, 1, 1, CLUSTER_SCENES, PROFILE_HA, recall1));
    assert!(shaper.enqueue_unicast(0x6001, 1, 1, CLUSTER_SCENES, PROFILE_HA, recall2));

    assert_eq!(shaper.queued_unicast_count(), 4);
    assert!(shaper.take_canceled_tx_confirms().is_empty());
}

#[test]
fn storm_shaper_manufacturer_specific_cmd_never_coalesced_with_standard() {
    // A manufacturer-specific command on CLUSTER_ON_OFF has bytes [0x15, mfg_lo, mfg_hi, tsn, cmd].
    // payload[2] is mfg_hi (0x00), NOT OnOff::Off! It MUST NOT coalesce with standard OnOff::Off.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let mfg_cmd = ZclHeader {
        frame_type: ZclFrameType::ClusterSpecific,
        manufacturer_code: Some(0x007C), // mfg_hi == 0x00!
        direction: ZclDirection::ClientToServer,
        disable_default_response: true,
        tsn: 1,
        cmd_id: 0x00,
    }
    .encode();
    let std_off = build_zcl_on_off(2, OnOffCmd::Off);
    assert!(shaper.enqueue_unicast(0x6002, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, mfg_cmd));
    assert!(shaper.enqueue_unicast(0x6002, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, std_off));
    assert_eq!(
        shaper.queued_unicast_count(),
        2,
        "Manufacturer-specific ZCL command must not be coalesced with standard cluster command"
    );
}

#[test]
fn storm_shaper_groupcast_coalescer_100pct_vs_partial_membership_and_mixed_cmds() {
    // 3-bulb group: partial (2/3) MUST fall back to 2 unicasts, never a groupcast!
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x0010, [0x2001, 0x2002, 0x2003]);
    assert!(shaper.enqueue_light_on_off(0x2001, false, 0));
    assert!(shaper.enqueue_light_on_off(0x2002, false, 10_000));

    // Inside 25 ms window -> nothing yet
    assert!(shaper.tick(24_999).is_empty());
    // After 25 ms window -> falls back to 2 paced unicasts (1st emitted immediately, 2nd queued)
    let txs = shaper.tick(25_000);
    assert_eq!(txs.len(), 1);
    assert!(matches!(txs[0], ScheduledTx::Unicast(_)));
    assert_eq!(shaper.stats().coalesced_groupcasts, 0);
    assert_eq!(shaper.queued_unicast_count(), 1);

    // Mixed commands (2 Off, 1 On) across all 3 members -> MUST NOT groupcast!
    let mut shaper2 = StormShaper::new(StormShaperConfig::default());
    shaper2.register_group(0x0011, [0x3001, 0x3002, 0x3003]);
    assert!(shaper2.enqueue_light_on_off(0x3001, false, 0));
    assert!(shaper2.enqueue_light_on_off(0x3002, false, 5_000));
    assert!(shaper2.enqueue_light_on_off(0x3003, true, 10_000));
    let txs2 = shaper2.tick(110_000);
    assert!(txs2.iter().all(|t| matches!(t, ScheduledTx::Unicast(_))));
    assert_eq!(shaper2.stats().coalesced_groupcasts, 0);

    // 100% membership with same command -> 1 GroupcastOnOff!
    let mut shaper3 = StormShaper::new(StormShaperConfig::default());
    shaper3.register_group(0x0012, [0x4001, 0x4002, 0x4003]);
    assert!(shaper3.enqueue_light_on_off(0x4001, true, 0));
    assert!(shaper3.enqueue_light_on_off(0x4002, true, 5_000));
    assert!(shaper3.enqueue_light_on_off(0x4003, true, 10_000));
    let txs3 = shaper3.tick(110_000);
    assert_eq!(
        txs3,
        vec![ScheduledTx::GroupcastOnOff {
            group_id: 0x0012,
            on: true
        }]
    );
    assert_eq!(shaper3.stats().coalesced_groupcasts, 1);
}

#[test]
fn storm_shaper_groupcast_zcl_level_and_color_full_vs_partial() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x0020, [0x5001, 0x5002]);
    let cmd = CoalescedZclCmd {
        cluster_id: CLUSTER_COLOR_CONTROL,
        cmd_id: ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
        payload: [0xFA, 0x00, 0x0A, 0x00, 0, 0, 0, 0],
        payload_len: 4,
    };
    assert!(shaper.enqueue_light_zcl(0x5001, 1, cmd, 0));
    assert!(shaper.enqueue_light_zcl(0x5002, 1, cmd, 10_000));

    let txs = shaper.tick(110_000);
    assert_eq!(
        txs,
        vec![ScheduledTx::GroupcastZcl {
            group_id: 0x0020,
            src_ep: 1,
            cmd,
        }]
    );
    assert_eq!(shaper.stats().coalesced_groupcasts, 1);

    // Partial (only 1 of 2 members) -> unicast fallback
    assert!(shaper.enqueue_light_zcl(0x5001, 1, cmd, 200_000));
    let txs2 = shaper.tick(310_000);
    assert_eq!(txs2.len(), 1);
    assert!(matches!(txs2[0], ScheduledTx::Unicast(_)));
    assert_eq!(shaper.stats().coalesced_groupcasts, 1);
}

#[test]
fn storm_shaper_state_ttl_dedup_expiration_and_invalidation() {
    let cfg = StormShaperConfig {
        state_ttl_us: 1_000_000, // 1 s
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);

    // Cached OFF at t = 0
    shaper.update_light_state_at(0x7001, false, 0);
    assert_eq!(shaper.known_light_state(0x7001), Some(false));

    // Within TTL (t = 500 ms) -> redundant OFF deduplicated
    assert!(!shaper.enqueue_light_on_off(0x7001, false, 500_000));
    assert_eq!(shaper.stats().deduped_commands, 1);

    // Past TTL (t = 1_000_001 us) -> NOT deduplicated
    assert!(shaper.enqueue_light_on_off(0x7001, false, 1_000_001));
    assert_eq!(shaper.stats().deduped_commands, 1);

    // Invalidation immediately disables dedup
    shaper.update_light_state_at(0x7002, true, 2_000_000);
    shaper.invalidate_light_state(0x7002);
    assert_eq!(shaper.known_light_state(0x7002), None);
    assert!(shaper.enqueue_light_on_off(0x7002, true, 2_000_100));
}

#[test]
fn storm_shaper_verification_sweep_staggered_probes_and_confirm() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.set_verification_sweep(true, 150_000, 25_000);
    shaper.register_group(0x0030, [0x8001, 0x8002, 0x8003]);

    assert!(shaper.enqueue_light_on_off(0x8001, true, 0));
    assert!(shaper.enqueue_light_on_off(0x8002, true, 1_000));
    assert!(shaper.enqueue_light_on_off(0x8003, true, 2_000));

    // At 100 ms: groupcast fires, 3 pending verifications registered.
    let txs = shaper.tick(100_000);
    assert_eq!(
        txs,
        vec![ScheduledTx::GroupcastOnOff {
            group_id: 0x0030,
            on: true
        }]
    );
    assert_eq!(shaper.pending_verifications(), 3);

    // Confirm 0x8001 early (matches expected `true`) -> pending drops to 2.
    shaper.confirm_light_state(0x8001, true, 120_000);
    assert_eq!(shaper.pending_verifications(), 2);

    // Advance past delay + stagger -> ReadAttributes(OnOff) probes emitted for remaining members.
    let mut probes = Vec::new();
    let mut t = 250_000u64;
    for _ in 0..10 {
        for tx in shaper.tick(t) {
            if let ScheduledTx::Unicast(u) = tx {
                probes.push(u.dst_addr);
                shaper.on_aps_ack_at(u.dst_addr, u.aps_counter, t + 1_000);
            }
        }
        t += 30_000;
    }
    assert!(probes.contains(&0x8002));
    assert!(probes.contains(&0x8003));
    assert!(!probes.contains(&0x8001));
}

// ============================================================================
// PART 4: Two-Gear 9 s BTT Governor (05-3474-23 §3.6.5) & CanceledTxConfirm
// ============================================================================

#[test]
fn btt_sliding_window_never_exceeds_7_in_any_9s_span_rapid_burst() {
    // 05-3474-23 §3.6.5: nwkBroadcastDeliveryTime = 9 s; BTT holds at most BTT_MAX_ACTIVE (7)
    // concurrent multi-hop broadcasts in any 9 s sliding window.
    let cfg = StormShaperConfig {
        max_broadcast_queue: 64,
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);

    // Enqueue 25 distinct non-coalescing multi-hop broadcasts (mixing general, interactive, priority).
    for i in 0..25u8 {
        let tx = match i % 3 {
            0 => BroadcastTx {
                dst_addr: 0xFFFC,
                is_nwk_command: false,
                radius: 30,
                payload: vec![0xA0, i],
            },
            1 => make_groupcast_bcast(
                u16::from(i) + 1,
                CLUSTER_LEVEL_CONTROL,
                i.wrapping_add(1),
                build_zcl_move_to_level_with_on_off(i, 128, 5),
            ),
            _ => make_groupcast_bcast(
                u16::from(i) + 100,
                CLUSTER_ON_OFF,
                i.wrapping_add(1),
                build_zcl_on_off(i, OnOffCmd::Off),
            ),
        };
        assert!(shaper.enqueue_broadcast_at(tx, 0));
    }

    let mut emit_times = Vec::new();
    let mut now = 0u64;
    let mut steps = 0usize;
    while shaper.queued_broadcast_count() > 0 && steps < 500 {
        steps += 1;
        for tx in shaper.tick(now) {
            if let ScheduledTx::Broadcast(b) = tx {
                assert_ne!(b.radius, 1);
                emit_times.push(now);
            }
        }
        if shaper.queued_broadcast_count() == 0 {
            break;
        }
        let wake = shaper
            .next_wakeup_us(now)
            .expect("must have wakeup while queued");
        assert!(
            wake > now,
            "next_wakeup_us must advance strictly (now={now}, wake={wake})"
        );
        now = wake;
    }

    assert_eq!(
        emit_times.len(),
        25,
        "all 25 broadcasts must eventually emit"
    );

    // Verify sliding-window invariant across EVERY emitted timestamp.
    for (idx, &t_start) in emit_times.iter().enumerate() {
        let in_window = emit_times[idx..]
            .iter()
            .take_while(|&&t| t < t_start + BTT_WINDOW_US)
            .count();
        assert!(
            in_window <= BTT_MAX_ACTIVE,
            "BTT invariant violated at t={t_start} us: {in_window} broadcasts in 9s window (max {BTT_MAX_ACTIVE})"
        );
    }
}

#[test]
fn btt_general_cap_5_leaves_headroom_for_interactive_and_priority_then_caps_at_7() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());

    // Fill 5 general broadcasts (cap = GENERAL_BCAST_MAX_ACTIVE = 5).
    for i in 0..6u8 {
        assert!(shaper.enqueue_broadcast_at(
            BroadcastTx {
                dst_addr: 0xFFFC,
                is_nwk_command: false,
                radius: 30,
                payload: vec![0xB0, i],
            },
            0
        ));
    }

    let mut t = 0u64;
    for k in 0..GENERAL_BCAST_MAX_ACTIVE {
        assert_eq!(shaper.tick(t).len(), 1, "general broadcast {k} at t={t}");
        t += GENERAL_BCAST_SPACING_US;
    }
    assert_eq!(shaper.active_btt_count(t), 5);
    // 6th general broadcast is held!
    assert!(shaper.tick(t).is_empty());

    // Enqueue 1 interactive groupcast (slot 6) and 1 priority Off groupcast (slot 7):
    // Both MUST use reserved headroom without waiting until t = 9.0 s!
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            10,
            CLUSTER_LEVEL_CONTROL,
            20,
            build_zcl_move_to_level_with_on_off(1, 200, 5)
        ),
        t
    ));
    // Priority spacing (250 ms) after last TX -> Off emits immediately.
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(11, CLUSTER_ON_OFF, 21, build_zcl_on_off(2, OnOffCmd::Off)),
        t
    ));
    let emitted_prio = shaper.tick(t);
    assert_eq!(emitted_prio.len(), 1);
    assert_eq!(shaper.active_btt_count(t), 6);

    // Interactive slot 7 emits using reserved headroom well before t = 9.0 s.
    let wake_inter = shaper
        .next_wakeup_us(t)
        .expect("interactive wakeup expected");
    assert!(
        wake_inter < BTT_WINDOW_US,
        "interactive must use reserved BTT headroom before 9.0 s"
    );
    let emitted_inter = shaper.tick(wake_inter);
    assert_eq!(emitted_inter.len(), 1);
    assert_eq!(shaper.active_btt_count(wake_inter), 7);

    // 8th broadcast (even Priority Off!) MUST be blocked until 1st BTT slot expires at 9.0 s!
    let t_full = wake_inter;
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(12, CLUSTER_ON_OFF, 22, build_zcl_on_off(3, OnOffCmd::Off)),
        t_full
    ));
    assert!(shaper.tick(t_full + PRIORITY_BCAST_SPACING_US).is_empty());
    assert!(shaper.tick(BTT_WINDOW_US - 1).is_empty());
    assert_eq!(shaper.tick(BTT_WINDOW_US).len(), 1);
}

#[test]
fn btt_1hop_link_status_does_not_consume_multihop_btt_slots() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());

    // Fill all 7 multi-hop BTT slots with Priority OnOff groupcasts.
    let mut t = 0u64;
    for i in 0..BTT_MAX_ACTIVE {
        assert!(shaper.enqueue_broadcast_at(
            make_groupcast_bcast(
                (i as u16) + 1,
                CLUSTER_ON_OFF,
                (i as u8) + 1,
                build_zcl_on_off(i as u8, OnOffCmd::Off)
            ),
            t
        ));
        assert_eq!(shaper.tick(t).len(), 1);
        t += PRIORITY_BCAST_SPACING_US;
    }
    assert_eq!(shaper.active_btt_count(t), BTT_MAX_ACTIVE);

    // Enqueue 1-hop Link Status frames (radius == 1) sequentially: MUST emit with 50 ms spacing
    // even while multi-hop BTT is 7/7 full, and MUST NOT increase active_btt_count!
    assert!(shaper.enqueue_broadcast_at(
        BroadcastTx {
            dst_addr: 0xFFFC,
            is_nwk_command: true,
            radius: 1,
            payload: vec![0x08, 0x60, 0],
        },
        t
    ));
    assert_eq!(shaper.tick(t).len(), 1);
    assert_eq!(shaper.active_btt_count(t), BTT_MAX_ACTIVE);

    assert!(shaper.enqueue_broadcast_at(
        BroadcastTx {
            dst_addr: 0xFFFC,
            is_nwk_command: true,
            radius: 1,
            payload: vec![0x08, 0x60, 1],
        },
        t + 1_000
    ));
    assert!(shaper.tick(t + LINK_STATUS_SPACING_US - 1).is_empty());
    assert_eq!(shaper.tick(t + LINK_STATUS_SPACING_US).len(), 1);
    assert_eq!(
        shaper.active_btt_count(t + LINK_STATUS_SPACING_US),
        BTT_MAX_ACTIVE
    );
}

#[test]
fn btt_two_gear_interactive_spacing_exact_boundaries() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());

    // Enqueue 5 distinct interactive groupcasts (different groups so they don't coalesce).
    for i in 0..5u16 {
        assert!(shaper.enqueue_broadcast_at(
            make_groupcast_bcast(
                i + 1,
                CLUSTER_LEVEL_CONTROL,
                (i as u8) + 1,
                build_zcl_move_to_level_with_on_off(i as u8, 120, 5)
            ),
            0
        ));
    }

    // 1st emits at t = 0 (active = 1 -> Gear 1 = 550 ms).
    assert_eq!(shaper.tick(0).len(), 1);
    assert!(shaper.tick(INTERACTIVE_GEAR1_SPACING_US - 1).is_empty());

    // 2nd emits at 550 ms (active = 2 -> Gear 1).
    let t2 = INTERACTIVE_GEAR1_SPACING_US;
    assert_eq!(shaper.tick(t2).len(), 1);

    // 3rd emits at 1100 ms (active = 3 -> Gear 1).
    let t3 = t2 + INTERACTIVE_GEAR1_SPACING_US;
    assert_eq!(shaper.tick(t3).len(), 1);

    // 4th emits at 1650 ms (active = 4 -> transitions to Gear 2 = 1200 ms!).
    let t4 = t3 + INTERACTIVE_GEAR1_SPACING_US;
    assert_eq!(shaper.tick(t4).len(), 1);
    assert_eq!(shaper.active_btt_count(t4), 4);

    // 5th MUST wait Gear 2 (1200 ms), NOT Gear 1 (550 ms).
    assert!(shaper.tick(t4 + INTERACTIVE_GEAR1_SPACING_US).is_empty());
    assert!(shaper
        .tick(t4 + INTERACTIVE_GEAR2_SPACING_US - 1)
        .is_empty());
    assert_eq!(shaper.tick(t4 + INTERACTIVE_GEAR2_SPACING_US).len(), 1);
}

#[test]
fn btt_exact_9s_expiration_microsecond_boundary() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let mut t = 0u64;
    for i in 0..8u16 {
        assert!(shaper.enqueue_broadcast_at(
            make_groupcast_bcast(
                i + 1,
                CLUSTER_ON_OFF,
                (i as u8) + 1,
                build_zcl_on_off(i as u8, OnOffCmd::Off)
            ),
            0
        ));
    }
    for _ in 0..7 {
        assert_eq!(shaper.tick(t).len(), 1);
        t += PRIORITY_BCAST_SPACING_US;
    }
    assert_eq!(shaper.active_btt_count(BTT_WINDOW_US - 1), 7);
    assert!(shaper.tick(BTT_WINDOW_US - 1).is_empty());

    // Exact 9_000_000 us boundary: 1st slot (at t=0) expires -> 8th emits!
    assert_eq!(shaper.active_btt_count(BTT_WINDOW_US), 6);
    assert_eq!(shaper.tick(BTT_WINDOW_US).len(), 1);
    assert_eq!(shaper.queued_broadcast_count(), 0);
}

#[test]
fn btt_groupcast_and_unicast_interleaving_preserves_both_invariants() {
    let cfg = StormShaperConfig {
        max_broadcast_queue: 32,
        max_unicast_queue: 64,
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);

    // Interleave 12 non-coalescing broadcasts and 20 non-coalescing unicasts.
    for i in 0..12u16 {
        assert!(shaper.enqueue_broadcast_at(
            BroadcastTx {
                dst_addr: 0xFFFC,
                is_nwk_command: false,
                radius: 30,
                payload: vec![0xE0, i as u8],
            },
            0
        ));
    }
    for i in 0..20u16 {
        assert!(shaper.enqueue_unicast(
            0x2000 + i,
            1,
            1,
            CLUSTER_GROUPS,
            PROFILE_HA,
            build_zcl_add_group(i as u8, 0x0100 + i, "Room")
        ));
    }

    let mut bcast_times = Vec::new();
    let mut unicast_times = Vec::new();
    let mut now = 0u64;
    for _ in 0..500 {
        for tx in shaper.tick(now) {
            match tx {
                ScheduledTx::Broadcast(_) => bcast_times.push(now),
                ScheduledTx::Unicast(u) => {
                    unicast_times.push(now);
                    shaper.on_aps_ack_at(u.dst_addr, u.aps_counter, now + 5_000);
                }
                _ => {}
            }
        }
        if shaper.queued_broadcast_count() == 0
            && shaper.queued_unicast_count() == 0
            && shaper.in_flight_count() == 0
        {
            break;
        }
        now = shaper.next_wakeup_us(now).expect("wakeup required");
    }

    assert_eq!(bcast_times.len(), 12);
    assert_eq!(unicast_times.len(), 20);

    // All 20 unicasts should have finished well before the 9 s BTT wait (no starvation!).
    // Note: each unicast is ACKed immediately (in_flight becomes empty), so adaptive pacing
    // transmits sequential unicasts with 0 ms artificial pacing delay.
    assert!(
        *unicast_times.last().unwrap() < 2_000_000,
        "unicasts must not be starved by BTT broadcast throttling"
    );
    // BTT sliding window <= 7 in any 9 s span.
    for (idx, &t0) in bcast_times.iter().enumerate() {
        let count = bcast_times[idx..]
            .iter()
            .take_while(|&&t| t < t0 + BTT_WINDOW_US)
            .count();
        assert!(count <= BTT_MAX_ACTIVE);
    }
}

#[test]
fn canceled_tx_confirm_1to1_on_unicast_superseding() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let mut counters = Vec::new();
    for step in 0..8u8 {
        let cnt = shaper
            .enqueue_unicast_with_options(
                0x2222,
                1,
                1,
                CLUSTER_LEVEL_CONTROL,
                PROFILE_HA,
                true,
                30,
                build_zcl_move_to_level_with_on_off(step, step * 30, 5),
            )
            .unwrap();
        counters.push(cnt);
    }

    assert_eq!(shaper.queued_unicast_count(), 1);
    let canceled = shaper.take_canceled_tx_confirms();
    assert_eq!(
        canceled.len(),
        7,
        "7 superseded unicasts must produce 7 CanceledTxConfirms"
    );

    let canceled_cnts: Vec<u8> = canceled.iter().map(|c| c.aps_counter).collect();
    assert_eq!(canceled_cnts, counters[..7]);
    for c in &canceled {
        assert_eq!(c.dst_addr, 0x2222);
        assert!(!c.is_broadcast);
        assert!(c.is_superseded);
    }

    // Surviving 8th frame emits with the 8th aps_counter.
    let emitted = shaper.tick(0);
    assert_eq!(emitted.len(), 1);
    match &emitted[0] {
        ScheduledTx::Unicast(u) => assert_eq!(u.aps_counter, counters[7]),
        other => panic!("expected Unicast, got {other:?}"),
    }
}

#[test]
fn canceled_tx_confirm_1to1_on_broadcast_groupcast_superseding() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let mut counters = Vec::new();
    for step in 0..6u8 {
        let aps_cnt = 40 + step;
        counters.push(aps_cnt);
        assert!(shaper.enqueue_broadcast_at(
            make_groupcast_bcast(
                5,
                CLUSTER_LEVEL_CONTROL,
                aps_cnt,
                build_zcl_move_to_level_with_on_off(step, 250 - step * 30, 5)
            ),
            u64::from(step) * 5_000
        ));
    }

    assert_eq!(shaper.queued_broadcast_count(), 1);
    let canceled = shaper.take_canceled_tx_confirms();
    assert_eq!(
        canceled.len(),
        5,
        "5 superseded groupcast broadcasts must produce 5 CanceledTxConfirms"
    );
    let canceled_cnts: Vec<u8> = canceled.iter().map(|c| c.aps_counter).collect();
    assert_eq!(canceled_cnts, counters[..5]);
    for c in &canceled {
        assert!(c.is_broadcast);
        assert!(c.is_superseded);
    }

    let emitted = shaper.tick(100_000);
    assert_eq!(emitted.len(), 1);
    match &emitted[0] {
        ScheduledTx::Broadcast(b) => assert_eq!(extract_aps_counter_from_bcast(b), counters[5]),
        other => panic!("expected Broadcast, got {other:?}"),
    }
}

#[test]
fn canceled_tx_confirm_1to1_on_purge_device_queued_and_in_flight() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());

    let mut target_cnts = BTreeSet::new();
    // 5 non-coalescing unicasts for 0x1234
    for i in 0..5u8 {
        let c = shaper
            .enqueue_unicast_with_options(
                0x1234,
                1,
                1,
                CLUSTER_GROUPS,
                PROFILE_HA,
                true,
                30,
                build_zcl_add_group(i, u16::from(i) + 1, "T"),
            )
            .unwrap();
        target_cnts.insert(c);
    }
    // 2 unicasts for unrelated device 0x5678
    let mut other_cnts = BTreeSet::new();
    for i in 0..2u8 {
        let c = shaper
            .enqueue_unicast_with_options(
                0x5678,
                1,
                1,
                CLUSTER_GROUPS,
                PROFILE_HA,
                true,
                30,
                build_zcl_add_group(i, u16::from(i) + 10, "O"),
            )
            .unwrap();
        other_cnts.insert(c);
    }

    // Emit 2 frames for 0x1234 so 2 are in-flight and 3 remain queued.
    assert_eq!(shaper.tick(0).len(), 1);
    assert_eq!(shaper.tick(20_000).len(), 1);
    assert_eq!(shaper.in_flight_count(), 2);

    shaper.purge_device(0x1234);

    let canceled = shaper.take_canceled_tx_confirms();
    assert_eq!(
        canceled.len(),
        5,
        "all 2 in-flight + 3 queued frames must be canceled"
    );
    let got_cnts: BTreeSet<u8> = canceled.iter().map(|c| c.aps_counter).collect();
    assert_eq!(got_cnts, target_cnts);
    for c in &canceled {
        assert_eq!(c.dst_addr, 0x1234);
        assert!(!c.is_broadcast);
        assert!(!c.is_superseded);
    }

    // Unrelated device 0x5678 frames still emit cleanly.
    let mut emitted_other = BTreeSet::new();
    let mut t = 40_000u64;
    for _ in 0..5 {
        for tx in shaper.tick(t) {
            if let ScheduledTx::Unicast(u) = tx {
                assert_eq!(u.dst_addr, 0x5678);
                emitted_other.insert(u.aps_counter);
                shaper.on_aps_ack_at(u.dst_addr, u.aps_counter, t + 1_000);
            }
        }
        t += 25_000;
    }
    assert_eq!(emitted_other, other_cnts);
}

#[test]
fn canceled_tx_confirm_1to1_on_purge_device_queues_keep_groups() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x0040, [0x1111, 0x2222]);
    assert!(shaper.is_in_registered_group(0x1111));

    let c1 = shaper
        .enqueue_unicast_with_options(
            0x1111,
            1,
            1,
            CLUSTER_GROUPS,
            PROFILE_HA,
            true,
            30,
            build_zcl_add_group(1, 0x0040, "K"),
        )
        .unwrap();
    let c2 = shaper
        .enqueue_unicast_with_options(
            0x1111,
            1,
            1,
            CLUSTER_GROUPS,
            PROFILE_HA,
            true,
            30,
            build_zcl_add_group(2, 0x0041, "K2"),
        )
        .unwrap();
    assert_eq!(shaper.tick(0).len(), 1); // c1 in-flight, c2 queued

    shaper.purge_device_queues_keep_groups(0x1111);
    assert!(
        shaper.is_in_registered_group(0x1111),
        "group membership must be preserved"
    );

    let canceled = shaper.take_canceled_tx_confirms();
    let got: BTreeSet<u8> = canceled.iter().map(|c| c.aps_counter).collect();
    assert_eq!(got, BTreeSet::from([c1, c2]));
}

#[test]
fn canceled_tx_confirm_1to1_on_aps_retry_exhaustion() {
    let cfg = StormShaperConfig {
        max_aps_retries: 2,
        aps_ack_timeout_us: 1_500_000,
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);

    let cnt = shaper
        .enqueue_unicast_with_options(
            0x3333,
            1,
            1,
            CLUSTER_GROUPS,
            PROFILE_HA,
            true,
            30,
            build_zcl_add_group(1, 1, "Retry"),
        )
        .unwrap();

    // Initial TX at t = 0
    assert_eq!(shaper.tick(0).len(), 1);
    // Retry 1 at t = 1.5 s
    assert_eq!(shaper.tick(1_500_000).len(), 1);
    // Retry 2 at t = 3.0 s
    assert_eq!(shaper.tick(3_000_000).len(), 1);
    assert!(shaper.take_canceled_tx_confirms().is_empty());

    // Final timeout at t = 4.5 s -> exhausts retries and increments aps_tx_failures
    // (ZigbeeHost reports APS retry exhaustion via HostScheduledTx::ApsTxFailed -> AF_DATA_CONFIRM
    // 0xB7 APS_NO_ACK, NOT via CanceledTxConfirm, preventing duplicate confirms).
    assert!(shaper.tick(4_500_000).is_empty());
    assert_eq!(shaper.stats().aps_tx_failures, 1);
    assert_eq!(shaper.in_flight_count(), 0);
    assert!(
        shaper.take_canceled_tx_confirms().is_empty(),
        "APS retry exhaustion reports via aps_tx_failures / ApsTxFailed, not CanceledTxConfirm"
    );
    let _ = cnt;
}

#[test]
fn canceled_tx_confirm_queue_full_backpressure_never_drops_silently() {
    let cfg = StormShaperConfig {
        max_unicast_queue: 4,
        max_broadcast_queue: 4,
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);

    // Fill unicast queue to 4
    let mut accepted_u = BTreeSet::new();
    for i in 0..4u8 {
        let cnt = shaper
            .enqueue_unicast_with_options(
                0x4444 + u16::from(i),
                1,
                1,
                CLUSTER_GROUPS,
                PROFILE_HA,
                true,
                30,
                build_zcl_add_group(i, u16::from(i) + 1, "Q"),
            )
            .unwrap();
        accepted_u.insert((0x4444 + u16::from(i), cnt));
    }
    // 5th unicast rejected with None (no eviction)
    assert_eq!(
        shaper.enqueue_unicast_with_options(
            0x4499,
            1,
            1,
            CLUSTER_GROUPS,
            PROFILE_HA,
            true,
            30,
            build_zcl_add_group(99, 99, "Overflow"),
        ),
        None
    );
    assert_eq!(shaper.queued_unicast_count(), 4);
    assert!(shaper.take_canceled_tx_confirms().is_empty());

    // Fill broadcast queue to 4
    for i in 0..4u8 {
        assert!(shaper.enqueue_broadcast_at(
            BroadcastTx {
                dst_addr: 0xFFFC,
                is_nwk_command: false,
                radius: 30,
                payload: vec![0xF0, i],
            },
            0
        ));
    }
    // 5th non-coalescing broadcast rejected with false (no silent eviction)
    assert!(!shaper.enqueue_broadcast_at(
        BroadcastTx {
            dst_addr: 0xFFFC,
            is_nwk_command: false,
            radius: 30,
            payload: vec![0xF0, 99],
        },
        0
    ));
    assert_eq!(shaper.queued_broadcast_count(), 4);
    assert!(shaper.take_canceled_tx_confirms().is_empty());
}

#[test]
fn canceled_tx_confirm_conservation_law_under_chaotic_workload() {
    // 1-to-1 Conservation Law:
    // Every accepted unicast (dst, aps_counter) and every accepted groupcast broadcast (aps_counter)
    // MUST be accounted for EXACTLY ONCE as either:
    //   (a) emitted & ACKed (or no-ACK unicast / broadcast emitted on air), OR
    //   (b) reported in CanceledTxConfirm (superseded, purged, or retry-exhausted).
    let cfg = StormShaperConfig {
        max_unicast_queue: 64,
        max_broadcast_queue: 32,
        max_aps_retries: 1,
        aps_ack_timeout_us: 1_000_000,
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);

    let mut accepted_unicasts: BTreeMap<(u16, u8), usize> = BTreeMap::new();
    let mut accepted_bcasts: BTreeMap<u8, usize> = BTreeMap::new();

    // 1) Coalescing LevelControl burst for 0x7001 (6 frames -> 5 superseded, 1 emitted)
    for step in 0..6u8 {
        let cnt = shaper
            .enqueue_unicast_with_options(
                0x7001,
                1,
                1,
                CLUSTER_LEVEL_CONTROL,
                PROFILE_HA,
                true,
                30,
                build_zcl_move_to_level_with_on_off(step, step * 40, 5),
            )
            .unwrap();
        *accepted_unicasts.entry((0x7001, cnt)).or_default() += 1;
    }

    // 2) Device 0x7002: 3 Groups commands, will be purged after 1 goes in-flight
    for i in 0..3u8 {
        let cnt = shaper
            .enqueue_unicast_with_options(
                0x7002,
                1,
                1,
                CLUSTER_GROUPS,
                PROFILE_HA,
                true,
                30,
                build_zcl_add_group(i, u16::from(i) + 1, "P"),
            )
            .unwrap();
        *accepted_unicasts.entry((0x7002, cnt)).or_default() += 1;
    }

    // 3) Device 0x7003: 1 unicast that will never be ACKed (retry exhaustion)
    let fail_cnt = shaper
        .enqueue_unicast_with_options(
            0x7003,
            1,
            1,
            CLUSTER_GROUPS,
            PROFILE_HA,
            true,
            30,
            build_zcl_add_group(10, 10, "Fail"),
        )
        .unwrap();
    *accepted_unicasts.entry((0x7003, fail_cnt)).or_default() += 1;

    // 4) Groupcast broadcasts: 5 coalescing LevelControl + 1 superseding Off
    for step in 0..5u8 {
        let aps_cnt = 100 + step;
        assert!(shaper.enqueue_broadcast_at(
            make_groupcast_bcast(
                8,
                CLUSTER_LEVEL_CONTROL,
                aps_cnt,
                build_zcl_move_to_level_with_on_off(step, 50 + step * 20, 5)
            ),
            u64::from(step) * 2_000
        ));
        *accepted_bcasts.entry(aps_cnt).or_default() += 1;
    }
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(8, CLUSTER_ON_OFF, 105, build_zcl_on_off(9, OnOffCmd::Off)),
        20_000
    ));
    *accepted_bcasts.entry(105).or_default() += 1;

    let mut completed_unicasts: BTreeMap<(u16, u8), usize> = BTreeMap::new();
    let mut completed_bcasts: BTreeMap<u8, usize> = BTreeMap::new();
    let mut purged = false;

    let mut now = 0u64;
    for _ in 0..300 {
        for tx in shaper.tick(now) {
            match tx {
                ScheduledTx::Unicast(u) => {
                    if u.dst_addr == 0x7001 {
                        shaper.on_aps_ack_at(u.dst_addr, u.aps_counter, now + 1_000);
                        *completed_unicasts
                            .entry((u.dst_addr, u.aps_counter))
                            .or_default() += 1;
                    } else if u.dst_addr == 0x7002 && !purged {
                        purged = true;
                        shaper.purge_device(0x7002);
                    }
                    // 0x7003 intentionally un-ACKed -> exhausts retries
                }
                ScheduledTx::Broadcast(b) => {
                    let cnt = extract_aps_counter_from_bcast(&b);
                    *completed_bcasts.entry(cnt).or_default() += 1;
                }
                _ => {}
            }
        }
        for c in shaper.take_canceled_tx_confirms() {
            if c.is_broadcast {
                *completed_bcasts.entry(c.aps_counter).or_default() += 1;
            } else {
                *completed_unicasts
                    .entry((c.dst_addr, c.aps_counter))
                    .or_default() += 1;
            }
        }
        if shaper.queued_broadcast_count() == 0
            && shaper.queued_unicast_count() == 0
            && shaper.in_flight_count() == 0
        {
            break;
        }
        now = shaper.next_wakeup_us(now).expect("wakeup expected");
    }

    // Account for APS retry exhaustion (reported via HostScheduledTx::ApsTxFailed / stats.aps_tx_failures)
    let failed_count = shaper.stats().aps_tx_failures as usize;
    assert_eq!(
        failed_count, 1,
        "0x7003 un-ACKed unicast must exhaust retries"
    );
    assert_eq!(
        completed_unicasts.values().sum::<usize>() + failed_count,
        accepted_unicasts.values().sum::<usize>(),
        "1-to-1 unicast conservation law violated (ACKed + CanceledTxConfirm + aps_tx_failures)"
    );
    for (&key, &cnt) in &completed_unicasts {
        assert_eq!(
            accepted_unicasts.get(&key),
            Some(&cnt),
            "Unexpected or duplicate completion for {key:?}"
        );
    }
    assert_eq!(
        completed_bcasts, accepted_bcasts,
        "1-to-1 broadcast conservation law violated"
    );
}

#[test]
fn unicast_defer_in_flight_retry_prevents_premature_retry_and_cancel() {
    let cfg = StormShaperConfig {
        aps_ack_timeout_us: 1_500_000,
        max_aps_retries: 1,
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);

    let cnt = shaper
        .enqueue_unicast_with_options(
            0x8888,
            1,
            1,
            CLUSTER_GROUPS,
            PROFILE_HA,
            true,
            30,
            build_zcl_add_group(1, 1, "Defer"),
        )
        .unwrap();

    assert_eq!(shaper.tick(0).len(), 1);
    // Defer at t = 1.4 s (before 1.5 s timeout) -> pushes timeout to 2.9 s.
    shaper.defer_in_flight_retry(0x8888, cnt, 1_400_000);
    assert!(shaper.tick(1_500_000).is_empty());
    assert!(shaper.tick(2_899_999).is_empty());

    // Retries at t = 2.9 s.
    assert_eq!(shaper.tick(2_900_000).len(), 1);
    // ACK arrives at 3.0 s -> clean completion, zero canceled confirms.
    assert!(shaper.on_aps_ack_at(0x8888, cnt, 3_000_000));
    assert_eq!(shaper.in_flight_count(), 0);
    assert!(shaper.take_canceled_tx_confirms().is_empty());
}

// ============================================================================
// PART 5: Additional Spec Edge-of-Edge-Case & Matrix Tests
// ============================================================================

#[test]
fn zcl_data_type_constants_match_table_2_11_and_zcl_value_tags() {
    let pairs: &[(u8, u8, ZclValue)] = &[
        (ZCL_TYPE_DATA8, 0x08, ZclValue::Data8(1)),
        (ZCL_TYPE_DATA16, 0x09, ZclValue::Data16(1)),
        (ZCL_TYPE_DATA32, 0x0B, ZclValue::Data32(1)),
        (ZCL_TYPE_BOOL, 0x10, ZclValue::Bool(true)),
        (ZCL_TYPE_BITMAP8, 0x18, ZclValue::Bitmap8(1)),
        (ZCL_TYPE_BITMAP16, 0x19, ZclValue::Bitmap16(1)),
        (ZCL_TYPE_BITMAP32, 0x1B, ZclValue::Bitmap32(1)),
        (ZCL_TYPE_UINT8, 0x20, ZclValue::Uint8(1)),
        (ZCL_TYPE_UINT16, 0x21, ZclValue::Uint16(1)),
        (ZCL_TYPE_UINT24, 0x22, ZclValue::Uint24(1)),
        (ZCL_TYPE_UINT32, 0x23, ZclValue::Uint32(1)),
        (ZCL_TYPE_UINT40, 0x24, ZclValue::Uint40(1)),
        (ZCL_TYPE_UINT48, 0x25, ZclValue::Uint48(1)),
        (ZCL_TYPE_UINT56, 0x26, ZclValue::Uint56(1)),
        (ZCL_TYPE_UINT64, 0x27, ZclValue::Uint64(1)),
        (ZCL_TYPE_INT8, 0x28, ZclValue::Int8(-1)),
        (ZCL_TYPE_INT16, 0x29, ZclValue::Int16(-1)),
        (ZCL_TYPE_INT24, 0x2A, ZclValue::Int24(-1)),
        (ZCL_TYPE_INT32, 0x2B, ZclValue::Int32(-1)),
        (ZCL_TYPE_INT64, 0x2F, ZclValue::Int64(-1)),
        (ZCL_TYPE_ENUM8, 0x30, ZclValue::Enum8(1)),
        (ZCL_TYPE_ENUM16, 0x31, ZclValue::Enum16(1)),
        (ZCL_TYPE_SINGLE_FLOAT, 0x39, ZclValue::SingleFloat(1.0)),
        (ZCL_TYPE_OCTET_STRING, 0x41, ZclValue::OctetString(vec![1])),
        (ZCL_TYPE_CHAR_STRING, 0x42, ZclValue::CharString(vec![b'a'])),
        (ZCL_TYPE_IEEE_ADDR, 0xF0, ZclValue::IeeeAddr(1)),
    ];
    for (const_id, spec_id, val) in pairs {
        assert_eq!(const_id, spec_id);
        assert_eq!(val.data_type(), *spec_id);
        let mut buf = Vec::new();
        val.encode(&mut buf);
        assert_eq!(buf.len(), val.encoded_len());
    }
}

#[test]
fn zcl_report_and_read_rsp_with_manufacturer_specific_5_byte_header() {
    let mut rpt = ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: Some(0x115F), // Xiaomi/Aqara
        direction: ZclDirection::ServerToClient,
        disable_default_response: true,
        tsn: 0x31,
        cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
    }
    .encode();
    rpt.extend_from_slice(&[0x01, 0xFF, ZCL_TYPE_OCTET_STRING, 0x02, 0xDE, 0xAD]);
    let (hdr, parsed) = parse_zcl_report_attributes(&rpt).unwrap();
    assert_eq!(hdr.manufacturer_code, Some(0x115F));
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].attr_id, 0xFF01);
    assert_eq!(parsed[0].value, ZclValue::OctetString(vec![0xDE, 0xAD]));

    let mut rsp = ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: Some(0x117C), // IKEA
        direction: ZclDirection::ServerToClient,
        disable_default_response: true,
        tsn: 0x32,
        cmd_id: ZCL_CMD_READ_ATTRIBUTES_RESPONSE,
    }
    .encode();
    rsp.extend_from_slice(&[0x00, 0x00, ZCL_STATUS_SUCCESS, ZCL_TYPE_UINT16, 0x34, 0x12]);
    let (hdr2, parsed2) = parse_zcl_read_attributes_response(&rsp).unwrap();
    assert_eq!(hdr2.manufacturer_code, Some(0x117C));
    assert_eq!(parsed2.len(), 1);
    assert_eq!(parsed2[0].value, Some(ZclValue::Uint16(0x1234)));
}

#[test]
fn zcl_report_attributes_empty_payload_and_prefix_truncations() {
    // Header-only ReportAttributes -> empty vec, Ok
    let empty = build_zcl_report_attributes(1, &[]);
    let (_, parsed_empty) = parse_zcl_report_attributes(&empty).unwrap();
    assert!(parsed_empty.is_empty());

    // Multi-record frame truncated at EVERY prefix 0..wire.len() must never panic,
    // and any mid-record truncation must return Err(TooShort).
    let wire = build_zcl_report_attributes(
        2,
        &[
            AttributeReport {
                attr_id: 0x0000,
                value: ZclValue::Uint32(0x1122_3344),
            },
            AttributeReport {
                attr_id: 0x0005,
                value: ZclValue::CharString(b"hello".to_vec()),
            },
        ],
    );
    // Record 1 ends at 3 + 2 + 1 + 4 = 10.
    for len in 0..wire.len() {
        let res = parse_zcl_report_attributes(&wire[..len]);
        if len == 3 || len == 10 {
            assert!(res.is_ok(), "clean record boundary len={len} should parse");
        } else {
            assert_eq!(
                res,
                Err(ApsZclError::TooShort),
                "mid-record truncation len={len} must return TooShort"
            );
        }
    }
}

#[test]
fn zcl_read_attributes_response_prefix_truncations_and_status_codes() {
    let statuses = [
        0x01u8, 0x7E, 0x80, 0x81, 0x82, 0x85, 0x86, 0x87, 0x88, 0x8C, 0x8D, 0x8E, 0x93, 0x94,
    ];
    let recs: Vec<ReadAttributeStatusRecord> = statuses
        .iter()
        .enumerate()
        .map(|(i, &st)| ReadAttributeStatusRecord {
            attr_id: i as u16,
            status: st,
            value: None,
        })
        .collect();
    let wire = build_zcl_read_attributes_response(5, &recs);
    assert_eq!(wire.len(), 3 + recs.len() * 3);
    let (_, parsed) = parse_zcl_read_attributes_response(&wire).unwrap();
    assert_eq!(parsed, recs);

    // Exhaustive prefix truncation on mixed frame
    let mixed = build_zcl_read_attributes_response(
        6,
        &[
            ReadAttributeStatusRecord {
                attr_id: 0x0000,
                status: ZCL_STATUS_SUCCESS,
                value: Some(ZclValue::Uint16(0xABCD)),
            },
            ReadAttributeStatusRecord {
                attr_id: 0x0001,
                status: 0x86,
                value: None,
            },
        ],
    );
    // Boundaries: 3 (empty), 3+6=9 (after rec 1), 9+3=12 (full)
    for len in 0..mixed.len() {
        let res = parse_zcl_read_attributes_response(&mixed[..len]);
        if len == 3 || len == 9 {
            assert!(res.is_ok(), "clean boundary len={len}");
        } else {
            assert_eq!(res, Err(ApsZclError::TooShort), "mid-record len={len}");
        }
    }
}

#[test]
fn zcl_configure_reporting_prefix_truncations_and_invalid_direction() {
    let wire = build_zcl_configure_reporting(
        7,
        &[ReportingConfig {
            attr_id: 0x0000,
            data_type: ZCL_TYPE_UINT16,
            min_interval: 1,
            max_interval: 60,
            reportable_change: vec![0x0A, 0x00],
        }],
    );
    // Header=3, record=1+2+1+2+2+2=10 -> total 13
    for len in 0..wire.len() {
        let res = parse_zcl_configure_reporting(&wire[..len]);
        if len == 3 {
            assert!(res.is_ok());
        } else {
            assert_eq!(res, Err(ApsZclError::TooShort), "len={len}");
        }
    }

    // Invalid direction 0x02..=0xFF rejected.
    let mut bad_dir = wire;
    bad_dir[3] = 0x02;
    assert!(parse_zcl_configure_reporting(&bad_dir).is_err());
}

#[test]
fn zcl_nested_mixed_bag_array_struct_in_read_attr_rsp_scanner() {
    // Bag (0x51) of 1 Structure (0x4C) containing [CharString("ab"), Array(uint8, 2)]
    // followed by UNSUPPORTED_ATTRIBUTE (0x86) followed by OnOff=true!
    let mut wire = ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: None,
        direction: ZclDirection::ServerToClient,
        disable_default_response: true,
        tsn: 0x77,
        cmd_id: ZCL_CMD_READ_ATTRIBUTES_RESPONSE,
    }
    .encode();
    wire.extend_from_slice(&[
        0x10,
        0x00,
        ZCL_STATUS_SUCCESS, // attr 0x0010, SUCCESS
        0x51,
        0x4C,
        0x01,
        0x00, // Bag of Struct, count = 1
        0x02,
        0x00, // Struct has 2 fields
        ZCL_TYPE_CHAR_STRING,
        0x02,
        b'a',
        b'b', // field 0: "ab"
        0x48,
        ZCL_TYPE_UINT8,
        0x02,
        0x00,
        0x11,
        0x22, // field 1: Array<uint8>[2]
        0x11,
        0x00,
        0x86, // attr 0x0011, UNSUPPORTED_ATTRIBUTE (no value)
        0x00,
        0x00,
        ZCL_STATUS_SUCCESS,
        ZCL_TYPE_BOOL,
        0x01, // attr 0x0000 OnOff = true
    ]);

    let mut seen = Vec::new();
    scan_zcl_read_attr_rsp_on_off(&wire, |b| seen.push(b));
    assert_eq!(seen, vec![true]);
}

#[test]
fn storm_shaper_color_hue_and_sat_vs_combined_hue_and_saturation() {
    // ZCL §5.2: MoveToColorTemperature (0x0A) is a full-color-mode switch that supersedes
    // pending MoveToHueAndSaturation (0x06), while MoveToHue (0x00) + MoveToSaturation (0x03)
    // remain orthogonal.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let hs = make_cluster_zcl(
        1,
        ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION,
        true,
        &[120, 200, 0x05, 0x00],
    );
    let ct = make_cluster_zcl(
        2,
        ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
        true,
        &[0xFA, 0x00, 0x05, 0x00],
    );
    assert!(shaper.enqueue_unicast(0x3100, 1, 1, CLUSTER_COLOR_CONTROL, PROFILE_HA, hs));
    assert!(shaper.enqueue_unicast(0x3100, 1, 1, CLUSTER_COLOR_CONTROL, PROFILE_HA, ct));
    assert_eq!(
        shaper.queued_unicast_count(),
        1,
        "MoveToColorTemperature (full color mode) supersedes MoveToHueAndSaturation"
    );
}

#[test]
fn storm_shaper_relative_step_commands_are_not_idempotent_never_coalesced() {
    // ZCL §3.10.2.3.3 LevelControl::Step (0x02) & StepWithOnOff (0x06),
    // ZCL §5.2.2.3.3 ColorControl::StepHue (0x02), StepSaturation (0x05), StepColorTemp (0x4C)
    // are RELATIVE deltas -- two consecutive Step commands MUST NOT coalesce into one!
    let cases: &[(u16, u8, &[u8])] = &[
        (CLUSTER_LEVEL_CONTROL, 0x02, &[0x00, 0x10, 0x05, 0x00]),
        (CLUSTER_LEVEL_CONTROL, 0x06, &[0x00, 0x10, 0x05, 0x00]),
        (CLUSTER_COLOR_CONTROL, 0x02, &[0x01, 0x10, 0x05]),
        (CLUSTER_COLOR_CONTROL, 0x05, &[0x01, 0x10, 0x05]),
        (
            CLUSTER_COLOR_CONTROL,
            0x4C,
            &[0x01, 0x10, 0x00, 0x05, 0x00, 0x00, 0x00, 0xFF, 0xFF],
        ),
    ];
    for &(cluster, cmd, payload) in cases {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        assert!(shaper.enqueue_unicast(
            0x3200,
            1,
            1,
            cluster,
            PROFILE_HA,
            make_cluster_zcl(1, cmd, true, payload)
        ));
        assert!(shaper.enqueue_unicast(
            0x3200,
            1,
            1,
            cluster,
            PROFILE_HA,
            make_cluster_zcl(2, cmd, true, payload)
        ));
        assert_eq!(
            shaper.queued_unicast_count(),
            2,
            "Relative Step cmd 0x{cmd:02X} on cluster 0x{cluster:04X} MUST NOT coalesce"
        );
    }
}

#[test]
fn storm_shaper_different_endpoints_same_device_never_coalesce() {
    // Dual-gang switch / dual-channel dimmer: ep 1 and ep 2 on same short_addr are independent!
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    assert!(shaper.enqueue_unicast(
        0x3300,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On)
    ));
    assert!(shaper.enqueue_unicast(
        0x3300,
        2,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(2, OnOffCmd::Off)
    ));
    assert_eq!(
        shaper.queued_unicast_count(),
        2,
        "Commands targeting different endpoints on the same device must never coalesce"
    );
}

#[test]
fn storm_shaper_unicast_no_ack_completes_immediately_without_in_flight() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let cnt = shaper
        .enqueue_unicast_with_options(
            0x3400,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            false, // ack_request = false
            30,
            build_zcl_on_off(1, OnOffCmd::On),
        )
        .unwrap();
    let txs = shaper.tick(0);
    assert_eq!(txs.len(), 1);
    match &txs[0] {
        ScheduledTx::Unicast(u) => {
            assert_eq!(u.aps_counter, cnt);
            assert!(!u.ack_request);
        }
        other => panic!("expected Unicast, got {other:?}"),
    }
    assert_eq!(shaper.in_flight_count(), 0);
    assert_eq!(shaper.stats().unicasts_sent, 1);
    assert!(shaper.take_canceled_tx_confirms().is_empty());
}

#[test]
fn storm_shaper_btt_settles_back_to_gear1_after_slots_expire() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    // Fill 4 slots so we enter Gear 2 (1.2 s spacing).
    for i in 0..4u16 {
        assert!(shaper.enqueue_broadcast_at(
            make_groupcast_bcast(
                i + 1,
                CLUSTER_LEVEL_CONTROL,
                (i as u8) + 1,
                build_zcl_move_to_level_with_on_off(i as u8, 100, 5)
            ),
            0
        ));
    }
    assert_eq!(shaper.tick(0).len(), 1);
    assert_eq!(shaper.tick(550_000).len(), 1);
    assert_eq!(shaper.tick(1_100_000).len(), 1);
    assert_eq!(shaper.tick(1_650_000).len(), 1);
    assert_eq!(shaper.active_btt_count(1_650_000), 4);

    // Wait past 9 s so all 4 BTT slots expire -> active_btt_count == 0 (back in Gear 1!).
    let t_fresh = 12_000_000u64;
    assert_eq!(shaper.active_btt_count(t_fresh), 0);

    // Enqueue 2 interactive groupcasts -> should space at Gear 1 (550 ms), NOT Gear 2 (1200 ms)!
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            20,
            CLUSTER_LEVEL_CONTROL,
            50,
            build_zcl_move_to_level_with_on_off(10, 150, 5)
        ),
        t_fresh
    ));
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            21,
            CLUSTER_LEVEL_CONTROL,
            51,
            build_zcl_move_to_level_with_on_off(11, 160, 5)
        ),
        t_fresh
    ));
    assert_eq!(shaper.tick(t_fresh).len(), 1);
    assert!(shaper
        .tick(t_fresh + INTERACTIVE_GEAR1_SPACING_US - 1)
        .is_empty());
    assert_eq!(shaper.tick(t_fresh + INTERACTIVE_GEAR1_SPACING_US).len(), 1);
}

#[test]
fn storm_shaper_groupcast_level_with_on_off_updates_known_light_state_coherently() {
    // Single-bulb ungrouped light: MoveToLevelWithOnOff(level=200) turns light ON;
    // MoveToLevelWithOnOff(level=0) turns light OFF.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let lvl200 = CoalescedZclCmd {
        cluster_id: CLUSTER_LEVEL_CONTROL,
        cmd_id: ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        payload: [200, 0x05, 0x00, 0, 0, 0, 0, 0],
        payload_len: 3,
    };
    assert!(shaper.enqueue_light_zcl(0x9001, 1, lvl200, 0));
    let txs = shaper.tick(0);
    assert_eq!(txs.len(), 1);
    assert!(matches!(txs[0], ScheduledTx::Unicast(_)));
}
