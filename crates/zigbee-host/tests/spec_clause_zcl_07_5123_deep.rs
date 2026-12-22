// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clause-by-Clause Deep Conformance Suite:
//! ZCL Specification `07-5123-08` (Rev 8, Chapters 2–5) & Two-Gear 9 s BTT `StormShaper` (`05-3474-23` §3.6.5).
//!
//! Organized strictly by specification clause:
//! - Section 1: ZCL General Frame Format & Frame Control `0x00..=0xFF` (`07-5123-08` §2.4.1)
//! - Section 2: ZCL Global Commands `0x00..=0x16` & Status Enumerations `0x00..=0xFF` (`07-5123-08` §2.5, §2.6.3)
//! - Section 3: ZCL Table 2-11 Data Types `0x00..=0xFF`, Sentinels, Strings & Nested Containers (`07-5123-08` §2.6.2)
//! - Section 4: Cluster Wire Formats & Semantics - Groups (`0x0004`), Scenes (`0x0005`), On/Off (`0x0006`),
//!   Level Control (`0x0008`), Color Control (`0x0300`) (`07-5123-08` §3.6–§3.10, §5.2)
//! - Section 5: `StormShaper` Two-Gear 9 s BTT Window, Priority/Settle, & Unicast-Behind-Groupcast Barriers

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]
#![forbid(unsafe_code)]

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
    ZCL_CMD_COLOR_MOVE_TO_SATURATION, ZCL_CMD_CONFIGURE_REPORTING, ZCL_CMD_LEVEL_MOVE_TO_LEVEL,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, ZCL_CMD_READ_ATTRIBUTES,
    ZCL_CMD_READ_ATTRIBUTES_RESPONSE, ZCL_CMD_REPORT_ATTRIBUTES, ZCL_STATUS_SUCCESS,
    ZCL_TYPE_BITMAP16, ZCL_TYPE_BITMAP32, ZCL_TYPE_BITMAP8, ZCL_TYPE_BOOL, ZCL_TYPE_CHAR_STRING,
    ZCL_TYPE_DATA16, ZCL_TYPE_DATA32, ZCL_TYPE_DATA8, ZCL_TYPE_ENUM16, ZCL_TYPE_ENUM8,
    ZCL_TYPE_IEEE_ADDR, ZCL_TYPE_INT16, ZCL_TYPE_INT24, ZCL_TYPE_INT32, ZCL_TYPE_INT64,
    ZCL_TYPE_INT8, ZCL_TYPE_OCTET_STRING, ZCL_TYPE_SINGLE_FLOAT, ZCL_TYPE_UINT16, ZCL_TYPE_UINT24,
    ZCL_TYPE_UINT32, ZCL_TYPE_UINT40, ZCL_TYPE_UINT48, ZCL_TYPE_UINT56, ZCL_TYPE_UINT64,
    ZCL_TYPE_UINT8,
};
use zigbee_host::storm_shaper::PRIORITY_BCAST_FAST_SPACING_US;
use zigbee_host::{
    build_link_status_cmd, build_mtorr_cmd, build_route_request_cmd, BroadcastTx, CoalescedZclCmd,
    LinkStatusEntry, RouteRequestCmd, ScheduledTx, StormShaper, StormShaperConfig, BTT_MAX_ACTIVE,
    BTT_WINDOW_US, DEFAULT_VERIFICATION_TIMEOUT_US, GENERAL_BCAST_SPACING_US,
    INTERACTIVE_GEAR1_SPACING_US, INTERACTIVE_GEAR2_SPACING_US, INTERACTIVE_SETTLE_IDLE_US,
    LINK_STATUS_SPACING_US, MAX_KNOWN_LIGHT_STATES, NWK_BROADCAST_ROUTERS,
    PRIORITY_BCAST_SPACING_US,
};

const CLUSTER_SCENES: u16 = 0x0005;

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

fn make_general_bcast(tag: u8) -> BroadcastTx {
    BroadcastTx {
        dst_addr: NWK_BROADCAST_ROUTERS,
        is_nwk_command: false,
        radius: 30,
        payload: vec![0xE0, tag],
    }
}

fn make_report_header(tsn: u8) -> Vec<u8> {
    ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: None,
        direction: ZclDirection::ServerToClient,
        disable_default_response: true,
        tsn,
        cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
    }
    .encode()
}

fn make_read_rsp_header(tsn: u8) -> Vec<u8> {
    ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: None,
        direction: ZclDirection::ServerToClient,
        disable_default_response: true,
        tsn,
        cmd_id: ZCL_CMD_READ_ATTRIBUTES_RESPONSE,
    }
    .encode()
}

fn extract_bcast_aps_counter(tx: &BroadcastTx) -> u8 {
    let (aps, _) = ApsHeader::parse(&tx.payload).expect("valid APS header");
    aps.aps_counter
}

fn extract_bcast_zcl_cmd(tx: &BroadcastTx) -> u8 {
    let (_, aps_len) = ApsHeader::parse(&tx.payload).expect("valid APS header");
    let (zcl, _) = ZclHeader::parse(&tx.payload[aps_len..]).expect("valid ZCL header");
    zcl.cmd_id
}

fn make_coalesced_cmd(cluster_id: u16, cmd_id: u8, payload: &[u8]) -> CoalescedZclCmd {
    let mut buf = [0u8; 8];
    let n = payload.len().min(8);
    buf[..n].copy_from_slice(&payload[..n]);
    CoalescedZclCmd {
        cluster_id,
        cmd_id,
        payload: buf,
        payload_len: n as u8,
    }
}

// ============================================================================
// SECTION 1: ZCL General Frame Format & Frame Control 0x00..=0xFF (07-5123-08 §2.4.1)
// ============================================================================

#[test]
fn clause_2_4_1_1_exhaustive_fcf_0x00_to_0xff_parse_and_reencode() {
    // ZCL 07-5123-08 §2.4.1.1 Figure 2-3 & §2.4.1.1.1 Figure 2-4:
    // Every possible FCF byte 0x00..=0xFF.
    for fcf in 0u8..=0xFF {
        let wire = [fcf, 0x7C, 0x11, 0xAB, 0xCD, 0xEF];
        let ft = fcf & 0x03;
        match ft {
            0 | 1 => {
                let (hdr, consumed) = ZclHeader::parse(&wire)
                    .unwrap_or_else(|e| panic!("fcf=0x{fcf:02X} should parse, got {e:?}"));
                let expected_ft = if ft == 0 {
                    ZclFrameType::Global
                } else {
                    ZclFrameType::ClusterSpecific
                };
                let mfr = (fcf & 0x04) != 0;
                let dir = if (fcf & 0x08) != 0 {
                    ZclDirection::ServerToClient
                } else {
                    ZclDirection::ClientToServer
                };
                let ddr = (fcf & 0x10) != 0;

                assert_eq!(hdr.frame_type, expected_ft, "fcf=0x{fcf:02X}");
                assert_eq!(hdr.direction, dir, "fcf=0x{fcf:02X}");
                assert_eq!(hdr.disable_default_response, ddr, "fcf=0x{fcf:02X}");
                if mfr {
                    assert_eq!(consumed, 5, "fcf=0x{fcf:02X}");
                    assert_eq!(hdr.manufacturer_code, Some(0x117C), "fcf=0x{fcf:02X}");
                    assert_eq!(hdr.tsn, 0xAB, "fcf=0x{fcf:02X}");
                    assert_eq!(hdr.cmd_id, 0xCD, "fcf=0x{fcf:02X}");
                } else {
                    assert_eq!(consumed, 3, "fcf=0x{fcf:02X}");
                    assert_eq!(hdr.manufacturer_code, None, "fcf=0x{fcf:02X}");
                    assert_eq!(hdr.tsn, 0x7C, "fcf=0x{fcf:02X}");
                    assert_eq!(hdr.cmd_id, 0x11, "fcf=0x{fcf:02X}");
                }
                // Re-encoding SHALL clear reserved bits 5..7 (§2.4.1.1).
                assert_eq!(hdr.frame_control_byte(), fcf & 0x1F, "fcf=0x{fcf:02X}");
                assert_eq!(hdr.encoded_len(), consumed, "fcf=0x{fcf:02X}");
            }
            2 | 3 => {
                assert_eq!(
                    ZclHeader::parse(&wire),
                    Err(ApsZclError::InvalidFrameType(ft)),
                    "reserved frame type in fcf=0x{fcf:02X} must fail"
                );
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn clause_2_4_1_1_2_mfr_specific_code_endianness_and_extremes() {
    // ZCL §2.4.1.2: 16-bit Manufacturer Code transmitted little-endian immediately after FCF.
    for &code in &[
        0x0000u16, 0x0001, 0x100B, 0x115F, 0x117C, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF,
    ] {
        let hdr = ZclHeader {
            frame_type: ZclFrameType::ClusterSpecific,
            manufacturer_code: Some(code),
            direction: ZclDirection::ClientToServer,
            disable_default_response: true,
            tsn: 0x33,
            cmd_id: 0x77,
        };
        let enc = hdr.encode();
        assert_eq!(enc.len(), 5);
        assert_eq!(enc[0], 0x15);
        assert_eq!(enc[1], (code & 0xFF) as u8);
        assert_eq!(enc[2], (code >> 8) as u8);
        assert_eq!(enc[3], 0x33);
        assert_eq!(enc[4], 0x77);
        let (parsed, n) = ZclHeader::parse(&enc).unwrap();
        assert_eq!(n, 5);
        assert_eq!(parsed, hdr);
    }
}

#[test]
fn clause_2_4_1_1_3_direction_bit3_isolation_global_and_cluster() {
    // ZCL §2.4.1.1.3: Direction bit 3 = 0 (Client->Server) or 1 (Server->Client).
    for ft in [ZclFrameType::Global, ZclFrameType::ClusterSpecific] {
        for mfr in [None, Some(0x1234)] {
            let c2s = ZclHeader {
                frame_type: ft,
                manufacturer_code: mfr,
                direction: ZclDirection::ClientToServer,
                disable_default_response: false,
                tsn: 1,
                cmd_id: 2,
            };
            let s2c = ZclHeader {
                direction: ZclDirection::ServerToClient,
                ..c2s
            };
            assert_eq!(s2c.frame_control_byte() ^ c2s.frame_control_byte(), 0x08);
            assert_eq!(c2s.frame_control_byte() & 0x08, 0);
            assert_eq!(s2c.frame_control_byte() & 0x08, 0x08);
            assert_eq!(ZclHeader::parse(&c2s.encode()).unwrap().0, c2s);
            assert_eq!(ZclHeader::parse(&s2c.encode()).unwrap().0, s2c);
        }
    }
}

#[test]
fn clause_2_4_1_1_4_disable_default_response_bit4_default_and_override() {
    // ZCL §2.4.1.1.4: Bit 4 = Disable Default Response.
    let c = ZclHeader::cluster_cmd(0x10, 0x01);
    assert_eq!(c.frame_control_byte(), 0x11);
    assert!(c.disable_default_response);

    let g = ZclHeader::global_cmd(0x10, 0x00);
    assert_eq!(g.frame_control_byte(), 0x10);
    assert!(g.disable_default_response);

    let c_no_ddr = ZclHeader {
        disable_default_response: false,
        ..c
    };
    assert_eq!(c_no_ddr.frame_control_byte(), 0x01);
    assert_eq!(ZclHeader::parse(&c_no_ddr.encode()).unwrap().0, c_no_ddr);

    let g_no_ddr = ZclHeader {
        disable_default_response: false,
        ..g
    };
    assert_eq!(g_no_ddr.frame_control_byte(), 0x00);
    assert_eq!(ZclHeader::parse(&g_no_ddr.encode()).unwrap().0, g_no_ddr);
}

#[test]
fn clause_2_4_1_3_tsn_full_range_0x00_to_0xff_no_masking() {
    // ZCL §2.4.1.3: 8-bit Transaction Sequence Number carries full 0x00..=0xFF range.
    for tsn in 0u8..=0xFF {
        let std_hdr = ZclHeader::global_cmd(tsn, 0x0A);
        let (p1, n1) = ZclHeader::parse(&std_hdr.encode()).unwrap();
        assert_eq!(n1, 3);
        assert_eq!(p1.tsn, tsn);

        let mfr_hdr = ZclHeader {
            manufacturer_code: Some(0xABCD),
            ..std_hdr
        };
        let (p2, n2) = ZclHeader::parse(&mfr_hdr.encode()).unwrap();
        assert_eq!(n2, 5);
        assert_eq!(p2.tsn, tsn);
    }
}

#[test]
fn clause_2_4_1_4_cmd_id_full_range_0x00_to_0xff_in_header() {
    // ZCL §2.4.1.4: 8-bit Command Identifier carries full 0x00..=0xFF range.
    for cmd_id in 0u8..=0xFF {
        for ft in [ZclFrameType::Global, ZclFrameType::ClusterSpecific] {
            let hdr = ZclHeader {
                frame_type: ft,
                manufacturer_code: None,
                direction: ZclDirection::ClientToServer,
                disable_default_response: true,
                tsn: 0x55,
                cmd_id,
            };
            let (parsed, n) = ZclHeader::parse(&hdr.encode()).unwrap();
            assert_eq!(n, 3);
            assert_eq!(parsed.cmd_id, cmd_id);
        }
    }
}

#[test]
fn clause_2_4_1_mfr_header_4byte_truncation_vs_3byte_standard() {
    // 3 bytes valid for non-mfr, TooShort for mfr; 4 bytes still TooShort for mfr; 5 bytes Ok.
    let std3 = [0x10u8, 0x01, 0x00];
    assert_eq!(ZclHeader::parse(&std3).unwrap().1, 3);

    let mfr5 = [0x14u8, 0x5F, 0x11, 0x01, 0x00];
    assert_eq!(ZclHeader::parse(&mfr5[..3]), Err(ApsZclError::TooShort));
    assert_eq!(ZclHeader::parse(&mfr5[..4]), Err(ApsZclError::TooShort));
    let (hdr, n) = ZclHeader::parse(&mfr5).unwrap();
    assert_eq!(n, 5);
    assert_eq!(hdr.manufacturer_code, Some(0x115F));
}

#[test]
fn clause_2_4_1_try_encode_into_exact_and_oversized_buffers_no_clobber() {
    let std_hdr = ZclHeader::cluster_cmd(0x22, 0x04);
    let mut big = [0xCCu8; 10];
    assert_eq!(std_hdr.try_encode_into(&mut big), Ok(3));
    assert_eq!(&big[..3], &[0x11, 0x22, 0x04]);
    assert_eq!(&big[3..], &[0xCC; 7]);

    let mfr_hdr = ZclHeader {
        manufacturer_code: Some(0xBEEF),
        ..std_hdr
    };
    let mut big2 = [0xDDu8; 10];
    assert_eq!(mfr_hdr.try_encode_into(&mut big2), Ok(5));
    assert_eq!(&big2[..5], &[0x15, 0xEF, 0xBE, 0x22, 0x04]);
    assert_eq!(&big2[5..], &[0xDD; 5]);
}

#[test]
fn clause_2_4_1_encode_into_5byte_stack_buffer_standard_and_mfr() {
    let std_hdr = ZclHeader::global_cmd(0x99, 0x06);
    let mut buf = [0xA5u8; 5];
    assert_eq!(std_hdr.encode_into(&mut buf), 3);
    assert_eq!(&buf[..3], &[0x10, 0x99, 0x06]);
    assert_eq!(&buf[3..], &[0xA5, 0xA5]);

    let mfr_hdr = ZclHeader {
        manufacturer_code: Some(0x1021),
        ..std_hdr
    };
    assert_eq!(mfr_hdr.encode_into(&mut buf), 5);
    assert_eq!(buf, [0x14, 0x21, 0x10, 0x99, 0x06]);
}

#[test]
fn clause_2_4_1_reserved_ft_takes_precedence_over_mfr_truncation() {
    // 3-byte frame with ft=0b10/0b11 and mfr=1 (0x06, 0x07, 0x16, 0x17) must fail InvalidFrameType.
    for fcf in [0x06u8, 0x07, 0x0E, 0x0F, 0x16, 0x17, 0x1E, 0x1F] {
        let wire = [fcf, 0x11, 0x22];
        assert_eq!(
            ZclHeader::parse(&wire),
            Err(ApsZclError::InvalidFrameType(fcf & 0x03)),
            "fcf=0x{fcf:02X}"
        );
    }
}

#[test]
fn clause_2_4_1_empty_and_2byte_buffers_always_too_short_even_invalid_ft() {
    assert_eq!(ZclHeader::parse(&[]), Err(ApsZclError::TooShort));
    assert_eq!(ZclHeader::parse(&[0x02]), Err(ApsZclError::TooShort));
    assert_eq!(ZclHeader::parse(&[0x03, 0x00]), Err(ApsZclError::TooShort));
    assert_eq!(ZclHeader::parse(&[0xFF, 0xFF]), Err(ApsZclError::TooShort));
}

#[test]
fn clause_2_4_1_reserved_upper_bits_5_to_7_all_7_nonzero_patterns() {
    // ZCL §2.4.1.1: bits 5..7 are reserved and SHALL be 0 on TX.
    for upper in [0x20u8, 0x40, 0x60, 0x80, 0xA0, 0xC0, 0xE0] {
        let wire = [0x1D | upper, 0x34, 0x12, 0x77, 0x0B];
        let (hdr, len) = ZclHeader::parse(&wire).unwrap();
        assert_eq!(len, 5);
        assert_eq!(hdr.frame_type, ZclFrameType::ClusterSpecific);
        assert_eq!(hdr.manufacturer_code, Some(0x1234));
        assert_eq!(hdr.direction, ZclDirection::ServerToClient);
        assert!(hdr.disable_default_response);
        assert_eq!(hdr.frame_control_byte(), 0x1D);
    }
}

#[test]
fn clause_2_4_1_hdr_parse_trailing_payload_zero_to_64_bytes() {
    for extra in 0..=64usize {
        let mut frame = ZclHeader::cluster_cmd(0x42, 0x01).encode();
        frame.extend(core::iter::repeat_n(0xEEu8, extra));
        let (hdr, off) = ZclHeader::parse(&frame).unwrap();
        assert_eq!(off, 3);
        assert_eq!(frame.len() - off, extra);
        assert_eq!(hdr.tsn, 0x42);
    }
}

#[test]
fn clause_2_4_1_server_to_client_mfr_specific_global_header_roundtrip() {
    for ddr in [false, true] {
        let hdr = ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: Some(0x115F),
            direction: ZclDirection::ServerToClient,
            disable_default_response: ddr,
            tsn: 0xFE,
            cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
        };
        let expected_fcf = 0x0C | if ddr { 0x10 } else { 0x00 };
        assert_eq!(hdr.frame_control_byte(), expected_fcf);
        let wire = hdr.encode();
        assert_eq!(wire, vec![expected_fcf, 0x5F, 0x11, 0xFE, 0x0A]);
        assert_eq!(ZclHeader::parse(&wire).unwrap(), (hdr, 5));
    }
}

// ============================================================================
// SECTION 2: ZCL Global Commands 0x00..=0x16 & Statuses 0x00..=0xFF (07-5123-08 §2.5, §2.6.3)
// ============================================================================

#[test]
fn clause_2_5_table_2_3_all_global_cmd_ids_0x00_to_0x16_header_framing() {
    // ZCL 07-5123-08 Table 2-3: General Command Identifiers 0x00..=0x16.
    // All MUST use frame_type = 0b00 (Global).
    for cmd_id in 0x00u8..=0x16 {
        for dir in [ZclDirection::ClientToServer, ZclDirection::ServerToClient] {
            for ddr in [false, true] {
                let hdr = ZclHeader {
                    frame_type: ZclFrameType::Global,
                    manufacturer_code: None,
                    direction: dir,
                    disable_default_response: ddr,
                    tsn: cmd_id.wrapping_add(1),
                    cmd_id,
                };
                let enc = hdr.encode();
                assert_eq!(
                    enc[0] & 0x03,
                    0x00,
                    "Global cmd 0x{cmd_id:02X} must have ft=00"
                );
                let (parsed, n) = ZclHeader::parse(&enc).unwrap();
                assert_eq!(n, 3);
                assert_eq!(parsed, hdr);
            }
        }
    }
}

#[test]
fn clause_2_5_1_read_attributes_empty_single_and_duplicate_attr_ids() {
    // ZCL §2.5.1: Read Attributes (0x00) carries 0..N 16-bit LE attribute IDs; duplicates allowed.
    let dup_ids = [0x0000u16, 0x0000, 0xFFFF, 0x0001, 0xFFFF];
    let wire = build_zcl_read_attributes(0x31, &dup_ids);
    assert_eq!(wire[0], 0x10);
    assert_eq!(wire[1], 0x31);
    assert_eq!(wire[2], ZCL_CMD_READ_ATTRIBUTES);
    assert_eq!(&wire[3..5], &[0x00, 0x00]);
    assert_eq!(&wire[7..9], &[0xFF, 0xFF]);
    let (hdr, parsed) = parse_zcl_read_attributes(&wire).unwrap();
    assert_eq!(hdr.cmd_id, 0x00);
    assert_eq!(parsed, dup_ids);

    // Empty attribute list
    let empty = build_zcl_read_attributes(0x32, &[]);
    assert_eq!(empty.len(), 3);
    let (_, parsed_empty) = parse_zcl_read_attributes(&empty).unwrap();
    assert!(parsed_empty.is_empty());
}

#[test]
fn clause_2_5_1_read_attributes_rejects_all_other_global_cmd_ids_0x01_to_0x16() {
    for cmd_id in 0x01u8..=0x16 {
        let mut wire = ZclHeader::global_cmd(1, cmd_id).encode();
        wire.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(
            parse_zcl_read_attributes(&wire),
            Err(ApsZclError::InvalidCommand(cmd_id))
        );
    }
}

#[test]
fn clause_2_5_1_read_attributes_mfr_specific_5byte_header_roundtrip() {
    // ZCL §2.5.1.1.1: manufacturer_specific=1 allowed for reading manufacturer-specific attributes.
    let hdr = ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: Some(0x115F),
        direction: ZclDirection::ClientToServer,
        disable_default_response: false,
        tsn: 0x09,
        cmd_id: ZCL_CMD_READ_ATTRIBUTES,
    };
    let mut wire = hdr.encode();
    wire.extend_from_slice(&[0xF7, 0x00, 0x01, 0xFF]);
    let (parsed_hdr, attrs) = parse_zcl_read_attributes(&wire).unwrap();
    assert_eq!(parsed_hdr, hdr);
    assert_eq!(attrs, vec![0x00F7, 0xFF01]);
}

#[test]
fn clause_2_5_2_read_attributes_response_all_table_2_12_status_codes() {
    // ZCL 07-5123-08 Table 2-12: defined Command Status Values.
    let table_2_12_errors: &[u8] = &[
        0x01, // FAILURE
        0x7E, // NOT_AUTHORIZED
        0x80, // MALFORMED_COMMAND
        0x81, // UNSUP_COMMAND
        0x82, // UNSUP_GENERAL_COMMAND (deprecated)
        0x83, // UNSUP_MANUF_CLUSTER_COMMAND (deprecated)
        0x84, // UNSUP_MANUF_GENERAL_COMMAND (deprecated)
        0x85, // INVALID_FIELD
        0x86, // UNSUPPORTED_ATTRIBUTE
        0x87, // INVALID_VALUE
        0x88, // READ_ONLY
        0x89, // INSUFFICIENT_SPACE
        0x8A, // DUPLICATE_EXISTS (deprecated)
        0x8B, // NOT_FOUND
        0x8C, // UNREPORTABLE_ATTRIBUTE
        0x8D, // INVALID_DATA_TYPE
        0x8E, // INVALID_SELECTOR
        0x8F, // WRITE_ONLY (deprecated)
        0x90, // INCONSISTENT_STARTUP_STATE (deprecated)
        0x91, // DEFINED_OUT_OF_BAND (deprecated)
        0x93, // ACTION_DENIED (deprecated)
        0x94, // TIMEOUT
        0x95, // ABORT
        0x96, // INVALID_IMAGE
        0x97, // WAIT_FOR_DATA
        0x98, // NO_IMAGE_AVAILABLE
        0x99, // REQUIRE_MORE_IMAGE
        0x9A, // NOTIFICATION_PENDING
        0xC0, // HARDWARE_FAILURE
        0xC1, // SOFTWARE_FAILURE
        0xC2, // CALIBRATION_ERROR
        0xC3, // UNSUPPORTED_CLUSTER
    ];
    let mut records = Vec::with_capacity(table_2_12_errors.len() + 1);
    records.push(ReadAttributeStatusRecord {
        attr_id: 0x0000,
        status: ZCL_STATUS_SUCCESS,
        value: Some(ZclValue::Uint8(42)),
    });
    for (i, &st) in table_2_12_errors.iter().enumerate() {
        records.push(ReadAttributeStatusRecord {
            attr_id: (i as u16) + 1,
            status: st,
            value: None,
        });
    }
    let wire = build_zcl_read_attributes_response(0x5A, &records);
    let (hdr, parsed) = parse_zcl_read_attributes_response(&wire).unwrap();
    assert_eq!(hdr.cmd_id, ZCL_CMD_READ_ATTRIBUTES_RESPONSE);
    assert_eq!(hdr.direction, ZclDirection::ServerToClient);
    assert_eq!(parsed, records);
}

#[test]
fn clause_2_5_2_read_attributes_response_exhaustive_0x01_to_0xff_non_success_statuses() {
    // ZCL §2.5.2.1: If status != SUCCESS (0x00), data_type and value fields SHALL be omitted.
    let records: Vec<ReadAttributeStatusRecord> = (0x01u8..=0xFF)
        .map(|st| ReadAttributeStatusRecord {
            attr_id: u16::from(st),
            status: st,
            value: None,
        })
        .collect();
    let wire = build_zcl_read_attributes_response(0x11, &records);
    assert_eq!(wire.len(), 3 + 255 * 3);
    let (_, parsed) = parse_zcl_read_attributes_response(&wire).unwrap();
    assert_eq!(parsed, records);
}

#[test]
fn clause_2_5_2_read_attributes_response_rejects_all_other_global_cmd_ids() {
    for cmd_id in 0x00u8..=0x16 {
        if cmd_id == ZCL_CMD_READ_ATTRIBUTES_RESPONSE {
            continue;
        }
        let wire = ZclHeader::global_cmd(1, cmd_id).encode();
        assert_eq!(
            parse_zcl_read_attributes_response(&wire),
            Err(ApsZclError::InvalidCommand(cmd_id))
        );
    }
    let cluster_wire = ZclHeader::cluster_cmd(1, ZCL_CMD_READ_ATTRIBUTES_RESPONSE).encode();
    assert_eq!(
        parse_zcl_read_attributes_response(&cluster_wire),
        Err(ApsZclError::InvalidFrameControl)
    );
}

#[test]
fn clause_2_5_2_read_attributes_response_empty_record_list() {
    let wire = build_zcl_read_attributes_response(0x77, &[]);
    assert_eq!(wire.len(), 3);
    let (hdr, parsed) = parse_zcl_read_attributes_response(&wire).unwrap();
    assert_eq!(hdr.tsn, 0x77);
    assert!(parsed.is_empty());
}

#[test]
fn clause_2_5_2_read_attributes_response_success_with_none_value_build_then_parse() {
    // Status == SUCCESS (0x00) without value is malformed on wire -> TooShort on parse.
    let rec = [ReadAttributeStatusRecord {
        attr_id: 0x0000,
        status: ZCL_STATUS_SUCCESS,
        value: None,
    }];
    let wire = build_zcl_read_attributes_response(0x01, &rec);
    assert_eq!(wire.len(), 6);
    assert_eq!(
        parse_zcl_read_attributes_response(&wire),
        Err(ApsZclError::TooShort)
    );
}

#[test]
fn clause_2_5_7_configure_reporting_all_analog_types_reportable_change_widths() {
    // ZCL §2.5.7.1: For analog data types (Table 2-11), Reportable Change field SHALL be present
    // with exact byte width equal to the data type length.
    let analog_types: &[(u8, usize)] = &[
        (0x20, 1),
        (0x21, 2),
        (0x22, 3),
        (0x23, 4),
        (0x24, 5),
        (0x25, 6),
        (0x26, 7),
        (0x27, 8),
        (0x28, 1),
        (0x29, 2),
        (0x2A, 3),
        (0x2B, 4),
        (0x2C, 5),
        (0x2D, 6),
        (0x2E, 7),
        (0x2F, 8),
        (0x38, 2),
        (0x39, 4),
        (0x3A, 8),
        (0xE0, 4),
        (0xE1, 4),
        (0xE2, 4),
    ];
    for &(dt, width) in analog_types {
        let rc: Vec<u8> = (1u8..=(width as u8)).collect();
        let cfg = ReportingConfig {
            attr_id: 0x1000 | u16::from(dt),
            data_type: dt,
            min_interval: 10,
            max_interval: 300,
            reportable_change: rc.clone(),
        };
        let wire = build_zcl_configure_reporting(0x12, std::slice::from_ref(&cfg));
        assert_eq!(wire.len(), 3 + 8 + width, "dt=0x{dt:02X}");
        let (_, parsed) = parse_zcl_configure_reporting(&wire).unwrap();
        assert_eq!(parsed, vec![cfg], "dt=0x{dt:02X}");

        // Truncating 1 byte from reportable_change MUST fail with TooShort.
        assert_eq!(
            parse_zcl_configure_reporting(&wire[..wire.len() - 1]),
            Err(ApsZclError::TooShort),
            "truncated reportable_change for dt=0x{dt:02X}"
        );
    }
}

#[test]
fn clause_2_5_7_configure_reporting_all_discrete_and_string_types_no_change_field() {
    // ZCL §2.5.7.1: For discrete types, Reportable Change field SHALL be omitted.
    let discrete_types: &[u8] = &[
        0x00, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
        0x1D, 0x1E, 0x1F, 0x30, 0x31, 0x41, 0x42, 0x43, 0x44, 0xE8, 0xE9, 0xEA, 0xF0, 0xF1,
    ];
    for &dt in discrete_types {
        let cfg = ReportingConfig {
            attr_id: 0x2000 | u16::from(dt),
            data_type: dt,
            min_interval: 0,
            max_interval: 3600,
            reportable_change: Vec::new(),
        };
        let wire = build_zcl_configure_reporting(0x21, std::slice::from_ref(&cfg));
        assert_eq!(wire.len(), 3 + 8, "discrete dt=0x{dt:02X}");
        let (_, parsed) = parse_zcl_configure_reporting(&wire).unwrap();
        assert_eq!(parsed, vec![cfg], "discrete dt=0x{dt:02X}");
    }
}

#[test]
fn clause_2_5_7_configure_reporting_direction_0x00_and_0x01_mixed_records() {
    // ZCL §2.5.7.1 Figure 2-12: Direction 0x00 (8B + change) and Direction 0x01 (5B timeout) mixed.
    let mut wire = ZclHeader::global_cmd(0x44, ZCL_CMD_CONFIGURE_REPORTING).encode();
    // Record 1: dir 0x00, attr 0x0000, bool (discrete), min=1, max=60
    wire.extend_from_slice(&[0x00, 0x00, 0x00, ZCL_TYPE_BOOL, 0x01, 0x00, 0x3C, 0x00]);
    // Record 2: dir 0x01, attr 0x050B, timeout=600 (0x0258)
    wire.extend_from_slice(&[0x01, 0x0B, 0x05, 0x58, 0x02]);
    // Record 3: dir 0x00, attr 0x0000, uint16 (analog), min=5, max=300, change=10
    wire.extend_from_slice(&[
        0x00,
        0x00,
        0x00,
        ZCL_TYPE_UINT16,
        0x05,
        0x00,
        0x2C,
        0x01,
        0x0A,
        0x00,
    ]);

    let (hdr, cfgs) = parse_zcl_configure_reporting(&wire).unwrap();
    assert_eq!(hdr.tsn, 0x44);
    assert_eq!(cfgs.len(), 3);
    assert_eq!(cfgs[0].data_type, ZCL_TYPE_BOOL);
    assert!(cfgs[0].reportable_change.is_empty());
    assert_eq!(cfgs[1].attr_id, 0x050B);
    assert_eq!(cfgs[1].max_interval, 600);
    assert_eq!(cfgs[2].data_type, ZCL_TYPE_UINT16);
    assert_eq!(cfgs[2].reportable_change, vec![0x0A, 0x00]);

    // Truncated dir 0x01 record (4 bytes instead of 5) -> TooShort.
    let mut bad_dir1 = ZclHeader::global_cmd(1, ZCL_CMD_CONFIGURE_REPORTING).encode();
    bad_dir1.extend_from_slice(&[0x01, 0x0B, 0x05, 0x58]);
    assert_eq!(
        parse_zcl_configure_reporting(&bad_dir1),
        Err(ApsZclError::TooShort)
    );
}

#[test]
fn clause_2_5_7_configure_reporting_invalid_direction_0x02_to_0xff_rejected() {
    // ZCL §2.5.7.1.2: Direction values other than 0x00 and 0x01 are reserved/invalid.
    for dir in 0x02u8..=0xFF {
        let mut wire = ZclHeader::global_cmd(1, ZCL_CMD_CONFIGURE_REPORTING).encode();
        wire.extend_from_slice(&[dir, 0x00, 0x00, ZCL_TYPE_BOOL, 0x00, 0x00, 0xFF, 0xFF]);
        assert_eq!(
            parse_zcl_configure_reporting(&wire),
            Err(ApsZclError::InvalidFrameControl),
            "direction=0x{dir:02X} must be rejected"
        );
    }
}

#[test]
fn clause_2_5_7_configure_reporting_unsupported_composite_and_reserved_types_rejected() {
    for &dt in &[0x01u8, 0x11, 0x32, 0x48, 0x4C, 0x50, 0x51, 0x99, 0xFF] {
        let mut wire = ZclHeader::global_cmd(1, ZCL_CMD_CONFIGURE_REPORTING).encode();
        wire.extend_from_slice(&[0x00, 0x00, 0x00, dt, 0x00, 0x00, 0x3C, 0x00]);
        assert_eq!(
            parse_zcl_configure_reporting(&wire),
            Err(ApsZclError::UnsupportedDataType(dt)),
            "dt=0x{dt:02X} must be rejected"
        );
    }
}

#[test]
fn clause_2_5_7_configure_reporting_disable_helper_all_analog_vs_discrete() {
    // ZCL §2.5.7.1.6: max_interval = 0xFFFF disables periodic reporting.
    for dt in 0x00u8..=0xFF {
        let cfg = ReportingConfig::disable(0x0123, dt);
        assert_eq!(cfg.attr_id, 0x0123);
        assert_eq!(cfg.data_type, dt);
        assert_eq!(cfg.min_interval, 0);
        assert_eq!(cfg.max_interval, REPORTING_DISABLED_INTERVAL);
        if zcl_type_is_analog(dt) {
            let expected_w = zcl_type_width(dt).unwrap();
            assert_eq!(cfg.reportable_change, vec![0u8; expected_w]);
        } else {
            assert!(cfg.reportable_change.is_empty());
        }
    }
}

#[test]
fn clause_2_5_7_configure_reporting_rejects_other_global_cmds_and_cluster_specific() {
    for cmd_id in 0x00u8..=0x16 {
        if cmd_id == ZCL_CMD_CONFIGURE_REPORTING {
            continue;
        }
        let wire = ZclHeader::global_cmd(1, cmd_id).encode();
        assert_eq!(
            parse_zcl_configure_reporting(&wire),
            Err(ApsZclError::InvalidCommand(cmd_id))
        );
    }
    let cluster_wire = ZclHeader::cluster_cmd(1, ZCL_CMD_CONFIGURE_REPORTING).encode();
    assert_eq!(
        parse_zcl_configure_reporting(&cluster_wire),
        Err(ApsZclError::InvalidFrameControl)
    );
}

#[test]
fn clause_2_5_11_report_attributes_rejects_other_global_cmds_and_cluster_specific() {
    for cmd_id in 0x00u8..=0x16 {
        if cmd_id == ZCL_CMD_REPORT_ATTRIBUTES {
            continue;
        }
        let wire = ZclHeader::global_cmd(1, cmd_id).encode();
        assert_eq!(
            parse_zcl_report_attributes(&wire),
            Err(ApsZclError::InvalidCommand(cmd_id))
        );
    }
    let cluster_wire = ZclHeader::cluster_cmd(1, ZCL_CMD_REPORT_ATTRIBUTES).encode();
    assert_eq!(
        parse_zcl_report_attributes(&cluster_wire),
        Err(ApsZclError::InvalidFrameControl)
    );
}

#[test]
fn clause_2_5_11_report_attributes_truncated_mid_record_every_byte_offset() {
    let reports = [
        AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(true),
        },
        AttributeReport {
            attr_id: 0x050B,
            value: ZclValue::Int32(-123_456),
        },
        AttributeReport {
            attr_id: 0x0005,
            value: ZclValue::CharString(b"ZCL".to_vec()),
        },
    ];
    let wire = build_zcl_report_attributes(0x07, &reports);
    // Valid record boundaries: 3 (0 recs), 7 (1 rec), 14 (2 recs), 21 (3 recs).
    let valid_lens = [3usize, 7, 14, 21];
    assert_eq!(wire.len(), 21);
    for cut in 0..=wire.len() {
        let res = parse_zcl_report_attributes(&wire[..cut]);
        if valid_lens.contains(&cut) {
            assert!(res.is_ok(), "cut={cut} should be valid boundary");
        } else {
            assert_eq!(
                res,
                Err(ApsZclError::TooShort),
                "cut={cut} must fail TooShort"
            );
        }
    }
}

// ============================================================================
// SECTION 3: ZCL Table 2-11 Data Types 0x00..=0xFF, Sentinels, Strings &
//            Nested Containers (07-5123-08 §2.6.2)
// ============================================================================

#[test]
fn clause_2_6_2_table_2_11_exhaustive_0x00_to_0xff_width_classification() {
    // ZCL 07-5123-08 Table 2-11: exact fixed octet length for EVERY byte 0x00..=0xFF.
    let mut fixed_count = 0usize;
    for dt in 0x00u8..=0xFF {
        let expected: Option<usize> = match dt {
            0x00 => Some(0),
            0x08 | 0x10 | 0x18 | 0x20 | 0x28 | 0x30 => Some(1),
            0x09 | 0x19 | 0x21 | 0x29 | 0x31 | 0x38 | 0xE8 | 0xE9 => Some(2),
            0x0A | 0x1A | 0x22 | 0x2A => Some(3),
            0x0B | 0x1B | 0x23 | 0x2B | 0x39 | 0xE0 | 0xE1 | 0xE2 | 0xEA => Some(4),
            0x0C | 0x1C | 0x24 | 0x2C => Some(5),
            0x0D | 0x1D | 0x25 | 0x2D => Some(6),
            0x0E | 0x1E | 0x26 | 0x2E => Some(7),
            0x0F | 0x1F | 0x27 | 0x2F | 0x3A | 0xF0 => Some(8),
            0xF1 => Some(16),
            _ => None,
        };
        if expected.is_some() {
            fixed_count += 1;
        }
        assert_eq!(
            zcl_type_width(dt),
            expected,
            "Table 2-11 zcl_type_width mismatch at 0x{dt:02X}"
        );
    }
    assert_eq!(fixed_count, 47);
}

#[test]
fn clause_2_6_2_table_2_11_exhaustive_0x00_to_0xff_analog_classification() {
    // ZCL 07-5123-08 Table 2-11: Analog vs Discrete/Null/Composite for EVERY byte 0x00..=0xFF.
    let mut analog_count = 0usize;
    for dt in 0x00u8..=0xFF {
        let expected = matches!(dt, 0x20..=0x2F | 0x38..=0x3A | 0xE0..=0xE2);
        if expected {
            analog_count += 1;
        }
        assert_eq!(
            zcl_type_is_analog(dt),
            expected,
            "Table 2-11 zcl_type_is_analog mismatch at 0x{dt:02X}"
        );
    }
    assert_eq!(analog_count, 22);
}

#[test]
fn clause_2_6_2_5_boolean_exhaustive_0x00_to_0xff_in_parser_and_scanners() {
    // ZCL §2.6.2.5: 0x00 = FALSE, 0x01 = TRUE, 0xFF = non-value, 0x02..=0xFE = forbidden.
    for val in 0x00u8..=0xFF {
        // ReportAttributes parser & scanner
        let mut rep = make_report_header(1);
        rep.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, val]);
        // Trailing valid OnOff=true record to verify scanner still advances past 1 byte!
        rep.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x01]);

        let parsed_rep = parse_zcl_report_attributes(&rep);
        let mut scanned_rep = Vec::new();
        scan_zcl_report_on_off(&rep, |b| scanned_rep.push(b));

        // ReadAttributesResponse parser & scanner
        let mut rsp = make_read_rsp_header(2);
        rsp.extend_from_slice(&[0x00, 0x00, ZCL_STATUS_SUCCESS, ZCL_TYPE_BOOL, val]);
        rsp.extend_from_slice(&[0x00, 0x00, ZCL_STATUS_SUCCESS, ZCL_TYPE_BOOL, 0x00]);

        let parsed_rsp = parse_zcl_read_attributes_response(&rsp);
        let mut scanned_rsp = Vec::new();
        scan_zcl_read_attr_rsp_on_off(&rsp, |b| scanned_rsp.push(b));

        match val {
            0x00 => {
                assert_eq!(parsed_rep.unwrap().1[0].value, ZclValue::Bool(false));
                assert_eq!(scanned_rep, vec![false, true]);
                assert_eq!(parsed_rsp.unwrap().1[0].value, Some(ZclValue::Bool(false)));
                assert_eq!(scanned_rsp, vec![false, false]);
            }
            0x01 => {
                assert_eq!(parsed_rep.unwrap().1[0].value, ZclValue::Bool(true));
                assert_eq!(scanned_rep, vec![true, true]);
                assert_eq!(parsed_rsp.unwrap().1[0].value, Some(ZclValue::Bool(true)));
                assert_eq!(scanned_rsp, vec![true, false]);
            }
            other => {
                assert_eq!(parsed_rep, Err(ApsZclError::InvalidStatus(other)));
                assert_eq!(
                    scanned_rep,
                    vec![true],
                    "scanner must skip 1B bool 0x{other:02X}"
                );
                assert_eq!(parsed_rsp, Err(ApsZclError::InvalidStatus(other)));
                assert_eq!(
                    scanned_rsp,
                    vec![false],
                    "rsp scanner must skip 1B bool 0x{other:02X}"
                );
            }
        }
    }
}

#[test]
fn clause_2_6_2_7_unsigned_integers_non_value_sentinels_all_widths() {
    // ZCL Table 2-11 §2.6.2.7: Unsigned integer non-value sentinels are all-0xFF.
    let sentinels: &[(ZclValue, &[u8])] = &[
        (ZclValue::Uint8(0xFF), &[0xFF]),
        (ZclValue::Uint16(0xFFFF), &[0xFF; 2]),
        (ZclValue::Uint24(0x00FF_FFFF), &[0xFF; 3]),
        (ZclValue::Uint32(0xFFFF_FFFF), &[0xFF; 4]),
        (ZclValue::Uint40(0x0000_00FF_FFFF_FFFF), &[0xFF; 5]),
        (ZclValue::Uint48(0x0000_FFFF_FFFF_FFFF), &[0xFF; 6]),
        (ZclValue::Uint56(0x00FF_FFFF_FFFF_FFFF), &[0xFF; 7]),
        (ZclValue::Uint64(u64::MAX), &[0xFF; 8]),
    ];
    for (val, expected_wire) in sentinels {
        let mut buf = Vec::new();
        val.encode(&mut buf);
        assert_eq!(buf.as_slice(), *expected_wire);
        let frame = build_zcl_report_attributes(
            1,
            &[AttributeReport {
                attr_id: 0x0100,
                value: val.clone(),
            }],
        );
        let (_, parsed) = parse_zcl_report_attributes(&frame).unwrap();
        assert_eq!(&parsed[0].value, val);
    }
}

#[test]
fn clause_2_6_2_7_unsigned_24_40_48_56_upper_bit_truncation_on_encode() {
    // Ensure MSB=1 in 24/40/48/56-bit unsigned integers is zero-extended (NOT sign-extended) on decode.
    let cases: &[(ZclValue, &[u8])] = &[
        (ZclValue::Uint24(0x0080_0001), &[0x01, 0x00, 0x80]),
        (
            ZclValue::Uint40(0x0000_0080_0000_0001),
            &[0x01, 0x00, 0x00, 0x00, 0x80],
        ),
        (
            ZclValue::Uint48(0x0000_8000_0000_0001),
            &[0x01, 0x00, 0x00, 0x00, 0x00, 0x80],
        ),
        (
            ZclValue::Uint56(0x0080_0000_0000_0001),
            &[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80],
        ),
    ];
    for (val, expected) in cases {
        let mut buf = Vec::new();
        val.encode(&mut buf);
        assert_eq!(buf.as_slice(), *expected);
        let frame = build_zcl_report_attributes(
            3,
            &[AttributeReport {
                attr_id: 0x0200,
                value: val.clone(),
            }],
        );
        let (_, parsed) = parse_zcl_report_attributes(&frame).unwrap();
        assert_eq!(&parsed[0].value, val);
    }
}

#[test]
fn clause_2_6_2_8_signed_integers_nas_non_value_sentinels_all_widths() {
    // ZCL Table 2-11 §2.6.2.8: Signed integer non-value (NaS) is most-negative two's-complement value.
    let nas_cases: &[(ZclValue, &[u8])] = &[
        (ZclValue::Int8(i8::MIN), &[0x80]),
        (ZclValue::Int16(i16::MIN), &[0x00, 0x80]),
        (ZclValue::Int24(-8_388_608), &[0x00, 0x00, 0x80]),
        (ZclValue::Int32(i32::MIN), &[0x00, 0x00, 0x00, 0x80]),
        (
            ZclValue::Int64(i64::MIN),
            &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80],
        ),
    ];
    for (val, expected) in nas_cases {
        let mut buf = Vec::new();
        val.encode(&mut buf);
        assert_eq!(buf.as_slice(), *expected);
        let frame = build_zcl_report_attributes(
            4,
            &[AttributeReport {
                attr_id: 0x0300,
                value: val.clone(),
            }],
        );
        let (_, parsed) = parse_zcl_report_attributes(&frame).unwrap();
        assert_eq!(&parsed[0].value, val);
    }
}

#[test]
fn clause_2_6_2_8_int24_boundary_positive_and_negative_sign_extension() {
    let cases: &[(i32, [u8; 3])] = &[
        (0, [0x00, 0x00, 0x00]),
        (1, [0x01, 0x00, 0x00]),
        (0x007F_FFFF, [0xFF, 0xFF, 0x7F]),
        (-8_388_608, [0x00, 0x00, 0x80]),
        (-8_388_607, [0x01, 0x00, 0x80]),
        (-1, [0xFF, 0xFF, 0xFF]),
        (-32768, [0x00, 0x80, 0xFF]),
    ];
    for &(v, wire3) in cases {
        let mut raw = make_report_header(9);
        raw.extend_from_slice(&[0x01, 0x00, ZCL_TYPE_INT24]);
        raw.extend_from_slice(&wire3);
        let (_, parsed) = parse_zcl_report_attributes(&raw).unwrap();
        assert_eq!(parsed[0].value, ZclValue::Int24(v));
    }
}

#[test]
fn clause_2_6_2_9_enum8_enum16_non_value_sentinels_0xff_0xffff() {
    // ZCL Table 2-11 §2.6.2.9: Enum8 non-value = 0xFF; Enum16 non-value = 0xFFFF.
    let reports = [
        AttributeReport {
            attr_id: 0x0001,
            value: ZclValue::Enum8(0x00),
        },
        AttributeReport {
            attr_id: 0x0002,
            value: ZclValue::Enum8(0xFF),
        },
        AttributeReport {
            attr_id: 0x0003,
            value: ZclValue::Enum16(0x0000),
        },
        AttributeReport {
            attr_id: 0x0004,
            value: ZclValue::Enum16(0xFFFF),
        },
    ];
    let wire = build_zcl_report_attributes(0x0A, &reports);
    let (_, parsed) = parse_zcl_report_attributes(&wire).unwrap();
    assert_eq!(parsed, reports);
}

#[test]
fn clause_2_6_2_11_single_float_ieee754_specials_and_nan_bit_equality() {
    // ZCL §2.6.2.11: Single precision IEEE 754 float (4 bytes LE); NaN is non-value.
    let specials = [
        f32::from_bits(0x0000_0000), // +0.0
        f32::from_bits(0x8000_0000), // -0.0
        f32::from_bits(0x0000_0001), // smallest positive subnormal
        f32::MIN_POSITIVE,
        f32::MAX,
        f32::INFINITY,
        f32::NEG_INFINITY,
        f32::from_bits(0x7FC0_0000), // canonical qNaN
        f32::from_bits(0x7FC0_1234), // payloaded qNaN
    ];
    // +0.0 and -0.0 must be bit-distinct under ZclValue::PartialEq
    assert_ne!(
        ZclValue::SingleFloat(specials[0]),
        ZclValue::SingleFloat(specials[1])
    );
    // qNaN equals itself with same bit pattern, differs from different payload
    assert_eq!(
        ZclValue::SingleFloat(specials[7]),
        ZclValue::SingleFloat(f32::from_bits(0x7FC0_0000))
    );
    assert_ne!(
        ZclValue::SingleFloat(specials[7]),
        ZclValue::SingleFloat(specials[8])
    );

    let reports: Vec<AttributeReport> = specials
        .iter()
        .enumerate()
        .map(|(i, &f)| AttributeReport {
            attr_id: i as u16,
            value: ZclValue::SingleFloat(f),
        })
        .collect();
    let wire = build_zcl_report_attributes(0x11, &reports);
    let (_, parsed) = parse_zcl_report_attributes(&wire).unwrap();
    assert_eq!(parsed, reports);
}

#[test]
fn clause_2_6_2_13_14_short_strings_lengths_0_1_127_254_and_0xff_sentinel() {
    // ZCL §2.6.2.13-14: Short OctetString (0x41) and CharString (0x42):
    // 1-byte length 0..=254; 0xFF = non-value (0 bytes follow).
    for &len in &[0usize, 1, 127, 254] {
        let data: Vec<u8> = (0..len).map(|i| (i & 0x7F) as u8).collect();
        for val in [
            ZclValue::OctetString(data.clone()),
            ZclValue::CharString(data.clone()),
        ] {
            assert_eq!(val.encoded_len(), 1 + len);
            let wire = build_zcl_report_attributes(
                5,
                &[AttributeReport {
                    attr_id: 0x0004,
                    value: val.clone(),
                }],
            );
            assert_eq!(wire.len(), 3 + 3 + 1 + len);
            let (_, parsed) = parse_zcl_report_attributes(&wire).unwrap();
            assert_eq!(parsed[0].value, val);
        }
    }
    // Length 255 on encode is clamped to 254 (never emits 0xFF non-value sentinel).
    let over = vec![0x42u8; 255];
    let v = ZclValue::OctetString(over);
    assert_eq!(v.encoded_len(), 255);
    let mut enc = Vec::new();
    v.encode(&mut enc);
    assert_eq!(enc[0], 254);
    assert_eq!(enc.len(), 255);
}

#[test]
fn clause_2_6_2_15_16_long_strings_lengths_0_255_256_512_and_0xffff_sentinel() {
    // ZCL §2.6.2.15-16: LongOctetString (0x43) and LongCharString (0x44):
    // 2-byte LE length; 0xFFFF = non-value (0 bytes follow).
    for &dt in &[0x43u8, 0x44u8] {
        for &len in &[0u16, 255, 256, 512] {
            let mut rep = make_report_header(1);
            rep.extend_from_slice(&[0x10, 0x00, dt]);
            rep.extend_from_slice(&len.to_le_bytes());
            rep.extend(core::iter::repeat_n(0x5Au8, usize::from(len)));
            rep.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x01]);

            let mut seen = Vec::new();
            scan_zcl_report_on_off(&rep, |b| seen.push(b));
            assert_eq!(
                seen,
                vec![true],
                "report long string dt=0x{dt:02X} len={len}"
            );

            let mut rsp = make_read_rsp_header(2);
            rsp.extend_from_slice(&[0x10, 0x00, ZCL_STATUS_SUCCESS, dt]);
            rsp.extend_from_slice(&len.to_le_bytes());
            rsp.extend(core::iter::repeat_n(0x5Au8, usize::from(len)));
            rsp.extend_from_slice(&[0x00, 0x00, ZCL_STATUS_SUCCESS, ZCL_TYPE_BOOL, 0x00]);

            let mut seen2 = Vec::new();
            scan_zcl_read_attr_rsp_on_off(&rsp, |b| seen2.push(b));
            assert_eq!(
                seen2,
                vec![false],
                "rsp long string dt=0x{dt:02X} len={len}"
            );
        }

        // 0xFFFF non-value consumes 0 payload bytes
        let mut rsp_nv = make_read_rsp_header(3);
        rsp_nv.extend_from_slice(&[0x10, 0x00, ZCL_STATUS_SUCCESS, dt, 0xFF, 0xFF]);
        rsp_nv.extend_from_slice(&[0x00, 0x00, ZCL_STATUS_SUCCESS, ZCL_TYPE_BOOL, 0x01]);
        let mut seen_nv = Vec::new();
        scan_zcl_read_attr_rsp_on_off(&rsp_nv, |b| seen_nv.push(b));
        assert_eq!(seen_nv, vec![true]);

        // Truncated payload (declares 10 bytes, only 9 present) stops scanner cleanly
        let mut rep_trunc = make_report_header(4);
        rep_trunc.extend_from_slice(&[0x10, 0x00, dt, 0x0A, 0x00]);
        rep_trunc.extend_from_slice(&[0xAA; 9]);
        let mut seen_t = Vec::new();
        scan_zcl_report_on_off(&rep_trunc, |b| seen_t.push(b));
        assert!(seen_t.is_empty());
    }
}

fn build_nested_homogeneous_container(
    container_type: u8,
    depth: usize,
    trailing_bool: u8,
) -> Vec<u8> {
    let mut wire = make_report_header(0x30);
    wire.extend_from_slice(&[0x99, 0x00, container_type]);
    for _ in 0..depth.saturating_sub(1) {
        wire.extend_from_slice(&[container_type, 0x01, 0x00]);
    }
    wire.extend_from_slice(&[ZCL_TYPE_UINT8, 0x01, 0x00, 0x42]);
    wire.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, trailing_bool]);
    wire
}

fn build_nested_struct(depth: usize, trailing_bool: u8) -> Vec<u8> {
    let mut wire = make_report_header(0x31);
    wire.extend_from_slice(&[0x99, 0x00, 0x4C]);
    for _ in 0..depth.saturating_sub(1) {
        // count = 1, elem_type = Struct (0x4C)
        wire.extend_from_slice(&[0x01, 0x00, 0x4C]);
    }
    // Innermost struct: count = 1, elem_type = UINT8, val = 0x42
    wire.extend_from_slice(&[0x01, 0x00, ZCL_TYPE_UINT8, 0x42]);
    wire.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, trailing_bool]);
    wire
}

#[test]
fn clause_2_6_2_18_array_depth_exact_15_accepted_and_16_rejected() {
    // ZCL §2.6.2.18: "The total nesting depth is limited to 15".
    let ok15 = build_nested_homogeneous_container(0x48, 15, 0x01);
    let mut seen15 = Vec::new();
    scan_zcl_report_on_off(&ok15, |b| seen15.push(b));
    assert_eq!(seen15, vec![true], "Array depth 15 MUST be accepted");

    let rej16 = build_nested_homogeneous_container(0x48, 16, 0x01);
    let mut seen16 = Vec::new();
    scan_zcl_report_on_off(&rej16, |b| seen16.push(b));
    assert!(seen16.is_empty(), "Array depth 16 (> 15) MUST be rejected");
}

#[test]
fn clause_2_6_2_19_struct_depth_exact_15_accepted_and_16_rejected() {
    // ZCL §2.6.2.19: Structure (0x4C) nesting depth limit = 15.
    let ok15 = build_nested_struct(15, 0x01);
    let mut seen15 = Vec::new();
    scan_zcl_report_on_off(&ok15, |b| seen15.push(b));
    assert_eq!(seen15, vec![true], "Struct depth 15 MUST be accepted");

    let rej16 = build_nested_struct(16, 0x01);
    let mut seen16 = Vec::new();
    scan_zcl_report_on_off(&rej16, |b| seen16.push(b));
    assert!(seen16.is_empty(), "Struct depth 16 (> 15) MUST be rejected");
}

#[test]
fn clause_2_6_2_20_set_depth_exact_15_accepted_and_16_rejected() {
    // ZCL §2.6.2.20: Set (0x50) nesting depth limit = 15.
    let ok15 = build_nested_homogeneous_container(0x50, 15, 0x00);
    let mut seen15 = Vec::new();
    scan_zcl_report_on_off(&ok15, |b| seen15.push(b));
    assert_eq!(seen15, vec![false], "Set depth 15 MUST be accepted");

    let rej16 = build_nested_homogeneous_container(0x50, 16, 0x00);
    let mut seen16 = Vec::new();
    scan_zcl_report_on_off(&rej16, |b| seen16.push(b));
    assert!(seen16.is_empty(), "Set depth 16 (> 15) MUST be rejected");
}

#[test]
fn clause_2_6_2_21_bag_depth_exact_15_accepted_and_16_rejected() {
    // ZCL §2.6.2.21: Bag (0x51) nesting depth limit = 15.
    let ok15 = build_nested_homogeneous_container(0x51, 15, 0x01);
    let mut seen15 = Vec::new();
    scan_zcl_report_on_off(&ok15, |b| seen15.push(b));
    assert_eq!(seen15, vec![true], "Bag depth 15 MUST be accepted");

    let rej16 = build_nested_homogeneous_container(0x51, 16, 0x01);
    let mut seen16 = Vec::new();
    scan_zcl_report_on_off(&rej16, |b| seen16.push(b));
    assert!(seen16.is_empty(), "Bag depth 16 (> 15) MUST be rejected");
}

#[test]
fn clause_2_6_2_18_to_21_alternating_array_struct_set_bag_depth_15_vs_16() {
    let build_alt = |depth: usize| -> Vec<u8> {
        let cycle = [0x48u8, 0x4C, 0x50, 0x51];
        let mut wire = make_read_rsp_header(0x32);
        wire.extend_from_slice(&[0x99, 0x00, ZCL_STATUS_SUCCESS, cycle[0]]);
        for level in 0..depth {
            let cur = cycle[level % 4];
            let next = if level + 1 < depth {
                cycle[(level + 1) % 4]
            } else {
                ZCL_TYPE_UINT16
            };
            if cur == 0x4C {
                // Struct: count(2 LE) + elem_type(1)
                wire.extend_from_slice(&[0x01, 0x00, next]);
            } else {
                // Array/Set/Bag: elem_type(1) + count(2 LE)
                wire.extend_from_slice(&[next, 0x01, 0x00]);
            }
        }
        // Leaf uint16 value
        wire.extend_from_slice(&[0x34, 0x12]);
        // Trailing OnOff=true
        wire.extend_from_slice(&[0x00, 0x00, ZCL_STATUS_SUCCESS, ZCL_TYPE_BOOL, 0x01]);
        wire
    };

    let mut seen15 = Vec::new();
    scan_zcl_read_attr_rsp_on_off(&build_alt(15), |b| seen15.push(b));
    assert_eq!(seen15, vec![true], "alternating depth 15 MUST pass");

    let mut seen16 = Vec::new();
    scan_zcl_read_attr_rsp_on_off(&build_alt(16), |b| seen16.push(b));
    assert!(seen16.is_empty(), "alternating depth 16 MUST fail");
}

#[test]
fn clause_2_6_2_18_array_of_nodata_and_unknown_large_count_o1_dos_guard() {
    // Array/Set/Bag of 0-byte NoData (0x00) or Unknown (0xFF) with count=65534 must complete in O(1).
    for &ctype in &[0x48u8, 0x50, 0x51] {
        for &elem in &[0x00u8, 0xFF] {
            let mut wire = make_report_header(0x40);
            wire.extend_from_slice(&[0x77, 0x00, ctype, elem, 0xFE, 0xFF]);
            wire.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x01]);
            let mut seen = Vec::new();
            scan_zcl_report_on_off(&wire, |b| seen.push(b));
            assert_eq!(
                seen,
                vec![true],
                "O(1) 0-byte elem skip ctype=0x{ctype:02X} elem=0x{elem:02X}"
            );
        }
    }

    // At depth == 15 (16 nested arrays where innermost has elem_type=0x00), depth < MAX_DEPTH is false -> rejected.
    let mut deep = make_report_header(0x41);
    deep.extend_from_slice(&[0x77, 0x00, 0x48]);
    for _ in 0..15 {
        deep.extend_from_slice(&[0x48, 0x01, 0x00]);
    }
    deep.extend_from_slice(&[0x00, 0x01, 0x00]); // depth=15 innermost NoData array
    deep.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x01]);
    let mut seen_deep = Vec::new();
    scan_zcl_report_on_off(&deep, |b| seen_deep.push(b));
    assert!(
        seen_deep.is_empty(),
        "NoData array at depth 15 (leaf depth 16) MUST be rejected"
    );
}

#[test]
fn clause_2_6_2_18_to_21_containers_empty_count_zero_and_truncated_headers() {
    // count == 0 consumes 0 element bytes for Array/Set/Bag/Struct.
    for &ctype in &[0x48u8, 0x50, 0x51] {
        let mut wire = make_report_header(1);
        wire.extend_from_slice(&[0x11, 0x00, ctype, ZCL_TYPE_UINT32, 0x00, 0x00]);
        wire.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x01]);
        let mut seen = Vec::new();
        scan_zcl_report_on_off(&wire, |b| seen.push(b));
        assert_eq!(seen, vec![true]);

        // Truncated 2-byte container header (missing high count byte)
        let mut trunc = make_report_header(2);
        trunc.extend_from_slice(&[0x11, 0x00, ctype, ZCL_TYPE_UINT32, 0x01]);
        let mut seen_t = Vec::new();
        scan_zcl_report_on_off(&trunc, |b| seen_t.push(b));
        assert!(seen_t.is_empty());
    }

    // Empty Struct (count == 0)
    let mut sw = make_report_header(3);
    sw.extend_from_slice(&[0x12, 0x00, 0x4C, 0x00, 0x00]);
    sw.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x00]);
    let mut seen_s = Vec::new();
    scan_zcl_report_on_off(&sw, |b| seen_s.push(b));
    assert_eq!(seen_s, vec![false]);

    // Struct declaring 1 element but missing elem_type byte
    let mut sw_trunc = make_report_header(4);
    sw_trunc.extend_from_slice(&[0x12, 0x00, 0x4C, 0x01, 0x00]);
    let mut seen_st = Vec::new();
    scan_zcl_report_on_off(&sw_trunc, |b| seen_st.push(b));
    assert!(seen_st.is_empty());
}

#[test]
fn clause_2_6_2_22_to_30_time_date_utc_cluster_attr_bacoid_eui64_key128_skip() {
    // ZCL Table 2-11 §2.6.2.22-31: ToD, Date, UTCTime, ClusterId, AttribId, BacOID, EUI64, Key128, NoData, Unknown.
    let special_types: &[(u8, usize)] = &[
        (0x00, 0),  // NoData
        (0xE0, 4),  // Time of Day
        (0xE1, 4),  // Date
        (0xE2, 4),  // UTCTime
        (0xE8, 2),  // Cluster ID
        (0xE9, 2),  // Attribute ID
        (0xEA, 4),  // BACnet OID
        (0xF0, 8),  // IEEE address
        (0xF1, 16), // 128-bit security key
        (0xFF, 0),  // Unknown
    ];
    for &(dt, width) in special_types {
        let mut rep = make_report_header(1);
        rep.extend_from_slice(&[0x55, 0x00, dt]);
        rep.extend(core::iter::repeat_n(0xABu8, width));
        rep.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x01]);
        let mut seen = Vec::new();
        scan_zcl_report_on_off(&rep, |b| seen.push(b));
        assert_eq!(seen, vec![true], "dt=0x{dt:02X} width={width}");

        // Truncate 1 byte when width > 0 -> scanner must NOT emit trailing OnOff
        if width > 0 {
            let mut bad = make_report_header(2);
            bad.extend_from_slice(&[0x55, 0x00, dt]);
            bad.extend(core::iter::repeat_n(0xABu8, width - 1));
            let mut seen_bad = Vec::new();
            scan_zcl_report_on_off(&bad, |b| seen_bad.push(b));
            assert!(seen_bad.is_empty(), "truncated dt=0x{dt:02X} must stop");
        }
    }
}

#[test]
fn clause_2_6_2_unassigned_data_type_ids_fail_closed_in_scanners_and_parser() {
    // Every unassigned/reserved ID in 0x00..=0xFF MUST fail closed in both parser and scanners.
    let is_defined_table_2_11 = |dt: u8| -> bool {
        matches!(
            dt,
            0x00
                | 0x08..=0x10
                | 0x18..=0x2F
                | 0x30..=0x31
                | 0x38..=0x3A
                | 0x41..=0x44
                | 0x48
                | 0x4C
                | 0x50..=0x51
                | 0xE0..=0xE2
                | 0xE8..=0xEA
                | 0xF0..=0xF1
                | 0xFF
        )
    };
    let mut unassigned_count = 0usize;
    for dt in 0x00u8..=0xFF {
        if is_defined_table_2_11(dt) {
            continue;
        }
        unassigned_count += 1;
        let mut rep = make_report_header(1);
        rep.extend_from_slice(&[0x01, 0x00, dt, 0x00, 0x00, ZCL_TYPE_BOOL, 0x01]);
        assert_eq!(
            parse_zcl_report_attributes(&rep),
            Err(ApsZclError::UnsupportedDataType(dt)),
            "parser must reject unassigned dt=0x{dt:02X}"
        );
        let mut seen = Vec::new();
        scan_zcl_report_on_off(&rep, |b| seen.push(b));
        assert!(
            seen.is_empty(),
            "report scanner must fail closed on dt=0x{dt:02X}"
        );

        let mut rsp = make_read_rsp_header(2);
        rsp.extend_from_slice(&[
            0x01,
            0x00,
            ZCL_STATUS_SUCCESS,
            dt,
            0x00,
            0x00,
            ZCL_STATUS_SUCCESS,
            ZCL_TYPE_BOOL,
            0x01,
        ]);
        let mut seen_rsp = Vec::new();
        scan_zcl_read_attr_rsp_on_off(&rsp, |b| seen_rsp.push(b));
        assert!(
            seen_rsp.is_empty(),
            "rsp scanner must fail closed on dt=0x{dt:02X}"
        );
    }
    assert_eq!(unassigned_count, 256 - 56);
}

#[test]
fn clause_2_6_2_parse_zcl_value_unsupported_fixed_and_composite_types_return_err() {
    let unsupported_in_zcl_value: &[u8] = &[
        0x00, 0x0A, 0x0C, 0x0D, 0x0E, 0x0F, 0x1A, 0x1C, 0x1D, 0x1E, 0x1F, 0x2C, 0x2D, 0x2E, 0x38,
        0x3A, 0x43, 0x44, 0x48, 0x4C, 0x50, 0x51, 0xE0, 0xE1, 0xE2, 0xE8, 0xE9, 0xEA, 0xF1, 0xFF,
    ];
    for &dt in unsupported_in_zcl_value {
        let mut rep = make_report_header(1);
        rep.extend_from_slice(&[0x01, 0x00, dt]);
        rep.extend_from_slice(&[0u8; 16]);
        assert_eq!(
            parse_zcl_report_attributes(&rep),
            Err(ApsZclError::UnsupportedDataType(dt)),
            "dt=0x{dt:02X} should return UnsupportedDataType"
        );
    }
}

#[test]
fn clause_2_6_2_zcl_value_encoded_len_matches_actual_encoded_bytes_all_variants() {
    let samples: &[(ZclValue, u8)] = &[
        (ZclValue::Data8(1), ZCL_TYPE_DATA8),
        (ZclValue::Data16(2), ZCL_TYPE_DATA16),
        (ZclValue::Data32(3), ZCL_TYPE_DATA32),
        (ZclValue::Bool(true), ZCL_TYPE_BOOL),
        (ZclValue::Bitmap8(4), ZCL_TYPE_BITMAP8),
        (ZclValue::Bitmap16(5), ZCL_TYPE_BITMAP16),
        (ZclValue::Bitmap32(6), ZCL_TYPE_BITMAP32),
        (ZclValue::Uint8(7), ZCL_TYPE_UINT8),
        (ZclValue::Uint16(8), ZCL_TYPE_UINT16),
        (ZclValue::Uint24(9), ZCL_TYPE_UINT24),
        (ZclValue::Uint32(10), ZCL_TYPE_UINT32),
        (ZclValue::Uint40(11), ZCL_TYPE_UINT40),
        (ZclValue::Uint48(12), ZCL_TYPE_UINT48),
        (ZclValue::Uint56(13), ZCL_TYPE_UINT56),
        (ZclValue::Uint64(14), ZCL_TYPE_UINT64),
        (ZclValue::Int8(-1), ZCL_TYPE_INT8),
        (ZclValue::Int16(-2), ZCL_TYPE_INT16),
        (ZclValue::Int24(-3), ZCL_TYPE_INT24),
        (ZclValue::Int32(-4), ZCL_TYPE_INT32),
        (ZclValue::Int64(-5), ZCL_TYPE_INT64),
        (ZclValue::Enum8(15), ZCL_TYPE_ENUM8),
        (ZclValue::Enum16(16), ZCL_TYPE_ENUM16),
        (ZclValue::SingleFloat(1.5), ZCL_TYPE_SINGLE_FLOAT),
        (ZclValue::OctetString(vec![1, 2, 3]), ZCL_TYPE_OCTET_STRING),
        (
            ZclValue::CharString(b"hello".to_vec()),
            ZCL_TYPE_CHAR_STRING,
        ),
        (
            ZclValue::IeeeAddr(0x0123_4567_89AB_CDEF),
            ZCL_TYPE_IEEE_ADDR,
        ),
    ];
    for (val, expected_dt) in samples {
        assert_eq!(val.data_type(), *expected_dt);
        let mut out = Vec::new();
        val.encode(&mut out);
        assert_eq!(val.encoded_len(), out.len(), "dt=0x{expected_dt:02X}");
    }
}

#[test]
fn clause_2_6_2_scan_on_off_skips_mfr_specific_global_frames() {
    // ZCL §2.3.3: Manufacturer-specific global commands target manufacturer attributes,
    // NOT standard OnOff (0x0000).
    let mut rep = ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: Some(0x115F),
        direction: ZclDirection::ServerToClient,
        disable_default_response: true,
        tsn: 1,
        cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
    }
    .encode();
    rep.extend_from_slice(&[0x00, 0x00, ZCL_TYPE_BOOL, 0x01]);
    let mut seen = Vec::new();
    scan_zcl_report_on_off(&rep, |b| seen.push(b));
    assert!(seen.is_empty());

    let mut rsp = ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: Some(0x115F),
        direction: ZclDirection::ServerToClient,
        disable_default_response: true,
        tsn: 2,
        cmd_id: ZCL_CMD_READ_ATTRIBUTES_RESPONSE,
    }
    .encode();
    rsp.extend_from_slice(&[0x00, 0x00, ZCL_STATUS_SUCCESS, ZCL_TYPE_BOOL, 0x01]);
    scan_zcl_read_attr_rsp_on_off(&rsp, |b| seen.push(b));
    assert!(seen.is_empty());
}

#[test]
fn clause_2_6_2_scan_on_off_multiple_on_off_records_in_single_frame() {
    let mut rsp = make_read_rsp_header(0x66);
    // 1) OnOff = false
    rsp.extend_from_slice(&[0x00, 0x00, ZCL_STATUS_SUCCESS, ZCL_TYPE_BOOL, 0x00]);
    // 2) Unsupported attribute (status 0x86, no data)
    rsp.extend_from_slice(&[0x40, 0x01, 0x86]);
    // 3) Struct with 1 uint16 element
    rsp.extend_from_slice(&[
        0x50,
        0x00,
        ZCL_STATUS_SUCCESS,
        0x4C,
        0x01,
        0x00,
        ZCL_TYPE_UINT16,
        0x11,
        0x22,
    ]);
    // 4) OnOff = true
    rsp.extend_from_slice(&[0x00, 0x00, ZCL_STATUS_SUCCESS, ZCL_TYPE_BOOL, 0x01]);
    // 5) OnOff = false
    rsp.extend_from_slice(&[0x00, 0x00, ZCL_STATUS_SUCCESS, ZCL_TYPE_BOOL, 0x00]);

    let mut seen = Vec::new();
    scan_zcl_read_attr_rsp_on_off(&rsp, |b| seen.push(b));
    assert_eq!(seen, vec![false, true, false]);
}

// ============================================================================
// SECTION 4: Cluster Wire Formats -- Groups (0x0004), Scenes (0x0005),
//            On/Off (0x0006), Level (0x0008), Color (0x0300) (07-5123-08 Ch. 3 & 5)
// ============================================================================

#[test]
fn clause_3_6_groups_add_group_16_char_max_truncation_and_utf8_lossy() {
    // ZCL §3.6.2.3.1 Figure 3-10: Group Name is a character string max 16 octets.
    let exact16 = "1234567890123456";
    let w16 = build_zcl_add_group(1, 0x1001, exact16);
    let (hdr, ag16) = parse_zcl_add_group(&w16).unwrap();
    assert!(hdr.disable_default_response);
    assert_eq!(ag16.group_id, 0x1001);
    assert_eq!(ag16.group_name, exact16);

    // > 16 bytes truncated to 16 bytes
    let w20 = build_zcl_add_group(2, 0xFFF7, "12345678901234567890");
    let (_, ag20) = parse_zcl_add_group(&w20).unwrap();
    assert_eq!(ag20.group_id, 0xFFF7);
    assert_eq!(ag20.group_name, exact16);

    // Empty name
    let w0 = build_zcl_add_group(3, 0x0001, "");
    assert_eq!(w0.len(), 6);
    assert_eq!(w0[5], 0);
    let (_, ag0) = parse_zcl_add_group(&w0).unwrap();
    assert_eq!(ag0.group_name, "");

    // Invalid UTF-8 bytes in name parsed via from_utf8_lossy without panicking
    let mut bad_utf8 = ZclHeader::cluster_cmd(4, 0x00).encode();
    bad_utf8.extend_from_slice(&[0x05, 0x00, 0x02, 0xFF, 0xFE]);
    let (_, ag_lossy) = parse_zcl_add_group(&bad_utf8).unwrap();
    assert_eq!(ag_lossy.group_id, 0x0005);
    assert_eq!(ag_lossy.group_name, "\u{FFFD}\u{FFFD}");
}

#[test]
fn clause_3_6_groups_add_group_rejects_wrong_cmd_frame_type_and_truncations() {
    // ZCL §3.6.2.3 Table 3-37: cmd 0x01..=0x05 are View/GetMembership/Remove/RemoveAll/AddIfIdentifying.
    for cmd_id in 0x01u8..=0x05 {
        let mut wire = ZclHeader::cluster_cmd(1, cmd_id).encode();
        wire.extend_from_slice(&[0x01, 0x00, 0x00]);
        assert_eq!(
            parse_zcl_add_group(&wire),
            Err(ApsZclError::InvalidCommand(cmd_id))
        );
    }
    // Global frame rejected
    let mut g = ZclHeader::global_cmd(1, 0x00).encode();
    g.extend_from_slice(&[0x01, 0x00, 0x00]);
    assert_eq!(
        parse_zcl_add_group(&g),
        Err(ApsZclError::InvalidFrameControl)
    );

    // Truncated payloads
    let valid = build_zcl_add_group(1, 0x1001, "Hall");
    for cut in 0..valid.len() {
        if cut == 6 {
            // Length byte says 4, so cut=6 has 0 name bytes -> TooShort
            assert_eq!(
                parse_zcl_add_group(&valid[..cut]),
                Err(ApsZclError::TooShort)
            );
        } else {
            assert_eq!(
                parse_zcl_add_group(&valid[..cut]),
                Err(ApsZclError::TooShort),
                "cut={cut}"
            );
        }
    }

    // Non-value string length 0xFF -> empty string
    let mut nv = ZclHeader::cluster_cmd(5, 0x00).encode();
    nv.extend_from_slice(&[0x34, 0x12, 0xFF]);
    let (_, parsed_nv) = parse_zcl_add_group(&nv).unwrap();
    assert_eq!(parsed_nv.group_id, 0x1234);
    assert_eq!(parsed_nv.group_name, "");
}

#[test]
fn clause_3_6_groups_all_6_commands_0x00_to_0x05_never_coalesced_in_shaper() {
    // ZCL §3.6.2.3 Table 3-37: Groups commands 0x00..=0x05 are never actuator-coalesced.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    for cmd_id in 0x00u8..=0x05 {
        let zcl = make_cluster_zcl(cmd_id + 1, cmd_id, true, &[0x01, 0x00]);
        assert!(shaper.enqueue_unicast(0x2001, 1, 1, CLUSTER_GROUPS, PROFILE_HA, zcl));
    }
    assert_eq!(shaper.queued_unicast_count(), 6);
    assert_eq!(shaper.stats().deduped_commands, 0);

    // Same for groupcast broadcasts on Groups cluster
    for cmd_id in 0x00u8..=0x05 {
        let zcl = make_cluster_zcl(cmd_id + 10, cmd_id, true, &[0x01, 0x00]);
        assert!(shaper.enqueue_broadcast(make_groupcast_bcast(
            0x1001,
            CLUSTER_GROUPS,
            cmd_id + 1,
            zcl
        )));
    }
    assert_eq!(shaper.queued_broadcast_count(), 6);
    assert_eq!(shaper.stats().deduped_commands, 0);
}

#[test]
fn clause_3_7_scenes_all_commands_0x00_to_0x06_and_enhanced_0x40_to_0x42_never_coalesced() {
    // ZCL §3.7.2.4: Scenes commands 0x00..=0x06 & 0x40..=0x42 are never coalesced;
    // RecallScene (0x05) groupcast acts as a group barrier preventing later Off from overtaking it.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    for &cmd_id in &[0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x40, 0x41, 0x42] {
        let zcl = make_cluster_zcl(cmd_id, cmd_id, true, &[0x01, 0x00, 0x01]);
        assert!(shaper.enqueue_unicast(0x2001, 1, 1, CLUSTER_SCENES, PROFILE_HA, zcl));
    }
    assert_eq!(shaper.queued_unicast_count(), 10);
    assert_eq!(shaper.stats().deduped_commands, 0);

    // RecallScene (0x05) groupcast followed by Priority Off on the same group MUST preserve order.
    let recall = make_cluster_zcl(1, 0x05, true, &[0x01, 0x10, 0x02]);
    let off = build_zcl_on_off(2, OnOffCmd::Off);
    assert!(
        shaper.enqueue_broadcast_at(make_groupcast_bcast(0x1001, CLUSTER_SCENES, 10, recall), 0)
    );
    assert!(
        shaper.enqueue_broadcast_at(make_groupcast_bcast(0x1001, CLUSTER_ON_OFF, 11, off), 1_000)
    );
    let t0 = shaper.tick(1_000);
    let b0 = t0
        .iter()
        .find_map(|s| match s {
            ScheduledTx::Broadcast(b) => Some(b),
            _ => None,
        })
        .expect("RecallScene must emit first");
    assert_eq!(extract_bcast_aps_counter(b0), 10);
}

#[test]
fn clause_3_8_on_off_all_cmds_0x00_to_0x02_and_0x40_to_0x42_codec_and_rejections() {
    // ZCL §3.8.2.3: OnOffCmd::from_u8 accepts 0x00..=0x02 and rejects 0x03..=0xFF.
    assert_eq!(OnOffCmd::from_u8(0x00), Ok(OnOffCmd::Off));
    assert_eq!(OnOffCmd::from_u8(0x01), Ok(OnOffCmd::On));
    assert_eq!(OnOffCmd::from_u8(0x02), Ok(OnOffCmd::Toggle));
    for v in 0x03u8..=0xFF {
        assert_eq!(OnOffCmd::from_u8(v), Err(ApsZclError::InvalidCommand(v)));
    }
    for cmd in [OnOffCmd::Off, OnOffCmd::On, OnOffCmd::Toggle] {
        let wire = build_zcl_on_off(0x2A, cmd);
        assert_eq!(wire, vec![0x11, 0x2A, cmd as u8]);
        let (hdr, parsed) = parse_zcl_on_off(&wire).unwrap();
        assert_eq!(hdr.tsn, 0x2A);
        assert!(hdr.disable_default_response);
        assert_eq!(parsed, cmd);
    }
    // Global frame rejected
    assert_eq!(
        parse_zcl_on_off(&ZclHeader::global_cmd(1, 0x00).encode()),
        Err(ApsZclError::InvalidFrameControl)
    );
    // Extended On/Off commands (0x40 OffWithEffect, 0x41 OnWithRecallGlobalScene, 0x42 OnWithTimedOff)
    for &ext_cmd in &[0x40u8, 0x41, 0x42] {
        let wire = make_cluster_zcl(1, ext_cmd, true, &[0x00, 0x00]);
        assert_eq!(
            parse_zcl_on_off(&wire),
            Err(ApsZclError::InvalidCommand(ext_cmd))
        );
    }
}

#[test]
fn clause_3_8_on_off_off_with_effect_0x40_semantic_off_superseding_and_priority() {
    // ZCL §3.8.2.3.4: OffWithEffect (0x40) turns the light off; StormShaper treats it as Priority Off.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x1001, [0x2001, 0x2002]);
    shaper.update_light_state_at(0x2001, true, 0);
    shaper.update_light_state_at(0x2002, true, 0);

    // Emit 1 general broadcast at t=0 so spacing is active.
    assert!(shaper.enqueue_broadcast_at(make_general_bcast(1), 0));
    assert_eq!(shaper.tick(0).len(), 1);

    // Queue Level + Color groupcasts for Group 0x1001 while in spacing cooldown.
    let lvl = make_cluster_zcl(
        1,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        true,
        &[180, 10, 0],
    );
    let col = make_cluster_zcl(
        2,
        ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
        true,
        &[0x70, 0x01, 5, 0],
    );
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_LEVEL_CONTROL, 20, lvl),
        100_000
    ));
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_COLOR_CONTROL, 21, col),
        110_000
    ));
    assert_eq!(shaper.queued_broadcast_count(), 2);

    // Enqueue OffWithEffect (0x40, effect_id=0, variant=0) -> supersedes BOTH Level and Color!
    let off_eff = make_cluster_zcl(3, 0x40, true, &[0x00, 0x00]);
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_ON_OFF, 22, off_eff),
        120_000
    ));
    assert_eq!(shaper.queued_broadcast_count(), 1);

    // Emits at Priority fast-path 40 ms spacing (active < 3, NOT 550 ms General/Interactive)!
    assert!(shaper.tick(PRIORITY_BCAST_FAST_SPACING_US - 1).is_empty());
    let emitted = shaper.tick(PRIORITY_BCAST_FAST_SPACING_US);
    assert_eq!(emitted.len(), 1);
    let ScheduledTx::Broadcast(b) = &emitted[0] else {
        panic!("expected broadcast");
    };
    assert_eq!(extract_bcast_aps_counter(b), 22);
    assert_eq!(extract_bcast_zcl_cmd(b), 0x40);
    // Known states of group members (which were true) were invalidated on OffWithEffect emit.
    assert_eq!(shaper.known_light_state(0x2001), None);
    assert_eq!(shaper.known_light_state(0x2002), None);
}

#[test]
fn clause_3_8_on_off_0x41_and_0x42_non_coalesceable_state_mutation_and_barrier() {
    // ZCL §3.8.2.3.5 (0x41 OnWithRecallGlobalScene) & §3.8.2.3.6 (0x42 OnWithTimedOff):
    // Non-coalesceable, act as ordering barriers, mutate state -> invalidate known_light_state(false).
    for &cmd_id in &[0x41u8, 0x42] {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.register_group(0x1001, [0x2001, 0x2002]);
        shaper.update_light_state_at(0x2001, false, 0);
        shaper.update_light_state_at(0x2002, true, 0);

        let payload = if cmd_id == 0x42 {
            &[0x00u8, 0x3C, 0x00, 0x00, 0x00][..]
        } else {
            &[][..]
        };
        let z1 = make_cluster_zcl(1, cmd_id, true, payload);
        let z2 = make_cluster_zcl(2, cmd_id, true, payload);

        // Unicast: two consecutive 0x41/0x42 MUST NOT coalesce.
        assert!(shaper.enqueue_unicast(0x2001, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, z1.clone()));
        assert!(shaper.enqueue_unicast(0x2001, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, z2.clone()));
        assert_eq!(shaper.queued_unicast_count(), 2);

        // Emit first -> invalidates cached `false` for 0x2001.
        let out = shaper.tick(0);
        assert_eq!(out.len(), 1);
        assert_eq!(shaper.known_light_state(0x2001), None);

        // Groupcast: 0x41/0x42 followed by Off -> Off MUST NOT supersede 0x41/0x42.
        assert!(shaper
            .enqueue_broadcast_at(make_groupcast_bcast(0x1001, CLUSTER_ON_OFF, 30, z1), 10_000));
        assert!(shaper.enqueue_broadcast_at(
            make_groupcast_bcast(
                0x1001,
                CLUSTER_ON_OFF,
                31,
                build_zcl_on_off(3, OnOffCmd::Off)
            ),
            15_000
        ));
        assert_eq!(shaper.queued_broadcast_count(), 2);
    }
}

#[test]
fn clause_3_8_on_off_toggle_0x02_invalidates_both_known_states_on_emit() {
    // ZCL §3.8.2.3.3: Toggle (0x02) flips state regardless of current state -> invalidates both true & false.
    for initial in [false, true] {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.update_light_state_at(0x2001, initial, 0);
        assert!(shaper.enqueue_unicast(
            0x2001,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            build_zcl_on_off(1, OnOffCmd::Toggle),
        ));
        // While Toggle is queued, fresh_state_match dedup MUST NOT drop an On/Off command.
        assert!(shaper.enqueue_light_on_off(0x2001, initial, 1_000));
        // Emit Toggle -> cached state invalidated.
        let out = shaper.tick(2_000);
        assert_eq!(out.len(), 1);
        assert_eq!(shaper.known_light_state(0x2001), None);
    }
}

#[test]
fn clause_3_10_level_move_to_level_with_on_off_all_level_and_transition_extremes() {
    // ZCL §3.10.2.3.5: MoveToLevelWithOnOff (0x04): [level(1), transition_time_ds(2 LE)].
    for &lvl in &[0x00u8, 0x01, 0x7F, 0xFE, 0xFF] {
        for &tt in &[0x0000u16, 0x0001, 0x000A, 0xFFFE, 0xFFFF] {
            let wire = build_zcl_move_to_level_with_on_off(0x33, lvl, tt);
            assert_eq!(wire.len(), 6);
            assert_eq!(wire[0], 0x11);
            assert_eq!(wire[1], 0x33);
            assert_eq!(wire[2], ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF);
            assert_eq!(wire[3], lvl);
            assert_eq!(&wire[4..6], &tt.to_le_bytes());
            let (hdr, parsed) = parse_zcl_move_to_level_with_on_off(&wire).unwrap();
            assert_eq!(hdr.tsn, 0x33);
            assert_eq!(
                parsed,
                MoveToLevelWithOnOff {
                    level: lvl,
                    transition_time_ds: tt,
                }
            );
        }
    }
    // Wrong LevelControl commands 0x00..=0x03, 0x05..=0x08 rejected
    for &bad_cmd in &[0x00u8, 0x01, 0x02, 0x03, 0x05, 0x06, 0x07, 0x08] {
        let w = make_cluster_zcl(1, bad_cmd, true, &[100, 10, 0]);
        assert_eq!(
            parse_zcl_move_to_level_with_on_off(&w),
            Err(ApsZclError::InvalidCommand(bad_cmd))
        );
    }
    // Global rejected
    assert_eq!(
        parse_zcl_move_to_level_with_on_off(&[0x10, 1, 0x04, 100, 10, 0]),
        Err(ApsZclError::InvalidFrameControl)
    );
    // Payload truncations (0, 1, 2 bytes after header) -> TooShort
    let full = build_zcl_move_to_level_with_on_off(1, 200, 10);
    for cut in 0..full.len() {
        assert_eq!(
            parse_zcl_move_to_level_with_on_off(&full[..cut]),
            Err(ApsZclError::TooShort)
        );
    }
}

#[test]
fn clause_3_10_level_0x00_vs_0x04_asymmetric_superseding_unicast_and_groupcast() {
    // ZCL §3.10.2.3.1 (0x00 MoveToLevel without On/Off) vs §3.10.2.3.5 (0x04 MoveToLevelWithOnOff):
    // 0x00 MUST NOT supersede 0x04 (would lose the implicit On/Off transition!),
    // while 0x04 DOES supersede 0x00.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let with_on_off = make_cluster_zcl(
        1,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        true,
        &[200, 5, 0],
    );
    let no_on_off = make_cluster_zcl(2, ZCL_CMD_LEVEL_MOVE_TO_LEVEL, true, &[150, 5, 0]);

    // Unicast: 0x04 then 0x00 -> BOTH kept!
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        with_on_off.clone()
    ));
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        no_on_off.clone()
    ));
    assert_eq!(shaper.queued_unicast_count(), 2);

    // Unicast: another 0x04 -> supersedes BOTH earlier 0x04 and 0x00!
    let with_on_off_2 = make_cluster_zcl(
        3,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        true,
        &[100, 5, 0],
    );
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        with_on_off_2
    ));
    assert_eq!(shaper.queued_unicast_count(), 1);

    // Groupcast: 0x04 then 0x00 -> BOTH kept!
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_LEVEL_CONTROL, 10, with_on_off),
        0
    ));
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_LEVEL_CONTROL, 11, no_on_off),
        1_000
    ));
    assert_eq!(shaper.queued_broadcast_count(), 2);

    // Groupcast: another 0x04 -> supersedes BOTH earlier 0x04 and 0x00!
    let with_on_off_3 = make_cluster_zcl(
        4,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        true,
        &[80, 5, 0],
    );
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_LEVEL_CONTROL, 12, with_on_off_3),
        2_000
    ));
    assert_eq!(shaper.queued_broadcast_count(), 1);
}

#[test]
fn clause_3_10_level_0x04_level_zero_classified_as_priority_off_vs_nonzero_interactive() {
    // ZCL §3.10.2.3.5: MoveToLevelWithOnOff(level=0) turns Off -> Priority (250 ms), cancels Color.
    // MoveToLevelWithOnOff(level>0) turns On -> Interactive (550 ms), cancels stale Off, preserves Color.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    assert!(shaper.enqueue_broadcast_at(make_general_bcast(1), 0));
    assert_eq!(shaper.tick(0).len(), 1);

    // Queue Color then MoveToLevelWithOnOff(level=0) -> Color canceled, emits at 250 ms!
    let col = make_cluster_zcl(
        1,
        ZCL_CMD_COLOR_MOVE_TO_COLOR,
        true,
        &[0x00, 0x50, 0x00, 0x50, 5, 0],
    );
    let lvl0 = make_cluster_zcl(2, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, true, &[0, 5, 0]);
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_COLOR_CONTROL, 10, col.clone()),
        10_000
    ));
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_LEVEL_CONTROL, 11, lvl0),
        20_000
    ));
    assert_eq!(shaper.queued_broadcast_count(), 1);
    assert!(shaper.tick(PRIORITY_BCAST_FAST_SPACING_US - 1).is_empty());
    assert_eq!(shaper.tick(PRIORITY_BCAST_FAST_SPACING_US).len(), 1);

    // Now queue Off + Color, then MoveToLevelWithOnOff(level=128): cancels Off, keeps Color, waits 550 ms.
    let off = build_zcl_on_off(3, OnOffCmd::Off);
    let lvl128 = make_cluster_zcl(
        4,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        true,
        &[128, 5, 0],
    );
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_ON_OFF, 12, off),
        260_000
    ));
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_COLOR_CONTROL, 13, col),
        270_000
    ));
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_LEVEL_CONTROL, 14, lvl128),
        280_000
    ));
    // Off was canceled, Color + Level128 both remain.
    assert_eq!(shaper.queued_broadcast_count(), 2);
    // Interactive Gear 1 spacing = 550 ms from PRIORITY_BCAST_FAST_SPACING_US (40_000).
    assert!(shaper
        .tick(PRIORITY_BCAST_FAST_SPACING_US + INTERACTIVE_GEAR1_SPACING_US - 1)
        .is_empty());
    assert_eq!(
        shaper
            .tick(PRIORITY_BCAST_FAST_SPACING_US + INTERACTIVE_GEAR1_SPACING_US)
            .len(),
        1
    );
}

#[test]
fn clause_3_10_level_relative_and_stop_cmds_0x01_0x02_0x03_0x05_0x06_0x07_0x08_barriers() {
    // ZCL §3.10.2.3: 0x01 Move, 0x02 Step, 0x03 Stop, 0x05 MoveWithOnOff, 0x06 StepWithOnOff,
    // 0x07 StopWithOnOff, 0x08 MoveToClosestFrequency are NEVER coalesced and act as barriers.
    for &cmd_id in &[0x01u8, 0x02, 0x03, 0x05, 0x06, 0x07, 0x08] {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.update_light_state_at(0x2001, true, 0);

        let z1 = make_cluster_zcl(1, cmd_id, true, &[0x00, 0x10]);
        let z2 = make_cluster_zcl(2, cmd_id, true, &[0x00, 0x10]);
        assert!(shaper.enqueue_unicast(0x2001, 1, 1, CLUSTER_LEVEL_CONTROL, PROFILE_HA, z1));
        assert!(shaper.enqueue_unicast(0x2001, 1, 1, CLUSTER_LEVEL_CONTROL, PROFILE_HA, z2));
        assert_eq!(
            shaper.queued_unicast_count(),
            2,
            "Level cmd 0x{cmd_id:02X} must not coalesce"
        );
        let _ = shaper.tick(0);
        // 0x05 (MoveWithOnOff) and 0x06 (StepWithOnOff) mutate OnOff state -> invalidate cache.
        // 0x01/0x02/0x03/0x07/0x08 do not mutate OnOff state -> preserve cache.
        if matches!(cmd_id, 0x05 | 0x06) {
            assert_eq!(shaper.known_light_state(0x2001), None, "cmd 0x{cmd_id:02X}");
        } else {
            assert_eq!(
                shaper.known_light_state(0x2001),
                Some(true),
                "cmd 0x{cmd_id:02X}"
            );
        }
    }
}

#[test]
fn clause_5_2_color_control_all_absolute_cmds_0x00_0x03_0x06_0x07_0x0a_superseding_matrix() {
    // ZCL §5.2.2.3 Table 5.13: Complete 5x5 superseding matrix for absolute Color Control commands.
    let cmds: &[(u8, &[u8])] = &[
        (ZCL_CMD_COLOR_MOVE_TO_HUE, &[100, 0, 5, 0]),
        (ZCL_CMD_COLOR_MOVE_TO_SATURATION, &[200, 5, 0]),
        (ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION, &[100, 200, 5, 0]),
        (ZCL_CMD_COLOR_MOVE_TO_COLOR, &[0x00, 0x50, 0x00, 0x50, 5, 0]),
        (ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE, &[0x70, 0x01, 5, 0]),
    ];
    let should_supersede = |incoming: u8, existing: u8| -> bool {
        match incoming {
            0x00 => existing == 0x00,
            0x03 => existing == 0x03,
            0x06 | 0x07 | 0x0A => true,
            _ => false,
        }
    };
    for &(ext_cmd, ext_p) in cmds {
        for &(inc_cmd, inc_p) in cmds {
            let expected_len = if should_supersede(inc_cmd, ext_cmd) {
                1
            } else {
                2
            };

            // Unicast check
            let mut su = StormShaper::new(StormShaperConfig::default());
            assert!(su.enqueue_unicast(
                0x2001,
                1,
                1,
                CLUSTER_COLOR_CONTROL,
                PROFILE_HA,
                make_cluster_zcl(1, ext_cmd, true, ext_p),
            ));
            assert!(su.enqueue_unicast(
                0x2001,
                1,
                1,
                CLUSTER_COLOR_CONTROL,
                PROFILE_HA,
                make_cluster_zcl(2, inc_cmd, true, inc_p),
            ));
            assert_eq!(
                su.queued_unicast_count(),
                expected_len,
                "unicast color ext=0x{ext_cmd:02X} inc=0x{inc_cmd:02X}"
            );

            // Groupcast check
            let mut sg = StormShaper::new(StormShaperConfig::default());
            assert!(sg.enqueue_broadcast_at(
                make_groupcast_bcast(
                    0x1001,
                    CLUSTER_COLOR_CONTROL,
                    1,
                    make_cluster_zcl(1, ext_cmd, true, ext_p)
                ),
                0
            ));
            assert!(sg.enqueue_broadcast_at(
                make_groupcast_bcast(
                    0x1001,
                    CLUSTER_COLOR_CONTROL,
                    2,
                    make_cluster_zcl(2, inc_cmd, true, inc_p)
                ),
                1_000
            ));
            assert_eq!(
                sg.queued_broadcast_count(),
                expected_len,
                "groupcast color ext=0x{ext_cmd:02X} inc=0x{inc_cmd:02X}"
            );
        }
    }
}

#[test]
fn clause_5_2_color_control_full_cmd_prunes_both_queued_hue_and_saturation() {
    // Enqueue Hue (0x00) + Sat (0x03), then Full CT (0x0A): BOTH earlier cmds are pruned and
    // 2 CanceledTxConfirm records are emitted (for both unicast and groupcast).
    let hue = make_cluster_zcl(1, ZCL_CMD_COLOR_MOVE_TO_HUE, true, &[80, 0, 5, 0]);
    let sat = make_cluster_zcl(2, ZCL_CMD_COLOR_MOVE_TO_SATURATION, true, &[220, 5, 0]);
    let ct = make_cluster_zcl(
        3,
        ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
        true,
        &[0xFA, 0x00, 5, 0],
    );

    // Unicast
    let mut su = StormShaper::new(StormShaperConfig::default());
    let c1 = su
        .enqueue_unicast_with_options(
            0x2001,
            1,
            1,
            CLUSTER_COLOR_CONTROL,
            PROFILE_HA,
            true,
            30,
            hue.clone(),
        )
        .unwrap();
    let c2 = su
        .enqueue_unicast_with_options(
            0x2001,
            1,
            1,
            CLUSTER_COLOR_CONTROL,
            PROFILE_HA,
            true,
            30,
            sat.clone(),
        )
        .unwrap();
    assert_eq!(su.queued_unicast_count(), 2);
    let _c3 = su
        .enqueue_unicast_with_options(
            0x2001,
            1,
            1,
            CLUSTER_COLOR_CONTROL,
            PROFILE_HA,
            true,
            30,
            ct.clone(),
        )
        .unwrap();
    assert_eq!(su.queued_unicast_count(), 1);
    let canceled = su.take_canceled_tx_confirms();
    assert_eq!(canceled.len(), 2);
    assert!(canceled
        .iter()
        .any(|c| c.aps_counter == c1 && c.is_superseded));
    assert!(canceled
        .iter()
        .any(|c| c.aps_counter == c2 && c.is_superseded));

    // Groupcast
    let mut sg = StormShaper::new(StormShaperConfig::default());
    assert!(sg.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_COLOR_CONTROL, 10, hue),
        0
    ));
    assert!(sg.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_COLOR_CONTROL, 11, sat),
        1_000
    ));
    assert_eq!(sg.queued_broadcast_count(), 2);
    assert!(sg.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_COLOR_CONTROL, 12, ct),
        2_000
    ));
    assert_eq!(sg.queued_broadcast_count(), 1);
    let bc = sg.take_canceled_tx_confirms();
    assert_eq!(bc.len(), 2);
    assert!(bc
        .iter()
        .any(|c| c.is_broadcast && c.aps_counter == 10 && c.is_superseded));
    assert!(bc
        .iter()
        .any(|c| c.is_broadcast && c.aps_counter == 11 && c.is_superseded));
}

#[test]
fn clause_5_2_color_control_relative_and_enhanced_0x01_0x02_0x04_0x05_0x08_0x09_0x40_to_0x4c_non_coalesceable(
) {
    // ZCL §5.2.2.3 Table 5.13: All relative, enhanced, color-loop, and stop commands MUST NOT coalesce.
    let non_coalesceable: &[u8] = &[
        0x01, // Move Hue
        0x02, // Step Hue
        0x04, // Move Saturation
        0x05, // Step Saturation
        0x08, // Move Color
        0x09, // Step Color
        0x40, // Enhanced Move to Hue
        0x41, // Enhanced Move Hue
        0x42, // Enhanced Step Hue
        0x43, // Enhanced Move to Hue and Saturation
        0x44, // Color Loop Set
        0x47, // Stop Move Step
        0x4B, // Move Color Temperature
        0x4C, // Step Color Temperature
    ];
    for &cmd_id in non_coalesceable {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        let p1 = make_cluster_zcl(1, cmd_id, true, &[0x01, 0x02, 0x03, 0x04]);
        let p2 = make_cluster_zcl(2, cmd_id, true, &[0x01, 0x02, 0x03, 0x04]);
        assert!(shaper.enqueue_unicast(
            0x2001,
            1,
            1,
            CLUSTER_COLOR_CONTROL,
            PROFILE_HA,
            p1.clone()
        ));
        assert!(shaper.enqueue_unicast(
            0x2001,
            1,
            1,
            CLUSTER_COLOR_CONTROL,
            PROFILE_HA,
            p2.clone()
        ));
        assert_eq!(
            shaper.queued_unicast_count(),
            2,
            "unicast Color cmd 0x{cmd_id:02X} must not coalesce"
        );

        assert!(shaper.enqueue_broadcast_at(
            make_groupcast_bcast(0x1001, CLUSTER_COLOR_CONTROL, 1, p1),
            0
        ));
        assert!(shaper.enqueue_broadcast_at(
            make_groupcast_bcast(0x1001, CLUSTER_COLOR_CONTROL, 2, p2),
            1_000
        ));
        assert_eq!(
            shaper.queued_broadcast_count(),
            2,
            "groupcast Color cmd 0x{cmd_id:02X} must not coalesce"
        );
    }
}

#[test]
fn clause_5_2_color_control_never_invalidates_known_on_off_state() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x1001, [0x2001, 0x2002]);
    shaper.update_light_state_at(0x2001, true, 0);
    shaper.update_light_state_at(0x2002, false, 0);

    let ct = make_cluster_zcl(
        1,
        ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
        true,
        &[0xFA, 0x00, 5, 0],
    );
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_COLOR_CONTROL, 1, ct.clone()),
        0
    ));
    assert!(shaper.enqueue_unicast(0x2001, 1, 1, CLUSTER_COLOR_CONTROL, PROFILE_HA, ct));
    let out = shaper.tick(0);
    assert_eq!(out.len(), 2);
    assert_eq!(shaper.known_light_state(0x2001), Some(true));
    assert_eq!(shaper.known_light_state(0x2002), Some(false));
}

// ============================================================================
// SECTION 5: StormShaper Deep Semantics -- BTT 9 s Window, Two-Gear Spacing,
//            Settle Idle, & Unicast-Behind-Groupcast Barriers
// ============================================================================

/// Helper: fill `count` (1..=7) active BTT slots using Priority Off groupcasts to distinct groups
/// starting at t=0 spaced by PRIORITY_BCAST_SPACING_US, returning the timestamp of the last TX.
fn fill_btt_slots(shaper: &mut StormShaper, count: usize) -> u64 {
    let mut t = 0u64;
    for i in 0..count {
        let gid = 0x3000 + (i as u16);
        let zcl = build_zcl_on_off((i as u8) + 1, OnOffCmd::Off);
        assert!(shaper.enqueue_broadcast_at(
            make_groupcast_bcast(gid, CLUSTER_ON_OFF, (i as u8) + 1, zcl),
            t
        ));
        let out = shaper.tick(t);
        assert_eq!(out.len(), 1, "slot {i} should emit at t={t}");
        if i + 1 < count {
            t += PRIORITY_BCAST_SPACING_US;
        }
    }
    t
}

#[test]
fn storm_btt_slot7_interactive_400ms_finger_lift_settle_exact_boundary() {
    // With 6 active BTT slots, an interactive Level groupcast enqueued at `enq` borrows Slot 7
    // at exact `max(enq + INTERACTIVE_SETTLE_IDLE_US, last_multihop + INTERACTIVE_GEAR1_SPACING_US)`.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let last_tx = fill_btt_slots(&mut shaper, 6);
    assert_eq!(shaper.active_btt_count(last_tx), 6);

    // Enqueue interactive Level at last_tx + 300_000 (so settle_at = last_tx + 700_000 > gear1_at = last_tx + 550_000)
    let enq = last_tx + 300_000;
    let lvl = make_cluster_zcl(
        10,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        true,
        &[180, 5, 0],
    );
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_LEVEL_CONTROL, 60, lvl),
        enq
    ));
    let expected_emit = enq + INTERACTIVE_SETTLE_IDLE_US;
    assert_eq!(shaper.next_wakeup_us(enq), Some(expected_emit));
    assert!(shaper.tick(expected_emit - 1).is_empty());
    let out = shaper.tick(expected_emit);
    assert_eq!(out.len(), 1);
    assert_eq!(shaper.active_btt_count(expected_emit), BTT_MAX_ACTIVE);
}

#[test]
fn storm_btt_slot7_interactive_continuous_drag_resets_settle_timer() {
    // Coalescing a new slider step while at 6 active BTT slots resets `enqueued_at_us`,
    // deferring Slot 7 borrow until finger lift (400 ms idle).
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let last_tx = fill_btt_slots(&mut shaper, 6);

    let t1 = last_tx + 300_000;
    let lvl1 = make_cluster_zcl(
        1,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        true,
        &[100, 5, 0],
    );
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_LEVEL_CONTROL, 70, lvl1),
        t1
    ));
    assert_eq!(
        shaper.next_wakeup_us(t1),
        Some(t1 + INTERACTIVE_SETTLE_IDLE_US)
    );

    // User keeps dragging 200 ms later -> settle deadline shifts forward by 200 ms!
    let t2 = t1 + 200_000;
    let lvl2 = make_cluster_zcl(
        2,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        true,
        &[150, 5, 0],
    );
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_LEVEL_CONTROL, 71, lvl2),
        t2
    ));
    assert_eq!(shaper.queued_broadcast_count(), 1);
    // Old deadline (t1 + 400 ms) must NOT fire!
    assert!(shaper.tick(t1 + INTERACTIVE_SETTLE_IDLE_US).is_empty());
    // New deadline (t2 + 400 ms) fires with latest value!
    let out = shaper.tick(t2 + INTERACTIVE_SETTLE_IDLE_US);
    assert_eq!(out.len(), 1);
    let ScheduledTx::Broadcast(b) = &out[0] else {
        panic!("expected broadcast");
    };
    assert_eq!(extract_bcast_aps_counter(b), 71);
}

#[test]
fn storm_btt_priority_preempts_interactive_and_general_at_same_tick() {
    // Enqueue General, LinkStatus1Hop, Interactive, and Priority (different groups) before tick.
    // Emission order MUST be: Priority -> Interactive -> General -> LinkStatus1Hop (respecting spacing).
    let mut shaper = StormShaper::new(StormShaperConfig::default());

    let ls = BroadcastTx {
        dst_addr: NWK_BROADCAST_ROUTERS,
        is_nwk_command: true,
        radius: 1,
        payload: build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: 0x2001,
                incoming_cost: 1,
                outgoing_cost: 1,
            }],
            true,
            true,
        ),
    };
    let gen = make_general_bcast(0x55);
    let inter = make_groupcast_bcast(
        0x1002,
        CLUSTER_LEVEL_CONTROL,
        20,
        make_cluster_zcl(
            1,
            ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
            true,
            &[200, 5, 0],
        ),
    );
    let prio = make_groupcast_bcast(
        0x1001,
        CLUSTER_ON_OFF,
        30,
        build_zcl_on_off(2, OnOffCmd::Off),
    );

    assert!(shaper.enqueue_broadcast_at(ls, 0));
    assert!(shaper.enqueue_broadcast_at(gen, 0));
    assert!(shaper.enqueue_broadcast_at(inter, 0));
    assert!(shaper.enqueue_broadcast_at(prio, 0));

    // At t=0: Priority wins!
    let out0 = shaper.tick(0);
    assert_eq!(out0.len(), 1);
    let ScheduledTx::Broadcast(b0) = &out0[0] else {
        panic!("expected broadcast");
    };
    assert_eq!(extract_bcast_aps_counter(b0), 30);

    // At t = 550_000 (both Interactive and General eligible): Interactive wins!
    // (Skip 50 ms tick so LinkStatus doesn't grab an earlier slot)
    let out1 = shaper.tick(INTERACTIVE_GEAR1_SPACING_US);
    assert_eq!(out1.len(), 1);
    let ScheduledTx::Broadcast(b1) = &out1[0] else {
        panic!("expected broadcast");
    };
    assert_eq!(extract_bcast_aps_counter(b1), 20);

    // At t = 1_100_000 (General and LinkStatus eligible): General wins over LinkStatus!
    let out2 = shaper.tick(2 * GENERAL_BCAST_SPACING_US);
    assert_eq!(out2.len(), 1);
    let ScheduledTx::Broadcast(b2) = &out2[0] else {
        panic!("expected broadcast");
    };
    assert_eq!(b2.payload, vec![0xE0, 0x55]);

    // At t = 1_150_000 (+50 ms): LinkStatus emits!
    let out3 = shaper.tick(2 * GENERAL_BCAST_SPACING_US + LINK_STATUS_SPACING_US);
    assert_eq!(out3.len(), 1);
    let ScheduledTx::Broadcast(b3) = &out3[0] else {
        panic!("expected broadcast");
    };
    assert!(b3.is_nwk_command && b3.radius == 1);
}

#[test]
fn storm_btt_priority_respects_group_barrier_cannot_jump_ahead_of_toggle() {
    // Priority Off for Group 0x1001 after Toggle (barrier) for Group 0x1001 MUST NOT overtake Toggle.
    // Priority Off for Group 0x1002 CAN jump ahead of Group 0x1001's Toggle.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let toggle_g1 = make_groupcast_bcast(
        0x1001,
        CLUSTER_ON_OFF,
        10,
        build_zcl_on_off(1, OnOffCmd::Toggle),
    );
    let off_g1 = make_groupcast_bcast(
        0x1001,
        CLUSTER_ON_OFF,
        11,
        build_zcl_on_off(2, OnOffCmd::Off),
    );
    let off_g2 = make_groupcast_bcast(
        0x1002,
        CLUSTER_ON_OFF,
        12,
        build_zcl_on_off(3, OnOffCmd::Off),
    );

    assert!(shaper.enqueue_broadcast_at(toggle_g1, 0));
    assert!(shaper.enqueue_broadcast_at(off_g1, 1_000));
    assert!(shaper.enqueue_broadcast_at(off_g2, 2_000));

    // At t = 2_000: off_g2 is unblocked Priority -> emits first!
    let o1 = shaper.tick(2_000);
    assert_eq!(o1.len(), 1);
    let ScheduledTx::Broadcast(b1) = &o1[0] else {
        panic!("expected bcast");
    };
    assert_eq!(extract_bcast_aps_counter(b1), 12);

    // At t = 2_000 + 250 ms: off_g1 is still blocked by toggle_g1 (General, needs 550 ms)!
    assert!(shaper.tick(2_000 + PRIORITY_BCAST_SPACING_US).is_empty());

    // At t = 2_000 + 550 ms: toggle_g1 emits BEFORE off_g1!
    let o2 = shaper.tick(2_000 + GENERAL_BCAST_SPACING_US);
    assert_eq!(o2.len(), 1);
    let ScheduledTx::Broadcast(b2) = &o2[0] else {
        panic!("expected bcast");
    };
    assert_eq!(extract_bcast_aps_counter(b2), 10);

    // At t = 2_000 + 550 ms + 250 ms: off_g1 now unblocked and emits!
    let o3 = shaper.tick(2_000 + GENERAL_BCAST_SPACING_US + PRIORITY_BCAST_SPACING_US);
    assert_eq!(o3.len(), 1);
    let ScheduledTx::Broadcast(b3) = &o3[0] else {
        panic!("expected bcast");
    };
    assert_eq!(extract_bcast_aps_counter(b3), 11);
}

#[test]
fn storm_btt_same_class_tiebreak_uses_monotonic_seq_across_pg_and_bq() {
    // Group 0x1001 flushes Priority GroupcastOnOff into pending_groupcasts at t=100 ms,
    // while a raw Priority Off groupcast for Group 0x1002 was already in broadcast_queue at t=10 ms.
    // Because broadcast_queue item has smaller seq, it emits first when both are eligible.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x1001, [0x2001, 0x2002]);

    // Burn 1 BTT slot at t=0 so Priority waits until t=250 ms.
    assert!(shaper.enqueue_broadcast_at(make_general_bcast(1), 0));
    assert_eq!(shaper.tick(0).len(), 1);

    // Enqueue raw Priority Off for Group 0x1002 at t=10 ms (gets earlier seq)
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            0x1002,
            CLUSTER_ON_OFF,
            40,
            build_zcl_on_off(1, OnOffCmd::Off)
        ),
        10_000
    ));
    // Enqueue coalesced OnOff for Group 0x1001 at t=10 ms -> flushes at t=35 ms (gets later seq)
    assert!(shaper.enqueue_light_on_off(0x2001, false, 10_000));
    assert!(shaper.enqueue_light_on_off(0x2002, false, 12_000));
    assert!(shaper.tick(35_000).is_empty());

    // At t = 40_000 (fast Priority spacing, active < 3): both are Priority and eligible; raw broadcast_queue (earlier seq) emits first!
    let o1 = shaper.tick(PRIORITY_BCAST_FAST_SPACING_US);
    assert_eq!(o1.len(), 1);
    assert!(matches!(&o1[0], ScheduledTx::Broadcast(b) if extract_bcast_aps_counter(b) == 40));

    // At t = 80_000: coalesced pending_groupcast emits second!
    let o2 = shaper.tick(2 * PRIORITY_BCAST_FAST_SPACING_US);
    assert_eq!(o2.len(), 1);
    assert_eq!(
        o2[0],
        ScheduledTx::GroupcastOnOff {
            group_id: 0x1001,
            on: false,
        }
    );
}

#[test]
fn storm_btt_general_broadcast_throttled_counter_incremented_once_per_item() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    for i in 0..6u8 {
        assert!(shaper.enqueue_broadcast(make_general_bcast(i)));
    }
    // Emit first 5 general broadcasts (reaches GENERAL_BCAST_MAX_ACTIVE = 5)
    for k in 0..5u64 {
        assert_eq!(shaper.tick(k * GENERAL_BCAST_SPACING_US).len(), 1);
    }
    assert_eq!(shaper.stats().broadcasts_throttled, 0);

    // Tick 10 times while 6th general broadcast is BTT-blocked -> counted ONCE, not 10 times!
    for step in 1..=10u64 {
        let t = 5 * GENERAL_BCAST_SPACING_US + step * 100_000;
        assert!(shaper.tick(t).is_empty());
    }
    assert_eq!(shaper.stats().broadcasts_throttled, 1);
}

#[test]
fn storm_btt_link_status_50ms_spacing_after_multihop_and_after_link_status() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let make_ls = |cost: u8| BroadcastTx {
        dst_addr: NWK_BROADCAST_ROUTERS,
        is_nwk_command: true,
        radius: 1,
        payload: build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: 0x2001,
                incoming_cost: cost,
                outgoing_cost: cost,
            }],
            true,
            true,
        ),
    };

    // Multi-hop broadcast at t=0 sets last_any_bcast_us = 0
    assert!(shaper.enqueue_broadcast_at(make_general_bcast(1), 0));
    assert_eq!(shaper.tick(0).len(), 1);

    // Enqueue 1-hop Link Status: blocked at 49_999, emits at exact 50_000!
    assert!(shaper.enqueue_broadcast_at(make_ls(1), 10_000));
    assert!(shaper.tick(LINK_STATUS_SPACING_US - 1).is_empty());
    assert_eq!(shaper.tick(LINK_STATUS_SPACING_US).len(), 1);
    assert_eq!(shaper.active_btt_count(LINK_STATUS_SPACING_US), 1);

    // Second 1-hop Link Status: blocked at 99_999, emits at exact 100_000!
    assert!(shaper.enqueue_broadcast_at(make_ls(2), 60_000));
    assert!(shaper.tick(2 * LINK_STATUS_SPACING_US - 1).is_empty());
    assert_eq!(shaper.tick(2 * LINK_STATUS_SPACING_US).len(), 1);
}

#[test]
fn storm_btt_link_status_with_radius_gt_1_classified_as_general_not_1hop() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let ls_r2 = BroadcastTx {
        dst_addr: NWK_BROADCAST_ROUTERS,
        is_nwk_command: true,
        radius: 2,
        payload: build_link_status_cmd(&[], true, true),
    };
    assert!(shaper.enqueue_broadcast_at(make_general_bcast(1), 0));
    assert_eq!(shaper.tick(0).len(), 1);

    assert!(shaper.enqueue_broadcast_at(ls_r2, 10_000));
    // Must NOT emit at 50 ms (1-hop spacing); requires General 550 ms spacing and consumes BTT slot!
    assert!(shaper.tick(LINK_STATUS_SPACING_US).is_empty());
    assert!(shaper.tick(GENERAL_BCAST_SPACING_US - 1).is_empty());
    assert_eq!(shaper.tick(GENERAL_BCAST_SPACING_US).len(), 1);
    assert_eq!(shaper.active_btt_count(GENERAL_BCAST_SPACING_US), 2);
}

#[test]
fn storm_btt_nwk_coalesce_link_status_and_mtorr_only_not_unicast_rreq() {
    let cfg = StormShaperConfig {
        max_broadcast_queue: 2,
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);

    let mtorr1 = BroadcastTx {
        dst_addr: NWK_BROADCAST_ROUTERS,
        is_nwk_command: true,
        radius: 30,
        payload: build_mtorr_cmd(1, true),
    };
    let mtorr2 = BroadcastTx {
        dst_addr: NWK_BROADCAST_ROUTERS,
        is_nwk_command: true,
        radius: 30,
        payload: build_mtorr_cmd(2, true),
    };
    let ls1 = BroadcastTx {
        dst_addr: NWK_BROADCAST_ROUTERS,
        is_nwk_command: true,
        radius: 1,
        payload: build_link_status_cmd(&[], true, true),
    };
    let ls2 = BroadcastTx {
        dst_addr: NWK_BROADCAST_ROUTERS,
        is_nwk_command: true,
        radius: 1,
        payload: build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: 0x2001,
                incoming_cost: 1,
                outgoing_cost: 1,
            }],
            true,
            true,
        ),
    };

    // Fill queue to capacity 2 with MTORR + LinkStatus
    assert!(shaper.enqueue_broadcast(mtorr1));
    assert!(shaper.enqueue_broadcast(ls1));
    assert_eq!(shaper.queued_broadcast_count(), 2);

    // Coalescing MTORR and LinkStatus MUST succeed even at full queue capacity!
    assert!(shaper.enqueue_broadcast(mtorr2));
    assert!(shaper.enqueue_broadcast(ls2));
    assert_eq!(shaper.queued_broadcast_count(), 2);

    // Targeted unicast Route Request (many_to_one == 0) does NOT coalesce with MTORR -> rejected at cap!
    let uni_rreq = BroadcastTx {
        dst_addr: NWK_BROADCAST_ROUTERS,
        is_nwk_command: true,
        radius: 30,
        payload: build_route_request_cmd(&RouteRequestCmd {
            options: 0,
            route_req_id: 3,
            dst_addr: 0x2001,
            path_cost: 0,
            dst_ieee: None,
        }),
    };
    assert!(!shaper.enqueue_broadcast(uni_rreq));
}

#[test]
fn storm_btt_queue_full_coalesce_in_place_allowed_non_coalesce_rejected() {
    let cfg = StormShaperConfig {
        max_broadcast_queue: 2,
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);

    // Fill broadcast_queue with Group 0x1001 Level + Group 0x1002 General
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            0x1001,
            CLUSTER_LEVEL_CONTROL,
            10,
            make_cluster_zcl(
                1,
                ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
                true,
                &[100, 5, 0]
            )
        ),
        0
    ));
    assert!(shaper.enqueue_broadcast_at(make_general_bcast(1), 1_000));
    assert_eq!(shaper.queued_broadcast_count(), 2);

    // Incoming Level for Group 0x1001 replaces in place -> allowed!
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            0x1001,
            CLUSTER_LEVEL_CONTROL,
            11,
            make_cluster_zcl(
                2,
                ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
                true,
                &[200, 5, 0]
            )
        ),
        2_000
    ));
    assert_eq!(shaper.queued_broadcast_count(), 2);

    // Incoming Off for Group 0x1001 replaces Level -> allowed!
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            0x1001,
            CLUSTER_ON_OFF,
            12,
            build_zcl_on_off(3, OnOffCmd::Off)
        ),
        3_000
    ));
    assert_eq!(shaper.queued_broadcast_count(), 2);

    // Incoming Off for Group 0x1003 (no existing entry in queue) -> rejected!
    assert!(!shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            0x1003,
            CLUSTER_ON_OFF,
            13,
            build_zcl_on_off(4, OnOffCmd::Off)
        ),
        4_000
    ));
    assert_eq!(shaper.stats().broadcasts_throttled, 1);
}

#[test]
fn storm_btt_next_wakeup_us_exact_across_all_4_classes_and_idle() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    assert_eq!(shaper.next_wakeup_us(0), None);

    // Fill 4 slots so Interactive enters Gear 2 (1.2 s)
    let last = fill_btt_slots(&mut shaper, 4);
    assert_eq!(shaper.next_wakeup_us(last), None);

    // Enqueue Interactive Level -> next_wakeup_us == last + INTERACTIVE_GEAR2_SPACING_US
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            0x1001,
            CLUSTER_LEVEL_CONTROL,
            50,
            make_cluster_zcl(
                1,
                ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
                true,
                &[120, 5, 0]
            )
        ),
        last + 10_000
    ));
    assert_eq!(
        shaper.next_wakeup_us(last + 10_000),
        Some(last + INTERACTIVE_GEAR2_SPACING_US)
    );

    // Also enqueue Priority Off -> earlier wakeup at last + PRIORITY_BCAST_SPACING_US!
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            0x1002,
            CLUSTER_ON_OFF,
            51,
            build_zcl_on_off(2, OnOffCmd::Off)
        ),
        last + 20_000
    ));
    assert_eq!(
        shaper.next_wakeup_us(last + 20_000),
        Some(last + PRIORITY_BCAST_SPACING_US)
    );
}

#[test]
fn storm_barrier_unicast_behind_pending_groupcast_cannot_overtake() {
    // Coalesced GroupcastOnOff in pending_groupcasts (BTT-delayed) MUST block newer unicasts to
    // group members while allowing unicasts to non-members to transmit immediately.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x1001, [0x2001, 0x2002]);

    // Burn 1 BTT slot at t=0 so Priority waits until t=250 ms.
    assert!(shaper.enqueue_broadcast_at(make_general_bcast(1), 0));
    assert_eq!(shaper.tick(0).len(), 1);

    // Enqueue OnOff for both group members at t=5 ms -> flushes into pending_groupcasts at t=30 ms.
    assert!(shaper.enqueue_light_on_off(0x2001, true, 5_000));
    assert!(shaper.enqueue_light_on_off(0x2002, true, 6_000));
    assert!(shaper.tick(30_000).is_empty());

    // Enqueue unicast to member 0x2001 AND unicast to ungrouped 0x2099 at t=32 ms (newer seq!).
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        build_zcl_move_to_level_with_on_off(5, 200, 10)
    ));
    assert!(shaper.enqueue_unicast(
        0x2099,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(6, OnOffCmd::On)
    ));

    // At t=32 ms: 0x2001 is blocked behind pending_groupcast, so 0x2099 emits!
    let o1 = shaper.tick(32_000);
    assert_eq!(o1.len(), 1);
    assert!(matches!(&o1[0], ScheduledTx::Unicast(u) if u.dst_addr == 0x2099));

    // At t=38 ms: 0x2001 is STILL blocked!
    assert!(shaper.tick(38_000).is_empty());

    // At t=60 ms (past 40 ms fast Priority spacing + 20 ms unicast pacing since 0x2099 is in flight):
    // GroupcastOnOff emits AND unblocks 0x2001 in the same tick!
    let o2 = shaper.tick(60_000);
    assert_eq!(o2.len(), 2);
    assert_eq!(
        o2[0],
        ScheduledTx::GroupcastOnOff {
            group_id: 0x1001,
            on: true,
        }
    );
    assert!(matches!(&o2[1], ScheduledTx::Unicast(u) if u.dst_addr == 0x2001));
}

#[test]
fn storm_barrier_unicast_behind_broadcast_queue_groupcast_cannot_overtake() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x1001, [0x2001, 0x2002]);

    assert!(shaper.enqueue_broadcast_at(make_general_bcast(1), 0));
    assert_eq!(shaper.tick(0).len(), 1);

    // Enqueue raw APS groupcast for Group 0x1001 into broadcast_queue (waits until 550 ms)
    let lvl = make_cluster_zcl(
        1,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        true,
        &[100, 5, 0],
    );
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_LEVEL_CONTROL, 33, lvl),
        10_000
    ));
    // Enqueue newer unicast to member 0x2002 -> MUST wait behind groupcast!
    assert!(shaper.enqueue_unicast(
        0x2002,
        1,
        1,
        CLUSTER_COLOR_CONTROL,
        PROFILE_HA,
        make_cluster_zcl(
            2,
            ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
            true,
            &[0xFA, 0x00, 5, 0]
        )
    ));

    assert!(shaper.tick(500_000).is_empty());
    let out = shaper.tick(INTERACTIVE_GEAR1_SPACING_US);
    assert_eq!(out.len(), 2);
    assert!(matches!(&out[0], ScheduledTx::Broadcast(b) if extract_bcast_aps_counter(b) == 33));
    assert!(matches!(&out[1], ScheduledTx::Unicast(u) if u.dst_addr == 0x2002));
}

#[test]
fn storm_barrier_unicast_behind_non_coalesceable_groupcast_toggle_cannot_overtake() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x1001, [0x2001, 0x2002]);

    assert!(shaper.enqueue_broadcast_at(make_general_bcast(1), 0));
    assert_eq!(shaper.tick(0).len(), 1);

    // Non-coalesceable Toggle groupcast in broadcast_queue (General class, waits until 550 ms)
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            0x1001,
            CLUSTER_ON_OFF,
            44,
            build_zcl_on_off(1, OnOffCmd::Toggle)
        ),
        10_000
    ));
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(2, OnOffCmd::Off)
    ));

    assert!(shaper.tick(549_999).is_empty());
    let out = shaper.tick(GENERAL_BCAST_SPACING_US);
    assert_eq!(out.len(), 2);
    assert!(matches!(&out[0], ScheduledTx::Broadcast(b) if extract_bcast_aps_counter(b) == 44));
    assert!(matches!(&out[1], ScheduledTx::Unicast(u) if u.dst_addr == 0x2001));
}

#[test]
fn storm_barrier_same_dst_unicasts_preserve_fifo_when_earlier_blocked_by_groupcast() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x1001, [0x2001, 0x2002]);

    assert!(shaper.enqueue_broadcast_at(make_general_bcast(1), 0));
    assert_eq!(shaper.tick(0).len(), 1);

    // Groupcast for 0x1001 queued at t=10 ms
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            0x1001,
            CLUSTER_ON_OFF,
            55,
            build_zcl_on_off(1, OnOffCmd::On)
        ),
        10_000
    ));
    // Two unicasts to 0x2001 on different clusters: neither may overtake groupcast or each other.
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        build_zcl_move_to_level_with_on_off(2, 180, 5)
    ));
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_GROUPS,
        PROFILE_HA,
        build_zcl_add_group(3, 0x1002, "G2")
    ));
    assert!(shaper.tick(PRIORITY_BCAST_FAST_SPACING_US - 1).is_empty());

    let o1 = shaper.tick(PRIORITY_BCAST_FAST_SPACING_US);
    assert_eq!(o1.len(), 2);
    assert!(matches!(&o1[0], ScheduledTx::Broadcast(_)));
    assert!(matches!(&o1[1], ScheduledTx::Unicast(u) if u.cluster_id == CLUSTER_LEVEL_CONTROL));

    let o2 = shaper.tick(PRIORITY_BCAST_FAST_SPACING_US + 20_000);
    assert_eq!(o2.len(), 1);
    assert!(matches!(&o2[0], ScheduledTx::Unicast(u) if u.cluster_id == CLUSTER_GROUPS));
}

#[test]
fn storm_barrier_bulb_in_multiple_groups_blocked_by_any_older_groupcast() {
    // Register bulb 0x2001 in 5 groups (forces SmallGroupList spill from inline [u16; 4] to Heap!)
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    for g in 0x1001u16..=0x1005 {
        shaper.register_group(g, [0x2001, 0x2100 + g]);
    }
    assert!(shaper.is_in_registered_group(0x2001));

    assert!(shaper.enqueue_broadcast_at(make_general_bcast(1), 0));
    assert_eq!(shaper.tick(0).len(), 1);

    // Queue groupcast on the 5th group (0x1005)
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            0x1005,
            CLUSTER_ON_OFF,
            66,
            build_zcl_on_off(1, OnOffCmd::Off)
        ),
        10_000
    ));
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(2, OnOffCmd::On)
    ));

    // Must remain blocked until group 0x1005 emits at 40 ms fast Priority spacing
    assert!(shaper.tick(PRIORITY_BCAST_FAST_SPACING_US - 1).is_empty());
    let out = shaper.tick(PRIORITY_BCAST_FAST_SPACING_US);
    assert_eq!(out.len(), 2);
    assert!(matches!(&out[0], ScheduledTx::Broadcast(b) if extract_bcast_aps_counter(b) == 66));
    assert!(matches!(&out[1], ScheduledTx::Unicast(u) if u.dst_addr == 0x2001));
}

#[test]
fn storm_barrier_unicast_superseding_moves_updated_entry_to_back_of_queue() {
    // Unicast A (OnOff to 0x2001), Unicast B (OnOff to 0x2002), then Unicast A2 (supersedes A).
    // A2 moves to the back so B emits first!
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On)
    ));
    assert!(shaper.enqueue_unicast(
        0x2002,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(2, OnOffCmd::On)
    ));
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(3, OnOffCmd::Off)
    ));
    assert_eq!(shaper.queued_unicast_count(), 2);

    let o1 = shaper.tick(0);
    assert_eq!(o1.len(), 1);
    assert!(matches!(&o1[0], ScheduledTx::Unicast(u) if u.dst_addr == 0x2002));

    let o2 = shaper.tick(20_000);
    assert_eq!(o2.len(), 1);
    assert!(
        matches!(&o2[0], ScheduledTx::Unicast(u) if u.dst_addr == 0x2001 && u.payload[2] == 0x00)
    );
}

#[test]
fn storm_barrier_in_flight_actuator_not_canceled_when_queued_barrier_separates() {
    // Emit OnOff::On (now in_flight), then queue Toggle (barrier), then queue OnOff::Off.
    // Because Toggle separates in_flight On from queued Off, in_flight On MUST NOT be canceled!
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On)
    ));
    let o1 = shaper.tick(0);
    assert_eq!(o1.len(), 1);
    assert_eq!(shaper.in_flight_count(), 1);

    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(2, OnOffCmd::Toggle)
    ));
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(3, OnOffCmd::Off)
    ));

    assert_eq!(
        shaper.in_flight_count(),
        1,
        "in-flight On must NOT be canceled across Toggle barrier"
    );
    assert_eq!(shaper.queued_unicast_count(), 2);
    assert!(shaper.take_canceled_tx_confirms().is_empty());
}

#[test]
fn storm_barrier_cross_cluster_on_off_level_color_unicast_barriers() {
    // Queued Level(100), then Color(CT), then Level(200):
    // Because cluster-specific Color sits between the two Levels, Level(200) MUST NOT overwrite Level(100).
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        build_zcl_move_to_level_with_on_off(1, 100, 5)
    ));
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_COLOR_CONTROL,
        PROFILE_HA,
        make_cluster_zcl(
            2,
            ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
            true,
            &[0xFA, 0x00, 5, 0]
        )
    ));
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        build_zcl_move_to_level_with_on_off(3, 200, 5)
    ));
    assert_eq!(shaper.queued_unicast_count(), 3);
}

#[test]
fn storm_coalescer_ungrouped_light_bypasses_100ms_window_directly_to_unicast() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    assert!(shaper.enqueue_light_on_off(0x2099, true, 0));
    assert_eq!(shaper.queued_unicast_count(), 1);
    let o1 = shaper.tick(0);
    assert_eq!(o1.len(), 1);
    assert!(
        matches!(&o1[0], ScheduledTx::Unicast(u) if u.dst_addr == 0x2099 && u.cluster_id == CLUSTER_ON_OFF)
    );

    // Ungrouped Level ZCL also bypasses 100 ms window
    let cmd = make_coalesced_cmd(
        CLUSTER_LEVEL_CONTROL,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        &[180, 5, 0],
    );
    assert!(shaper.enqueue_light_zcl(0x2098, 1, cmd, 20_000));
    let o2 = shaper.tick(20_000);
    assert_eq!(o2.len(), 1);
    assert!(
        matches!(&o2[0], ScheduledTx::Unicast(u) if u.dst_addr == 0x2098 && u.cluster_id == CLUSTER_LEVEL_CONTROL)
    );
}

#[test]
fn storm_coalescer_overflow_over_32_lights_in_single_window() {
    // 40 lights across 2 groups of 20 -> triggers PendingOnOffMap spill from 32-entry inline table to overflow Vec.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let g1: Vec<u16> = (0x2001..=0x2014).collect();
    let g2: Vec<u16> = (0x2015..=0x2028).collect();
    shaper.register_group(0x1001, g1.iter().copied());
    shaper.register_group(0x1002, g2.iter().copied());

    for (i, &addr) in g1.iter().chain(g2.iter()).enumerate() {
        assert!(shaper.enqueue_light_on_off(addr, false, (i as u64) * 1_000));
    }
    let o1 = shaper.tick(100_000);
    assert_eq!(o1.len(), 1);
    assert!(matches!(
        o1[0],
        ScheduledTx::GroupcastOnOff { on: false, .. }
    ));
    let o2 = shaper.tick(100_000 + PRIORITY_BCAST_SPACING_US);
    assert_eq!(o2.len(), 1);
    assert!(matches!(
        o2[0],
        ScheduledTx::GroupcastOnOff { on: false, .. }
    ));
    assert_eq!(shaper.stats().coalesced_groupcasts, 2);
}

#[test]
fn storm_coalescer_overlapping_groups_greedy_largest_safe_subset() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x1001, [0x2001, 0x2002, 0x2003]);
    shaper.register_group(0x1002, [0x2003, 0x2004, 0x2005]);

    // Command only G1 {1,2,3} -> emits GroupcastOnOff(0x1001), never touches {4,5}
    for addr in [0x2001, 0x2002, 0x2003] {
        assert!(shaper.enqueue_light_on_off(addr, true, 0));
    }
    let out = shaper.tick(100_000);
    assert_eq!(
        out,
        vec![ScheduledTx::GroupcastOnOff {
            group_id: 0x1001,
            on: true,
        }]
    );
    assert_eq!(shaper.queued_unicast_count(), 0);
}

#[test]
fn storm_coalescer_group_re_registration_updates_reverse_index_and_empty_removes() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x1001, [0x2001, 0x2002]);
    assert!(shaper.is_in_registered_group(0x2001));
    assert!(shaper.is_in_registered_group(0x2002));

    // Re-register 0x1001 with [0x2002, 0x2003] -> 0x2001 removed from reverse index
    shaper.register_group(0x1001, [0x2002, 0x2003]);
    assert!(!shaper.is_in_registered_group(0x2001));
    assert!(shaper.is_in_registered_group(0x2002));
    assert!(shaper.is_in_registered_group(0x2003));

    // Re-register 0x1001 with empty -> group and all reverse entries removed
    shaper.register_group(0x1001, core::iter::empty());
    assert!(!shaper.is_in_registered_group(0x2002));
    assert!(!shaper.is_in_registered_group(0x2003));
}

#[test]
fn storm_verification_sweep_mismatch_enqueues_corrective_unicast_and_timeout_expires() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x1001, [0x2001, 0x2002]);
    shaper.set_verification_sweep(true, 150_000, 25_000);

    assert!(shaper.enqueue_light_on_off(0x2001, true, 0));
    assert!(shaper.enqueue_light_on_off(0x2002, true, 1_000));
    let out = shaper.tick(100_000);
    assert_eq!(
        out,
        vec![ScheduledTx::GroupcastOnOff {
            group_id: 0x1001,
            on: true,
        }]
    );
    assert_eq!(shaper.pending_verifications(), 2);

    // First probe due at 100_000 + 150_000 = 250_000
    let p1 = shaper.tick(250_000);
    assert_eq!(p1.len(), 1);
    let ScheduledTx::Unicast(u1) = &p1[0] else {
        panic!("expected probe unicast");
    };
    assert_eq!(u1.dst_addr, 0x2001);
    let (zcl_hdr, attrs) = parse_zcl_read_attributes(&u1.payload).unwrap();
    assert_eq!(zcl_hdr.cmd_id, ZCL_CMD_READ_ATTRIBUTES);
    assert_eq!(attrs, vec![ZCL_ATTR_ON_OFF]);

    // Second probe due at 275_000
    let p2 = shaper.tick(275_000);
    assert_eq!(p2.len(), 1);
    let ScheduledTx::Unicast(u2) = &p2[0] else {
        panic!("expected probe unicast");
    };
    assert_eq!(u2.dst_addr, 0x2002);
    let u2_cnt = u2.aps_counter;

    // 0x2001 reports actual_on = false (mismatch!) -> enqueues corrective unicast On!
    shaper.confirm_light_state(0x2001, false, 280_000);
    assert_eq!(shaper.stats().verification_retries_enqueued, 1);
    assert_eq!(shaper.pending_verifications(), 1);
    let corr = shaper.tick(300_000);
    assert_eq!(corr.len(), 1);
    let ScheduledTx::Unicast(uc) = &corr[0] else {
        panic!("expected corrective unicast");
    };
    assert_eq!(uc.dst_addr, 0x2001);
    assert_eq!(parse_zcl_on_off(&uc.payload).unwrap().1, OnOffCmd::On);

    // 0x2002 ACKs probe at 310_000, but ReadAttributesResponse is lost -> expires after 2 s!
    assert!(shaper.on_aps_ack_at(0x2002, u2_cnt, 310_000));
    assert_eq!(shaper.pending_verifications(), 1);
    let _ = shaper.tick(310_000 + DEFAULT_VERIFICATION_TIMEOUT_US - 1);
    assert_eq!(shaper.pending_verifications(), 1);
    let _ = shaper.tick(310_000 + DEFAULT_VERIFICATION_TIMEOUT_US);
    assert_eq!(shaper.pending_verifications(), 0);
}

#[test]
fn storm_on_aps_data_ack_at_strict_tuple_matching_cluster_and_endpoints() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let cnt = shaper
        .enqueue_unicast_with_options(
            0x2001,
            2, // dst_ep
            1, // src_ep
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            build_zcl_on_off(1, OnOffCmd::On),
        )
        .unwrap();
    assert_eq!(shaper.tick(0).len(), 1);
    assert_eq!(shaper.in_flight_count(), 1);

    // Wrong cluster_id -> rejected
    assert!(!shaper.on_aps_data_ack_at(0x2001, cnt, CLUSTER_LEVEL_CONTROL, 2, 1, 10_000));
    // Wrong src_ep (must equal tx.dst_ep = 2) -> rejected
    assert!(!shaper.on_aps_data_ack_at(0x2001, cnt, CLUSTER_ON_OFF, 1, 1, 10_000));
    // Wrong dst_ep (must equal tx.src_ep = 1) -> rejected
    assert!(!shaper.on_aps_data_ack_at(0x2001, cnt, CLUSTER_ON_OFF, 2, 2, 10_000));
    // Wrong src_addr -> rejected
    assert!(!shaper.on_aps_data_ack_at(0x2002, cnt, CLUSTER_ON_OFF, 2, 1, 10_000));
    assert_eq!(shaper.in_flight_count(), 1);

    // Exact match -> clears in_flight!
    assert!(shaper.on_aps_data_ack_at(0x2001, cnt, CLUSTER_ON_OFF, 2, 1, 10_000));
    assert_eq!(shaper.in_flight_count(), 0);
    assert_eq!(shaper.stats().aps_acks_received, 1);
}

#[test]
fn storm_known_light_state_256_cap_evicts_expired_then_oldest() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    // Fill MAX_KNOWN_LIGHT_STATES (256) entries at t = 1..=256
    for i in 0..MAX_KNOWN_LIGHT_STATES {
        shaper.update_light_state_at(0x1000 + (i as u16), true, (i as u64) + 1);
    }
    assert_eq!(shaper.known_light_state(0x1000), Some(true));

    // Insert 257th entry while all 256 are fresh (within 30 s TTL) -> evicts oldest (0x1000, ts=1)
    shaper.update_light_state_at(0x2000, false, 1_000);
    assert_eq!(
        shaper.known_light_state(0x1000),
        None,
        "oldest entry must be evicted"
    );
    assert_eq!(shaper.known_light_state(0x1001), Some(true));
    assert_eq!(shaper.known_light_state(0x2000), Some(false));
}

#[test]
fn storm_btt_slot7_priority_blocks_until_oldest_9s_slot_expires_exact_us() {
    // Zigbee PRO 05-3474-23 §3.6.5: BTT_MAX_ACTIVE = 7 within any 9_000_000 us window.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let last = fill_btt_slots(&mut shaper, BTT_MAX_ACTIVE);
    assert_eq!(shaper.active_btt_count(last), BTT_MAX_ACTIVE);

    // 8th Priority Off groupcast MUST wait until oldest slot (t=0) expires at exact BTT_WINDOW_US!
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(
            0x4001,
            CLUSTER_ON_OFF,
            88,
            build_zcl_on_off(88, OnOffCmd::Off)
        ),
        last + 10_000
    ));
    assert_eq!(shaper.next_wakeup_us(last + 10_000), Some(BTT_WINDOW_US));
    assert!(shaper.tick(BTT_WINDOW_US - 1).is_empty());
    let out = shaper.tick(BTT_WINDOW_US);
    assert_eq!(out.len(), 1);
    assert_eq!(shaper.active_btt_count(BTT_WINDOW_US), BTT_MAX_ACTIVE);
}

#[test]
fn storm_btt_interactive_drops_from_gear2_to_gear1_immediately_when_slot_expires() {
    // With 4 active slots at [0, 8_000_000, 8_250_000, 8_500_000], an Interactive groupcast
    // at t=8_500_000 has gear1_at = 9_050_000, gear2_at = 9_700_000, drop_to_3 = max(9_000_000, 9_050_000) = 9_050_000.
    // Because slot 0 expires at 9_000_000 (< gear2_at), Interactive MUST emit at 9_050_000 (Gear 1), NOT 9_700_000!
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let times = [0u64, 8_000_000, 8_250_000, 8_500_000];
    for (i, &ts) in times.iter().enumerate() {
        assert!(shaper.enqueue_broadcast_at(
            make_groupcast_bcast(
                0x5000 + (i as u16),
                CLUSTER_ON_OFF,
                (i as u8) + 1,
                build_zcl_on_off((i as u8) + 1, OnOffCmd::Off)
            ),
            ts
        ));
        assert_eq!(shaper.tick(ts).len(), 1);
    }
    assert_eq!(shaper.active_btt_count(8_500_000), 4);

    let lvl = make_cluster_zcl(
        9,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        true,
        &[200, 5, 0],
    );
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_bcast(0x1001, CLUSTER_LEVEL_CONTROL, 90, lvl),
        8_510_000
    ));
    let expected_gear1 = 8_500_000 + INTERACTIVE_GEAR1_SPACING_US; // 9_050_000 < 9_700_000 (Gear 2)
    assert!(expected_gear1 > BTT_WINDOW_US);
    assert!(expected_gear1 < 8_500_000 + INTERACTIVE_GEAR2_SPACING_US);
    assert_eq!(shaper.next_wakeup_us(8_510_000), Some(expected_gear1));
    assert!(shaper.tick(expected_gear1 - 1).is_empty());
    assert_eq!(shaper.tick(expected_gear1).len(), 1);
}
