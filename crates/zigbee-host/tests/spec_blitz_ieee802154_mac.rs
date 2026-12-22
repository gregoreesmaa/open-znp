// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spec-First Conformance & Edge-of-Edge-Case Blitz:
//! IEEE 802.15.4-2015 MAC & Zigbee PRO `05-3474-23` (R23.1) Annex D.
//!
//! Derived strictly from IEEE Std 802.15.4-2015 (Ch. 7 Frame Formats, §7.2–§7.5) and
//! Zigbee Specification `05-3474-23` R23.1 (Annex D.1–D.10, §3.2.2, §3.6.1, §3.6.7, §3.6.10).
//!
//! Sections:
//! 1. MAC Header Parsing/Building, FCF Matrix, PAN ID Compression Truth Tables, PSDU Limits & FCS
//! 2. Beacon Request (`0x07`) & Zigbee Beacon Payload (Annex D.7 & §3.6.7)
//! 3. MAC Association Request (`0x01`) & Response (`0x02`) (IEEE 802.15.4 §7.5.1–§7.5.2 & Annex D.4)
//! 4. MAC Data Request (`0x04`) & Indirect Polling (IEEE 802.15.4 §7.5.4, Annex D.4 Table D-2 & D.10)
//! 5. MAC Orphan Notification (`0x06`), Coordinator Realignment (`0x08` v0), Disassociation (`0x03`)
//! 6. Edge-of-Edge-Cases: Seq Wrap, Reserved Commands, Special Short Addrs, Wrong PAN, Malformed Lengths

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]
#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::SecurityLevel;
use ieee802154_core::crc::{ieee802154_fcs, verify_ieee802154_fcs};
use ieee802154_core::frame::{
    build_frame, build_imm_ack, pan_id_presence, parse_frame, parse_frame_without_fcs_check, Addr,
    AddrMode, AuxSecurityHeader, FrameBuilder, FrameControl, FrameError, FrameType, FrameVersion,
    KeyIdMode, KeyIdentifier, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    build_end_device_timeout_req_cmd, decrypt_nwk_frame, encode_zigbee_beacon_payload,
    encrypt_nwk_frame, parse_leave_cmd, parse_zigbee_beacon_payload, EndDeviceTimeoutReqCmd,
    HostError, HostEvent, NwkAuxSecHeader, NwkError, NwkFrameControl, NwkHeader,
    ZigbeeBeaconPayload, ZigbeeHost, ZigbeeHostConfig, BEACON_COOLDOWN_CLOSED_US,
    BEACON_COOLDOWN_OPEN_US, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED, MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
    MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST, MAC_CMD_ASSOCIATION_RESPONSE,
    MAC_CMD_COORDINATOR_REALIGNMENT, MAC_CMD_DATA_REQUEST, MAC_CMD_DISASSOCIATION_NOTIFICATION,
    MAC_CMD_ORPHAN_NOTIFICATION, MAC_TRANSACTION_PERSISTENCE_TIME_US, MAX_END_DEVICE_CHILDREN,
    MAX_INDIRECT_TX_PER_DEVICE,
};

const MAC_CMD_BEACON_REQUEST: u8 = 0x07;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

// ============================================================================
// Test Helpers
// ============================================================================

fn new_host(max_ed_children: u8) -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = max_ed_children;
    ZigbeeHost::new(cfg)
}

fn wrap_stream_raw(psdu: &[u8]) -> Vec<u8> {
    let mut sp_buf = [0u8; MAX_PSDU_LEN + 32];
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

fn build_beacon_request_rx(seq: u8) -> Vec<u8> {
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        false,
        seq,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &[MAC_CMD_BEACON_REQUEST],
    );
    wrap_stream_raw(&psdu)
}

fn build_assoc_req_rx(ext_addr: u64, capability: u8, seq: u8) -> Vec<u8> {
    // Annex D.4 Table D-1 preferred form: DstPAN=PAN, DstAddr=0x0000, SrcPAN=0xFFFF, SrcAddr=Ext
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

fn build_orphan_notification_rx(ext_addr: u64, seq: u8) -> Vec<u8> {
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

fn build_disassoc_rx(ext_addr: u64, reason: u8, seq: u8) -> Vec<u8> {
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
        &[MAC_CMD_DISASSOCIATION_NOTIFICATION, reason],
    );
    wrap_stream_raw(&psdu)
}

/// Extract all transmitted MAC PSDUs from `host.tick(now_us)` (skipping Spinel control frames
/// like `MacSrcMatch*` and returning only `StreamRaw` TX PSDUs).
fn drain_tx_psdus(host: &mut ZigbeeHost, now_us: u64) -> Vec<Vec<u8>> {
    host.tick(now_us)
        .into_iter()
        .filter_map(|raw| {
            let sp = decode_spinel_frame(&raw).expect("TX Spinel frame must decode");
            assert_eq!(
                sp.header.iid,
                Iid::Zigbee,
                "All ZigbeeHost TX must use IID 1"
            );
            if sp.prop == Some(SpinelProp::StreamRaw) {
                Some(sp.payload.to_vec())
            } else {
                None
            }
        })
        .collect()
}

/// Helper: associate a device and drain its Association Response (and Transport-Key if any).
fn associate_device(
    host: &mut ZigbeeHost,
    ext_addr: u64,
    capability: u8,
    seq_base: u8,
    now_us: u64,
) -> (u16, u8) {
    let rx = build_assoc_req_rx(ext_addr, capability, seq_base);
    let ev = host
        .handle_spinel_rx(&rx, now_us)
        .expect("AssocReq must be accepted");
    match ev {
        HostEvent::AssociationResponded {
            device_ieee,
            assigned_short,
            status,
        } => {
            assert_eq!(device_ieee, ext_addr);
            (assigned_short, status)
        }
        other => panic!("Expected AssociationResponded, got {other:?}"),
    }
}

/// Append a valid IEEE 802.15.4 FCS to raw MHR+payload bytes.
fn append_fcs(body: &[u8]) -> Vec<u8> {
    let fcs = ieee802154_fcs(body);
    let mut out = Vec::with_capacity(body.len() + 2);
    out.extend_from_slice(body);
    out.extend_from_slice(&fcs.to_le_bytes());
    out
}

// ============================================================================
// SECTION 1: IEEE 802.15.4-2015 MAC Header, FCF Matrix, PAN ID Compression,
//            PSDU Limits & FCS
// ============================================================================

#[test]
fn mac_fcf_all_frame_types_0_to_7() {
    // IEEE 802.15.4-2015 Table 7-1: 0=Beacon, 1=Data, 2=Ack, 3=MAC Command; 4..=7 Reserved/Multipurpose/etc.
    let expected = [
        (0u8, Ok(FrameType::Beacon)),
        (1, Ok(FrameType::Data)),
        (2, Ok(FrameType::Ack)),
        (3, Ok(FrameType::MacCommand)),
        (4, Err(FrameError::InvalidFrameType)),
        (5, Err(FrameError::InvalidFrameType)),
        (6, Err(FrameError::InvalidFrameType)),
        (7, Err(FrameError::InvalidFrameType)),
    ];
    for (raw_ft, exp) in expected {
        assert_eq!(FrameType::from_u8(raw_ft), exp, "frame_type={raw_ft}");
        let fcf_u16 = u16::from(raw_ft); // all other bits 0
        let res = FrameControl::from_u16(fcf_u16);
        match exp {
            Ok(ft) => {
                let fcf = res.expect("valid frame type must parse");
                assert_eq!(fcf.frame_type, ft);
                assert_eq!(fcf.to_u16() & 0x07, u16::from(raw_ft));
            }
            Err(e) => assert_eq!(res, Err(e), "FCF raw=0x{fcf_u16:04X}"),
        }
    }
}

#[test]
fn mac_fcf_all_frame_versions_0_to_3() {
    // IEEE 802.15.4-2015 Table 7-3: 0=2003, 1=2006, 2=2015, 3=Reserved.
    let expected = [
        (0u8, Ok(FrameVersion::Ieee2003)),
        (1, Ok(FrameVersion::Ieee2006)),
        (2, Ok(FrameVersion::Ieee2015)),
        (3, Err(FrameError::InvalidFrameVersion)),
    ];
    for (ver, exp) in expected {
        assert_eq!(FrameVersion::from_u8(ver), exp, "version={ver}");
        // Data frame with version bits at bits 12..13
        let fcf_u16 = 0x0001u16 | (u16::from(ver) << 12);
        let res = FrameControl::from_u16(fcf_u16);
        match exp {
            Ok(v) => {
                let fcf = res.expect("valid version must parse");
                assert_eq!(fcf.frame_version, v);
                assert_eq!((fcf.to_u16() >> 12) & 0x03, u16::from(ver));
            }
            Err(e) => assert_eq!(res, Err(e), "FCF raw=0x{fcf_u16:04X}"),
        }
    }
}

#[test]
fn mac_fcf_all_dst_and_src_addr_modes_0_to_3() {
    // IEEE 802.15.4-2015 Table 7-4: 0=None, 1=Reserved, 2=Short, 3=Extended.
    for dst in 0u8..=3 {
        for src in 0u8..=3 {
            let fcf_u16 = 0x0001u16 | (u16::from(dst) << 10) | (u16::from(src) << 14);
            let res = FrameControl::from_u16(fcf_u16);
            if dst == 1 || src == 1 {
                assert_eq!(
                    res,
                    Err(FrameError::InvalidAddrMode),
                    "dst={dst}, src={src} must be rejected"
                );
            } else {
                let fcf = res
                    .unwrap_or_else(|e| panic!("dst={dst}, src={src} should succeed, got {e:?}"));
                assert_eq!(fcf.dst_addr_mode as u8, dst);
                assert_eq!(fcf.src_addr_mode as u8, src);
                assert_eq!(fcf.to_u16(), fcf_u16);
            }
        }
    }
}

#[test]
fn mac_fcf_all_boolean_flags_bit_positions_and_roundtrip() {
    // IEEE 802.15.4-2015 Figure 7-2:
    // bit 3 = Security Enabled
    // bit 4 = Frame Pending
    // bit 5 = AR (Ack Request)
    // bit 6 = PAN ID Compression
    // bit 7 = Reserved
    // bit 8 = Sequence Number Suppression
    // bit 9 = IE Present
    for mask in 0u8..64 {
        let sec = (mask & 1) != 0;
        let fp = (mask & 2) != 0;
        let ar = (mask & 4) != 0;
        let pic = (mask & 8) != 0;
        let sns = (mask & 16) != 0;
        let iep = (mask & 32) != 0;
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: sec,
            frame_pending: fp,
            ack_request: ar,
            pan_id_compression: pic,
            seq_num_suppression: sns,
            ie_present: iep,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2015,
            src_addr_mode: AddrMode::Short,
        };
        let raw = fcf.to_u16();
        assert_eq!((raw & (1 << 3)) != 0, sec);
        assert_eq!((raw & (1 << 4)) != 0, fp);
        assert_eq!((raw & (1 << 5)) != 0, ar);
        assert_eq!((raw & (1 << 6)) != 0, pic);
        assert_eq!((raw & (1 << 7)), 0, "bit 7 reserved must be 0");
        assert_eq!((raw & (1 << 8)) != 0, sns);
        assert_eq!((raw & (1 << 9)) != 0, iep);
        let parsed = FrameControl::from_u16(raw).expect("roundtrip FCF must parse");
        assert_eq!(parsed, fcf);
    }
}

#[test]
fn mac_pan_id_compression_truth_table_v0_and_v1() {
    // IEEE 802.15.4-2006 / 2015 §7.2.1.5 for Frame Version 0 (2003) and 1 (2006):
    // - Dst=None, Src=None -> (false, false)
    // - Dst=Present, Src=None -> (true, false)
    // - Dst=None, Src=Present -> (false, true)
    // - Dst=Present, Src=Present, pic=false -> (true, true)
    // - Dst=Present, Src=Present, pic=true -> (true, false)
    let modes = [AddrMode::None, AddrMode::Short, AddrMode::Extended];
    for ver in [FrameVersion::Ieee2003, FrameVersion::Ieee2006] {
        for &dst in &modes {
            for &src in &modes {
                for pic in [false, true] {
                    let fcf = FrameControl {
                        frame_type: FrameType::Data,
                        security_enabled: false,
                        frame_pending: false,
                        ack_request: false,
                        pan_id_compression: pic,
                        seq_num_suppression: false,
                        ie_present: false,
                        dst_addr_mode: dst,
                        frame_version: ver,
                        src_addr_mode: src,
                    };
                    let expected = match (dst != AddrMode::None, src != AddrMode::None, pic) {
                        (false, false, _) => (false, false),
                        (true, false, _) => (true, false),
                        (false, true, _) => (false, true),
                        (true, true, false) => (true, true),
                        (true, true, true) => (true, false),
                    };
                    assert_eq!(
                        pan_id_presence(&fcf),
                        expected,
                        "ver={ver:?} dst={dst:?} src={src:?} pic={pic}"
                    );

                    // Full build_frame -> parse_frame roundtrip
                    let dst_addr = match dst {
                        AddrMode::None => Addr::None,
                        AddrMode::Short => Addr::Short(0x1234),
                        AddrMode::Extended => Addr::Extended(0x1122_3344_5566_7788),
                    };
                    let src_addr = match src {
                        AddrMode::None => Addr::None,
                        AddrMode::Short => Addr::Short(0x5678),
                        AddrMode::Extended => Addr::Extended(0x8877_6655_4433_2211),
                    };
                    let mut buf = [0u8; MAX_PSDU_LEN];
                    let len = build_frame(
                        &FrameBuilder {
                            fcf,
                            seq_num: Some(0x42),
                            dst_pan_id: expected.0.then_some(0x1A62),
                            dst_addr,
                            src_pan_id: expected.1.then_some(0x2B73),
                            src_addr,
                            aux_security: None,
                            header_ies: &[],
                            payload: &[0xDE, 0xAD],
                        },
                        &mut buf,
                    )
                    .unwrap_or_else(|e| {
                        panic!(
                            "build failed for ver={ver:?} dst={dst:?} src={src:?} pic={pic}: {e:?}"
                        )
                    });
                    let parsed = parse_frame(&buf[..len]).expect("built frame must parse");
                    assert_eq!(parsed.prefix.dst_pan_id, expected.0.then_some(0x1A62));
                    assert_eq!(parsed.prefix.src_pan_id, expected.1.then_some(0x2B73));
                    assert_eq!(parsed.prefix.dst_addr, dst_addr);
                    assert_eq!(parsed.prefix.src_addr, src_addr);
                    assert_eq!(parsed.payload, &[0xDE, 0xAD]);
                }
            }
        }
    }
}

#[test]
fn mac_pan_id_compression_truth_table_v2_ieee2015_table_7_2() {
    // IEEE 802.15.4-2015 Table 7-2 (Frame Version 2 / Ieee2015):
    // Exact 18-row truth table for (dst_mode, src_mode, pic) -> (dst_pan_present, src_pan_present):
    use AddrMode::{Extended, None as N, Short};
    let table: [(AddrMode, AddrMode, bool, (bool, bool)); 18] = [
        (N, N, false, (false, false)),
        (N, N, true, (true, false)),
        (Short, N, false, (true, false)),
        (Extended, N, false, (true, false)),
        (Short, N, true, (false, false)),
        (Extended, N, true, (false, false)),
        (N, Short, false, (false, true)),
        (N, Extended, false, (false, true)),
        (N, Short, true, (false, false)),
        (N, Extended, true, (false, false)),
        (Extended, Extended, false, (true, false)),
        (Extended, Extended, true, (false, false)),
        (Short, Short, false, (true, true)),
        (Short, Extended, false, (true, true)),
        (Extended, Short, false, (true, true)),
        (Short, Short, true, (true, false)),
        (Short, Extended, true, (true, false)),
        (Extended, Short, true, (true, false)),
    ];

    for (dst, src, pic, expected) in table {
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: pic,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: dst,
            frame_version: FrameVersion::Ieee2015,
            src_addr_mode: src,
        };
        assert_eq!(
            pan_id_presence(&fcf),
            expected,
            "IEEE 802.15.4-2015 Table 7-2 mismatch for dst={dst:?} src={src:?} pic={pic}"
        );
        let dst_addr = match dst {
            N => Addr::None,
            Short => Addr::Short(0x1111),
            Extended => Addr::Extended(0x0102_0304_0506_0708),
        };
        let src_addr = match src {
            N => Addr::None,
            Short => Addr::Short(0x2222),
            Extended => Addr::Extended(0x0807_0605_0403_0201),
        };
        let mut buf = [0u8; MAX_PSDU_LEN];
        let len = build_frame(
            &FrameBuilder {
                fcf,
                seq_num: Some(0x99),
                dst_pan_id: expected.0.then_some(0xAAAA),
                dst_addr,
                src_pan_id: expected.1.then_some(0xBBBB),
                src_addr,
                aux_security: None,
                header_ies: &[],
                payload: &[0x5A],
            },
            &mut buf,
        )
        .expect("Table 7-2 valid frame must build");
        let parsed = parse_frame(&buf[..len]).expect("Table 7-2 valid frame must parse");
        assert_eq!(parsed.prefix.dst_pan_id, expected.0.then_some(0xAAAA));
        assert_eq!(parsed.prefix.src_pan_id, expected.1.then_some(0xBBBB));
    }
}

#[test]
fn mac_build_frame_rejects_mismatched_pan_id_presence() {
    let fcf_intra = FrameControl {
        frame_type: FrameType::Data,
        security_enabled: false,
        frame_pending: false,
        ack_request: false,
        pan_id_compression: true, // expects dst_pan=Some, src_pan=None
        seq_num_suppression: false,
        ie_present: false,
        dst_addr_mode: AddrMode::Short,
        frame_version: FrameVersion::Ieee2003,
        src_addr_mode: AddrMode::Short,
    };
    let mut buf = [0u8; MAX_PSDU_LEN];

    // Supplying src_pan when pan_id_compression=true -> InvalidPanIdCompression
    assert_eq!(
        build_frame(
            &FrameBuilder {
                fcf: fcf_intra,
                seq_num: Some(1),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(0x0001),
                src_pan_id: Some(TEST_PAN_ID),
                src_addr: Addr::Short(0x0002),
                aux_security: None,
                header_ies: &[],
                payload: &[1],
            },
            &mut buf,
        ),
        Err(FrameError::InvalidPanIdCompression)
    );

    // Omitting dst_pan when required -> InvalidPanIdCompression
    assert_eq!(
        build_frame(
            &FrameBuilder {
                fcf: fcf_intra,
                seq_num: Some(1),
                dst_pan_id: None,
                dst_addr: Addr::Short(0x0001),
                src_pan_id: None,
                src_addr: Addr::Short(0x0002),
                aux_security: None,
                header_ies: &[],
                payload: &[1],
            },
            &mut buf,
        ),
        Err(FrameError::InvalidPanIdCompression)
    );
}

#[test]
fn mac_psdu_length_boundaries_0_to_128() {
    // 0..=4 bytes: too short for even an Imm-ACK (5 bytes)
    for len in 0usize..=4 {
        let raw = vec![0u8; len];
        assert_eq!(parse_frame(&raw), Err(FrameError::TooShort), "len={len}");
    }

    // 5 bytes: exact minimum valid frame (Imm-ACK)
    let ack = build_imm_ack(0x55, false);
    assert_eq!(ack.len(), 5);
    assert!(parse_frame(&ack).is_ok());

    // Exact maximum PSDU: 127 bytes (Annex D.5: short-to-short intra-PAN MHR=9 + payload=116 + FCS=2 = 127)
    let max_payload = [0xABu8; 116];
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
    let mut psdu127 = [0u8; MAX_PSDU_LEN];
    let built_len = build_frame(
        &FrameBuilder {
            fcf,
            seq_num: Some(10),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x1234),
            src_pan_id: None,
            src_addr: Addr::Short(0x0000),
            aux_security: None,
            header_ies: &[],
            payload: &max_payload,
        },
        &mut psdu127,
    )
    .expect("127-byte PSDU must build");
    assert_eq!(built_len, 127);
    let parsed127 = parse_frame(&psdu127).expect("127-byte PSDU must parse");
    assert_eq!(parsed127.payload.len(), 116);

    // 128-byte PSDU: 117-byte payload -> TooLong on build_frame
    let oversized_payload = [0xCDu8; 117];
    let mut psdu128_buf = [0u8; 140];
    assert_eq!(
        build_frame(
            &FrameBuilder {
                fcf,
                seq_num: Some(11),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(0x1234),
                src_pan_id: None,
                src_addr: Addr::Short(0x0000),
                aux_security: None,
                header_ies: &[],
                payload: &oversized_payload,
            },
            &mut psdu128_buf,
        ),
        Err(FrameError::TooLong)
    );

    // 128-byte raw slice -> TooLong on parse_frame
    let mut raw128 = psdu127.to_vec();
    raw128.push(0x00);
    assert_eq!(raw128.len(), 128);
    assert_eq!(parse_frame(&raw128), Err(FrameError::TooLong));

    // Buffer too small (126 bytes for a 127-byte frame) -> BufferTooSmall
    let mut small_buf = [0u8; 126];
    assert_eq!(
        build_frame(
            &FrameBuilder {
                fcf,
                seq_num: Some(10),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(0x1234),
                src_pan_id: None,
                src_addr: Addr::Short(0x0000),
                aux_security: None,
                header_ies: &[],
                payload: &max_payload,
            },
            &mut small_buf,
        ),
        Err(FrameError::BufferTooSmall)
    );
}

#[test]
fn mac_fcs_every_single_bit_corruption_detected() {
    let psdu = build_mac_psdu(
        FrameType::Data,
        FrameVersion::Ieee2003,
        true,
        true,
        0x7E,
        Some(TEST_PAN_ID),
        Addr::Short(0x1234),
        None,
        Addr::Short(0x0000),
        b"ZigbeeMAC-FCS!",
    );
    assert!(verify_ieee802154_fcs(&psdu));
    assert!(parse_frame(&psdu).is_ok());

    for byte_idx in 0..psdu.len() {
        for bit in 0..8u8 {
            let mut corrupted = psdu.clone();
            corrupted[byte_idx] ^= 1 << bit;
            assert!(
                !verify_ieee802154_fcs(&corrupted),
                "FCS must fail when flipping byte {byte_idx} bit {bit}"
            );
            assert_eq!(
                parse_frame(&corrupted),
                Err(FrameError::InvalidFcs),
                "parse_frame must return InvalidFcs for byte {byte_idx} bit {bit}"
            );
        }
    }

    // Corrupting only FCS bytes still parses under parse_frame_without_fcs_check
    let mut bad_fcs_only = psdu.clone();
    let last = bad_fcs_only.len() - 1;
    bad_fcs_only[last] ^= 0xFF;
    assert_eq!(parse_frame(&bad_fcs_only), Err(FrameError::InvalidFcs));
    let parsed = parse_frame_without_fcs_check(&bad_fcs_only).expect("no-FCS parse must succeed");
    assert_eq!(parsed.payload, b"ZigbeeMAC-FCS!");
}

#[test]
fn mac_truncated_header_every_prefix_length_rejected() {
    // Extended-to-Extended intra-PAN MHR is 2 (FCF) + 1 (Seq) + 2 (DstPAN) + 8 (Dst) + 8 (Src) = 21 bytes
    let full = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        0x33,
        Some(TEST_PAN_ID),
        Addr::Extended(0x1122_3344_5566_7788),
        None,
        Addr::Extended(COORD_IEEE),
        &[MAC_CMD_ASSOCIATION_RESPONSE, 0x34, 0x12, 0x00],
    );
    // For every truncated header length < 21 bytes, even with a freshly computed valid FCS,
    // parse_frame must reject with TooShort.
    for hdr_len in 2usize..21 {
        let with_valid_fcs = append_fcs(&full[..hdr_len]);
        assert_eq!(
            parse_frame(&with_valid_fcs),
            Err(FrameError::TooShort),
            "truncated header len={hdr_len} (with valid FCS) must fail with TooShort"
        );
    }
}

#[test]
fn mac_security_enabled_aux_header_all_key_id_modes_and_version_checks() {
    let key_ids = [
        KeyIdentifier::Implicit,
        KeyIdentifier::KeyIndex(0x07),
        KeyIdentifier::KeySource4Index {
            key_source: [0x11, 0x22, 0x33, 0x44],
            key_index: 0x08,
        },
        KeyIdentifier::KeySource8Index {
            key_source: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            key_index: 0x09,
        },
    ];
    for ki in key_ids {
        let aux = AuxSecurityHeader {
            sec_level: SecurityLevel::EncMic32,
            key_id: ki,
            frame_counter: Some(0xDEAD_BEEF),
            asn_in_nonce: false,
        };
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: true,
            frame_pending: false,
            ack_request: true,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2006,
            src_addr_mode: AddrMode::Short,
        };
        let mut buf = [0u8; MAX_PSDU_LEN];
        // Payload includes 4-byte MIC for EncMic32
        let len = build_frame(
            &FrameBuilder {
                fcf,
                seq_num: Some(5),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(0x1234),
                src_pan_id: None,
                src_addr: Addr::Short(0x0000),
                aux_security: Some(aux),
                header_ies: &[],
                payload: &[0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44],
            },
            &mut buf,
        )
        .unwrap_or_else(|e| panic!("security frame build failed for {ki:?}: {e:?}"));
        let parsed = parse_frame(&buf[..len]).expect("security frame must parse");
        assert!(parsed.prefix.fcf.security_enabled);
        assert_eq!(parsed.aux_security, Some(aux));
        assert_eq!(parsed.mic.len(), 4);
        assert_eq!(parsed.payload, &[0xAA, 0xBB, 0xCC, 0xDD]);
    }

    // KeyIdMode::from_u8 exhaustive 0..=4
    assert_eq!(KeyIdMode::from_u8(0), Ok(KeyIdMode::Implicit));
    assert_eq!(KeyIdMode::from_u8(1), Ok(KeyIdMode::KeyIndex));
    assert_eq!(KeyIdMode::from_u8(2), Ok(KeyIdMode::KeySource4Index));
    assert_eq!(KeyIdMode::from_u8(3), Ok(KeyIdMode::KeySource8Index));
    assert_eq!(
        KeyIdMode::from_u8(4),
        Err(FrameError::InvalidSecurityHeader)
    );

    // FrameVersion::Ieee2003 with security_enabled=true -> IEEE 802.15.4-2006/2015 §7.2.1.1:
    // Aux Security Header is not defined in 802.15.4-2003 (version 0).
    let fcf_v0_sec = FrameControl {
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
    let mut raw_v0_sec = Vec::new();
    raw_v0_sec.extend_from_slice(&fcf_v0_sec.to_u16().to_le_bytes());
    raw_v0_sec.push(0x01); // seq
    raw_v0_sec.extend_from_slice(&TEST_PAN_ID.to_le_bytes());
    raw_v0_sec.extend_from_slice(&0x1234u16.to_le_bytes());
    raw_v0_sec.extend_from_slice(&0x0000u16.to_le_bytes());
    raw_v0_sec.extend_from_slice(&[0x05, 0x01, 0x00, 0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD]);
    let framed_v0_sec = append_fcs(&raw_v0_sec);
    assert_eq!(
        parse_frame(&framed_v0_sec),
        Err(FrameError::InvalidSecurityHeader),
        "IEEE 802.15.4-2015 §7.2.1.1: Frame Version 0 does not support Auxiliary Security Header"
    );
}

#[test]
fn mac_imm_ack_encoding_fpb_and_boundary_sequences() {
    for &seq in &[0x00u8, 0x01, 0x7F, 0x80, 0xFE, 0xFF] {
        for fpb in [false, true] {
            let ack = build_imm_ack(seq, fpb);
            assert_eq!(ack.len(), 5);
            let fcf_raw = u16::from_le_bytes([ack[0], ack[1]]);
            assert_eq!(fcf_raw, if fpb { 0x0012 } else { 0x0002 });
            assert_eq!(ack[2], seq);
            assert!(verify_ieee802154_fcs(&ack));
            let parsed = parse_frame(&ack).expect("Imm-ACK must parse");
            assert_eq!(parsed.prefix.fcf.frame_type, FrameType::Ack);
            assert_eq!(parsed.prefix.fcf.frame_pending, fpb);
            assert_eq!(parsed.prefix.seq_num, Some(seq));
            assert!(parsed.payload.is_empty());
        }
    }
}

#[test]
fn mac_annex_d6_rx_accepts_versions_0_1_2_and_rejects_version_3() {
    // Zigbee PRO R23.1 Annex D.6: receive side SHALL accept Frame Version 0, 1, 2 (any non-reserved)
    // and reject reserved Frame Version 3.
    let mut host = new_host(0);
    let mut now = 1_000_000u64;
    for (i, ver) in [
        FrameVersion::Ieee2003,
        FrameVersion::Ieee2006,
        FrameVersion::Ieee2015,
    ]
    .into_iter()
    .enumerate()
    {
        let psdu = build_mac_psdu(
            FrameType::MacCommand,
            ver,
            false,
            false,
            (i as u8) + 1,
            Some(0xFFFF),
            Addr::Short(0xFFFF),
            None,
            Addr::None,
            &[MAC_CMD_BEACON_REQUEST],
        );
        let ev = host
            .handle_spinel_rx(&wrap_stream_raw(&psdu), now)
            .unwrap_or_else(|e| {
                panic!("Annex D.6: version {ver:?} BeaconRequest must be accepted: {e:?}")
            });
        assert!(
            matches!(ev, HostEvent::BeaconRequestReplied { .. }),
            "Annex D.6: version {ver:?} must trigger BeaconRequestReplied, got {ev:?}"
        );
        let _ = drain_tx_psdus(&mut host, now);
        now += BEACON_COOLDOWN_CLOSED_US + 10_000;
    }

    // Version 3 (0b11) is reserved -> must fail with InvalidFrameVersion
    let mut bad_ver_body = Vec::new();
    let bad_fcf: u16 = 0x0003 | (2 << 10) | (3 << 12); // MacCommand, DstShort, FrameVersion=3
    bad_ver_body.extend_from_slice(&bad_fcf.to_le_bytes());
    bad_ver_body.push(0x09); // seq
    bad_ver_body.extend_from_slice(&0xFFFFu16.to_le_bytes());
    bad_ver_body.extend_from_slice(&0xFFFFu16.to_le_bytes());
    bad_ver_body.push(MAC_CMD_BEACON_REQUEST);
    let bad_psdu = append_fcs(&bad_ver_body);
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&bad_psdu), now),
        Err(HostError::Frame(FrameError::InvalidFrameVersion))
    );
}

#[test]
fn mac_annex_d6_tx_emitted_beacon_and_assoc_rsp_have_frame_version_zero() {
    let mut host = new_host(2);
    host.permit_join(60, 1_000);

    // 1. Beacon TX must be FrameVersion::Ieee2003 (0)
    let _ = host
        .handle_spinel_rx(&build_beacon_request_rx(1), 1_000)
        .expect("BeaconRequest ok");
    let txs = drain_tx_psdus(&mut host, 1_000);
    assert_eq!(txs.len(), 1);
    let beacon_mac = parse_frame(&txs[0]).expect("Beacon must parse");
    assert_eq!(beacon_mac.prefix.fcf.frame_version, FrameVersion::Ieee2003);

    // 2. Association Response TX must be FrameVersion::Ieee2003 (0)
    let dev_ieee = 0x0015_8D00_1111_0001;
    let (_, status) = associate_device(&mut host, dev_ieee, 0x8E, 2, 2_000);
    assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
    let _ = host
        .handle_spinel_rx(&build_data_req_ext_rx(dev_ieee, 3), 3_000)
        .expect("DataReq ok");
    let txs = drain_tx_psdus(&mut host, 3_000);
    assert_eq!(txs.len(), 1);
    let assoc_mac = parse_frame(&txs[0]).expect("AssocRsp must parse");
    assert_eq!(assoc_mac.prefix.fcf.frame_version, FrameVersion::Ieee2003);
}

// ============================================================================
// SECTION 2: Beacon Request (0x07) & Zigbee Beacon Payload (Annex D.7, §3.6.7)
// ============================================================================

#[test]
fn beacon_request_emits_spec_compliant_beacon_when_permit_join_closed() {
    let mut host = new_host(0);
    let ev = host
        .handle_spinel_rx(&build_beacon_request_rx(0x42), 1_000_000)
        .expect("BeaconRequest must succeed");
    assert!(matches!(ev, HostEvent::BeaconRequestReplied { .. }));

    let txs = drain_tx_psdus(&mut host, 1_000_000);
    assert_eq!(txs.len(), 1, "Must emit exactly 1 Beacon frame");
    assert!(verify_ieee802154_fcs(&txs[0]));

    let mac = parse_frame(&txs[0]).expect("Beacon PSDU must parse");
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::Beacon);
    assert_eq!(mac.prefix.fcf.frame_version, FrameVersion::Ieee2003);
    assert!(!mac.prefix.fcf.security_enabled);
    assert!(!mac.prefix.fcf.ack_request);
    assert!(!mac.prefix.fcf.pan_id_compression);
    assert_eq!(mac.prefix.dst_addr, Addr::None);
    assert_eq!(mac.prefix.dst_pan_id, None);
    assert_eq!(mac.prefix.src_pan_id, Some(TEST_PAN_ID));
    assert_eq!(mac.prefix.src_addr, Addr::Short(COORD_SHORT));

    // MAC Beacon payload = Superframe Spec (2) + GTS (1) + Pending Addr (1) + Zigbee Beacon (15) = 19 bytes
    assert_eq!(
        mac.payload.len(),
        19,
        "Beacon payload must be 4 + 15 = 19 bytes"
    );
    // Annex D.7: macBeaconOrder=0xF, macSuperframeOrder=0xF, FinalCAP=0xF, BLE=0, PanCoord=1, AssocPermit=0
    let superframe = u16::from_le_bytes([mac.payload[0], mac.payload[1]]);
    assert_eq!(
        superframe & 0x000F,
        0x000F,
        "Beacon Order must be 0xF (non-beacon)"
    );
    assert_eq!(
        (superframe >> 4) & 0x000F,
        0x000F,
        "Superframe Order must be 0xF"
    );
    assert_eq!(
        (superframe >> 8) & 0x000F,
        0x000F,
        "Final CAP Slot must be 0xF"
    );
    assert_eq!((superframe >> 12) & 1, 0, "BLE must be 0");
    assert_eq!((superframe >> 14) & 1, 1, "PAN Coordinator bit must be 1");
    assert_eq!(
        (superframe >> 15) & 1,
        0,
        "Association Permit bit must be 0 when closed"
    );
    assert_eq!(superframe, 0x4FFF);
    assert_eq!(
        mac.payload[2], 0x00,
        "GTS specification must be 0x00 (Annex D.7)"
    );
    assert_eq!(
        mac.payload[3], 0x00,
        "Pending Address specification must be 0x00"
    );

    // 15-byte Zigbee PRO Beacon payload (Zigbee PRO §3.6.7 Table 3-65)
    let zb = &mac.payload[4..];
    assert_eq!(zb[0], 0x00, "Protocol ID must be 0x00");
    assert_eq!(
        zb[1], 0x22,
        "Stack Profile=2 (low nibble), Protocol Version=2 (high nibble)"
    );
    let parsed = parse_zigbee_beacon_payload(zb).expect("Zigbee beacon payload must parse");
    assert_eq!(parsed.stack_profile, 2);
    assert_eq!(parsed.protocol_version, 2);
    assert!(parsed.router_capacity);
    assert_eq!(parsed.device_depth, 0);
    assert!(
        !parsed.end_device_capacity,
        "max_ed_children=0 => end_device_capacity=false"
    );
    assert_eq!(parsed.extended_pan_id, COORD_IEEE);
    assert_eq!(parsed.tx_offset, [0xFF, 0xFF, 0xFF]);
    assert_eq!(parsed.nwk_update_id, 0);
}

#[test]
fn beacon_assoc_permit_bit_tracks_permit_join_open_expiry_and_0xff_always_open() {
    let mut host = new_host(0);

    // Open permit-join for 60 s at t = 1_000_000
    host.permit_join(60, 1_000_000);
    let _ = host
        .handle_spinel_rx(&build_beacon_request_rx(1), 1_000_000)
        .unwrap();
    let txs = drain_tx_psdus(&mut host, 1_000_000);
    let sf_open = u16::from_le_bytes([
        parse_frame(&txs[0]).unwrap().payload[0],
        parse_frame(&txs[0]).unwrap().payload[1],
    ]);
    assert_eq!(sf_open, 0xCFFF, "AssocPermit bit (15) must be 1 while open");

    // At 1_000_000 + 59_999_999 (1 us before expiry): still open
    let t_almost = 1_000_000 + 59_999_999;
    let _ = host
        .handle_spinel_rx(&build_beacon_request_rx(2), t_almost)
        .unwrap();
    let txs = drain_tx_psdus(&mut host, t_almost);
    let sf_almost = u16::from_le_bytes([
        parse_frame(&txs[0]).unwrap().payload[0],
        parse_frame(&txs[0]).unwrap().payload[1],
    ]);
    assert_eq!(
        sf_almost, 0xCFFF,
        "AssocPermit must still be 1 at 1 us before expiry"
    );

    // Past 60 s expiry (+ cooldown): AssocPermit flips back to 0
    let t_expired = 1_000_000 + 60_200_000;
    let _ = host
        .handle_spinel_rx(&build_beacon_request_rx(3), t_expired)
        .unwrap();
    let txs = drain_tx_psdus(&mut host, t_expired);
    let sf_closed = u16::from_le_bytes([
        parse_frame(&txs[0]).unwrap().payload[0],
        parse_frame(&txs[0]).unwrap().payload[1],
    ]);
    assert_eq!(sf_closed, 0x4FFF, "AssocPermit must be 0 after expiry");

    // Zigbee PRO R21/R23.1 §2.4.3.3.7 (p. 148):
    // "All devices conforming to this specification SHALL interpret 0xFF as 0xFE" (254 seconds).
    let t_ff_start = t_expired + 200_000;
    host.permit_join(0xFF, t_ff_start);
    let t_before_254s = t_ff_start + 253_999_999;
    let _ = host
        .handle_spinel_rx(&build_beacon_request_rx(4), t_before_254s)
        .unwrap();
    let txs = drain_tx_psdus(&mut host, t_before_254s);
    let sf_before_254s = u16::from_le_bytes([
        parse_frame(&txs[0]).unwrap().payload[0],
        parse_frame(&txs[0]).unwrap().payload[1],
    ]);
    assert_eq!(
        sf_before_254s, 0xCFFF,
        "duration=0xFF must be open before 254s (0xFE) limit"
    );

    let t_after_254s = t_ff_start + 254_200_000;
    let _ = host
        .handle_spinel_rx(&build_beacon_request_rx(5), t_after_254s)
        .unwrap();
    let txs = drain_tx_psdus(&mut host, t_after_254s);
    let sf_after_254s = u16::from_le_bytes([
        parse_frame(&txs[0]).unwrap().payload[0],
        parse_frame(&txs[0]).unwrap().payload[1],
    ]);
    assert_eq!(
        sf_after_254s, 0x4FFF,
        "R23.1 §2.4.3.3.7: duration=0xFF SHALL be clamped to 0xFE (254s) and expire"
    );

    // Explicitly close with duration = 0
    host.permit_join(60, t_after_254s + 200_000);
    host.permit_join(0, t_after_254s + 300_000);
    let _ = host
        .handle_spinel_rx(&build_beacon_request_rx(6), t_after_254s + 300_000)
        .unwrap();
    let txs = drain_tx_psdus(&mut host, t_after_254s + 300_000);
    let sf_zero = u16::from_le_bytes([
        parse_frame(&txs[0]).unwrap().payload[0],
        parse_frame(&txs[0]).unwrap().payload[1],
    ]);
    assert_eq!(
        sf_zero, 0x4FFF,
        "duration=0 must immediately close AssocPermit"
    );
}

#[test]
fn beacon_end_device_capacity_tracks_max_ed_children_and_occupancy() {
    assert_eq!(MAX_END_DEVICE_CHILDREN, 0);

    // max_ed_children = 2
    let mut host = new_host(2);
    host.permit_join(120, 1_000_000);

    let check_ed_cap = |h: &mut ZigbeeHost, seq: u8, t: u64| -> bool {
        let ev = h
            .handle_spinel_rx(&build_beacon_request_rx(seq), t)
            .unwrap();
        let _ = drain_tx_psdus(h, t);
        match ev {
            HostEvent::BeaconRequestReplied { beacon } => beacon.end_device_capacity,
            other => panic!("Expected BeaconRequestReplied, got {other:?}"),
        }
    };

    // 0 of 2 -> true
    assert!(check_ed_cap(&mut host, 1, 1_000_000));

    // Associate 1st RFD (cap=0x80: RFD, battery, sleepy, allocate_addr)
    let (_, st1) = associate_device(&mut host, 0x0015_8D00_AAAA_0001, 0x80, 2, 1_100_000);
    assert_eq!(st1, MAC_ASSOC_STATUS_SUCCESS);
    // 1 of 2 -> still true
    assert!(check_ed_cap(&mut host, 3, 1_200_000));

    // Associate 2nd RFD
    let (_, st2) = associate_device(&mut host, 0x0015_8D00_AAAA_0002, 0x80, 4, 1_300_000);
    assert_eq!(st2, MAC_ASSOC_STATUS_SUCCESS);
    // 2 of 2 -> false!
    assert!(
        !check_ed_cap(&mut host, 5, 1_400_000),
        "end_device_capacity must flip to false when max_end_device_children is reached"
    );
}

#[test]
fn beacon_nwk_update_id_reflects_bump_and_u8_wrap() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.nwk_update_id = 0xFE;
    let mut host = ZigbeeHost::new(cfg);

    let mut now = 1_000_000u64;
    for expected_id in [0xFEu8, 0xFF, 0x00, 0x01] {
        let _ = host
            .handle_spinel_rx(&build_beacon_request_rx(expected_id), now)
            .unwrap();
        let txs = drain_tx_psdus(&mut host, now);
        let mac = parse_frame(&txs[0]).unwrap();
        let zb = parse_zigbee_beacon_payload(&mac.payload[4..]).unwrap();
        assert_eq!(zb.nwk_update_id, expected_id);
        host.bump_nwk_update_id();
        now += BEACON_COOLDOWN_CLOSED_US + 10_000;
    }
}

#[test]
fn beacon_payload_codec_exhaustive_bitfields_and_errors() {
    // Exhaustive over device_depth 0..=15, router_capacity, end_device_capacity
    for depth in 0u8..=15 {
        for rcap in [false, true] {
            for edcap in [false, true] {
                let b = ZigbeeBeaconPayload {
                    stack_profile: 2,
                    protocol_version: 2,
                    router_capacity: rcap,
                    device_depth: depth,
                    end_device_capacity: edcap,
                    extended_pan_id: 0x0123_4567_89AB_CDEF,
                    tx_offset: [0xFF, 0xFF, 0xFF],
                    nwk_update_id: depth.wrapping_mul(17),
                };
                let enc = encode_zigbee_beacon_payload(&b);
                assert_eq!(enc[0], 0x00);
                assert_eq!(enc[1], 0x22);
                assert_eq!((enc[2] & (1 << 2)) != 0, rcap);
                assert_eq!((enc[2] >> 3) & 0x0F, depth);
                assert_eq!((enc[2] & (1 << 7)) != 0, edcap);
                assert_eq!(parse_zigbee_beacon_payload(&enc).unwrap(), b);
            }
        }
    }

    // Truncated lengths 0..=14 -> TooShort
    for len in 0usize..=14 {
        let raw = vec![0u8; len];
        assert_eq!(
            parse_zigbee_beacon_payload(&raw),
            Err(NwkError::TooShort),
            "beacon len={len} must fail"
        );
    }

    // Non-zero protocol ID -> UnsupportedProtocolVersion
    for bad_proto in [0x01u8, 0x02, 0x7F, 0xFF] {
        let mut raw = [0u8; 15];
        raw[0] = bad_proto;
        assert_eq!(
            parse_zigbee_beacon_payload(&raw),
            Err(NwkError::UnsupportedProtocolVersion(bad_proto))
        );
    }
}

#[test]
fn beacon_request_cooldown_exact_boundaries_open_vs_closed() {
    let mut host = new_host(0);
    let t0 = 10_000_000u64;

    // Closed: 1st replies, t0 + cooldown - 1 throttled, t0 + cooldown replies
    assert!(matches!(
        host.handle_spinel_rx(&build_beacon_request_rx(1), t0)
            .unwrap(),
        HostEvent::BeaconRequestReplied { .. }
    ));
    let _ = drain_tx_psdus(&mut host, t0);

    assert_eq!(
        host.handle_spinel_rx(
            &build_beacon_request_rx(2),
            t0 + BEACON_COOLDOWN_CLOSED_US - 1
        )
        .unwrap(),
        HostEvent::BeaconRequestThrottled
    );
    assert!(drain_tx_psdus(&mut host, t0 + BEACON_COOLDOWN_CLOSED_US - 1).is_empty());

    assert!(matches!(
        host.handle_spinel_rx(&build_beacon_request_rx(3), t0 + BEACON_COOLDOWN_CLOSED_US)
            .unwrap(),
        HostEvent::BeaconRequestReplied { .. }
    ));
    assert_eq!(
        drain_tx_psdus(&mut host, t0 + BEACON_COOLDOWN_CLOSED_US).len(),
        1
    );

    // Open: shorter cooldown BEACON_COOLDOWN_OPEN_US
    let t1 = t0 + 1_000_000;
    host.permit_join(60, t1);
    assert!(matches!(
        host.handle_spinel_rx(&build_beacon_request_rx(4), t1)
            .unwrap(),
        HostEvent::BeaconRequestReplied { .. }
    ));
    let _ = drain_tx_psdus(&mut host, t1);

    assert_eq!(
        host.handle_spinel_rx(
            &build_beacon_request_rx(5),
            t1 + BEACON_COOLDOWN_OPEN_US - 1
        )
        .unwrap(),
        HostEvent::BeaconRequestThrottled
    );
    assert!(matches!(
        host.handle_spinel_rx(&build_beacon_request_rx(6), t1 + BEACON_COOLDOWN_OPEN_US)
            .unwrap(),
        HostEvent::BeaconRequestReplied { .. }
    ));
}

#[test]
fn beacon_request_wrong_dst_pan_or_non_broadcast_dst_addr_ignored() {
    // IEEE 802.15.4-2015 §7.5.7: Beacon Request MUST have DstPAN=0xFFFF and DstAddr=0xFFFF.
    let mut host = new_host(0);

    // Wrong DstPAN (0xBEEF instead of 0xFFFF)
    let psdu_wrong_pan = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        false,
        1,
        Some(0xBEEF),
        Addr::Short(0xFFFF),
        None,
        Addr::None,
        &[MAC_CMD_BEACON_REQUEST],
    );
    let _ = host.handle_spinel_rx(&wrap_stream_raw(&psdu_wrong_pan), 1_000_000);
    assert!(
        drain_tx_psdus(&mut host, 1_000_000).is_empty(),
        "Beacon Request with non-broadcast DstPAN 0xBEEF must not emit a beacon"
    );

    // Unicast DstAddr (0x1234 instead of 0xFFFF)
    let psdu_unicast_dst = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        false,
        2,
        Some(0xFFFF),
        Addr::Short(0x1234),
        None,
        Addr::None,
        &[MAC_CMD_BEACON_REQUEST],
    );
    let _ = host.handle_spinel_rx(&wrap_stream_raw(&psdu_unicast_dst), 2_000_000);
    assert!(
        drain_tx_psdus(&mut host, 2_000_000).is_empty(),
        "Beacon Request with unicast DstAddr 0x1234 must not emit a beacon"
    );
}

// ============================================================================
// SECTION 3: MAC Association Request (0x01) & Response (0x02)
// ============================================================================

#[test]
fn assoc_request_all_capability_info_bits_matrix() {
    // IEEE 802.15.4-2015 §7.5.1 Figure 7-50 Capability Information:
    // bit 0: Alternate PAN Coordinator
    // bit 1: Device Type (1=FFD/Router, 0=RFD/EndDevice)
    // bit 2: Power Source (1=mains, 0=battery)
    // bit 3: Receiver On When Idle (1=on, 0=sleepy)
    // bit 6: Security Capability
    // bit 7: Allocate Address (1=assign 16-bit short, 0=assign 0xFFFE per §7.5.2)
    let cases: &[(u8, bool, bool, &str)] = &[
        (
            0x8E,
            true,
            true,
            "FFD mains RxOn AllocAddr (typical Router)",
        ),
        (0x8A, true, true, "FFD battery RxOn AllocAddr"),
        (
            0x80,
            false,
            true,
            "RFD battery Sleepy AllocAddr (typical SED)",
        ),
        (
            0x88,
            false,
            true,
            "RFD battery RxOn AllocAddr (non-sleepy ED)",
        ),
        (0x8C, false, true, "RFD mains RxOn AllocAddr"),
        (0xCE, true, true, "FFD mains RxOn SecCap AllocAddr"),
        (0x8F, true, true, "FFD AltPanCoord mains RxOn AllocAddr"),
    ];

    let mut host = new_host(8);
    host.permit_join(120, 1_000_000);
    let mut now = 1_000_000u64;

    for (idx, &(cap, is_ffd, alloc_addr, label)) in cases.iter().enumerate() {
        let ieee = 0x0015_8D00_CC00_0000 + (idx as u64) + 1;
        let (short, status) = associate_device(&mut host, ieee, cap, (idx as u8) + 1, now);
        assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS, "{label}");
        if alloc_addr {
            assert!(
                short != 0x0000 && short < 0xFFF8,
                "{label}: assigned short 0x{short:04X} must be valid unicast"
            );
        }
        // Check sleepy tracking: RFD with RxOnWhenIdle=0 must be sleepy direct neighbor
        let rx_on = (cap & (1 << 3)) != 0;
        if !is_ffd && !rx_on {
            assert!(
                host.is_sleepy_direct_neighbor(short),
                "{label}: sleepy RFD must be tracked as sleepy direct neighbor"
            );
        }
        now += 10_000;
    }
}

#[test]
fn assoc_request_allocate_address_zero_assigns_0xfffe_per_ieee_802154_7_5_2() {
    // IEEE 802.15.4-2015 §7.5.2 / §6.4.1: If the Allocate Address field of the Capability
    // Information field is set to 0, the coordinator SHALL set the Short Address field of the
    // Association Response to 0xFFFE (extended-address-only association).
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let ieee = 0x0015_8D00_DD00_0001;
    // Capability = 0x00: RFD, battery, sleepy, Allocate Address = 0
    let (short, status) = associate_device(&mut host, ieee, 0x00, 1, 1_000_000);
    assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
    assert_eq!(
        short, 0xFFFE,
        "IEEE 802.15.4 §7.5.2: Allocate Address=0 must assign short address 0xFFFE"
    );
}

#[test]
fn assoc_request_annex_d4_table_d1_all_four_addressing_variants() {
    // Zigbee PRO R23.1 Annex D.4 Table D-1: ALL 4 addressing variants SHALL be recognized.
    #[allow(clippy::type_complexity)]
    let variants: &[(
        &str,
        bool,        // pan_id_compression
        Option<u16>, // dst_pan_id
        Addr,        // dst_addr
        Option<u16>, // src_pan_id
    )] = &[
        (
            "Table D-1 #1 (preferred): DstPAN=PAN, Dst=0x0000, SrcPAN=0xFFFF, pic=0",
            false,
            Some(TEST_PAN_ID),
            Addr::Short(COORD_SHORT),
            Some(0xFFFF),
        ),
        (
            "Table D-1 #2: DstPAN=PAN, Dst=0x0000, SrcPAN=omitted, pic=1",
            true,
            Some(TEST_PAN_ID),
            Addr::Short(COORD_SHORT),
            None,
        ),
        (
            "Table D-1 #3: DstPAN=PAN, Dst=0x0000, SrcPAN=PAN, pic=0",
            false,
            Some(TEST_PAN_ID),
            Addr::Short(COORD_SHORT),
            Some(TEST_PAN_ID),
        ),
        (
            "Table D-1 #4: DstPAN=None, Dst=None (PAN coord implicit), SrcPAN=0xFFFF, pic=0",
            false,
            None,
            Addr::None,
            Some(0xFFFF),
        ),
    ];

    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);

    for (idx, &(label, pic, dst_pan, dst_addr, src_pan)) in variants.iter().enumerate() {
        let ieee = 0x0015_8D00_D100_0000 + (idx as u64) + 1;
        let psdu = build_mac_psdu(
            FrameType::MacCommand,
            FrameVersion::Ieee2003,
            true,
            pic,
            (idx as u8) + 1,
            dst_pan,
            dst_addr,
            src_pan,
            Addr::Extended(ieee),
            &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
        );
        let ev = host
            .handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000 + (idx as u64) * 5_000)
            .unwrap_or_else(|e| panic!("{label}: failed with {e:?}"));
        match ev {
            HostEvent::AssociationResponded {
                device_ieee,
                status,
                ..
            } => {
                assert_eq!(device_ieee, ieee, "{label}");
                assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS, "{label}");
            }
            other => panic!("{label}: expected AssociationResponded, got {other:?}"),
        }
    }
}

#[test]
fn assoc_response_header_conforms_to_annex_d4_table_d3() {
    let mut host = new_host(2);
    host.permit_join(120, 1_000_000);
    let dev_ieee = 0x0015_8D00_D300_0001;
    let (assigned_short, status) = associate_device(&mut host, dev_ieee, 0x8E, 1, 1_000_000);
    assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);

    // Association Response must NOT be sent immediately before poll (IEEE 802.15.4 §6.4.1)
    assert!(
        drain_tx_psdus(&mut host, 1_000_000).is_empty(),
        "Association Response must be held for indirect poll"
    );

    // Poll with Data Request
    let poll_ev = host
        .handle_spinel_rx(&build_data_req_ext_rx(dev_ieee, 2), 1_050_000)
        .expect("DataReq must succeed");
    assert_eq!(
        poll_ev,
        HostEvent::IndirectPoll {
            device_ieee: dev_ieee,
            frame_sent: true,
        }
    );
    let txs = drain_tx_psdus(&mut host, 1_050_000);
    assert_eq!(txs.len(), 1);
    assert!(verify_ieee802154_fcs(&txs[0]));

    // Annex D.4 Table D-3: DstPAN=PAN, DstAddr=Ext(device), SrcAddr=Ext(coord), pic=1, ack=1
    let mac = parse_frame(&txs[0]).expect("AssocRsp must parse");
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::MacCommand);
    assert_eq!(mac.prefix.fcf.frame_version, FrameVersion::Ieee2003);
    assert!(mac.prefix.fcf.ack_request);
    assert!(mac.prefix.fcf.pan_id_compression);
    assert_eq!(mac.prefix.dst_pan_id, Some(TEST_PAN_ID));
    assert_eq!(mac.prefix.dst_addr, Addr::Extended(dev_ieee));
    assert_eq!(mac.prefix.src_pan_id, None);
    assert_eq!(mac.prefix.src_addr, Addr::Extended(COORD_IEEE));
    assert_eq!(mac.payload.len(), 4);
    assert_eq!(mac.payload[0], MAC_CMD_ASSOCIATION_RESPONSE);
    assert_eq!(
        u16::from_le_bytes([mac.payload[1], mac.payload[2]]),
        assigned_short
    );
    assert_eq!(mac.payload[3], MAC_ASSOC_STATUS_SUCCESS);
}

#[test]
fn assoc_request_permit_join_closed_returns_pan_access_denied_and_0xffff() {
    let mut host = new_host(4);
    // Permit-join is closed by default
    let dev_ieee = 0x0015_8D00_AA00_0001;
    let (short, status) = associate_device(&mut host, dev_ieee, 0x8E, 1, 1_000_000);
    assert_eq!(status, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED);
    assert_eq!(short, 0xFFFF);

    // Poll delivers the denied Association Response with valid FCS and FPB=0
    let _ = host
        .handle_spinel_rx(&build_data_req_ext_rx(dev_ieee, 2), 1_050_000)
        .unwrap();
    let txs = drain_tx_psdus(&mut host, 1_050_000);
    assert_eq!(txs.len(), 1);
    let mac = parse_frame(&txs[0]).expect("Denied AssocRsp must have valid FCS");
    assert!(
        !mac.prefix.fcf.frame_pending,
        "No follow-up frame after denied AssocRsp"
    );
    assert_eq!(
        mac.payload,
        &[
            MAC_CMD_ASSOCIATION_RESPONSE,
            0xFF,
            0xFF,
            MAC_ASSOC_STATUS_PAN_ACCESS_DENIED
        ]
    );
}

#[test]
fn assoc_request_end_device_capacity_zero_denies_rfd_but_allows_ffd() {
    let mut host = new_host(0); // MultiPAN default: 0 end devices
    host.permit_join(120, 1_000_000);

    // RFD (cap=0x80) -> PAN_AT_CAPACITY (0x01), short=0xFFFF
    let rfd_ieee = 0x0015_8D00_BB00_0001;
    let (rfd_short, rfd_status) = associate_device(&mut host, rfd_ieee, 0x80, 1, 1_000_000);
    assert_eq!(rfd_status, MAC_ASSOC_STATUS_PAN_AT_CAPACITY);
    assert_eq!(rfd_short, 0xFFFF);

    // FFD / Router (cap=0x8E) -> SUCCESS (0x00), valid short
    let ffd_ieee = 0x0015_8D00_BB00_0002;
    let (ffd_short, ffd_status) = associate_device(&mut host, ffd_ieee, 0x8E, 2, 1_010_000);
    assert_eq!(ffd_status, MAC_ASSOC_STATUS_SUCCESS);
    assert!(ffd_short != 0x0000 && ffd_short < 0xFFF8);
}

#[test]
fn assoc_request_end_device_capacity_exact_boundary() {
    let mut host = new_host(3);
    host.permit_join(120, 1_000_000);

    for i in 0..3u64 {
        let ieee = 0x0015_8D00_EE00_0001 + i;
        let (short, status) =
            associate_device(&mut host, ieee, 0x80, (i as u8) + 1, 1_000_000 + i * 5_000);
        assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS, "RFD #{i} must succeed");
        assert!(short != 0x0000 && short < 0xFFF8);
    }

    // 4th RFD must get PAN_AT_CAPACITY
    let ieee4 = 0x0015_8D00_EE00_0004;
    let (short4, status4) = associate_device(&mut host, ieee4, 0x80, 4, 1_020_000);
    assert_eq!(status4, MAC_ASSOC_STATUS_PAN_AT_CAPACITY);
    assert_eq!(short4, 0xFFFF);
}

#[test]
fn assoc_request_duplicate_retry_is_idempotent_and_preserves_short_addr() {
    let mut host = new_host(1); // Tight capacity = 1 to also verify no double-counting
    host.permit_join(120, 1_000_000);

    let ieee = 0x0015_8D00_FF00_0001;
    let (short1, st1) = associate_device(&mut host, ieee, 0x80, 1, 1_000_000);
    assert_eq!(st1, MAC_ASSOC_STATUS_SUCCESS);

    // Retry from same IEEE (e.g. missed MAC ACK)
    let (short2, st2) = associate_device(&mut host, ieee, 0x80, 2, 1_050_000);
    assert_eq!(st2, MAC_ASSOC_STATUS_SUCCESS);
    assert_eq!(
        short2, short1,
        "Duplicate Association Request retry must return the same short address"
    );
}

#[test]
fn assoc_response_fpb_bit_set_with_valid_recomputed_fcs_when_transport_key_follows() {
    // When Association succeeds, coordinator queues Association Response AND Transport-Key
    // in indirect_tx_queue (2 frames). Polling 1st frame MUST have FPB=1 (bit 4 of FCF byte 0)
    // AND a valid recomputed IEEE 802.15.4 FCS; polling 2nd frame MUST have FPB=0 AND valid FCS.
    let mut host = new_host(2);
    host.permit_join(120, 1_000_000);
    let dev_ieee = 0x0015_8D00_1234_5678;

    let (short_addr, status) = associate_device(&mut host, dev_ieee, 0x80, 1, 1_000_000);
    assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
    // Stage a follow-up Transport-Key frame in the indirect queue (as the TC does on AssociationResponded)
    let follow_up_psdu = build_mac_psdu(
        FrameType::Data,
        FrameVersion::Ieee2003,
        true,
        true,
        0x55,
        Some(TEST_PAN_ID),
        Addr::Short(short_addr),
        None,
        Addr::Short(COORD_SHORT),
        &[0xDE, 0xAD, 0xBE, 0xEF],
    );
    host.enqueue_assoc_transport_key_for_ieee(
        dev_ieee,
        short_addr,
        wrap_stream_raw(&follow_up_psdu),
        1_000_000,
    );
    let queued = host.indirect_tx_len(dev_ieee);
    assert!(
        queued >= 2,
        "Expected AssocRsp + Transport-Key queued (got {queued})"
    );

    // Poll #1: Association Response with FPB=1
    let _ = host
        .handle_spinel_rx(&build_data_req_ext_rx(dev_ieee, 2), 1_050_000)
        .unwrap();
    let txs1 = drain_tx_psdus(&mut host, 1_050_000);
    assert_eq!(txs1.len(), 1);
    assert!(
        verify_ieee802154_fcs(&txs1[0]),
        "FCS MUST be recomputed after setting FPB bit!"
    );
    assert_ne!(
        txs1[0][0] & (1 << 4),
        0,
        "FCF bit 4 (FPB) must be 1 when more frames queued"
    );
    let mac1 = parse_frame(&txs1[0]).unwrap();
    assert!(mac1.prefix.fcf.frame_pending);
    assert_eq!(mac1.payload[0], MAC_CMD_ASSOCIATION_RESPONSE);

    // Drain remaining frames until queue is empty; last frame MUST have FPB=0 and valid FCS
    let mut seq = 3u8;
    let mut last_fpb = true;
    while host.indirect_tx_len(dev_ieee) > 0 {
        let _ = host
            .handle_spinel_rx(
                &build_data_req_ext_rx(dev_ieee, seq),
                1_050_000 + u64::from(seq) * 10_000,
            )
            .unwrap();
        let txs = drain_tx_psdus(&mut host, 1_050_000 + u64::from(seq) * 10_000);
        assert_eq!(txs.len(), 1);
        assert!(verify_ieee802154_fcs(&txs[0]));
        let mac = parse_frame(&txs[0]).unwrap();
        last_fpb = mac.prefix.fcf.frame_pending;
        if host.indirect_tx_len(dev_ieee) > 0 {
            assert!(last_fpb, "FPB must be 1 while more frames remain");
        }
        seq += 1;
    }
    assert!(
        !last_fpb,
        "FPB must be 0 on the final queued indirect frame"
    );
}

#[test]
fn assoc_indirect_transaction_persistence_time_exact_boundary() {
    // IEEE 802.15.4-2015 Table 8-80: macTransactionPersistenceTime = 0x01F4 * 15.36 ms = 7,680,000 us.
    assert_eq!(MAC_TRANSACTION_PERSISTENCE_TIME_US, 7_680_000);

    // Case A: Poll 1 us BEFORE expiry -> still delivered
    let mut host_a = new_host(2);
    host_a.permit_join(120, 1_000_000);
    let ieee_a = 0x0015_8D00_7700_0001;
    let (_, st) = associate_device(&mut host_a, ieee_a, 0x80, 1, 1_000_000);
    assert_eq!(st, MAC_ASSOC_STATUS_SUCCESS);

    let t_before = 1_000_000 + MAC_TRANSACTION_PERSISTENCE_TIME_US - 1;
    let _ = drain_tx_psdus(&mut host_a, t_before);
    let ev = host_a
        .handle_spinel_rx(&build_data_req_ext_rx(ieee_a, 2), t_before)
        .unwrap();
    assert_eq!(
        ev,
        HostEvent::IndirectPoll {
            device_ieee: ieee_a,
            frame_sent: true,
        },
        "Indirect frame must still be deliverable 1 us before MAC_TRANSACTION_PERSISTENCE_TIME"
    );

    // Case B: Expire at/after MAC_TRANSACTION_PERSISTENCE_TIME_US -> purged
    let mut host_b = new_host(2);
    host_b.permit_join(120, 1_000_000);
    let ieee_b = 0x0015_8D00_7700_0002;
    let (_, st) = associate_device(&mut host_b, ieee_b, 0x80, 1, 1_000_000);
    assert_eq!(st, MAC_ASSOC_STATUS_SUCCESS);

    let t_after = 1_000_000 + MAC_TRANSACTION_PERSISTENCE_TIME_US + 1;
    let _ = host_b.expire_indirect_tx(t_after);
    assert_eq!(
        host_b.indirect_tx_len(ieee_b),
        0,
        "Indirect queue must be purged after MAC_TRANSACTION_PERSISTENCE_TIME"
    );
    let ev_after = host_b
        .handle_spinel_rx(&build_data_req_ext_rx(ieee_b, 2), t_after)
        .unwrap();
    assert_eq!(
        ev_after,
        HostEvent::IndirectPoll {
            device_ieee: ieee_b,
            frame_sent: false,
        }
    );
}

#[test]
fn assoc_request_short_or_missing_src_addr_rejected() {
    // IEEE 802.15.4-2015 §7.5.1: Source Addressing Mode SHALL be Extended (64-bit).
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);

    // Short src addr
    let psdu_short = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        1,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Short(0x1234),
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
    );
    let ev1 = host.handle_spinel_rx(&wrap_stream_raw(&psdu_short), 1_000_000);
    assert!(
        !matches!(ev1, Ok(HostEvent::AssociationResponded { .. })),
        "AssocReq with Short src addr must be rejected"
    );

    // Missing src addr
    let psdu_none = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        2,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::None,
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
    );
    let ev2 = host.handle_spinel_rx(&wrap_stream_raw(&psdu_none), 1_010_000);
    assert!(
        !matches!(ev2, Ok(HostEvent::AssociationResponded { .. })),
        "AssocReq with Addr::None src addr must be rejected"
    );
}

#[test]
fn assoc_request_wrong_pan_id_ignored() {
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);
    let dev_ieee = 0x0015_8D00_9900_0001;
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        false,
        1,
        Some(TEST_PAN_ID ^ 0x00FF), // wrong PAN ID
        Addr::Short(COORD_SHORT),
        Some(0xFFFF),
        Addr::Extended(dev_ieee),
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
    );
    let ev = host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000);
    assert!(
        !matches!(ev, Ok(HostEvent::AssociationResponded { .. })),
        "AssocReq to wrong PAN ID must be ignored"
    );
    assert_eq!(host.indirect_tx_len(dev_ieee), 0);
}

// ============================================================================
// SECTION 4: MAC Data Request (0x04) & Indirect Polling
// ============================================================================

#[test]
fn data_request_short_and_extended_src_addr_both_deliver_indirect_frames() {
    let mut host = new_host(2);
    host.permit_join(120, 1_000_000);
    let dev_ieee = 0x0015_8D00_4400_0001;
    let (short_addr, status) = associate_device(&mut host, dev_ieee, 0x80, 1, 1_000_000);
    assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);

    // Drain initial join frames using extended address
    let mut seq = 2u8;
    while host.indirect_tx_len(dev_ieee) > 0 {
        let ev = host
            .handle_spinel_rx(&build_data_req_ext_rx(dev_ieee, seq), 1_050_000)
            .unwrap();
        assert_eq!(
            ev,
            HostEvent::IndirectPoll {
                device_ieee: dev_ieee,
                frame_sent: true,
            }
        );
        let _ = drain_tx_psdus(&mut host, 1_050_000);
        seq += 1;
    }

    // Now enqueue a frame and poll via 16-bit SHORT address
    let dummy_psdu = build_mac_psdu(
        FrameType::Data,
        FrameVersion::Ieee2003,
        true,
        true,
        0x22,
        Some(TEST_PAN_ID),
        Addr::Short(short_addr),
        None,
        Addr::Short(COORD_SHORT),
        &[0xAA, 0xBB, 0xCC],
    );
    host.enqueue_indirect_tx_at(dev_ieee, dummy_psdu.clone(), 1_100_000);
    assert_eq!(host.indirect_tx_len(dev_ieee), 1);

    let ev_short = host
        .handle_spinel_rx(&build_data_req_short_rx(short_addr, seq), 1_150_000)
        .unwrap();
    assert_eq!(
        ev_short,
        HostEvent::IndirectPoll {
            device_ieee: dev_ieee,
            frame_sent: true,
        }
    );
    let txs = drain_tx_psdus(&mut host, 1_150_000);
    assert_eq!(txs.len(), 1);
    assert!(verify_ieee802154_fcs(&txs[0]));
    assert_eq!(parse_frame(&txs[0]).unwrap().payload, &[0xAA, 0xBB, 0xCC]);
    assert_eq!(host.indirect_tx_len(dev_ieee), 0);
}

#[test]
fn data_request_annex_d4_table_d2_all_four_addressing_variants() {
    // Zigbee PRO R23.1 Annex D.4 Table D-2: all 4 addressing variants for Data Request
    #[allow(clippy::type_complexity)]
    let variants: &[(&str, bool, Option<u16>, Addr, Option<u16>)] = &[
        (
            "Table D-2 #1: DstPAN=PAN, Dst=0x0000, SrcPAN=0xFFFF, pic=0",
            false,
            Some(TEST_PAN_ID),
            Addr::Short(COORD_SHORT),
            Some(0xFFFF),
        ),
        (
            "Table D-2 #2: DstPAN=PAN, Dst=0x0000, SrcPAN=omitted, pic=1",
            true,
            Some(TEST_PAN_ID),
            Addr::Short(COORD_SHORT),
            None,
        ),
        (
            "Table D-2 #3: DstPAN=PAN, Dst=0x0000, SrcPAN=PAN, pic=0",
            false,
            Some(TEST_PAN_ID),
            Addr::Short(COORD_SHORT),
            Some(TEST_PAN_ID),
        ),
        (
            "Table D-2 #4: DstPAN=None, Dst=None (PAN coord implicit), SrcPAN=PAN, pic=0",
            false,
            None,
            Addr::None,
            Some(TEST_PAN_ID),
        ),
    ];

    let mut host = new_host(2);
    host.permit_join(120, 1_000_000);
    let dev_ieee = 0x0015_8D00_D200_0001;
    let (_, st) = associate_device(&mut host, dev_ieee, 0x80, 1, 1_000_000);
    assert_eq!(st, MAC_ASSOC_STATUS_SUCCESS);
    // Drain initial frames
    while host.indirect_tx_len(dev_ieee) > 0 {
        let _ = host
            .handle_spinel_rx(&build_data_req_ext_rx(dev_ieee, 2), 1_010_000)
            .unwrap();
        let _ = drain_tx_psdus(&mut host, 1_010_000);
    }

    for (idx, &(label, pic, dst_pan, dst_addr, src_pan)) in variants.iter().enumerate() {
        let t = 1_100_000 + (idx as u64) * 10_000;
        let frame = build_mac_psdu(
            FrameType::Data,
            FrameVersion::Ieee2003,
            true,
            true,
            (idx as u8) + 10,
            Some(TEST_PAN_ID),
            Addr::Extended(dev_ieee),
            None,
            Addr::Extended(COORD_IEEE),
            &[idx as u8],
        );
        host.enqueue_indirect_tx_at(dev_ieee, frame, t);

        let poll_psdu = build_mac_psdu(
            FrameType::MacCommand,
            FrameVersion::Ieee2003,
            true,
            pic,
            (idx as u8) + 20,
            dst_pan,
            dst_addr,
            src_pan,
            Addr::Extended(dev_ieee),
            &[MAC_CMD_DATA_REQUEST],
        );
        let ev = host
            .handle_spinel_rx(&wrap_stream_raw(&poll_psdu), t + 1_000)
            .unwrap_or_else(|e| panic!("{label}: failed with {e:?}"));
        assert_eq!(
            ev,
            HostEvent::IndirectPoll {
                device_ieee: dev_ieee,
                frame_sent: true,
            },
            "{label}: must deliver queued frame"
        );
        assert_eq!(drain_tx_psdus(&mut host, t + 1_000).len(), 1, "{label}");
    }
}

#[test]
fn data_request_fpb_bit_1_while_more_queued_and_0_on_final_frame() {
    let mut host = new_host(2);
    let dev_ieee = 0x0015_8D00_4500_0001;
    let t0 = 1_000_000u64;

    // Enqueue 3 frames (all originally built with frame_pending=false)
    for i in 0..3u8 {
        let f = build_mac_psdu(
            FrameType::Data,
            FrameVersion::Ieee2003,
            true,
            true,
            i + 1,
            Some(TEST_PAN_ID),
            Addr::Extended(dev_ieee),
            None,
            Addr::Extended(COORD_IEEE),
            &[0xF0 + i],
        );
        host.enqueue_indirect_tx_at(dev_ieee, f, t0);
    }
    assert_eq!(host.indirect_tx_len(dev_ieee), 3);

    let expected_fpb = [true, true, false];
    for (idx, &exp_fpb) in expected_fpb.iter().enumerate() {
        let ev = host
            .handle_spinel_rx(
                &build_data_req_ext_rx(dev_ieee, (idx as u8) + 1),
                t0 + 10_000,
            )
            .unwrap();
        assert_eq!(
            ev,
            HostEvent::IndirectPoll {
                device_ieee: dev_ieee,
                frame_sent: true,
            }
        );
        let txs = drain_tx_psdus(&mut host, t0 + 10_000);
        assert_eq!(txs.len(), 1);
        assert!(
            verify_ieee802154_fcs(&txs[0]),
            "Frame #{idx} FCS must be valid"
        );
        let parsed = parse_frame(&txs[0]).unwrap();
        assert_eq!(
            parsed.prefix.fcf.frame_pending, exp_fpb,
            "Frame #{idx}: FPB must be {exp_fpb}"
        );
        assert_eq!(parsed.payload, &[0xF0 + (idx as u8)]);
    }

    // 4th poll: empty queue -> frame_sent = false, 0 TX
    let ev4 = host
        .handle_spinel_rx(&build_data_req_ext_rx(dev_ieee, 10), t0 + 20_000)
        .unwrap();
    assert_eq!(
        ev4,
        HostEvent::IndirectPoll {
            device_ieee: dev_ieee,
            frame_sent: false,
        }
    );
    assert!(drain_tx_psdus(&mut host, t0 + 20_000).is_empty());
}

#[test]
fn data_request_unknown_device_short_and_extended_safe_noop() {
    let mut host = new_host(2);

    // Unknown short address
    let ev_short = host
        .handle_spinel_rx(&build_data_req_short_rx(0x5555, 1), 1_000_000)
        .unwrap();
    assert!(
        matches!(
            ev_short,
            HostEvent::IgnoredMacFrame(_)
                | HostEvent::IndirectPoll {
                    frame_sent: false,
                    ..
                }
        ),
        "Unknown short addr Data Request must be a safe no-op, got {ev_short:?}"
    );
    assert!(drain_tx_psdus(&mut host, 1_000_000).is_empty());

    // Unknown extended address
    let unk_ieee = 0x0015_8D00_9999_9999;
    let ev_ext = host
        .handle_spinel_rx(&build_data_req_ext_rx(unk_ieee, 2), 1_010_000)
        .unwrap();
    assert!(
        matches!(
            ev_ext,
            HostEvent::IgnoredMacFrame(_)
                | HostEvent::IndirectPoll {
                    frame_sent: false,
                    ..
                }
        ),
        "Unknown extended addr Data Request must be a safe no-op, got {ev_ext:?}"
    );
    assert!(drain_tx_psdus(&mut host, 1_010_000).is_empty());
}

#[test]
fn data_request_aged_out_sed_child_receives_nwk_leave_with_rejoin() {
    // Zigbee PRO R23.1 §3.6.10.4.1: When an aged-out direct SED polls via MAC Data Request,
    // parent sends NWK Leave(request=1, rejoin=1, remove_children=0).
    let mut host = new_host(2);
    host.set_tc_require_key_exchange(false);
    host.permit_join(120, 1_000_000);
    let dev_ieee = 0x0015_8D00_6600_0001;
    let (short_addr, st) = associate_device(&mut host, dev_ieee, 0x80, 1, 1_000_000);
    assert_eq!(st, MAC_ASSOC_STATUS_SUCCESS);

    // Drain join indirect queue
    let mut seq = 2u8;
    while host.indirect_tx_len(dev_ieee) > 0 {
        let _ = host
            .handle_spinel_rx(&build_data_req_ext_rx(dev_ieee, seq), 1_050_000)
            .unwrap();
        let _ = drain_tx_psdus(&mut host, 1_050_000);
        seq += 1;
    }

    // Complete SED child registration via NWK-secured End_Device_Timeout_Req (index 0 = 10 s)
    let ed_req_payload = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 0, // 10 seconds
        end_device_config: 0,
    });
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::command_secured(),
        dst_addr: COORD_SHORT,
        src_addr: short_addr,
        radius: 1,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(1, dev_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &ed_req_payload, &TEST_NWK_KEY).unwrap();
    let ed_req_psdu = build_mac_psdu(
        FrameType::Data,
        FrameVersion::Ieee2003,
        true,
        true,
        seq,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Short(short_addr),
        &enc_nwk,
    );
    let _ = host
        .handle_spinel_rx(&wrap_stream_raw(&ed_req_psdu), 1_100_000)
        .expect("End_Device_Timeout_Req must be accepted");
    seq += 1;
    // Drain End_Device_Timeout_Rsp via Data Request
    let _ = host
        .handle_spinel_rx(&build_data_req_short_rx(short_addr, seq), 1_110_000)
        .unwrap();
    let _ = drain_tx_psdus(&mut host, 1_110_000);
    seq += 1;

    // Advance clock past the negotiated 10 s child aging timeout (15 s elapsed)
    let t_aged = 1_110_000 + 15_000_000u64;
    let _ = drain_tx_psdus(&mut host, t_aged);

    // Aged-out child polls via short address
    let _ = host
        .handle_spinel_rx(&build_data_req_short_rx(short_addr, seq), t_aged + 1_000)
        .unwrap();
    let mut txs = drain_tx_psdus(&mut host, t_aged + 1_000);
    if txs.is_empty() {
        // Some implementations enqueue Leave on 1st poll and deliver on 2nd poll
        let _ = host
            .handle_spinel_rx(
                &build_data_req_short_rx(short_addr, seq + 1),
                t_aged + 2_000,
            )
            .unwrap();
        txs = drain_tx_psdus(&mut host, t_aged + 2_000);
    }
    assert!(
        !txs.is_empty(),
        "Aged-out SED polling must receive NWK Leave(rejoin=1)"
    );
    let mac = parse_frame(&txs[0]).expect("Leave MAC frame must parse");
    let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
        .expect("Leave NWK frame must decrypt");
    let leave = parse_leave_cmd(&nwk.payload).expect("Must be NWK Leave command");
    assert!(leave.request, "Leave request bit must be 1");
    assert!(leave.rejoin, "Leave rejoin bit must be 1");
    assert!(
        !leave.remove_children,
        "Leave remove_children bit must be 0"
    );
}

#[test]
fn data_request_indirect_queue_per_device_capacity_bound_no_panic() {
    let mut host = new_host(2);
    let dev_ieee = 0x0015_8D00_8800_0001;
    let t0 = 1_000_000u64;

    for i in 0..(MAX_INDIRECT_TX_PER_DEVICE + 4) {
        let f = build_mac_psdu(
            FrameType::Data,
            FrameVersion::Ieee2003,
            true,
            true,
            (i as u8) + 1,
            Some(TEST_PAN_ID),
            Addr::Extended(dev_ieee),
            None,
            Addr::Extended(COORD_IEEE),
            &[i as u8],
        );
        host.enqueue_indirect_tx_at(dev_ieee, f, t0);
    }
    assert!(
        host.indirect_tx_len(dev_ieee) <= MAX_INDIRECT_TX_PER_DEVICE,
        "Per-device indirect queue must be bounded by MAX_INDIRECT_TX_PER_DEVICE"
    );
}

#[test]
fn data_request_wrong_pan_id_does_not_drain_indirect_queue() {
    let mut host = new_host(2);
    let dev_ieee = 0x0015_8D00_8900_0001;
    let f = build_mac_psdu(
        FrameType::Data,
        FrameVersion::Ieee2003,
        true,
        true,
        1,
        Some(TEST_PAN_ID),
        Addr::Extended(dev_ieee),
        None,
        Addr::Extended(COORD_IEEE),
        &[0x42],
    );
    host.enqueue_indirect_tx_at(dev_ieee, f, 1_000_000);
    assert_eq!(host.indirect_tx_len(dev_ieee), 1);

    let wrong_pan_poll = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        2,
        Some(TEST_PAN_ID ^ 0x0100), // wrong PAN ID
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(dev_ieee),
        &[MAC_CMD_DATA_REQUEST],
    );
    let _ = host.handle_spinel_rx(&wrap_stream_raw(&wrong_pan_poll), 1_010_000);
    assert_eq!(
        host.indirect_tx_len(dev_ieee),
        1,
        "Data Request with wrong PAN ID must NOT drain the coordinator's indirect queue"
    );
    assert!(drain_tx_psdus(&mut host, 1_010_000).is_empty());
}

// ============================================================================
// SECTION 5: MAC Orphan Notification (0x06), Coordinator Realignment (0x08),
//            Disassociation Notification (0x03)
// ============================================================================

#[test]
fn orphan_notification_known_child_emits_coord_realignment_frame_version_0() {
    // IEEE 802.15.4-2015 §7.5.6 & §7.5.8 + Zigbee PRO R23.1 Annex D.6:
    // Coordinator Realignment MUST use Frame Version 0 (8-byte payload, no Channel Page byte).
    let mut host = new_host(2);
    host.permit_join(120, 1_000_000);
    let child_ieee = 0x0015_8D00_0600_0001;
    let (child_short, st) = associate_device(&mut host, child_ieee, 0x80, 1, 1_000_000);
    assert_eq!(st, MAC_ASSOC_STATUS_SUCCESS);

    let ev = host
        .handle_spinel_rx(&build_orphan_notification_rx(child_ieee, 2), 1_100_000)
        .expect("Orphan Notification must succeed");
    assert_eq!(
        ev,
        HostEvent::OrphanRealigned {
            device_ieee: child_ieee,
            short_addr: child_short,
        }
    );

    let txs = drain_tx_psdus(&mut host, 1_100_000);
    assert_eq!(txs.len(), 1, "Must emit exactly 1 Coordinator Realignment");
    assert!(verify_ieee802154_fcs(&txs[0]));

    let mac = parse_frame(&txs[0]).expect("Coordinator Realignment must parse");
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::MacCommand);
    assert_eq!(
        mac.prefix.fcf.frame_version,
        FrameVersion::Ieee2003,
        "Annex D.6: Coordinator Realignment SHALL always have Frame Version 0"
    );
    assert!(mac.prefix.fcf.ack_request);
    assert!(!mac.prefix.fcf.security_enabled);
    assert!(!mac.prefix.fcf.pan_id_compression);
    assert_eq!(mac.prefix.dst_pan_id, Some(0xFFFF));
    assert_eq!(mac.prefix.dst_addr, Addr::Extended(child_ieee));
    assert_eq!(mac.prefix.src_pan_id, Some(TEST_PAN_ID));
    assert_eq!(mac.prefix.src_addr, Addr::Extended(COORD_IEEE));

    // Exact 8-byte Frame Version 0 Coordinator Realignment payload:
    // [0] CmdId = 0x08
    // [1..3] PAN ID (LE)
    // [3..5] Coordinator Short Addr = 0x0000 (LE)
    // [5] Channel
    // [6..8] Short Addr (LE)
    assert_eq!(
        mac.payload.len(),
        8,
        "Frame Version 0 Realignment payload must be 8 bytes"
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
    assert_eq!(
        u16::from_le_bytes([mac.payload[6], mac.payload[7]]),
        child_short
    );
}

#[test]
fn orphan_notification_unknown_device_ignored() {
    let mut host = new_host(2);
    let unk_ieee = 0x0015_8D00_0699_9999;
    let ev = host.handle_spinel_rx(&build_orphan_notification_rx(unk_ieee, 1), 1_000_000);
    assert!(
        !matches!(ev, Ok(HostEvent::OrphanRealigned { .. })),
        "Unknown device must not receive Coordinator Realignment"
    );
    assert!(drain_tx_psdus(&mut host, 1_000_000).is_empty());
}

#[test]
fn orphan_notification_non_extended_src_addr_ignored() {
    let mut host = new_host(2);
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        false,
        1,
        Some(0xFFFF),
        Addr::Short(0xFFFF),
        Some(0xFFFF),
        Addr::Short(0x1234),
        &[MAC_CMD_ORPHAN_NOTIFICATION],
    );
    let ev = host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000);
    assert!(!matches!(ev, Ok(HostEvent::OrphanRealigned { .. })));
    assert!(drain_tx_psdus(&mut host, 1_000_000).is_empty());
}

#[test]
fn orphan_notification_reflects_updated_channel() {
    let mut host = new_host(2);
    host.permit_join(120, 1_000_000);
    let child_ieee = 0x0015_8D00_0600_0002;
    let (_, st) = associate_device(&mut host, child_ieee, 0x80, 1, 1_000_000);
    assert_eq!(st, MAC_ASSOC_STATUS_SUCCESS);

    host.set_channel(25);
    let _ = host
        .handle_spinel_rx(&build_orphan_notification_rx(child_ieee, 2), 1_100_000)
        .unwrap();
    let txs = drain_tx_psdus(&mut host, 1_100_000);
    assert_eq!(txs.len(), 1);
    let mac = parse_frame(&txs[0]).unwrap();
    assert_eq!(
        mac.payload[5], 25,
        "Realignment must advertise updated channel 25"
    );
}

#[test]
fn disassociation_notification_removes_child_when_enabled_and_frees_capacity() {
    let mut host = new_host(1);
    host.set_allow_unauthenticated_mac_disassoc(true);
    host.permit_join(120, 1_000_000);

    let child1 = 0x0015_8D00_0300_0001;
    let (short1, st1) = associate_device(&mut host, child1, 0x80, 1, 1_000_000);
    assert_eq!(st1, MAC_ASSOC_STATUS_SUCCESS);

    // Disassociation Notification reason = 0x02 (device wishes to leave PAN, IEEE 802.15.4 Table 7-51)
    let ev = host
        .handle_spinel_rx(&build_disassoc_rx(child1, 0x02, 2), 1_050_000)
        .expect("Disassoc must succeed");
    assert_eq!(
        ev,
        HostEvent::Disassociated {
            device_ieee: child1,
            short_addr: Some(short1),
            reason: 0x02,
        }
    );

    // Child slot freed: a 2nd RFD can now associate even though max_ed_children == 1
    let child2 = 0x0015_8D00_0300_0002;
    let (_, st2) = associate_device(&mut host, child2, 0x80, 3, 1_060_000);
    assert_eq!(st2, MAC_ASSOC_STATUS_SUCCESS);

    // Former child1 sending Orphan Notification must no longer be recognized
    let ev_orphan = host.handle_spinel_rx(&build_orphan_notification_rx(child1, 4), 1_070_000);
    assert!(!matches!(ev_orphan, Ok(HostEvent::OrphanRealigned { .. })));
}

#[test]
fn disassociation_notification_blocked_by_default_anti_spoofing_policy() {
    let mut host = new_host(1);
    // Default: allow_unauthenticated_mac_disassoc == false
    host.permit_join(120, 1_000_000);
    let child1 = 0x0015_8D00_0300_0010;
    let (short1, st1) = associate_device(&mut host, child1, 0x80, 1, 1_000_000);
    assert_eq!(st1, MAC_ASSOC_STATUS_SUCCESS);

    // Spoofed unauthenticated Disassociation Notification must NOT evict child1
    let ev = host.handle_spinel_rx(&build_disassoc_rx(child1, 0x02, 2), 1_050_000);
    assert!(!matches!(ev, Ok(HostEvent::Disassociated { .. })));
    assert_eq!(host.ieee_to_short(child1), Some(short1));
}

#[test]
fn disassociation_notification_truncated_payload_rejected() {
    let mut host = new_host(2);
    host.set_allow_unauthenticated_mac_disassoc(true);
    host.permit_join(120, 1_000_000);
    let child1 = 0x0015_8D00_0300_0020;
    let (short1, _) = associate_device(&mut host, child1, 0x80, 1, 1_000_000);

    // Truncated 1-byte payload (missing Disassociation Reason byte)
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        true,
        true,
        2,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(child1),
        &[MAC_CMD_DISASSOCIATION_NOTIFICATION],
    );
    let ev = host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_050_000);
    assert!(!matches!(ev, Ok(HostEvent::Disassociated { .. })));
    assert_eq!(host.ieee_to_short(child1), Some(short1));
}

// ============================================================================
// SECTION 6: Edge-of-Edge-Cases & Adversarial Robustness
// ============================================================================

#[test]
fn mac_tx_sequence_number_wraps_cleanly_fe_ff_00_01() {
    let mut host = new_host(0);
    let mut now = 1_000_000u64;
    let mut seqs = Vec::with_capacity(260);

    for i in 0..260u16 {
        let _ = host
            .handle_spinel_rx(&build_beacon_request_rx((i & 0xFF) as u8), now)
            .expect("BeaconRequest must succeed");
        let txs = drain_tx_psdus(&mut host, now);
        assert_eq!(txs.len(), 1);
        let mac = parse_frame(&txs[0]).expect("Beacon must parse");
        seqs.push(mac.prefix.seq_num.expect("Beacon must have DSN"));
        now += BEACON_COOLDOWN_CLOSED_US + 1_000;
    }

    // Verify monotonic wrapping by +1 mod 256 and that 0xFE -> 0xFF -> 0x00 -> 0x01 occurred
    for w in seqs.windows(2) {
        assert_eq!(
            w[1],
            w[0].wrapping_add(1),
            "MAC DSN must increment mod 256: {} -> {}",
            w[0],
            w[1]
        );
    }
    let has_wrap = seqs.windows(4).any(|w| w == [0xFE, 0xFF, 0x00, 0x01]);
    assert!(
        has_wrap,
        "Sequence numbers must wrap cleanly across 0xFE->0xFF->0x00->0x01"
    );
}

#[test]
fn mac_reserved_and_unsupported_command_ids_ignored_without_panic() {
    let mut host = new_host(2);
    host.permit_join(120, 1_000_000);
    let mut now = 1_000_000u64;

    // 0x00 (reserved), 0x05 (PAN ID Conflict), 0x09 (GTS Request), 0x0A..=0xFF (reserved)
    let reserved_ids: Vec<u8> = [0x00u8, 0x05, 0x09]
        .into_iter()
        .chain(0x0Au8..=0xFF)
        .collect();

    for cmd_id in reserved_ids {
        let psdu = build_mac_psdu(
            FrameType::MacCommand,
            FrameVersion::Ieee2003,
            false,
            true,
            cmd_id,
            Some(TEST_PAN_ID),
            Addr::Short(COORD_SHORT),
            None,
            Addr::Extended(0x0015_8D00_AA00_0001),
            &[cmd_id, 0x00, 0x00, 0x00],
        );
        let _ = host.handle_spinel_rx(&wrap_stream_raw(&psdu), now);
        assert!(
            drain_tx_psdus(&mut host, now).is_empty(),
            "Reserved/unsupported MAC command 0x{cmd_id:02X} must not trigger TX"
        );
        now += 1_000;
    }
}

#[test]
fn mac_empty_command_payload_0_bytes_safely_rejected() {
    let mut host = new_host(2);
    let psdu = build_mac_psdu(
        FrameType::MacCommand,
        FrameVersion::Ieee2003,
        false,
        true,
        1,
        Some(TEST_PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(0x0015_8D00_0000_0001),
        &[], // 0-byte MAC command payload!
    );
    let _ = host.handle_spinel_rx(&wrap_stream_raw(&psdu), 1_000_000);
    assert!(drain_tx_psdus(&mut host, 1_000_000).is_empty());
}

#[test]
fn mac_malformed_command_lengths_0_to_min_minus_1() {
    let mut host = new_host(2);
    host.set_allow_unauthenticated_mac_disassoc(true);
    host.permit_join(120, 1_000_000);
    let dev_ieee = 0x0015_8D00_5500_0001;

    // (cmd_id, min_valid_len)
    let cmds: &[(u8, usize)] = &[
        (MAC_CMD_ASSOCIATION_REQUEST, 2),
        (MAC_CMD_ASSOCIATION_RESPONSE, 4),
        (MAC_CMD_DISASSOCIATION_NOTIFICATION, 2),
        (MAC_CMD_COORDINATOR_REALIGNMENT, 8),
    ];

    let mut now = 1_000_000u64;
    for &(cmd_id, min_len) in cmds {
        for bad_len in 1..min_len {
            let mut payload = vec![0u8; bad_len];
            payload[0] = cmd_id;
            let psdu = build_mac_psdu(
                FrameType::MacCommand,
                FrameVersion::Ieee2003,
                true,
                true,
                bad_len as u8,
                Some(TEST_PAN_ID),
                Addr::Short(COORD_SHORT),
                None,
                Addr::Extended(dev_ieee),
                &payload,
            );
            let ev = host.handle_spinel_rx(&wrap_stream_raw(&psdu), now);
            assert!(
                !matches!(
                    ev,
                    Ok(HostEvent::AssociationResponded { .. })
                        | Ok(HostEvent::Disassociated { .. })
                        | Ok(HostEvent::OrphanRealigned { .. })
                ),
                "Malformed cmd 0x{cmd_id:02X} len={bad_len} (<{min_len}) must not succeed"
            );
            assert!(drain_tx_psdus(&mut host, now).is_empty());
            now += 1_000;
        }
    }
}

#[test]
fn mac_special_short_addresses_0x0000_0xfffe_0xffff_collisions() {
    let mut host = new_host(4);
    host.permit_join(120, 1_000_000);

    // Associate a real child so tables are non-empty
    let real_ieee = 0x0015_8D00_7000_0001;
    let (real_short, st) = associate_device(&mut host, real_ieee, 0x80, 1, 1_000_000);
    assert_eq!(st, MAC_ASSOC_STATUS_SUCCESS);
    assert!(
        real_short != 0x0000 && real_short < 0xFFF8,
        "Assigned short 0x{real_short:04X} must not collide with 0x0000 or 0xFFF8..=0xFFFF"
    );

    // Polling with special short addresses (0x0000, 0xFFFE, 0xFFFF) must NEVER drain real_ieee's queue
    let q_before = host.indirect_tx_len(real_ieee);
    assert!(q_before >= 1);

    for (i, &special) in [0x0000u16, 0xFFFE, 0xFFFF].iter().enumerate() {
        let ev = host
            .handle_spinel_rx(&build_data_req_short_rx(special, (i as u8) + 2), 1_010_000)
            .unwrap();
        assert!(
            matches!(
                ev,
                HostEvent::IgnoredMacFrame(_)
                    | HostEvent::IndirectPoll {
                        frame_sent: false,
                        ..
                    }
            ),
            "Special short address 0x{special:04X} must not match any child, got {ev:?}"
        );
        assert!(drain_tx_psdus(&mut host, 1_010_000).is_empty());
    }
    assert_eq!(
        host.indirect_tx_len(real_ieee),
        q_before,
        "Real child's indirect queue must be untouched"
    );
}

#[test]
fn mac_wrong_pan_id_matrix_all_unicast_commands_ignored() {
    let mut host = new_host(2);
    host.set_allow_unauthenticated_mac_disassoc(true);
    host.permit_join(120, 1_000_000);

    let child = 0x0015_8D00_6100_0001;
    let (short, _) = associate_device(&mut host, child, 0x80, 1, 1_000_000);
    let q_before = host.indirect_tx_len(child);

    for &wrong_pan in &[0x0000u16, TEST_PAN_ID ^ 0x0001, 0xFFFE] {
        // AssocReq to wrong PAN
        let p1 = build_mac_psdu(
            FrameType::MacCommand,
            FrameVersion::Ieee2003,
            true,
            false,
            10,
            Some(wrong_pan),
            Addr::Short(COORD_SHORT),
            Some(0xFFFF),
            Addr::Extended(0x0015_8D00_6100_0099),
            &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
        );
        let ev1 = host.handle_spinel_rx(&wrap_stream_raw(&p1), 1_010_000);
        assert!(!matches!(ev1, Ok(HostEvent::AssociationResponded { .. })));

        // DataReq to wrong PAN
        let p2 = build_mac_psdu(
            FrameType::MacCommand,
            FrameVersion::Ieee2003,
            true,
            true,
            11,
            Some(wrong_pan),
            Addr::Short(COORD_SHORT),
            None,
            Addr::Extended(child),
            &[MAC_CMD_DATA_REQUEST],
        );
        let _ = host.handle_spinel_rx(&wrap_stream_raw(&p2), 1_020_000);
        assert_eq!(host.indirect_tx_len(child), q_before);

        // Disassoc to wrong PAN
        let p3 = build_mac_psdu(
            FrameType::MacCommand,
            FrameVersion::Ieee2003,
            true,
            true,
            12,
            Some(wrong_pan),
            Addr::Short(COORD_SHORT),
            None,
            Addr::Extended(child),
            &[MAC_CMD_DISASSOCIATION_NOTIFICATION, 0x02],
        );
        let ev3 = host.handle_spinel_rx(&wrap_stream_raw(&p3), 1_030_000);
        assert!(!matches!(ev3, Ok(HostEvent::Disassociated { .. })));
        assert_eq!(host.ieee_to_short(child), Some(short));
    }
}

#[test]
fn mac_incoming_ack_and_beacon_frames_handled_gracefully() {
    let mut host = new_host(0);

    // Incoming 5-byte Imm-ACK
    let ack = build_imm_ack(0x42, false);
    let _ = host.handle_spinel_rx(&wrap_stream_raw(&ack), 1_000_000);
    assert!(drain_tx_psdus(&mut host, 1_000_000).is_empty());

    // Incoming Beacon from another router
    let zb_payload = encode_zigbee_beacon_payload(&ZigbeeBeaconPayload::for_coordinator(
        0xDEAD_BEEF_CAFE_BABE,
        0,
        0,
        0,
    ));
    let mut beacon_body = vec![0xFF, 0xCF, 0x00, 0x00];
    beacon_body.extend_from_slice(&zb_payload);
    let beacon_psdu = build_mac_psdu(
        FrameType::Beacon,
        FrameVersion::Ieee2003,
        false,
        false,
        0x11,
        None,
        Addr::None,
        Some(0x2222),
        Addr::Short(0x1000),
        &beacon_body,
    );
    let _ = host.handle_spinel_rx(&wrap_stream_raw(&beacon_psdu), 1_010_000);
    assert!(drain_tx_psdus(&mut host, 1_010_000).is_empty());
}

#[test]
fn mac_corrupted_fcs_rejected_at_host_boundary_with_no_side_effects() {
    let mut host = new_host(2);
    host.permit_join(120, 1_000_000);

    let mut bad_psdu = build_mac_psdu(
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
    // Flip 1 bit in FCS
    let last = bad_psdu.len() - 1;
    bad_psdu[last] ^= 0x01;

    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&bad_psdu), 1_000_000),
        Err(HostError::Frame(FrameError::InvalidFcs))
    );
    assert!(drain_tx_psdus(&mut host, 1_000_000).is_empty());
}

#[test]
fn mac_oversized_128_byte_psdu_rejected_at_host_boundary() {
    let mut host = new_host(0);
    let oversized = vec![0x41u8; 128];
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&oversized), 1_000_000),
        Err(HostError::Frame(FrameError::TooLong))
    );
    assert!(drain_tx_psdus(&mut host, 1_000_000).is_empty());
}

#[test]
fn mac_zero_length_psdu_rejected_at_host_boundary() {
    let mut host = new_host(0);
    assert_eq!(
        host.handle_spinel_rx(&wrap_stream_raw(&[]), 1_000_000),
        Err(HostError::Frame(FrameError::TooShort))
    );
}
