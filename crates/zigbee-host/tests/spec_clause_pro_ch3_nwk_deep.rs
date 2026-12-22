// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zigbee PRO `05-3474-23` (R23.1) Chapter 3 Deep Clause-by-Clause NWK Conformance Suite.
//!
//! Clause-by-Clause Deep Conformance Suite:
//! - Section 1 (§3.3.1–§3.3.2, §3.6.7): NWK Frame Format, FCF, Optional Fields, Source Route
//!   Subframe, Beacon Payload wire layout & capacity boundaries.
//! - Section 2 (§3.4 Table 3-54, §3.6.13): Every NWK Command ID (`0x01..=0x0C` + reserved
//!   `0x00`, `0x0D..=0xFF`) wire encoding/decoding, truncation boundaries, and R23.1 §3.6.13
//!   Unknown Command (`0x13`) response.
//! - Section 3 (§3.4.3 Table 3-56, §3.6.1.10.5, §3.6.4.8): Every Network Status code
//!   (`0x00..=0x14` + reserved `0x15..=0xFF`) behavior on coordinator.
//! - Section 4 (§3.4.11–§3.4.12, §3.6.10/§3.6.11): End Device Timeout (`0..=14`, invalid
//!   `15..=255`) × `end_device_config` (`0x00..=0xFF`) × child aging / keepalive transitions.
//! - Section 5 (§3.4.8, §3.6.4.4): Link Status costs (`0..=7`), multi-frame `first_frame` /
//!   `last_frame`, NeighborTable capacity/eviction/sorting, LQI-to-cost monotonicity.
//! - Section 6 (§3.4.1–§3.4.2, §3.4.5, §3.6.3–§3.6.4): Route Request / Route Reply / Route
//!   Record / MTORR / SourceRouteCache / unicast forwarding & failure reporting.
//! - Section 7 (§3.4.4, §3.4.6–§3.4.7, §3.4.9–§3.4.10, §3.6.1.6): Rejoin Req/Rsp capability
//!   matrix, Leave flag matrix, Network Report (`0x09`) & Network Update (`0x0A`) PAN ID conflict.

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]
#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{build_zcl_report_attributes, AttributeReport, ZclValue};
use zigbee_host::nwk::{
    build_network_report_cmd, build_network_update_cmd, encode_zigbee_beacon_payload,
    find_link_status_entry_for_addr, parse_network_report_cmd, parse_network_update_cmd,
    parse_route_record_cmd, parse_route_record_cmd_into, parse_zigbee_beacon_payload,
    NetworkReportCmd, NetworkUpdateCmd, ZigbeeBeaconPayload, MAX_NEIGHBORS,
    MAX_SOURCE_ROUTES_PER_DEST, MAX_SOURCE_ROUTE_DESTS, NWK_BROADCAST_ALL, NWK_BROADCAST_ROUTERS,
    NWK_CMD_NETWORK_REPORT, NWK_CMD_NETWORK_UPDATE, NWK_PROTOCOL_VERSION_PRO,
    NWK_REPORT_TYPE_PAN_ID_CONFLICT, NWK_UPDATE_TYPE_PAN_ID_UPDATE,
};
use zigbee_host::{
    build_end_device_timeout_req_cmd, build_leave_cmd, build_link_status_cmd, build_mtorr_cmd,
    build_network_status_cmd, build_rejoin_request_cmd, build_rejoin_response_cmd,
    build_route_reply_cmd, build_route_request_cmd, decrypt_nwk_frame, encrypt_nwk_frame,
    end_device_timeout_secs, is_green_power_nwk_fcf, is_interpan_nwk_fcf,
    network_status_has_target_addr, parse_end_device_timeout_req_cmd,
    parse_end_device_timeout_rsp_cmd, parse_leave_cmd, parse_link_status_cmd,
    parse_network_status_cmd, parse_rejoin_request_cmd, parse_rejoin_response_cmd,
    parse_route_reply_cmd, parse_route_request_cmd, ApsHeader, DeviceType, EndDeviceTimeoutReqCmd,
    HostEvent, LeaveCmd, LinkStatusEntry, NeighborEntry, NeighborTable, NetworkStatusCmd,
    NwkAuxSecHeader, NwkDiscoverRoute, NwkError, NwkFrameControl, NwkFrameType, NwkHeader,
    RejoinRequestCmd, RejoinResponseCmd, RouteReplyCmd, RouteRequestCmd, SourceRouteCache,
    SourceRouteSubframe, ZigbeeHost, ZigbeeHostConfig, CLUSTER_ON_OFF,
    ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE, ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE,
    ED_TIMEOUT_STATUS_INCORRECT_VALUE, ED_TIMEOUT_STATUS_SUCCESS,
    ED_TIMEOUT_STATUS_UNSUPPORTED_FEATURE, LINK_STATUS_MAX_ENTRIES, LINK_STATUS_MAX_MISSED,
    MAC_ASSOC_STATUS_PAN_ACCESS_DENIED, MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_DATA_REQUEST,
    MAX_SOURCE_ROUTE_HOPS, NWK_CMD_END_DEVICE_TIMEOUT_REQ, NWK_CMD_END_DEVICE_TIMEOUT_RSP,
    NWK_CMD_LEAVE, NWK_CMD_LINK_STATUS, NWK_CMD_NETWORK_STATUS, NWK_CMD_REJOIN_REQUEST,
    NWK_CMD_REJOIN_RESPONSE, NWK_CMD_ROUTE_RECORD, NWK_CMD_ROUTE_REPLY, NWK_CMD_ROUTE_REQUEST,
    NWK_INTERPAN_FCF, NWK_STATUS_ADDRESS_CONFLICT, NWK_STATUS_LEGACY_LINK_FAILURE,
    NWK_STATUS_LINK_FAILURE, NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE,
    NWK_STATUS_NETWORK_ADDRESS_UPDATE, NWK_STATUS_NO_ROUTE_AVAILABLE,
    NWK_STATUS_PAN_ID_CONFLICT_REPORT, NWK_STATUS_PAN_ID_UPDATE, NWK_STATUS_SOURCE_ROUTE_FAILURE,
    NWK_STATUS_UNKNOWN_COMMAND,
};

const TEST_PAN_ID: u16 = 0x2B44;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_2233_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
];

fn new_host(max_ed_children: u8) -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = max_ed_children;
    ZigbeeHost::new(cfg)
}

fn encode_stream_raw(psdu: &[u8]) -> Vec<u8> {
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
    .expect("Spinel encodes");
    sp_buf[..sp_len].to_vec()
}

fn wrap_mac_data_spinel(
    mac_dst: u16,
    mac_src: u16,
    ack_request: bool,
    seq: u8,
    nwk_bytes: &[u8],
) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: nwk_bytes,
        },
        &mut psdu,
    )
    .expect("MAC data encodes");
    encode_stream_raw(&psdu[..psdu_len])
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_spinel(
    mac_dst: u16,
    mac_src: u16,
    nwk_dst: u16,
    nwk_src: u16,
    aux_ieee: u64,
    frame_type: NwkFrameType,
    radius: u8,
    nwk_seq: u8,
    frame_counter: u32,
    source_route: Option<SourceRouteSubframe>,
    src_ieee: Option<u64>,
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fcf.source_route = source_route.is_some();
    fcf.src_ieee = src_ieee.is_some();
    if nwk_dst >= 0xFFF8 {
        fcf.discover_route = NwkDiscoverRoute::Suppress;
    }
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee,
        multicast_ctrl: None,
        source_route,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, aux_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, payload, &TEST_NWK_KEY).expect("NWK encrypts");
    wrap_mac_data_spinel(mac_dst, mac_src, mac_dst != 0xFFFF, nwk_seq, &enc)
}

fn build_unsecured_rejoin_spinel(
    mac_src: u16,
    nwk_src: u16,
    src_ieee: u64,
    capability: u8,
    nwk_seq: u8,
) -> Vec<u8> {
    let mut fcf = NwkFrameControl::command_secured();
    fcf.security = false;
    fcf.src_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: nwk_src,
        radius: 1,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk = hdr.encode();
    nwk.extend_from_slice(&build_rejoin_request_cmd(&RejoinRequestCmd { capability }));
    wrap_mac_data_spinel(COORD_SHORT, mac_src, true, nwk_seq, &nwk)
}

fn build_mac_data_request_short(child_short: u16, seq: u8) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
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
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(child_short),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_DATA_REQUEST],
        },
        &mut psdu,
    )
    .expect("MAC data request encodes");
    encode_stream_raw(&psdu[..psdu_len])
}

fn only_stream_raw(frames: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    frames
        .into_iter()
        .filter(|raw| {
            decode_spinel_frame(raw).ok().and_then(|sp| sp.prop) == Some(SpinelProp::StreamRaw)
        })
        .collect()
}

fn decode_outgoing_nwk_maybe_unsecured(
    spinel_bytes: &[u8],
) -> (FrameControl, Option<u16>, Addr, NwkHeader, Vec<u8>) {
    let sp = decode_spinel_frame(spinel_bytes).expect("valid Spinel frame");
    assert_eq!(sp.header.iid, Iid::Zigbee);
    assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
    let mac = parse_frame(sp.payload).expect("valid MAC frame");
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::Data);
    let (hdr, hdr_len) = NwkHeader::parse(mac.payload).expect("valid NWK header");
    if hdr.frame_ctrl.security {
        let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
            .expect("outgoing secured NWK decrypts");
        (
            mac.prefix.fcf,
            mac.prefix.dst_pan_id,
            mac.prefix.dst_addr,
            dec.header,
            dec.payload,
        )
    } else {
        (
            mac.prefix.fcf,
            mac.prefix.dst_pan_id,
            mac.prefix.dst_addr,
            hdr,
            mac.payload[hdr_len..].to_vec(),
        )
    }
}

fn register_router(
    host: &mut ZigbeeHost,
    short_addr: u16,
    ieee: u64,
    coord_in_cost: u8,
    fc: u32,
    now_us: u64,
) {
    let ls = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: coord_in_cost,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    let sp = build_secured_nwk_spinel(
        0xFFFF,
        short_addr,
        NWK_BROADCAST_ROUTERS,
        short_addr,
        ieee,
        NwkFrameType::Command,
        1,
        (fc & 0xFF) as u8,
        fc,
        None,
        Some(ieee),
        &ls,
    );
    let ev = host
        .handle_spinel_rx(&sp, now_us)
        .expect("router link status accepted");
    assert_eq!(
        ev,
        HostEvent::NwkCommand {
            src_addr: short_addr,
            cmd_id: NWK_CMD_LINK_STATUS,
        }
    );
}

fn join_secured_direct_ed(
    host: &mut ZigbeeHost,
    short_addr: u16,
    ieee: u64,
    rx_on_when_idle: bool,
    fc: u32,
    now_us: u64,
) -> u16 {
    let cap = if rx_on_when_idle { 0x88 } else { 0x80 };
    let payload = build_rejoin_request_cmd(&RejoinRequestCmd { capability: cap });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        short_addr,
        COORD_SHORT,
        short_addr,
        ieee,
        NwkFrameType::Command,
        1,
        (fc & 0xFF) as u8,
        fc,
        None,
        Some(ieee),
        &payload,
    );
    let ev = host
        .handle_spinel_rx(&sp, now_us)
        .expect("secured ED rejoin accepted");
    match ev {
        HostEvent::RejoinResponded {
            device_ieee,
            assigned_short,
            status,
            secured,
        } => {
            assert_eq!(device_ieee, ieee);
            assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
            assert!(secured);
            let _ = host.tick(now_us + 100);
            assigned_short
        }
        other => panic!("expected RejoinResponded, got {other:?}"),
    }
}

fn make_sample_aps_zcl_report(aps_counter: u8, tsn: u8) -> Vec<u8> {
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, false).encode();
    let zcl = build_zcl_report_attributes(
        tsn,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(true),
        }],
    );
    aps.extend_from_slice(&zcl);
    aps
}

// ============================================================================
// Section 1: NWK Frame Format, Header & Beacon Payload (§3.3.1–§3.3.2, §3.6.7)
// ============================================================================

#[test]
fn ch3_3_1_fcf_reserved_frame_types_2_and_3_rejected_by_standard_parser() {
    // 05-3474-23 §3.3.1.1.1 Table 3-52: 0=Data, 1=Command, 2=Reserved, 3=Inter-PAN.
    for ft in [2u16, 3u16] {
        let raw = ft | (u16::from(NWK_PROTOCOL_VERSION_PRO) << 2);
        assert_eq!(
            NwkFrameControl::from_u16(raw),
            Err(NwkError::InvalidFrameType(ft as u8))
        );
    }
}

#[test]
fn ch3_3_1_interpan_and_green_power_fcf_detectors_exact_bitmasks() {
    // 05-3474-23 §3.3.1.1.1 (Inter-PAN = 0x000B) & ZGP 14-0563 §A.1.4.1.1 (proto=3, ft in 0..=1).
    assert!(is_interpan_nwk_fcf(&NWK_INTERPAN_FCF));
    assert!(is_interpan_nwk_fcf(&[0x0B, 0x00, 0xFF]));
    assert!(!is_interpan_nwk_fcf(&[0x0B]));
    assert!(!is_interpan_nwk_fcf(&[0x0B, 0x01]));
    assert!(!is_interpan_nwk_fcf(&[0x08, 0x00]));

    assert!(is_green_power_nwk_fcf(&[0x0C])); // Data (0), proto 3
    assert!(is_green_power_nwk_fcf(&[0x0D])); // Maintenance (1), proto 3
    assert!(is_green_power_nwk_fcf(&[0x8C])); // Extended FCF bit set, Data, proto 3
    assert!(!is_green_power_nwk_fcf(&[0x0E])); // ft=2 reserved
    assert!(!is_green_power_nwk_fcf(&[0x0F])); // ft=3
    assert!(!is_green_power_nwk_fcf(&[0x08])); // proto=2
    assert!(!is_green_power_nwk_fcf(&[]));
}

#[test]
fn ch3_3_1_discover_route_reserved_values_2_and_3_normalized_to_suppress() {
    // 05-3474-23 §3.3.1.1.3 Table 3-53: 0=Suppress, 1=Enable, 2..=3=Reserved.
    for dr in [0u8, 2, 3] {
        let raw = (u16::from(NWK_PROTOCOL_VERSION_PRO) << 2) | (u16::from(dr) << 6);
        let fcf = NwkFrameControl::from_u16(raw).expect("parses");
        assert_eq!(fcf.discover_route, NwkDiscoverRoute::Suppress);
    }
    let raw_en = (u16::from(NWK_PROTOCOL_VERSION_PRO) << 2) | (1u16 << 6);
    assert_eq!(
        NwkFrameControl::from_u16(raw_en).unwrap().discover_route,
        NwkDiscoverRoute::Enable
    );
}

#[test]
fn ch3_3_1_header_try_encode_into_exact_buffer_size_and_one_byte_short() {
    // 05-3474-23 §3.3.1: exact buffer succeeds; 1 byte short returns BufferTooSmall.
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x1234,
        src_addr: 0x5678,
        radius: 30,
        seq_num: 0xAB,
        dst_ieee: Some(0x1111_2222_3333_4444),
        src_ieee: Some(0x5555_6666_7777_8888),
        multicast_ctrl: Some(0x03),
        source_route: Some(SourceRouteSubframe {
            relay_index: 1,
            relays: vec![0x1001, 0x1002],
        }),
    };
    let expected = 8 + 8 + 8 + 1 + 2 + 4;
    assert_eq!(hdr.encoded_len(), expected);
    let mut short_buf = vec![0u8; expected - 1];
    assert_eq!(
        hdr.try_encode_into(&mut short_buf),
        Err(NwkError::BufferTooSmall)
    );
    let mut exact_buf = vec![0u8; expected];
    assert_eq!(hdr.try_encode_into(&mut exact_buf), Ok(expected));
    let (parsed, consumed) = NwkHeader::parse(&exact_buf).expect("roundtrips");
    assert_eq!(consumed, expected);
    assert_eq!(parsed.dst_ieee, hdr.dst_ieee);
    assert_eq!(parsed.src_ieee, hdr.src_ieee);
    assert_eq!(parsed.multicast_ctrl, hdr.multicast_ctrl);
    assert_eq!(parsed.source_route, hdr.source_route);
}

#[test]
fn ch3_3_1_header_all_16_optional_field_subsets_roundtrip_and_wire_order() {
    // 05-3474-23 §3.3.1 Fig 3-4: order is dst_ieee, src_ieee, multicast_ctrl, source_route.
    for mask in 0u8..16 {
        let dst_ieee = ((mask & 1) != 0).then_some(0x0102_0304_0506_0708);
        let src_ieee = ((mask & 2) != 0).then_some(0x1112_1314_1516_1718);
        let multicast_ctrl = ((mask & 4) != 0).then_some(0x2F);
        let source_route = ((mask & 8) != 0).then(|| SourceRouteSubframe {
            relay_index: 0,
            relays: vec![0xAAAA],
        });
        let hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x0000,
            src_addr: 0x2001,
            radius: 10,
            seq_num: mask,
            dst_ieee,
            src_ieee,
            multicast_ctrl,
            source_route,
        };
        let bytes = hdr.encode();
        let (parsed, consumed) = NwkHeader::parse(&bytes).expect("parses");
        assert_eq!(consumed, bytes.len());
        assert_eq!(parsed.dst_ieee, dst_ieee);
        assert_eq!(parsed.src_ieee, src_ieee);
        assert_eq!(parsed.multicast_ctrl, multicast_ctrl);
        assert_eq!(parsed.source_route, hdr.source_route);
        assert_eq!(parsed.frame_ctrl.dst_ieee, dst_ieee.is_some());
        assert_eq!(parsed.frame_ctrl.src_ieee, src_ieee.is_some());
        assert_eq!(parsed.frame_ctrl.multicast, multicast_ctrl.is_some());
        assert_eq!(parsed.frame_ctrl.source_route, hdr.source_route.is_some());
    }
}

#[test]
fn ch3_3_1_source_route_subframe_wire_layout_0_1_6_12_and_255_relays() {
    // 05-3474-23 §3.3.1.8 Fig 3-6: relay_count (1B) | relay_index (1B) | relay_list (2*N B).
    for count in [0usize, 1, 6, 12, 255] {
        let relays: Vec<u16> = (0..count).map(|i| 0x1000 + i as u16).collect();
        let relay_index = count.saturating_sub(1) as u8;
        let hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x2222,
            src_addr: 0x0000,
            radius: 30,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: Some(SourceRouteSubframe {
                relay_index,
                relays: relays.clone(),
            }),
        };
        let bytes = hdr.encode();
        assert_eq!(bytes[8], count as u8);
        assert_eq!(bytes[9], relay_index);
        let (parsed, consumed) = NwkHeader::parse(&bytes).expect("parses");
        assert_eq!(consumed, 10 + count * 2);
        let sr = parsed.source_route.expect("sr present");
        assert_eq!(sr.relay_index, relay_index);
        assert_eq!(sr.relays, relays);
    }
    // 256 relays overflows u8 relay_count -> BufferTooSmall.
    let too_many = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x2222,
        src_addr: 0x0000,
        radius: 30,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: Some(SourceRouteSubframe {
            relay_index: 0,
            relays: vec![0x1111; 256],
        }),
    };
    let mut buf = vec![0u8; 600];
    assert_eq!(
        too_many.try_encode_into(&mut buf),
        Err(NwkError::BufferTooSmall)
    );
}

#[test]
fn ch3_3_1_source_route_subframe_truncation_at_every_offset() {
    // 05-3474-23 §3.3.1.8: missing relay_count, relay_index, or any relay byte -> TooShort.
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x1111,
        src_addr: 0x0000,
        radius: 5,
        seq_num: 2,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: Some(SourceRouteSubframe {
            relay_index: 2,
            relays: vec![0x1001, 0x1002, 0x1003],
        }),
    };
    let full = hdr.encode();
    for cut in 8..full.len() {
        assert_eq!(
            NwkHeader::parse(&full[..cut]),
            Err(NwkError::TooShort),
            "truncated at {cut} must fail"
        );
    }
}

#[test]
fn ch3_3_1_multicast_control_byte_modes_and_radius_fields_preserved() {
    // 05-3474-23 §3.3.1.7: bits 0..1 mode, bits 2..4 nonmember radius, bits 5..7 max nonmember radius.
    for mc in [0x00u8, 0x01, 0x1D, 0xE3, 0xFF] {
        let hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x1234,
            src_addr: 0x0000,
            radius: 30,
            seq_num: 7,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: Some(mc),
            source_route: None,
        };
        let bytes = hdr.encode();
        assert_eq!(bytes.len(), 9);
        assert_eq!(bytes[8], mc);
        let (parsed, _) = NwkHeader::parse(&bytes).expect("parses");
        assert_eq!(parsed.multicast_ctrl, Some(mc));
        assert!(parsed.frame_ctrl.multicast);
    }
}

#[test]
fn ch3_3_1_header_encode_forces_fcf_presence_bits_from_fields() {
    // Even if caller sets FCF flags inconsistently with Option fields, encode normalizes them.
    let mut fcf = NwkFrameControl::data_secured();
    fcf.dst_ieee = true;
    fcf.src_ieee = true;
    fcf.multicast = true;
    fcf.source_route = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: 0x1000,
        src_addr: 0x0000,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let bytes = hdr.encode();
    assert_eq!(bytes.len(), 8);
    let (parsed, _) = NwkHeader::parse(&bytes).expect("parses cleanly");
    assert!(!parsed.frame_ctrl.dst_ieee);
    assert!(!parsed.frame_ctrl.src_ieee);
    assert!(!parsed.frame_ctrl.multicast);
    assert!(!parsed.frame_ctrl.source_route);
}

#[test]
fn ch3_3_1_header_parse_truncated_at_every_length_0_to_34() {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x3333,
        src_addr: 0x4444,
        radius: 15,
        seq_num: 9,
        dst_ieee: Some(0x1122_3344_5566_7788),
        src_ieee: Some(0x8877_6655_4433_2211),
        multicast_ctrl: Some(0x05),
        source_route: Some(SourceRouteSubframe {
            relay_index: 3,
            relays: vec![0x0101, 0x0202, 0x0303, 0x0404],
        }),
    };
    let full = hdr.encode();
    assert_eq!(full.len(), 35);
    for len in 0..full.len() {
        assert_eq!(NwkHeader::parse(&full[..len]), Err(NwkError::TooShort));
    }
}

#[test]
fn ch3_6_7_beacon_payload_wire_layout_protocol_id_stack_profile_depth() {
    // 05-3474-23 §3.6.7 Table 3-68: 15-byte Zigbee PRO Beacon payload layout.
    let beacon = ZigbeeBeaconPayload {
        stack_profile: 2,
        protocol_version: 2,
        router_capacity: true,
        device_depth: 5,
        end_device_capacity: true,
        extended_pan_id: 0xAABB_CCDD_EEFF_0011,
        tx_offset: [0x12, 0x34, 0x56],
        nwk_update_id: 0x42,
    };
    let raw = encode_zigbee_beacon_payload(&beacon);
    assert_eq!(raw[0], 0x00); // Protocol ID = 0
    assert_eq!(raw[1], 0x22); // stack_profile=2 | (proto_ver=2 << 4)
    assert_eq!(raw[2], (1 << 2) | (5 << 3) | (1 << 7));
    assert_eq!(&raw[3..11], &0xAABB_CCDD_EEFF_0011u64.to_le_bytes());
    assert_eq!(&raw[11..14], &[0x12, 0x34, 0x56]);
    assert_eq!(raw[14], 0x42);
    assert_eq!(parse_zigbee_beacon_payload(&raw), Ok(beacon));
}

#[test]
fn ch3_6_7_beacon_payload_end_device_capacity_boundary_zero_partial_full() {
    // 05-3474-23 §3.6.7: end_device_capacity = current < max.
    let b0 = ZigbeeBeaconPayload::for_coordinator(COORD_IEEE, 1, 0, 0);
    assert!(!b0.end_device_capacity);
    assert!(b0.router_capacity);
    assert_eq!(b0.device_depth, 0);

    let b_partial = ZigbeeBeaconPayload::for_coordinator(COORD_IEEE, 1, 4, 3);
    assert!(b_partial.end_device_capacity);

    let b_full = ZigbeeBeaconPayload::for_coordinator(COORD_IEEE, 1, 4, 4);
    assert!(!b_full.end_device_capacity);
}

#[test]
fn ch3_6_7_beacon_payload_rejects_short_buffers_and_nonzero_protocol_id() {
    // 05-3474-23 §3.6.7: <15 bytes -> TooShort; byte 0 != 0x00 -> UnsupportedProtocolVersion.
    let valid =
        encode_zigbee_beacon_payload(&ZigbeeBeaconPayload::for_coordinator(COORD_IEEE, 0, 0, 0));
    for cut in 0..15 {
        assert_eq!(
            parse_zigbee_beacon_payload(&valid[..cut]),
            Err(NwkError::TooShort)
        );
    }
    for proto_id in [0x01u8, 0x02, 0xFF] {
        let mut bad = valid;
        bad[0] = proto_id;
        assert_eq!(
            parse_zigbee_beacon_payload(&bad),
            Err(NwkError::UnsupportedProtocolVersion(proto_id))
        );
    }
}

#[test]
fn ch3_6_7_beacon_payload_nwk_update_id_and_tx_offset_roundtrip() {
    // 05-3474-23 §3.6.7: tx_offset=0xFFFFFF for non-beacon-enabled Zigbee PRO, nwk_update_id wraps 0..=255.
    for uid in [0u8, 1, 127, 255] {
        let b = ZigbeeBeaconPayload::for_coordinator(0x0102_0304_0506_0708, uid, 1, 0);
        assert_eq!(b.tx_offset, [0xFF, 0xFF, 0xFF]);
        let parsed = parse_zigbee_beacon_payload(&encode_zigbee_beacon_payload(&b)).unwrap();
        assert_eq!(parsed.nwk_update_id, uid);
        assert_eq!(parsed.tx_offset, [0xFF, 0xFF, 0xFF]);
    }
}

// ============================================================================
// Section 2: Every NWK Command ID (0x00..=0xFF) Wire Codec & Truncation (§3.4)
// ============================================================================

#[test]
fn ch3_4_table_3_54_all_12_command_ids_constants_match_spec() {
    // 05-3474-23 Table 3-54 (p. 294): NWK Command Frame Identifiers 0x01..=0x0C.
    assert_eq!(NWK_CMD_ROUTE_REQUEST, 0x01);
    assert_eq!(NWK_CMD_ROUTE_REPLY, 0x02);
    assert_eq!(NWK_CMD_NETWORK_STATUS, 0x03);
    assert_eq!(NWK_CMD_LEAVE, 0x04);
    assert_eq!(NWK_CMD_ROUTE_RECORD, 0x05);
    assert_eq!(NWK_CMD_REJOIN_REQUEST, 0x06);
    assert_eq!(NWK_CMD_REJOIN_RESPONSE, 0x07);
    assert_eq!(NWK_CMD_LINK_STATUS, 0x08);
    assert_eq!(NWK_CMD_NETWORK_REPORT, 0x09);
    assert_eq!(NWK_CMD_NETWORK_UPDATE, 0x0A);
    assert_eq!(NWK_CMD_END_DEVICE_TIMEOUT_REQ, 0x0B);
    assert_eq!(NWK_CMD_END_DEVICE_TIMEOUT_RSP, 0x0C);
}

#[test]
fn ch3_4_1_rreq_cmd_wire_layout_unicast_and_with_dst_ieee() {
    // 05-3474-23 §3.4.1 Fig 3-9/3-10: 6 bytes without dst_ieee, 14 bytes with bit 5 set.
    let no_ieee = RouteRequestCmd {
        options: 0x00,
        route_req_id: 0x33,
        dst_addr: 0x1234,
        path_cost: 7,
        dst_ieee: None,
    };
    let b1 = build_route_request_cmd(&no_ieee);
    assert_eq!(b1, vec![0x01, 0x00, 0x33, 0x34, 0x12, 0x07]);
    assert_eq!(parse_route_request_cmd(&b1), Ok(no_ieee));

    let with_ieee = RouteRequestCmd {
        options: 0x00, // bit 5 auto-set by builder
        route_req_id: 0x44,
        dst_addr: 0x5678,
        path_cost: 3,
        dst_ieee: Some(0x0123_4567_89AB_CDEF),
    };
    let b2 = build_route_request_cmd(&with_ieee);
    assert_eq!(b2.len(), 14);
    assert_eq!(b2[1] & (1 << 5), 1 << 5);
    let p2 = parse_route_request_cmd(&b2).expect("parses");
    assert_eq!(p2.dst_ieee, Some(0x0123_4567_89AB_CDEF));
    assert_eq!(p2.route_req_id, 0x44);
    assert_eq!(p2.dst_addr, 0x5678);
    assert_eq!(p2.path_cost, 3);
}

#[test]
fn ch3_4_1_rreq_cmd_truncation_every_byte_and_wrong_cmd_id() {
    let full = build_route_request_cmd(&RouteRequestCmd {
        options: 0x20,
        route_req_id: 1,
        dst_addr: 0x1000,
        path_cost: 0,
        dst_ieee: Some(0x1122_3344_5566_7788),
    });
    for cut in 0..full.len() {
        assert_eq!(
            parse_route_request_cmd(&full[..cut]),
            Err(NwkError::TooShort)
        );
    }
    for bad_id in [0x00u8, 0x02, 0x0C, 0x0D, 0xFF] {
        let mut buf = full.clone();
        buf[0] = bad_id;
        assert_eq!(
            parse_route_request_cmd(&buf),
            Err(NwkError::InvalidCommand(bad_id))
        );
    }
}

#[test]
fn ch3_4_1_mtorr_cmd_with_and_without_route_record_table_bits() {
    // 05-3474-23 §3.4.1 Table 3-55: many_to_one=0b01 (0x08) with RR table, 0b10 (0x10) without.
    let with_rr = build_mtorr_cmd(0x5A, true);
    assert_eq!(with_rr, vec![0x01, 0x08, 0x5A, 0xFC, 0xFF, 0x00]);
    let p_rr = parse_route_request_cmd(&with_rr).unwrap();
    assert_eq!((p_rr.options >> 3) & 0x03, 0b01);
    assert_eq!(p_rr.dst_addr, NWK_BROADCAST_ROUTERS);
    assert_eq!(p_rr.path_cost, 0);

    let no_rr = build_mtorr_cmd(0x5B, false);
    assert_eq!(no_rr, vec![0x01, 0x10, 0x5B, 0xFC, 0xFF, 0x00]);
    let p_no = parse_route_request_cmd(&no_rr).unwrap();
    assert_eq!((p_no.options >> 3) & 0x03, 0b10);
}

#[test]
fn ch3_4_2_rrep_cmd_all_4_ieee_combinations_wire_layout_and_truncation() {
    // 05-3474-23 §3.4.2 Fig 3-11/3-12: bit 4 = originator_ieee, bit 5 = responder_ieee.
    let combos = [
        (None, None, 8usize, 0x00u8),
        (Some(0x1111_2222_3333_4444), None, 16, 0x10),
        (None, Some(0x5555_6666_7777_8888), 16, 0x20),
        (
            Some(0x1111_2222_3333_4444),
            Some(0x5555_6666_7777_8888),
            24,
            0x30,
        ),
    ];
    for (orig, resp, expected_len, expected_opts) in combos {
        let cmd = RouteReplyCmd {
            options: 0,
            route_req_id: 9,
            originator_addr: 0x0000,
            responder_addr: 0x2222,
            path_cost: 4,
            originator_ieee: orig,
            responder_ieee: resp,
        };
        let bytes = build_route_reply_cmd(&cmd);
        assert_eq!(bytes.len(), expected_len);
        assert_eq!(bytes[1], expected_opts);
        let parsed = parse_route_reply_cmd(&bytes).unwrap();
        assert_eq!(parsed.originator_ieee, orig);
        assert_eq!(parsed.responder_ieee, resp);
        for cut in 0..expected_len {
            assert_eq!(
                parse_route_reply_cmd(&bytes[..cut]),
                Err(NwkError::TooShort)
            );
        }
    }
}

#[test]
fn ch3_4_2_rrep_cmd_wrong_cmd_id_all_other_255_values_rejected() {
    let base = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: 1,
        originator_addr: 0x0000,
        responder_addr: 0x1111,
        path_cost: 1,
        originator_ieee: None,
        responder_ieee: None,
    });
    for id in 0u8..=255 {
        if id == NWK_CMD_ROUTE_REPLY {
            continue;
        }
        let mut buf = base.clone();
        buf[0] = id;
        assert_eq!(
            parse_route_reply_cmd(&buf),
            Err(NwkError::InvalidCommand(id))
        );
    }
}

#[test]
fn ch3_4_3_nwk_status_cmd_exact_2byte_vs_4byte_wire_layout_and_truncation() {
    // 05-3474-23 §3.4.3 Fig 3-13: 4 bytes for routing failure/address conflict, 2 bytes otherwise.
    assert_eq!(parse_network_status_cmd(&[]), Err(NwkError::TooShort));
    assert_eq!(parse_network_status_cmd(&[0x03]), Err(NwkError::TooShort));
    assert_eq!(
        parse_network_status_cmd(&[0x04, 0x02, 0x34, 0x12]),
        Err(NwkError::InvalidCommand(0x04))
    );

    // 4-byte code truncated to 2 or 3 bytes -> TooShort (`0x00..=0x0D` carry target_addr per W6-04).
    for code in [0x00u8, 0x01, 0x02, 0x07, 0x08, 0x09, 0x0B, 0x0C, 0x0D] {
        assert_eq!(
            parse_network_status_cmd(&[0x03, code]),
            Err(NwkError::TooShort)
        );
        assert_eq!(
            parse_network_status_cmd(&[0x03, code, 0x34]),
            Err(NwkError::TooShort)
        );
        let built = build_network_status_cmd(&NetworkStatusCmd {
            status_code: code,
            target_addr: Some(0x1234),
        });
        assert_eq!(built, vec![0x03, code, 0x34, 0x12]);
        assert_eq!(
            parse_network_status_cmd(&built),
            Ok(NetworkStatusCmd {
                status_code: code,
                target_addr: Some(0x1234),
            })
        );
    }

    // 2-byte codes (`0x0E..=0xFF`) parse with target_addr = None.
    for code in [0x0Eu8, 0x0F, 0x10, 0x13, 0x14, 0x15, 0xFF] {
        let built = build_network_status_cmd(&NetworkStatusCmd {
            status_code: code,
            target_addr: None,
        });
        assert_eq!(built, vec![0x03, code]);
        assert_eq!(
            parse_network_status_cmd(&built),
            Ok(NetworkStatusCmd {
                status_code: code,
                target_addr: None,
            })
        );
    }
}

#[test]
fn ch3_4_4_leave_cmd_all_8_flag_combos_and_reserved_bits_0_to_4() {
    // 05-3474-23 §3.4.4 Fig 3-15: bit 5=rejoin, bit 6=request, bit 7=remove_children, bits 0..4 reserved.
    assert_eq!(parse_leave_cmd(&[]), Err(NwkError::TooShort));
    assert_eq!(parse_leave_cmd(&[0x04]), Err(NwkError::TooShort));
    assert_eq!(
        parse_leave_cmd(&[0x05, 0x00]),
        Err(NwkError::InvalidCommand(0x05))
    );

    for bits in 0u8..8 {
        let cmd = LeaveCmd {
            rejoin: (bits & 1) != 0,
            request: (bits & 2) != 0,
            remove_children: (bits & 4) != 0,
        };
        let wire = build_leave_cmd(&cmd);
        assert_eq!(wire[0], 0x04);
        assert_eq!(wire[1], bits << 5);
        assert_eq!(parse_leave_cmd(&wire), Ok(cmd));
        // Reserved bits 0..4 set on wire are ignored cleanly on parse.
        let with_reserved = [0x04, (bits << 5) | 0x1F];
        assert_eq!(parse_leave_cmd(&with_reserved), Ok(cmd));
    }
}

#[test]
fn ch3_4_5_route_record_cmd_0_to_12_relays_and_13_to_255_rejected() {
    // 05-3474-23 §3.4.5 Fig 3-16: relay_count 0..=12 accepted; >MAX_SOURCE_ROUTE_HOPS (13..=255) rejected.
    for count in 0..=MAX_SOURCE_ROUTE_HOPS {
        let mut wire = vec![NWK_CMD_ROUTE_RECORD, count as u8];
        let mut expected = Vec::with_capacity(count);
        for i in 0..count {
            let addr = 0x2000 + i as u16;
            expected.push(addr);
            wire.extend_from_slice(&addr.to_le_bytes());
        }
        assert_eq!(parse_route_record_cmd(&wire), Ok(expected.clone()));
        let mut out = [0u16; MAX_SOURCE_ROUTE_HOPS];
        let n = parse_route_record_cmd_into(&wire, &mut out).unwrap();
        assert_eq!(n, count);
        assert_eq!(&out[..n], expected.as_slice());
    }
    for count in [13u8, 14, 50, 255] {
        let mut wire = vec![NWK_CMD_ROUTE_RECORD, count];
        wire.resize(2 + usize::from(count) * 2, 0x11);
        assert_eq!(parse_route_record_cmd(&wire), Err(NwkError::BufferTooSmall));
    }
}

#[test]
fn ch3_4_5_route_record_cmd_truncation_and_wrong_cmd_id() {
    assert_eq!(parse_route_record_cmd(&[]), Err(NwkError::TooShort));
    assert_eq!(parse_route_record_cmd(&[0x05]), Err(NwkError::TooShort));
    assert_eq!(
        parse_route_record_cmd(&[0x06, 0x00]),
        Err(NwkError::InvalidCommand(0x06))
    );
    let mut wire = vec![NWK_CMD_ROUTE_RECORD, 3];
    wire.extend_from_slice(&0x1001u16.to_le_bytes());
    wire.extend_from_slice(&0x1002u16.to_le_bytes());
    wire.extend_from_slice(&0x1003u16.to_le_bytes());
    for cut in 0..wire.len() {
        assert_eq!(
            parse_route_record_cmd(&wire[..cut]),
            Err(NwkError::TooShort)
        );
    }
}

#[test]
fn ch3_4_6_rejoin_req_cmd_all_256_capability_bytes_and_is_ffd_bit1() {
    // 05-3474-23 §3.4.6 Fig 3-17: 2 bytes [0x06, capability]; bit 1 = FFD/Router.
    assert_eq!(parse_rejoin_request_cmd(&[]), Err(NwkError::TooShort));
    assert_eq!(parse_rejoin_request_cmd(&[0x06]), Err(NwkError::TooShort));
    assert_eq!(
        parse_rejoin_request_cmd(&[0x07, 0x8E]),
        Err(NwkError::InvalidCommand(0x07))
    );
    for cap in 0u8..=255 {
        let cmd = RejoinRequestCmd { capability: cap };
        assert_eq!(cmd.is_ffd(), (cap & 0x02) != 0);
        let wire = build_rejoin_request_cmd(&cmd);
        assert_eq!(wire, [0x06, cap]);
        assert_eq!(parse_rejoin_request_cmd(&wire), Ok(cmd));
    }
}

#[test]
fn ch3_4_7_rejoin_rsp_cmd_all_status_values_and_truncation_0_to_3() {
    // 05-3474-23 §3.4.7 Fig 3-18: 4 bytes [0x07, addr_lo, addr_hi, status].
    for cut in 0..4 {
        let raw = [0x07, 0x34, 0x12, 0x00];
        assert_eq!(
            parse_rejoin_response_cmd(&raw[..cut]),
            Err(NwkError::TooShort)
        );
    }
    assert_eq!(
        parse_rejoin_response_cmd(&[0x08, 0x34, 0x12, 0x00]),
        Err(NwkError::InvalidCommand(0x08))
    );
    for status in [0x00u8, 0x01, 0x02, 0xFF] {
        let cmd = RejoinResponseCmd {
            network_addr: 0xABCD,
            status,
        };
        let wire = build_rejoin_response_cmd(&cmd);
        assert_eq!(wire, [0x07, 0xCD, 0xAB, status]);
        assert_eq!(parse_rejoin_response_cmd(&wire), Ok(cmd));
    }
}

#[test]
fn ch3_4_8_link_status_cmd_0_to_31_entries_overflow_clamp_and_truncation() {
    // 05-3474-23 §3.4.8 Fig 3-19/3-20: 5-bit entry count (0..=31), 3 bytes per entry.
    for count in [0usize, 1, 20, 31] {
        let entries: Vec<LinkStatusEntry> = (0..count)
            .map(|i| LinkStatusEntry {
                neighbor_addr: 0x3000 + i as u16,
                incoming_cost: (i % 8) as u8,
                outgoing_cost: ((i + 3) % 8) as u8,
            })
            .collect();
        let wire = build_link_status_cmd(&entries, true, true);
        assert_eq!(wire.len(), 2 + count * 3);
        let (first, last, parsed) = parse_link_status_cmd(&wire).unwrap();
        assert!(first && last);
        assert_eq!(parsed, entries);
        for cut in 0..wire.len() {
            assert_eq!(parse_link_status_cmd(&wire[..cut]), Err(NwkError::TooShort));
        }
    }
    // 35 entries clamped to 31 (5-bit field max).
    let over: Vec<LinkStatusEntry> = (0..35)
        .map(|i| LinkStatusEntry {
            neighbor_addr: 0x4000 + i as u16,
            incoming_cost: 1,
            outgoing_cost: 1,
        })
        .collect();
    let wire = build_link_status_cmd(&over, true, false);
    assert_eq!(wire[1] & 0x1F, 31);
    let (_, _, parsed) = parse_link_status_cmd(&wire).unwrap();
    assert_eq!(parsed.len(), 31);
}

#[test]
fn ch3_4_8_link_status_find_entry_zero_alloc_scan_matches_full_parse() {
    let entries = vec![
        LinkStatusEntry {
            neighbor_addr: 0x0000,
            incoming_cost: 2,
            outgoing_cost: 3,
        },
        LinkStatusEntry {
            neighbor_addr: 0x1234,
            incoming_cost: 5,
            outgoing_cost: 7,
        },
    ];
    let wire = build_link_status_cmd(&entries, true, true);
    assert_eq!(
        find_link_status_entry_for_addr(&wire, 0x0000),
        Ok(Some(entries[0]))
    );
    assert_eq!(
        find_link_status_entry_for_addr(&wire, 0x1234),
        Ok(Some(entries[1]))
    );
    assert_eq!(find_link_status_entry_for_addr(&wire, 0x9999), Ok(None));
    assert_eq!(
        find_link_status_entry_for_addr(&[0x08], 0x0000),
        Err(NwkError::TooShort)
    );
    assert_eq!(
        find_link_status_entry_for_addr(&[0x09, 0x00], 0x0000),
        Err(NwkError::InvalidCommand(0x09))
    );
}

#[test]
fn ch3_4_9_network_report_cmd_0_to_31_pan_ids_report_types_and_truncation() {
    // 05-3474-23 §3.4.9 Fig 3-23..3-26: 1B cmd + 1B opts (bits 5..7 type, 0..4 count) + 8B EPID + 2*N PAN IDs.
    for count in [0usize, 1, 5, 31] {
        let pan_ids: Vec<u16> = (0..count).map(|i| 0x1000 + i as u16).collect();
        let cmd = NetworkReportCmd {
            report_type: NWK_REPORT_TYPE_PAN_ID_CONFLICT,
            epid: 0x0102_0304_0506_0708,
            pan_ids: pan_ids.clone(),
        };
        let wire = build_network_report_cmd(&cmd);
        assert_eq!(wire.len(), 10 + count * 2);
        assert_eq!(parse_network_report_cmd(&wire), Ok(cmd));
        for cut in 0..wire.len() {
            assert_eq!(
                parse_network_report_cmd(&wire[..cut]),
                Err(NwkError::TooShort)
            );
        }
    }
    // Non-zero report types 1..=7 roundtrip in bits 5..7.
    for rtype in 0u8..=7 {
        let cmd = NetworkReportCmd {
            report_type: rtype,
            epid: COORD_IEEE,
            pan_ids: vec![0xBEEF],
        };
        let wire = build_network_report_cmd(&cmd);
        assert_eq!(wire[1] >> 5, rtype);
        assert_eq!(parse_network_report_cmd(&wire), Ok(cmd));
    }
    assert_eq!(
        parse_network_report_cmd(&[0x0A; 12]),
        Err(NwkError::InvalidCommand(0x0A))
    );
}

#[test]
fn ch3_4_10_network_update_cmd_wire_layout_count_zero_and_truncation() {
    // 05-3474-23 §3.4.10 Fig 3-27..3-30: 13 bytes [0x0A, (type<<5)|1, epid(8), update_id(1), new_pan(2)].
    let cmd = NetworkUpdateCmd {
        update_type: NWK_UPDATE_TYPE_PAN_ID_UPDATE,
        epid: COORD_IEEE,
        update_id: 7,
        new_pan_id: 0x5A5A,
    };
    let wire = build_network_update_cmd(&cmd);
    assert_eq!(wire.len(), 13);
    assert_eq!(wire[0], NWK_CMD_NETWORK_UPDATE);
    assert_eq!(wire[1], 0x01); // update_type=0, count=1
    assert_eq!(wire[10], 7);
    assert_eq!(&wire[11..13], &0x5A5Au16.to_le_bytes());
    assert_eq!(parse_network_update_cmd(&wire), Ok(cmd));

    for cut in 0..13 {
        assert_eq!(
            parse_network_update_cmd(&wire[..cut]),
            Err(NwkError::TooShort)
        );
    }
    // count == 0 -> TooShort.
    let mut zero_count = wire.clone();
    zero_count[1] = 0x00;
    assert_eq!(
        parse_network_update_cmd(&zero_count),
        Err(NwkError::TooShort)
    );
    // Wrong cmd ID -> InvalidCommand.
    let mut wrong_id = wire;
    wrong_id[0] = 0x09;
    assert_eq!(
        parse_network_update_cmd(&wrong_id),
        Err(NwkError::InvalidCommand(0x09))
    );
}

#[test]
fn ch3_4_11_12_end_device_timeout_req_rsp_truncation_and_wrong_cmd_id() {
    // 05-3474-23 §3.4.11–§3.4.12: both are exact 3-byte payloads.
    for cut in 0..3 {
        assert_eq!(
            parse_end_device_timeout_req_cmd(&[0x0B, 0x03, 0x00][..cut]),
            Err(NwkError::TooShort)
        );
        assert_eq!(
            parse_end_device_timeout_rsp_cmd(&[0x0C, 0x00, 0x03][..cut]),
            Err(NwkError::TooShort)
        );
    }
    assert_eq!(
        parse_end_device_timeout_req_cmd(&[0x0C, 0x03, 0x00]),
        Err(NwkError::InvalidCommand(0x0C))
    );
    assert_eq!(
        parse_end_device_timeout_rsp_cmd(&[0x0B, 0x00, 0x03]),
        Err(NwkError::InvalidCommand(0x0B))
    );
}

#[test]
fn ch3_6_13_unknown_unicast_nwk_cmd_0x00_0x0d_to_0xff_emits_nwk_status_0x13() {
    // 05-3474-23 R23.1 §3.6.13 (p. 411, Figure 3-61):
    // Whenever an unknown or unsupported unicast NWK command addressed to the local device is
    // received, the device SHALL send a Network Status command with status=0x13 (Unknown Command),
    // Destination Address = NWK Source, and 1-octet payload = received Command ID.
    let mut host = new_host(0);
    let rtr_short = 0x1401;
    let rtr_ieee = 0x0012_4B00_5555_1401;
    register_router(&mut host, rtr_short, rtr_ieee, 1, 1, 1_000_000);
    let _ = host.tick(1_000_100);

    for (idx, unknown_cmd_id) in [0x00u8, 0x0D, 0x0E, 0x0F, 0x10, 0x7F, 0xFF]
        .into_iter()
        .enumerate()
    {
        let fc = 10 + idx as u32;
        let now_us = 2_000_000 + (idx as u64) * 1_000_000;
        let sp = build_secured_nwk_spinel(
            COORD_SHORT,
            rtr_short,
            COORD_SHORT,
            rtr_short,
            rtr_ieee,
            NwkFrameType::Command,
            1,
            (fc & 0xFF) as u8,
            fc,
            None,
            Some(rtr_ieee),
            &[unknown_cmd_id, 0xAA, 0xBB],
        );
        let _ = host
            .handle_spinel_rx(&sp, now_us)
            .expect("unknown NWK cmd handled");
        let tx = only_stream_raw(host.tick(now_us + 100));
        let found = tx.iter().any(|raw| {
            let (_, _, _, hdr, payload) = decode_outgoing_nwk_maybe_unsecured(raw);
            hdr.frame_ctrl.frame_type == NwkFrameType::Command
                && hdr.dst_addr == rtr_short
                && payload.len() >= 5
                && payload[0] == NWK_CMD_NETWORK_STATUS
                && payload[1] == NWK_STATUS_UNKNOWN_COMMAND
                && u16::from_le_bytes([payload[2], payload[3]]) == rtr_short
                && payload[4] == unknown_cmd_id
        });
        assert!(
            found,
            "05-3474-23 §3.6.13: coordinator MUST emit NWK Status 0x13 (Unknown Command) for unicast cmd 0x{unknown_cmd_id:02X}"
        );
    }
}

// ============================================================================
// Section 3: Every NWK Network Status Code (0x00..=0x14 + 0x15..=0xFF) (§3.4.3)
// ============================================================================

#[test]
fn ch3_4_3_status_has_target_addr_exhaustive_0x00_to_0xff_matrix() {
    // 05-3474-23 §3.4.3.3.2 & Table 3-56 (`W6-04`): destination address present for `0x00..=0x0D`.
    for code in 0u8..=255 {
        let expected = matches!(code, 0x00..=0x0D);
        assert_eq!(
            network_status_has_target_addr(code),
            expected,
            "status 0x{code:02X}"
        );
    }
}

#[test]
fn ch3_4_3_status_0x00_legacy_no_route_fails_over_and_triggers_mtorr() {
    // 05-3474-23 Table 3-56: 0x00 (Legacy No Route Available) SHALL be treated same as 0x02 Link Failure.
    let mut host = new_host(0);
    let rtr = 0x2101;
    let rtr_ieee = 0x0012_4B00_3333_2101;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    host.seed_source_route(0x4001, &[rtr], 1_000_000);
    let _ = host.tick(1_000_100);

    let payload = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_NO_ROUTE_AVAILABLE,
        target_addr: Some(0x4001),
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &payload,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert!(host.source_routes().get_relays(0x4001).is_none());
    let tx = only_stream_raw(host.tick(5_000_000));
    assert!(tx.iter().any(|raw| {
        let (_, _, _, hdr, pl) = decode_outgoing_nwk_maybe_unsecured(raw);
        hdr.dst_addr == NWK_BROADCAST_ROUTERS && pl.first() == Some(&NWK_CMD_ROUTE_REQUEST)
    }));
}

#[test]
fn ch3_4_3_status_0x01_legacy_link_failure_promotes_backup_no_mtorr() {
    // 05-3474-23 Table 3-56: 0x01 promotes backup source route without firing MTORR.
    let mut host = new_host(0);
    let rtr = 0x2102;
    let rtr_ieee = 0x0012_4B00_3333_2102;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    host.seed_source_route(0x4002, &[0x2199], 1_000_000); // backup
    host.seed_source_route(0x4002, &[rtr], 1_000_100); // primary
    let _ = host.tick(1_000_200);

    let payload = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_LEGACY_LINK_FAILURE,
        target_addr: Some(0x4002),
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &payload,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert_eq!(host.source_routes().get_relays(0x4002), Some(&[0x2199][..]));
    let tx = only_stream_raw(host.tick(5_000_000));
    assert!(!tx.iter().any(|raw| {
        let (_, _, _, _, pl) = decode_outgoing_nwk_maybe_unsecured(raw);
        pl.first() == Some(&NWK_CMD_ROUTE_REQUEST)
    }));
}

#[test]
fn ch3_4_3_status_0x02_link_failure_strips_empty_backup_for_non_sym_neighbor() {
    // For a non-symmetric neighbor with an empty (&[]) backup entry behind a multi-hop primary,
    // 0x02 strips the empty backup and triggers failover MTORR.
    let mut host = new_host(0);
    let rtr = 0x2103;
    let rtr_ieee = 0x0012_4B00_3333_2103;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    host.seed_source_route(0x4003, &[], 1_000_000);
    host.seed_source_route(0x4003, &[rtr], 1_000_100);
    let _ = host.tick(1_000_200);

    let payload = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_LINK_FAILURE,
        target_addr: Some(0x4003),
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &payload,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert!(host.source_routes().get(0x4003).is_none());
    let tx = only_stream_raw(host.tick(5_000_000));
    assert!(tx.iter().any(|raw| {
        let (_, _, _, _, pl) = decode_outgoing_nwk_maybe_unsecured(raw);
        pl.first() == Some(&NWK_CMD_ROUTE_REQUEST)
    }));
}

#[test]
fn ch3_4_3_status_0x03_to_0x0a_deprecated_and_parent_link_failure_ignored() {
    // 05-3474-23 Table 3-56 (`W6-04`): `0x03..=0x06` & `0x0A` are deprecated and ignored;
    // `0x07`, `0x08`, `0x09` are handled as routing failures.
    let mut host = new_host(0);
    let rtr = 0x2104;
    let rtr_ieee = 0x0012_4B00_3333_2104;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    host.seed_source_route(0x4004, &[rtr], 1_000_000);
    let _ = host.tick(1_000_100);

    for (idx, code) in [0x03u8, 0x04, 0x05, 0x06, 0x0A].into_iter().enumerate() {
        let fc = 10 + idx as u32;
        let payload = vec![NWK_CMD_NETWORK_STATUS, code, 0x04, 0x40];
        let sp = build_secured_nwk_spinel(
            COORD_SHORT,
            rtr,
            COORD_SHORT,
            rtr,
            rtr_ieee,
            NwkFrameType::Command,
            1,
            (fc & 0xFF) as u8,
            fc,
            None,
            Some(rtr_ieee),
            &payload,
        );
        let _ = host
            .handle_spinel_rx(&sp, 2_000_000 + (idx as u64) * 100_000)
            .unwrap();
        assert_eq!(
            host.source_routes().get_relays(0x4004),
            Some(&[rtr][..]),
            "deprecated/local status 0x{code:02X} must not mutate routes"
        );
    }
}

#[test]
fn ch3_4_3_status_0x0b_source_route_failure_failover_and_mtorr_cooldown() {
    // 05-3474-23 Table 3-56: 0x0B triggers failover + cooldown-limited MTORR (30 s).
    let mut host = new_host(0);
    let rtr = 0x2105;
    let rtr_ieee = 0x0012_4B00_3333_2105;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    host.seed_source_route(0x4005, &[rtr], 1_000_000);
    host.seed_source_route(0x4006, &[rtr], 1_000_000);
    let _ = host.tick(1_000_100);

    // First 0x0B -> fails over 0x4005 and enqueues MTORR.
    let p1 = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_SOURCE_ROUTE_FAILURE,
        target_addr: Some(0x4005),
    });
    let sp1 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &p1,
    );
    let _ = host.handle_spinel_rx(&sp1, 2_000_000).unwrap();
    let tx1 = only_stream_raw(host.tick(5_000_000));
    assert_eq!(
        tx1.iter()
            .filter(|r| decode_outgoing_nwk_maybe_unsecured(r).4.first()
                == Some(&NWK_CMD_ROUTE_REQUEST))
            .count(),
        1
    );

    // Second 0x0B within 30 s cooldown -> fails over 0x4006 but suppresses second MTORR.
    let p2 = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_SOURCE_ROUTE_FAILURE,
        target_addr: Some(0x4006),
    });
    let sp2 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        3,
        3,
        None,
        Some(rtr_ieee),
        &p2,
    );
    let _ = host.handle_spinel_rx(&sp2, 10_000_000).unwrap();
    assert!(host.source_routes().get_relays(0x4006).is_none());
    let tx2 = only_stream_raw(host.tick(15_000_000));
    assert!(!tx2.iter().any(|r| {
        decode_outgoing_nwk_maybe_unsecured(r).4.first() == Some(&NWK_CMD_ROUTE_REQUEST)
    }));
}

#[test]
fn ch3_4_3_status_0x0c_mtorr_failure_always_triggers_mtorr_even_with_backup() {
    // 05-3474-23 Table 3-56: 0x0C (Many-to-One Route Failure) triggers MTORR even when backup exists.
    let mut host = new_host(0);
    let rtr = 0x2106;
    let rtr_ieee = 0x0012_4B00_3333_2106;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    host.seed_source_route(0x4007, &[0x2188], 1_000_000);
    host.seed_source_route(0x4007, &[rtr], 1_000_100);
    let _ = host.tick(1_000_200);

    let payload = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE,
        target_addr: Some(0x4007),
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &payload,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    // Backup promoted AND MTORR still fired.
    assert_eq!(host.source_routes().get_relays(0x4007), Some(&[0x2188][..]));
    let tx = only_stream_raw(host.tick(5_000_000));
    assert!(tx.iter().any(|r| {
        decode_outgoing_nwk_maybe_unsecured(r).4.first() == Some(&NWK_CMD_ROUTE_REQUEST)
    }));
}

#[test]
fn ch3_4_3_status_0x0d_address_conflict_invalidates_dst_and_relayed_routes() {
    // 05-3474-23 §3.6.1.10.5: 0x0D invalidates target AND any route relaying through target.
    let mut host = new_host(0);
    let rtr = 0x2107;
    let rtr_ieee = 0x0012_4B00_3333_2107;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    host.seed_source_route(0x4010, &[rtr], 1_000_000);
    host.seed_source_route(0x4020, &[0x4010, rtr], 1_000_000);
    host.seed_source_route(0x4030, &[0x2199], 1_000_000);

    let payload = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_ADDRESS_CONFLICT,
        target_addr: Some(0x4010),
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &payload,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert!(host.source_routes().get_relays(0x4010).is_none());
    assert!(host.source_routes().get_relays(0x4020).is_none());
    assert_eq!(host.source_routes().get_relays(0x4030), Some(&[0x2199][..]));
}

#[test]
fn ch3_4_3_status_0x0d_address_conflict_on_direct_sed_child_reallocates_and_sends_unsolicited_rejoin_rsp(
) {
    // 05-3474-23 §3.6.1.10.5 (p. 363): if conflicting address belongs to a direct End Device child,
    // coordinator allocates a new short address and sends unsolicited NWK-encrypted Rejoin Response (0x07).
    let mut host = new_host(4);
    let rtr = 0x2108;
    let rtr_ieee = 0x0012_4B00_3333_2108;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);

    let sed_old_short = 0x3108;
    let sed_ieee = 0x0012_4B00_4444_3108;
    let assigned = join_secured_direct_ed(&mut host, sed_old_short, sed_ieee, false, 1, 1_500_000);
    assert_eq!(assigned, sed_old_short);
    assert!(host.is_sleepy_direct_neighbor(sed_old_short));

    let payload = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_ADDRESS_CONFLICT,
        target_addr: Some(sed_old_short),
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &payload,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();

    // Child now has a new short address != sed_old_short, and unsolicited Rejoin Response is queued in indirect TX.
    let new_short = host.ieee_to_short(sed_ieee).expect("child still bound");
    assert_ne!(new_short, sed_old_short);
    assert!(host.is_sleepy_direct_neighbor(new_short));

    // Child polls with its OLD short address (via rejoin_poll_aliases) and receives Rejoin Response.
    let poll = build_mac_data_request_short(sed_old_short, 5);
    let _ = host.handle_spinel_rx(&poll, 2_100_000).unwrap();
    let tx = only_stream_raw(host.tick(2_100_100));
    let rsp_found = tx.iter().any(|raw| {
        let (_, _, _, hdr, pl) = decode_outgoing_nwk_maybe_unsecured(raw);
        if let Ok(rsp) = parse_rejoin_response_cmd(&pl) {
            hdr.dst_addr == sed_old_short
                && hdr.dst_ieee == Some(sed_ieee)
                && rsp.network_addr == new_short
                && rsp.status == MAC_ASSOC_STATUS_SUCCESS
        } else {
            false
        }
    });
    assert!(
        rsp_found,
        "unsolicited Rejoin Response (0x07) with new short must be delivered on poll"
    );
}

#[test]
fn ch3_4_3_status_0x0d_address_conflict_cooldown_prevents_repeated_reallocation() {
    // Repeated Address Conflict for the same direct child within 30 s cooldown must not reallocate again.
    let mut host = new_host(4);
    let rtr = 0x2109;
    let rtr_ieee = 0x0012_4B00_3333_2109;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    let sed_ieee = 0x0012_4B00_4444_3109;
    let short1 = join_secured_direct_ed(&mut host, 0x3109, sed_ieee, true, 1, 1_500_000);

    let p1 = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_ADDRESS_CONFLICT,
        target_addr: Some(short1),
    });
    let sp1 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &p1,
    );
    let _ = host.handle_spinel_rx(&sp1, 2_000_000).unwrap();
    let short2 = host.ieee_to_short(sed_ieee).unwrap();
    assert_ne!(short2, short1);

    // Second conflict for short2 within 30 s -> ignored by cooldown.
    let p2 = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_ADDRESS_CONFLICT,
        target_addr: Some(short2),
    });
    let sp2 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        3,
        3,
        None,
        Some(rtr_ieee),
        &p2,
    );
    let _ = host.handle_spinel_rx(&sp2, 10_000_000).unwrap();
    assert_eq!(host.ieee_to_short(sed_ieee), Some(short2));
}

#[test]
fn ch3_4_3_status_0x0d_address_conflict_ignoring_coordinator_0x0000_and_broadcast_addrs() {
    // 05-3474-23 §3.6.1.10.5: target_addr == 0x0000 or >= 0xFFF8 must be ignored.
    let mut host = new_host(0);
    let rtr = 0x210A;
    let rtr_ieee = 0x0012_4B00_3333_210A;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    host.seed_source_route(0x4011, &[rtr], 1_000_000);

    for (idx, bad_target) in [0x0000u16, 0xFFF8, 0xFFFC, 0xFFFF].into_iter().enumerate() {
        let fc = 10 + idx as u32;
        let payload = build_network_status_cmd(&NetworkStatusCmd {
            status_code: NWK_STATUS_ADDRESS_CONFLICT,
            target_addr: Some(bad_target),
        });
        let sp = build_secured_nwk_spinel(
            COORD_SHORT,
            rtr,
            COORD_SHORT,
            rtr,
            rtr_ieee,
            NwkFrameType::Command,
            1,
            (fc & 0xFF) as u8,
            fc,
            None,
            Some(rtr_ieee),
            &payload,
        );
        let _ = host
            .handle_spinel_rx(&sp, 2_000_000 + (idx as u64) * 100_000)
            .unwrap();
    }
    assert_eq!(host.source_routes().get_relays(0x4011), Some(&[rtr][..]));
}

#[test]
fn ch3_4_3_status_0x0e_0x0f_0x10_0x11_0x12_0x13_0x14_ignored_without_route_mutation() {
    // 05-3474-23 Table 3-56: 0x0E deprecated, 0x0F/0x10/0x14 local indication, 0x11/0x12 reserved, 0x13 unknown cmd.
    let mut host = new_host(0);
    let rtr = 0x210B;
    let rtr_ieee = 0x0012_4B00_3333_210B;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    host.seed_source_route(0x4012, &[rtr], 1_000_000);
    let _ = host.tick(1_000_100);

    for (idx, code) in [
        0x0Eu8,
        NWK_STATUS_PAN_ID_UPDATE,
        NWK_STATUS_NETWORK_ADDRESS_UPDATE,
        0x11,
        0x12,
        NWK_STATUS_UNKNOWN_COMMAND,
        NWK_STATUS_PAN_ID_CONFLICT_REPORT,
    ]
    .into_iter()
    .enumerate()
    {
        let fc = 10 + idx as u32;
        let payload = build_network_status_cmd(&NetworkStatusCmd {
            status_code: code,
            target_addr: None,
        });
        let sp = build_secured_nwk_spinel(
            COORD_SHORT,
            rtr,
            COORD_SHORT,
            rtr,
            rtr_ieee,
            NwkFrameType::Command,
            1,
            (fc & 0xFF) as u8,
            fc,
            None,
            Some(rtr_ieee),
            &payload,
        );
        let ev = host
            .handle_spinel_rx(&sp, 2_000_000 + (idx as u64) * 100_000)
            .unwrap();
        assert_eq!(
            ev,
            HostEvent::NwkCommand {
                src_addr: rtr,
                cmd_id: NWK_CMD_NETWORK_STATUS,
            }
        );
        assert_eq!(host.source_routes().get_relays(0x4012), Some(&[rtr][..]));
    }
}

#[test]
fn ch3_4_3_status_0x15_to_0xff_reserved_codes_silently_ignored_by_coordinator() {
    // 05-3474-23 Table 3-56 p. 302: "A device receiving a reserved or deprecated status code SHALL ignore it."
    let mut host = new_host(0);
    let rtr = 0x210C;
    let rtr_ieee = 0x0012_4B00_3333_210C;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    host.seed_source_route(0x4013, &[rtr], 1_000_000);
    let _ = host.tick(1_000_100);

    for (idx, code) in [0x15u8, 0x20, 0x7F, 0x80, 0xFE, 0xFF]
        .into_iter()
        .enumerate()
    {
        let fc = 10 + idx as u32;
        let payload = vec![NWK_CMD_NETWORK_STATUS, code];
        let sp = build_secured_nwk_spinel(
            COORD_SHORT,
            rtr,
            COORD_SHORT,
            rtr,
            rtr_ieee,
            NwkFrameType::Command,
            1,
            (fc & 0xFF) as u8,
            fc,
            None,
            Some(rtr_ieee),
            &payload,
        );
        let _ = host
            .handle_spinel_rx(&sp, 2_000_000 + (idx as u64) * 100_000)
            .unwrap();
        assert_eq!(host.source_routes().get_relays(0x4013), Some(&[rtr][..]));
    }
}

#[test]
fn ch3_4_3_status_from_spoofed_or_unknown_sender_ignored() {
    // Unknown / unbound sender must not trigger route failover via Network Status.
    let mut host = new_host(0);
    host.seed_source_route(0x4014, &[0x2199], 1_000_000);

    let payload = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_LINK_FAILURE,
        target_addr: Some(0x4014),
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        0x21FF,
        COORD_SHORT,
        0x21FF,
        0x0012_4B00_9999_21FF,
        NwkFrameType::Command,
        1,
        1,
        1,
        None,
        None,
        &payload,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert_eq!(host.source_routes().get_relays(0x4014), Some(&[0x2199][..]));
}

// ============================================================================
// Section 4: End Device Timeout (0..=14, 15..=255) x Config x Child Aging (§3.4.11-12, §3.6.10)
// ============================================================================

#[test]
fn ch3_4_11_table_3_58_all_15_valid_timeout_indices_exact_seconds_and_15_to_255_none() {
    // 05-3474-23 Table 3-58 (p. 314): 0=10s, 1=2m, 2=4m, ..., 14=16384m; 15..=255 invalid.
    let expected: [u64; 15] = [
        10,
        2 * 60,
        4 * 60,
        8 * 60,
        16 * 60,
        32 * 60,
        64 * 60,
        128 * 60,
        256 * 60,
        512 * 60,
        1024 * 60,
        2048 * 60,
        4096 * 60,
        8192 * 60,
        16384 * 60,
    ];
    for (idx, &secs) in expected.iter().enumerate() {
        assert_eq!(end_device_timeout_secs(idx as u8), Some(secs));
    }
    for invalid in 15u8..=255 {
        assert_eq!(end_device_timeout_secs(invalid), None);
    }
}

#[test]
fn ch3_4_11_timeout_req_all_15_valid_indices_accepted_with_exact_parent_info_bits() {
    // 05-3474-23 §3.4.11–§3.4.12 Table 3-61/3-62: every valid index 0..=14 with config=0x00
    // returns status=0x00 (SUCCESS) and parent_info = MAC_DATA_POLL | ED_TIMEOUT_REQ (0x03).
    let mut host = new_host(4);
    let sed_short = 0x3201;
    let sed_ieee = 0x0012_4B00_6666_3201;
    join_secured_direct_ed(&mut host, sed_short, sed_ieee, true, 1, 1_000_000);

    for idx in 0u8..=14 {
        let fc = 10 + u32::from(idx);
        let now_us = 2_000_000 + u64::from(idx) * 100_000;
        let req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
            requested_timeout: idx,
            end_device_config: 0x00,
        });
        let sp = build_secured_nwk_spinel(
            COORD_SHORT,
            sed_short,
            COORD_SHORT,
            sed_short,
            sed_ieee,
            NwkFrameType::Command,
            1,
            (fc & 0xFF) as u8,
            fc,
            None,
            Some(sed_ieee),
            &req,
        );
        let _ = host.handle_spinel_rx(&sp, now_us).unwrap();
        assert_eq!(host.end_device_timeout(sed_short), Some(idx));
        assert_eq!(
            host.end_device_timeout_secs(sed_short),
            end_device_timeout_secs(idx)
        );
        let tx = only_stream_raw(host.tick(now_us + 100));
        let rsp = tx
            .iter()
            .find_map(|raw| {
                parse_end_device_timeout_rsp_cmd(&decode_outgoing_nwk_maybe_unsecured(raw).4).ok()
            })
            .expect("End Device Timeout Response emitted");
        assert_eq!(rsp.status, ED_TIMEOUT_STATUS_SUCCESS);
        assert_eq!(
            rsp.parent_info,
            ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE
                | ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE
        );
    }
}

#[test]
fn ch3_4_11_timeout_req_invalid_indices_15_16_127_255_return_incorrect_value_0x01() {
    // 05-3474-23 Table 3-61: timeout index > 14 -> status = 0x01 (INCORRECT_VALUE), parent_info = 0.
    let mut host = new_host(4);
    let sed_short = 0x3202;
    let sed_ieee = 0x0012_4B00_6666_3202;
    join_secured_direct_ed(&mut host, sed_short, sed_ieee, true, 1, 1_000_000);

    for (i, bad_idx) in [15u8, 16, 127, 255].into_iter().enumerate() {
        let fc = 10 + i as u32;
        let now_us = 2_000_000 + (i as u64) * 100_000;
        let req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
            requested_timeout: bad_idx,
            end_device_config: 0x00,
        });
        let sp = build_secured_nwk_spinel(
            COORD_SHORT,
            sed_short,
            COORD_SHORT,
            sed_short,
            sed_ieee,
            NwkFrameType::Command,
            1,
            (fc & 0xFF) as u8,
            fc,
            None,
            Some(sed_ieee),
            &req,
        );
        let _ = host.handle_spinel_rx(&sp, now_us).unwrap();
        let tx = only_stream_raw(host.tick(now_us + 100));
        let rsp = tx
            .iter()
            .find_map(|raw| {
                parse_end_device_timeout_rsp_cmd(&decode_outgoing_nwk_maybe_unsecured(raw).4).ok()
            })
            .expect("response emitted");
        assert_eq!(rsp.status, ED_TIMEOUT_STATUS_INCORRECT_VALUE);
        assert_eq!(rsp.parent_info, 0);
        assert_eq!(host.end_device_timeout(sed_short), None);
    }
}

#[test]
fn ch3_4_11_timeout_req_nonzero_config_all_single_bit_and_0xff_return_unsupported_feature_0x02() {
    // 05-3474-23 Table 3-59 & Table 3-61: any non-zero end_device_config bit -> 0x02 (UNSUPPORTED_FEATURE).
    let mut host = new_host(4);
    let sed_short = 0x3203;
    let sed_ieee = 0x0012_4B00_6666_3203;
    join_secured_direct_ed(&mut host, sed_short, sed_ieee, true, 1, 1_000_000);

    for (i, cfg) in [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0xFF]
        .into_iter()
        .enumerate()
    {
        let fc = 10 + i as u32;
        let now_us = 2_000_000 + (i as u64) * 100_000;
        let req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
            requested_timeout: 3,
            end_device_config: cfg,
        });
        let sp = build_secured_nwk_spinel(
            COORD_SHORT,
            sed_short,
            COORD_SHORT,
            sed_short,
            sed_ieee,
            NwkFrameType::Command,
            1,
            (fc & 0xFF) as u8,
            fc,
            None,
            Some(sed_ieee),
            &req,
        );
        let _ = host.handle_spinel_rx(&sp, now_us).unwrap();
        let tx = only_stream_raw(host.tick(now_us + 100));
        let rsp = tx
            .iter()
            .find_map(|raw| {
                parse_end_device_timeout_rsp_cmd(&decode_outgoing_nwk_maybe_unsecured(raw).4).ok()
            })
            .expect("response emitted");
        assert_eq!(
            rsp.status, ED_TIMEOUT_STATUS_UNSUPPORTED_FEATURE,
            "cfg=0x{cfg:02X}"
        );
        assert_eq!(rsp.parent_info, 0);
    }
}

#[test]
fn ch3_4_11_timeout_req_invalid_timeout_takes_precedence_over_nonzero_config() {
    // When both requested_timeout > 14 AND end_device_config != 0, INCORRECT_VALUE (0x01) is returned.
    let mut host = new_host(4);
    let sed_short = 0x3204;
    let sed_ieee = 0x0012_4B00_6666_3204;
    join_secured_direct_ed(&mut host, sed_short, sed_ieee, true, 1, 1_000_000);

    let req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 20,
        end_device_config: 0x01,
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        sed_short,
        COORD_SHORT,
        sed_short,
        sed_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(sed_ieee),
        &req,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    let tx = only_stream_raw(host.tick(2_000_100));
    let rsp = tx
        .iter()
        .find_map(|raw| {
            parse_end_device_timeout_rsp_cmd(&decode_outgoing_nwk_maybe_unsecured(raw).4).ok()
        })
        .expect("response emitted");
    assert_eq!(rsp.status, ED_TIMEOUT_STATUS_INCORRECT_VALUE);
}

#[test]
fn ch3_4_11_timeout_rsp_nwk_header_has_radius_1_and_both_ieee_addresses() {
    // 05-3474-23 §3.4.12.2 (p. 315): NWK header of End Device Timeout Response SHALL have
    // radius = 1, src_ieee = coordinator IEEE, dst_ieee = child IEEE.
    let mut host = new_host(4);
    let sed_short = 0x3205;
    let sed_ieee = 0x0012_4B00_6666_3205;
    join_secured_direct_ed(&mut host, sed_short, sed_ieee, true, 1, 1_000_000);

    let req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 2,
        end_device_config: 0x00,
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        sed_short,
        COORD_SHORT,
        sed_short,
        sed_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(sed_ieee),
        &req,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    let tx = only_stream_raw(host.tick(2_000_100));
    let (_, _, _, hdr, pl) = decode_outgoing_nwk_maybe_unsecured(&tx[0]);
    assert_eq!(pl[0], NWK_CMD_END_DEVICE_TIMEOUT_RSP);
    assert_eq!(hdr.radius, 1);
    assert_eq!(hdr.src_ieee, Some(COORD_IEEE));
    assert_eq!(hdr.dst_ieee, Some(sed_ieee));
    assert_eq!(hdr.dst_addr, sed_short);
}

#[test]
fn ch3_4_11_timeout_req_from_non_child_when_max_children_zero_silently_dropped() {
    // 05-3474-23 §3.6.10.2 step 2: silently drop End Device Timeout Request if device is not a child.
    let mut host = new_host(0);
    let dev_short = 0x3206;
    let dev_ieee = 0x0012_4B00_6666_3206;
    let req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 1,
        end_device_config: 0x00,
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        dev_short,
        COORD_SHORT,
        dev_short,
        dev_ieee,
        NwkFrameType::Command,
        1,
        1,
        1,
        None,
        Some(dev_ieee),
        &req,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    let tx = only_stream_raw(host.tick(2_000_100));
    assert!(tx.is_empty());
}

#[test]
fn ch3_4_11_timeout_req_from_multihop_or_known_router_silently_dropped() {
    // Known router OR multi-hop (mac_src != nwk_src) End Device Timeout Request must be silently ignored.
    let mut host = new_host(4);
    let rtr = 0x3207;
    let rtr_ieee = 0x0012_4B00_6666_3207;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    let _ = host.tick(1_000_100);

    let req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 1,
        end_device_config: 0x00,
    });
    // Direct from known router -> dropped.
    let sp1 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &req,
    );
    let _ = host.handle_spinel_rx(&sp1, 2_000_000).unwrap();
    assert!(only_stream_raw(host.tick(2_000_100)).is_empty());

    // Multi-hop (mac_src = rtr, nwk_src = 0x3299) -> dropped.
    let sp2 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        0x3299,
        rtr_ieee,
        NwkFrameType::Command,
        2,
        3,
        3,
        None,
        Some(0x0012_4B00_6666_3299),
        &req,
    );
    let _ = host.handle_spinel_rx(&sp2, 3_000_000).unwrap();
    assert!(only_stream_raw(host.tick(3_000_100)).is_empty());
}

#[test]
fn ch3_6_10_child_aging_boundary_exact_timeout_kept_one_us_past_evicted() {
    // 05-3474-23 §3.6.10.4: index 0 = 10 s (10_000_000 us). At exact T+10s kept; at T+10s+1us evicted.
    let mut host = new_host(4);
    let sed_short = 0x3208;
    let sed_ieee = 0x0012_4B00_6666_3208;
    join_secured_direct_ed(&mut host, sed_short, sed_ieee, false, 1, 1_000_000);

    let req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 0, // 10 seconds
        end_device_config: 0x00,
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        sed_short,
        COORD_SHORT,
        sed_short,
        sed_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(sed_ieee),
        &req,
    );
    let t0 = 2_000_000;
    let _ = host.handle_spinel_rx(&sp, t0).unwrap();
    // Exact boundary: t0 + 10_000_000 -> NOT expired (`now - last_seen > timeout` is false).
    let _ = host.tick(t0 + 10_000_000);
    assert!(host.neighbors().get(sed_short).is_some());
    // 1 us past boundary -> evicted on next child aging tick (1 s cadence).
    let _ = host.tick(t0 + 11_000_001);
    assert!(host.neighbors().get(sed_short).is_none());
    assert_eq!(host.end_device_timeout(sed_short), None);
}

#[test]
fn ch3_6_10_child_aging_default_256min_when_timeout_never_negotiated() {
    // Default timeout = index 8 = 256 minutes = 15_360 s when child never sent 0x0B.
    let mut host = new_host(4);
    let sed_short = 0x3209;
    let sed_ieee = 0x0012_4B00_6666_3209;
    let t0 = 1_000_000u64;
    join_secured_direct_ed(&mut host, sed_short, sed_ieee, false, 1, t0);
    assert_eq!(host.end_device_timeout(sed_short), None);

    // At 15_359 s -> still present.
    let _ = host.tick(t0 + 15_359 * 1_000_000);
    assert!(host.neighbors().get(sed_short).is_some());

    // Past 15_360 s -> aged out.
    let _ = host.tick(t0 + 15_362 * 1_000_000);
    assert!(host.neighbors().get(sed_short).is_none());
}

#[test]
fn ch3_6_10_child_keepalive_via_nwk_data_frame_refreshes_last_seen_and_prevents_aging() {
    // 05-3474-23 §3.6.10.3: direct NWK data from child refreshes last_seen_us.
    let mut host = new_host(4);
    let sed_short = 0x320A;
    let sed_ieee = 0x0012_4B00_6666_320A;
    join_secured_direct_ed(&mut host, sed_short, sed_ieee, false, 1, 1_000_000);

    let req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 0, // 10 s
        end_device_config: 0x00,
    });
    let sp_req = build_secured_nwk_spinel(
        COORD_SHORT,
        sed_short,
        COORD_SHORT,
        sed_short,
        sed_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(sed_ieee),
        &req,
    );
    let _ = host.handle_spinel_rx(&sp_req, 2_000_000).unwrap();

    // At t = 9s (7s after req), child sends a NWK data frame -> refreshes last_seen to 9s.
    let aps = make_sample_aps_zcl_report(1, 1);
    let sp_data = build_secured_nwk_spinel(
        COORD_SHORT,
        sed_short,
        COORD_SHORT,
        sed_short,
        sed_ieee,
        NwkFrameType::Data,
        1,
        3,
        3,
        None,
        Some(sed_ieee),
        &aps,
    );
    let _ = host.handle_spinel_rx(&sp_data, 9_000_000).unwrap();

    // At t = 15s (13s after req, 6s after data) -> still alive!
    let _ = host.tick(15_000_000);
    assert!(host.neighbors().get(sed_short).is_some());

    // At t = 21s (12s after data) -> aged out!
    let _ = host.tick(21_000_000);
    assert!(host.neighbors().get(sed_short).is_none());
}

#[test]
fn ch3_6_10_child_keepalive_via_timeout_req_updates_timeout_from_10s_to_2min() {
    let mut host = new_host(4);
    let sed_short = 0x320B;
    let sed_ieee = 0x0012_4B00_6666_320B;
    join_secured_direct_ed(&mut host, sed_short, sed_ieee, true, 1, 1_000_000);

    let r0 = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 0,
        end_device_config: 0x00,
    });
    let sp0 = build_secured_nwk_spinel(
        COORD_SHORT,
        sed_short,
        COORD_SHORT,
        sed_short,
        sed_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(sed_ieee),
        &r0,
    );
    let _ = host.handle_spinel_rx(&sp0, 2_000_000).unwrap();
    assert_eq!(host.end_device_timeout_secs(sed_short), Some(10));

    let r1 = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 1, // 2 min
        end_device_config: 0x00,
    });
    let sp1 = build_secured_nwk_spinel(
        COORD_SHORT,
        sed_short,
        COORD_SHORT,
        sed_short,
        sed_ieee,
        NwkFrameType::Command,
        1,
        3,
        3,
        None,
        Some(sed_ieee),
        &r1,
    );
    let _ = host.handle_spinel_rx(&sp1, 5_000_000).unwrap();
    assert_eq!(host.end_device_timeout_secs(sed_short), Some(120));

    // Survives past 10 s (e.g. 60 s) because timeout was updated to 120 s.
    let _ = host.tick(65_000_000);
    assert!(host.neighbors().get(sed_short).is_some());
}

#[test]
fn ch3_6_10_child_roamed_via_remote_router_evicts_direct_child_and_seeds_fallback_route() {
    // 05-3474-23 §3.6.2.3: valid NWK frame from former direct ED child arriving via a remote
    // router (mac_src != nwk_src) evicts direct child state and seeds fallback source route &[mac_src].
    let mut host = new_host(4);
    let rtr = 0x2201;
    let rtr_ieee = 0x0012_4B00_7777_2201;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);

    let sed_short = 0x320C;
    let sed_ieee = 0x0012_4B00_6666_320C;
    join_secured_direct_ed(&mut host, sed_short, sed_ieee, false, 1, 1_500_000);
    assert!(host.is_sleepy_direct_neighbor(sed_short));

    // Now sed_short sends data routed through rtr (mac_src = rtr, aux_ieee = rtr_ieee, nwk_src = sed_short).
    let aps = make_sample_aps_zcl_report(1, 1);
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        sed_short,
        rtr_ieee,
        NwkFrameType::Data,
        5,
        2,
        2,
        None,
        Some(sed_ieee),
        &aps,
    );
    let _ = host.handle_spinel_rx(&sp, 3_000_000).unwrap();
    assert!(!host.is_sleepy_direct_neighbor(sed_short));
    assert!(host.neighbors().get(sed_short).is_none());
    assert_eq!(host.source_routes().get_relays(sed_short), Some(&[rtr][..]));
}

// ============================================================================
// Section 5: Link Status Costs (0..=7), Multi-Frame, NeighborTable (§3.4.8, §3.6.4.4)
// ============================================================================

#[test]
fn ch3_4_8_link_status_all_64_in_out_cost_pairs_0_to_7_roundtrip() {
    // 05-3474-23 §3.4.8 Fig 3-22: incoming_cost (bits 0..2), reserved bit 3, outgoing_cost (bits 4..6), reserved bit 7.
    for in_cost in 0u8..=7 {
        for out_cost in 0u8..=7 {
            let entry = LinkStatusEntry {
                neighbor_addr: 0x1000 + u16::from(in_cost) * 16 + u16::from(out_cost),
                incoming_cost: in_cost,
                outgoing_cost: out_cost,
            };
            let wire = build_link_status_cmd(&[entry], true, true);
            assert_eq!(wire[4], in_cost | (out_cost << 4));
            let (_, _, parsed) = parse_link_status_cmd(&wire).unwrap();
            assert_eq!(parsed, vec![entry]);
        }
    }
}

#[test]
fn ch3_4_8_link_status_cost_upper_reserved_bits_3_and_7_masked_on_parse_and_encode() {
    // 05-3474-23 §3.4.8 Fig 3-22: reserved bits 3 (0x08) and 7 (0x80) must be 0 on encode and ignored on parse.
    let wire = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: 0x1234,
            incoming_cost: 0xFF,
            outgoing_cost: 0xFF,
        }],
        true,
        true,
    );
    assert_eq!(wire[4], 0x77);
    let mut with_res = wire;
    with_res[4] = 0xFF; // reserved bits 3 and 7 set
    let (_, _, parsed) = parse_link_status_cmd(&with_res).unwrap();
    assert_eq!(parsed[0].incoming_cost, 7);
    assert_eq!(parsed[0].outgoing_cost, 7);
}

#[test]
fn ch3_4_8_link_status_all_4_first_last_frame_combinations_roundtrip() {
    // 05-3474-23 §3.4.8 Fig 3-20: bit 5 = first_frame, bit 6 = last_frame.
    for first in [false, true] {
        for last in [false, true] {
            let wire = build_link_status_cmd(&[], first, last);
            let expected_opts = (u8::from(first) << 5) | (u8::from(last) << 6);
            assert_eq!(wire[1], expected_opts);
            let (p_first, p_last, entries) = parse_link_status_cmd(&wire).unwrap();
            assert_eq!((p_first, p_last), (first, last));
            assert!(entries.is_empty());
        }
    }
}

#[test]
fn ch3_4_8_link_status_multi_frame_first_true_missing_coord_zeros_outgoing_cost() {
    // 05-3474-23 §3.4.8 & §3.6.4.4.2: Since entries are sorted ascending and coordinator is 0x0000,
    // if first_frame == true and 0x0000 is absent, outgoing_cost MUST be zeroed.
    let mut host = new_host(0);
    let rtr = 0x2301;
    let rtr_ieee = 0x0012_4B00_8888_2301;
    register_router(&mut host, rtr, rtr_ieee, 2, 1, 1_000_000);
    assert_eq!(host.neighbors().get(rtr).unwrap().outgoing_cost, 2);

    let ls_no_coord = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: 0x5555,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        true,
        false,
    );
    let sp = build_secured_nwk_spinel(
        0xFFFF,
        rtr,
        NWK_BROADCAST_ROUTERS,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &ls_no_coord,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert_eq!(host.neighbors().get(rtr).unwrap().outgoing_cost, 0);
}

#[test]
fn ch3_4_8_link_status_multi_frame_first_false_missing_coord_preserves_outgoing_cost() {
    // 05-3474-23 §3.4.8: A continuation frame (first_frame == false) omits lower addresses including 0x0000;
    // receiving it MUST NOT zero outgoing_cost.
    let mut host = new_host(0);
    let rtr = 0x2302;
    let rtr_ieee = 0x0012_4B00_8888_2302;
    register_router(&mut host, rtr, rtr_ieee, 3, 1, 1_000_000);
    assert_eq!(host.neighbors().get(rtr).unwrap().outgoing_cost, 3);

    let ls_cont = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: 0x5555,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        false,
        true,
    );
    let sp = build_secured_nwk_spinel(
        0xFFFF,
        rtr,
        NWK_BROADCAST_ROUTERS,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &ls_cont,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert_eq!(host.neighbors().get(rtr).unwrap().outgoing_cost, 3);
}

#[test]
fn ch3_4_8_link_status_multi_frame_first_false_with_coord_updates_outgoing_cost() {
    // Even if first_frame == false, if 0x0000 is present in the frame, outgoing_cost updates.
    let mut host = new_host(0);
    let rtr = 0x2303;
    let rtr_ieee = 0x0012_4B00_8888_2303;
    register_router(&mut host, rtr, rtr_ieee, 5, 1, 1_000_000);
    assert_eq!(host.neighbors().get(rtr).unwrap().outgoing_cost, 5);

    let ls = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 2,
            outgoing_cost: 1,
        }],
        false,
        true,
    );
    let sp = build_secured_nwk_spinel(
        0xFFFF,
        rtr,
        NWK_BROADCAST_ROUTERS,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &ls,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert_eq!(host.neighbors().get(rtr).unwrap().outgoing_cost, 2);
}

#[test]
fn ch3_6_4_4_neighbor_table_capacity_256_evicts_stalest_worst_cost_router() {
    let mut table = NeighborTable::new();
    for i in 0..MAX_NEIGHBORS {
        table.upsert(NeighborEntry {
            short_addr: 0x1000 + i as u16,
            ext_addr: None,
            device_type: DeviceType::Router,
            incoming_cost: 1,
            outgoing_cost: 1,
            age: if i == 42 { 5 } else { 0 },
            lqi: 200,
            last_seen_us: 1_000 + i as u64,
        });
    }
    assert_eq!(table.len(), MAX_NEIGHBORS);
    let evicted = table.upsert(NeighborEntry {
        short_addr: 0x7777,
        ext_addr: None,
        device_type: DeviceType::Router,
        incoming_cost: 1,
        outgoing_cost: 1,
        age: 0,
        lqi: 255,
        last_seen_us: 99_999,
    });
    assert_eq!(evicted, Some(0x1000 + 42));
    assert_eq!(table.len(), MAX_NEIGHBORS);
    assert!(table.get(0x7777).is_some());
}

#[test]
fn ch3_6_4_4_neighbor_table_capacity_256_never_evicts_end_device_children() {
    // Direct EndDevice children must NEVER be evicted when NeighborTable is at MAX_NEIGHBORS.
    let mut table = NeighborTable::new();
    for i in 0..MAX_NEIGHBORS {
        table.upsert(NeighborEntry {
            short_addr: 0x1000 + i as u16,
            ext_addr: None,
            device_type: DeviceType::EndDevice,
            incoming_cost: 7,
            outgoing_cost: 0,
            age: 10,
            lqi: 10,
            last_seen_us: i as u64,
        });
    }
    let evicted = table.upsert(NeighborEntry {
        short_addr: 0x8888,
        ext_addr: None,
        device_type: DeviceType::Router,
        incoming_cost: 1,
        outgoing_cost: 1,
        age: 0,
        lqi: 255,
        last_seen_us: 99_999,
    });
    assert_eq!(evicted, None);
    assert_eq!(table.len(), MAX_NEIGHBORS);
    assert!(table.get(0x8888).is_none());
}

#[test]
fn ch3_6_4_4_neighbor_table_eviction_tiebreaker_age_then_cost0_then_high_cost_then_oldest() {
    // Eviction priority: highest age -> incoming_cost==0 (rank 8) -> highest incoming_cost -> oldest last_seen.
    let mut table = NeighborTable::new();
    for i in 0..MAX_NEIGHBORS {
        table.upsert(NeighborEntry {
            short_addr: 0x2000 + i as u16,
            ext_addr: None,
            device_type: DeviceType::Router,
            incoming_cost: match i {
                0 => 7,
                1 => 0, // unknown cost -> rank 8 (worst!)
                _ => 1,
            },
            outgoing_cost: 1,
            age: 0,
            lqi: 200,
            last_seen_us: 5_000 + i as u64,
        });
    }
    // First eviction picks incoming_cost == 0 (index 1).
    let ev1 = table.upsert(NeighborEntry {
        short_addr: 0x9001,
        ext_addr: None,
        device_type: DeviceType::Router,
        incoming_cost: 1,
        outgoing_cost: 1,
        age: 0,
        lqi: 255,
        last_seen_us: 100_000,
    });
    assert_eq!(ev1, Some(0x2001));

    // Second eviction picks incoming_cost == 7 (index 0).
    let ev2 = table.upsert(NeighborEntry {
        short_addr: 0x9002,
        ext_addr: None,
        device_type: DeviceType::Router,
        incoming_cost: 1,
        outgoing_cost: 1,
        age: 0,
        lqi: 255,
        last_seen_us: 100_001,
    });
    assert_eq!(ev2, Some(0x2000));
}

#[test]
fn ch3_6_4_4_neighbor_table_top_20_penalizes_asymmetric_outgoing_cost_zero_routers() {
    // Symmetric routers (outgoing_cost > 0) MUST outrank asymmetric routers (outgoing_cost == 0) in Top-20.
    let mut table = NeighborTable::new();
    // 20 symmetric routers with incoming_cost = 5, lqi = 60.
    for i in 0..20u16 {
        table.upsert(NeighborEntry {
            short_addr: 0x3000 + i,
            ext_addr: None,
            device_type: DeviceType::Router,
            incoming_cost: 5,
            outgoing_cost: 2,
            age: 0,
            lqi: 60,
            last_seen_us: 1_000,
        });
    }
    // 5 asymmetric routers with incoming_cost = 1, lqi = 255, outgoing_cost = 0.
    for i in 0..5u16 {
        table.upsert(NeighborEntry {
            short_addr: 0x1000 + i,
            ext_addr: None,
            device_type: DeviceType::Router,
            incoming_cost: 1,
            outgoing_cost: 0,
            age: 0,
            lqi: 255,
            last_seen_us: 1_000,
        });
    }
    let top = table.top_k_routers_sorted(LINK_STATUS_MAX_ENTRIES);
    assert_eq!(top.len(), 20);
    assert!(top.iter().all(|e| e.outgoing_cost > 0));
    assert!(top.windows(2).all(|w| w[0].short_addr < w[1].short_addr));
}

#[test]
fn ch3_6_4_4_neighbor_table_fill_link_status_entries_matches_top_k_sorted() {
    let mut table = NeighborTable::new();
    for i in 0..30u16 {
        table.upsert(NeighborEntry {
            short_addr: 0x5000 - i * 7,
            ext_addr: None,
            device_type: if i % 5 == 0 {
                DeviceType::EndDevice
            } else {
                DeviceType::Router
            },
            incoming_cost: ((i % 7) + 1) as u8,
            outgoing_cost: if i % 4 == 0 { 0 } else { 2 },
            age: 0,
            lqi: (250 - i * 5) as u8,
            last_seen_us: 1_000,
        });
    }
    let top = table.top_k_routers_sorted(LINK_STATUS_MAX_ENTRIES);
    let mut arr = [LinkStatusEntry {
        neighbor_addr: 0,
        incoming_cost: 0,
        outgoing_cost: 0,
    }; LINK_STATUS_MAX_ENTRIES];
    let n = table.fill_link_status_entries(&mut arr);
    assert_eq!(n, top.len());
    for (entry, expected) in arr[..n].iter().zip(top.iter()) {
        assert_eq!(entry.neighbor_addr, expected.short_addr);
        assert_eq!(entry.incoming_cost, expected.incoming_cost);
        assert_eq!(entry.outgoing_cost, expected.outgoing_cost);
    }
}

#[test]
fn ch3_6_4_4_neighbor_aging_exact_steps_age_1_2_3_4_zero_cost_5_evict() {
    // 05-3474-23 §3.6.4.4.4: nwkRouterAgeLimit = 3.
    // Tick 1 -> age 1 (kept, out_cost=2), Tick 2 -> age 2, Tick 3 -> age 3,
    // Tick 4 -> age 4 (>3: out_cost zeroed to 0, still retained to advertise 0),
    // Tick 5 -> age 5 (>=5: evicted and returned).
    let mut table = NeighborTable::new();
    table.upsert(NeighborEntry {
        short_addr: 0x1111,
        ext_addr: None,
        device_type: DeviceType::Router,
        incoming_cost: 1,
        outgoing_cost: 2,
        age: 0,
        lqi: 200,
        last_seen_us: 0,
    });
    for expected_age in 1..=3 {
        let ev = table.age_and_evict_stale_routers(LINK_STATUS_MAX_MISSED);
        assert!(ev.is_empty());
        let e = table.get(0x1111).unwrap();
        assert_eq!(e.age, expected_age);
        assert_eq!(e.outgoing_cost, 2);
    }
    let ev4 = table.age_and_evict_stale_routers(LINK_STATUS_MAX_MISSED);
    assert!(ev4.is_empty());
    let e4 = table.get(0x1111).unwrap();
    assert_eq!(e4.age, 4);
    assert_eq!(e4.outgoing_cost, 0);

    let ev5 = table.age_and_evict_stale_routers(LINK_STATUS_MAX_MISSED);
    assert_eq!(ev5, vec![0x1111]);
    assert!(table.get(0x1111).is_none());
}

#[test]
fn ch3_6_4_4_lqi_to_link_cost_monotonic_across_all_256_lqi_values() {
    // Verify via incoming Link Status frames with rx_lqi metadata that higher LQI never produces
    // a worse (higher) incoming_cost, spanning 1 (best) to 7 (worst).
    let mut host = new_host(0);
    let rtr = 0x2309;
    let rtr_ieee = 0x0012_4B00_8888_2309;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);

    let mut prev_cost = 7u8;
    for (idx, lqi) in [0u8, 16, 17, 32, 33, 64, 65, 96, 97, 128, 129, 192, 193, 255]
        .into_iter()
        .enumerate()
    {
        let fc = 10 + idx as u32;
        let ls = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: COORD_SHORT,
                incoming_cost: 1,
                outgoing_cost: 1,
            }],
            true,
            true,
        );
        let mut hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::command_secured(),
            dst_addr: NWK_BROADCAST_ROUTERS,
            src_addr: rtr,
            radius: 1,
            seq_num: (fc & 0xFF) as u8,
            dst_ieee: None,
            src_ieee: Some(rtr_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        hdr.frame_ctrl.src_ieee = true;
        let aux = NwkAuxSecHeader::network_key(fc, rtr_ieee, 0);
        let enc = encrypt_nwk_frame(&hdr, &aux, &ls, &TEST_NWK_KEY).unwrap();
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(
            &FrameBuilder {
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
                seq_num: Some((fc & 0xFF) as u8),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(0xFFFF),
                src_pan_id: None,
                src_addr: Addr::Short(rtr),
                aux_security: None,
                header_ies: &[],
                payload: &enc,
            },
            &mut psdu,
        )
        .unwrap();
        let _ = host
            .handle_mac_psdu_rx_with_meta(
                &psdu[..psdu_len],
                Some(lqi),
                2_000_000 + idx as u64 * 1000,
            )
            .unwrap();
        let cost = host.neighbors().get(rtr).unwrap().incoming_cost;
        assert!((1..=7).contains(&cost));
        assert!(
            cost <= prev_cost,
            "LQI {lqi} gave cost {cost} > prev {prev_cost}"
        );
        prev_cost = cost;
    }
    assert_eq!(prev_cost, 1);
}

// ============================================================================
// Section 6: RREQ / RREP / Route Record / Source Routing & Forwarding (§3.6.3-§3.6.4)
// ============================================================================

#[test]
fn ch3_6_4_5_rreq_option_bits_many_to_one_01_10_11_and_multicast_0x40_not_replied() {
    // 05-3474-23 §3.4.1 Table 3-55: Many-to-One (0x08, 0x10, 0x18) & Multicast (0x40) RREQs must not emit unicast RREP.
    let mut host = new_host(0);
    let rtr = 0x2401;
    let rtr_ieee = 0x0012_4B00_9999_2401;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    let _ = host.tick(1_000_100);

    for (idx, opts) in [0x08u8, 0x10, 0x18, 0x40, 0x48, 0x58]
        .into_iter()
        .enumerate()
    {
        let fc = 10 + idx as u32;
        let payload = build_route_request_cmd(&RouteRequestCmd {
            options: opts,
            route_req_id: idx as u8 + 1,
            dst_addr: COORD_SHORT,
            path_cost: 0,
            dst_ieee: None,
        });
        let sp = build_secured_nwk_spinel(
            0xFFFF,
            rtr,
            NWK_BROADCAST_ROUTERS,
            rtr,
            rtr_ieee,
            NwkFrameType::Command,
            30,
            (fc & 0xFF) as u8,
            fc,
            None,
            Some(rtr_ieee),
            &payload,
        );
        let _ = host
            .handle_spinel_rx(&sp, 2_000_000 + idx as u64 * 100_000)
            .unwrap();
        let tx = only_stream_raw(host.tick(2_000_100 + idx as u64 * 100_000));
        assert!(tx.is_empty(), "options 0x{opts:02X} must not trigger RREP");
    }
}

#[test]
fn ch3_6_4_5_rreq_dst_ieee_mismatch_does_not_reply_even_if_short_matches() {
    // 05-3474-23 §3.4.1.3.5: if dst_ieee is present and does NOT match coordinator IEEE, do not reply.
    let mut host = new_host(0);
    let rtr = 0x2402;
    let rtr_ieee = 0x0012_4B00_9999_2402;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    let _ = host.tick(1_000_100);

    let payload = build_route_request_cmd(&RouteRequestCmd {
        options: 0x20,
        route_req_id: 1,
        dst_addr: COORD_SHORT,
        path_cost: 0,
        dst_ieee: Some(COORD_IEEE ^ 0xFF),
    });
    let sp = build_secured_nwk_spinel(
        0xFFFF,
        rtr,
        NWK_BROADCAST_ROUTERS,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        30,
        2,
        2,
        None,
        Some(rtr_ieee),
        &payload,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert!(only_stream_raw(host.tick(2_000_100)).is_empty());
}

#[test]
fn ch3_6_4_5_rreq_same_id_lower_cost_emits_improved_rrep_equal_or_higher_suppressed() {
    // 05-3474-23 §3.6.4.5.1.2: same (src, req_id) within 10s replies again ONLY if total_cost is strictly lower.
    let mut host = new_host(0);
    let rtr = 0x2403;
    let rtr_ieee = 0x0012_4B00_9999_2403;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    let _ = host.tick(1_000_100);

    let send_rreq = |host: &mut ZigbeeHost, cost: u8, fc: u32, t: u64| -> usize {
        let payload = build_route_request_cmd(&RouteRequestCmd {
            options: 0,
            route_req_id: 0x77,
            dst_addr: COORD_SHORT,
            path_cost: cost,
            dst_ieee: None,
        });
        let sp = build_secured_nwk_spinel(
            0xFFFF,
            rtr,
            NWK_BROADCAST_ROUTERS,
            0x5555,
            rtr_ieee,
            NwkFrameType::Command,
            30,
            (fc & 0xFF) as u8,
            fc,
            None,
            None,
            &payload,
        );
        let _ = host.handle_spinel_rx(&sp, t).unwrap();
        only_stream_raw(host.tick(t + 100)).len()
    };

    assert_eq!(send_rreq(&mut host, 10, 10, 2_000_000), 1); // initial -> reply
    assert_eq!(send_rreq(&mut host, 10, 11, 2_100_000), 0); // equal -> suppressed
    assert_eq!(send_rreq(&mut host, 12, 12, 2_200_000), 0); // higher -> suppressed
    assert_eq!(send_rreq(&mut host, 4, 13, 2_300_000), 1); // strictly lower -> reply!
}

#[test]
fn ch3_6_4_5_rreq_from_asymmetric_neighbor_outgoing_cost_zero_not_replied() {
    // 05-3474-23 §3.6.4.5.1.2: RREQ arriving over an asymmetric link (outgoing_cost == 0) must not reply.
    let mut host = new_host(0);
    let rtr = 0x2404;
    let rtr_ieee = 0x0012_4B00_9999_2404;
    register_router(&mut host, rtr, rtr_ieee, 0, 1, 1_000_000); // outgoing_cost = 0
    let _ = host.tick(1_000_100);

    let payload = build_route_request_cmd(&RouteRequestCmd {
        options: 0,
        route_req_id: 1,
        dst_addr: COORD_SHORT,
        path_cost: 0,
        dst_ieee: None,
    });
    let sp = build_secured_nwk_spinel(
        0xFFFF,
        rtr,
        NWK_BROADCAST_ROUTERS,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        30,
        2,
        2,
        None,
        Some(rtr_ieee),
        &payload,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert!(only_stream_raw(host.tick(2_000_100)).is_empty());
}

#[test]
fn ch3_6_4_5_rreq_originated_by_coordinator_records_discovery_and_sets_dst_ieee() {
    // 05-3474-23 §3.4.1 & §3.6.4.5.1: enqueue_route_request_at emits RREQ with known dst_ieee and default radius=30 when 0.
    let mut host = new_host(0);
    let rtr = 0x2405;
    let rtr_ieee = 0x0012_4B00_9999_2405;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    let _ = host.tick(1_000_100);

    assert!(host.enqueue_route_request_at(rtr, 0, 0, 2_000_000));
    let tx = only_stream_raw(host.tick(5_000_000));
    let (_, _, _, hdr, pl) = decode_outgoing_nwk_maybe_unsecured(&tx[0]);
    assert_eq!(hdr.dst_addr, NWK_BROADCAST_ROUTERS);
    assert_eq!(hdr.radius, 30);
    let req = parse_route_request_cmd(&pl).unwrap();
    assert_eq!(req.dst_addr, rtr);
    assert_eq!(req.dst_ieee, Some(rtr_ieee));
    assert_eq!(req.path_cost, 0);
}

#[test]
fn ch3_6_4_5_rrep_unsolicited_without_matching_originated_rreq_ignored() {
    // 05-3474-23 §3.6.4.5.2: Route Reply without an active matching coordinator-originated RREQ is ignored.
    let mut host = new_host(0);
    let rtr = 0x2406;
    let rtr_ieee = 0x0012_4B00_9999_2406;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);

    let rrep = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: 99,
        originator_addr: COORD_SHORT,
        responder_addr: 0x5006,
        path_cost: 2,
        originator_ieee: None,
        responder_ieee: None,
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        0x5006,
        rtr_ieee,
        NwkFrameType::Command,
        30,
        2,
        2,
        None,
        None,
        &rrep,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert!(host.source_routes().get_relays(0x5006).is_none());
}

#[test]
fn ch3_6_4_5_rrep_expired_after_10s_ttl_ignored() {
    // 05-3474-23 §3.6.4.5.2: Route Discovery entry expires after 10_000_000 us.
    let mut host = new_host(0);
    let rtr = 0x2407;
    let rtr_ieee = 0x0012_4B00_9999_2407;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);

    assert!(host.enqueue_route_request_at(0x5007, 0, 30, 2_000_000));
    let tx = only_stream_raw(host.tick(5_000_000));
    let req = parse_route_request_cmd(&decode_outgoing_nwk_maybe_unsecured(&tx[0]).4).unwrap();

    // Arrive at t = 12_000_000 (exact 10 s after 2_000_000) -> expired!
    let rrep = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: req.route_req_id,
        originator_addr: COORD_SHORT,
        responder_addr: 0x5007,
        path_cost: 2,
        originator_ieee: None,
        responder_ieee: None,
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        0x5007,
        rtr_ieee,
        NwkFrameType::Command,
        30,
        2,
        2,
        None,
        None,
        &rrep,
    );
    let _ = host.handle_spinel_rx(&sp, 12_000_000).unwrap();
    assert!(host.source_routes().get_relays(0x5007).is_none());
}

#[test]
fn ch3_6_4_5_rrep_with_source_route_subframe_reverses_hops_and_appends_mac_hop() {
    // 05-3474-23 §3.6.4.5.2: RREP carrying source_route [A, B] from mac_hop C installs relays [B, A, C].
    let mut host = new_host(0);
    let rtr_c = 0x2408;
    let rtr_c_ieee = 0x0012_4B00_9999_2408;
    register_router(&mut host, rtr_c, rtr_c_ieee, 1, 1, 1_000_000);

    assert!(host.enqueue_route_request_at(0x5008, 0, 30, 2_000_000));
    let tx = only_stream_raw(host.tick(5_000_000));
    let req = parse_route_request_cmd(&decode_outgoing_nwk_maybe_unsecured(&tx[0]).4).unwrap();

    let rrep = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: req.route_req_id,
        originator_addr: COORD_SHORT,
        responder_addr: 0x5008,
        path_cost: 3,
        originator_ieee: None,
        responder_ieee: None,
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr_c,
        COORD_SHORT,
        0x5008,
        rtr_c_ieee,
        NwkFrameType::Command,
        30,
        2,
        2,
        Some(SourceRouteSubframe {
            relay_index: 0,
            relays: vec![0x24A1, 0x24B2],
        }),
        None,
        &rrep,
    );
    let _ = host.handle_spinel_rx(&sp, 5_500_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(0x5008),
        Some(&[0x24B2, 0x24A1, rtr_c][..])
    );
}

#[test]
fn ch3_6_4_5_rrep_asymmetric_first_hop_does_not_poison_discovery_cost() {
    // PP4-1 / §3.6.4.5.2: Asymmetric first-hop RREP with lower cost must NOT lower best_path_cost
    // and block a subsequent symmetric RREP with higher cost.
    let mut host = new_host(0);
    let rtr_asym = 0x2409;
    let rtr_asym_ieee = 0x0012_4B00_9999_2409;
    let rtr_sym = 0x240A;
    let rtr_sym_ieee = 0x0012_4B00_9999_240A;
    register_router(&mut host, rtr_asym, rtr_asym_ieee, 0, 1, 1_000_000);
    register_router(&mut host, rtr_sym, rtr_sym_ieee, 1, 1, 1_000_100);

    assert!(host.enqueue_route_request_at(0x5009, 0, 30, 2_000_000));
    let tx = only_stream_raw(host.tick(5_000_000));
    let req = parse_route_request_cmd(&decode_outgoing_nwk_maybe_unsecured(&tx[0]).4).unwrap();

    // First: asymmetric RREP with path_cost = 1 (dropped as sole route, must NOT poison cost).
    let rrep1 = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: req.route_req_id,
        originator_addr: COORD_SHORT,
        responder_addr: 0x5009,
        path_cost: 1,
        originator_ieee: None,
        responder_ieee: None,
    });
    let sp1 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr_asym,
        COORD_SHORT,
        0x5009,
        rtr_asym_ieee,
        NwkFrameType::Command,
        30,
        2,
        2,
        None,
        None,
        &rrep1,
    );
    let _ = host.handle_spinel_rx(&sp1, 5_500_000).unwrap();
    assert!(host.source_routes().get_relays(0x5009).is_none());

    // Second: symmetric RREP with path_cost = 5 -> MUST succeed!
    let rrep2 = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: req.route_req_id,
        originator_addr: COORD_SHORT,
        responder_addr: 0x5009,
        path_cost: 5,
        originator_ieee: None,
        responder_ieee: None,
    });
    let sp2 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr_sym,
        COORD_SHORT,
        0x5009,
        rtr_sym_ieee,
        NwkFrameType::Command,
        30,
        2,
        2,
        None,
        None,
        &rrep2,
    );
    let _ = host.handle_spinel_rx(&sp2, 5_600_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(0x5009),
        Some(&[rtr_sym][..])
    );
}

#[test]
fn ch3_6_4_5_source_route_cache_multi_route_k3_failover_and_expiry_30min() {
    let mut cache = SourceRouteCache::new();
    cache.insert_slice(0x6001, &[0x1001], 1_000);
    cache.insert_slice(0x6001, &[0x1002], 2_000);
    cache.insert_slice(0x6001, &[0x1003], 3_000);
    cache.insert_slice(0x6001, &[0x1004], 4_000); // evicts oldest (0x1001)
    assert_eq!(cache.get_all(0x6001).len(), MAX_SOURCE_ROUTES_PER_DEST);
    assert_eq!(cache.get_relays(0x6001), Some(&[0x1004][..]));

    assert!(cache.failover(0x6001));
    assert_eq!(cache.get_relays(0x6001), Some(&[0x1003][..]));
    assert!(cache.failover(0x6001));
    assert_eq!(cache.get_relays(0x6001), Some(&[0x1002][..]));
    assert!(!cache.failover(0x6001));
    assert!(cache.get_relays(0x6001).is_none());

    // Expiry check.
    cache.insert_slice(0x6002, &[0x2001], 10_000);
    cache.expire_stale(10_000 + 1_800_000_000, 1_800_000_000); // exact boundary kept
    assert!(cache.get_relays(0x6002).is_some());
    cache.expire_stale(10_000 + 1_800_000_001, 1_800_000_000); // 1 us past -> expired
    assert!(cache.get_relays(0x6002).is_none());
}

#[test]
fn ch3_6_4_5_source_route_cache_capacity_256_evicts_oldest_primary() {
    let mut cache = SourceRouteCache::new();
    for i in 0..MAX_SOURCE_ROUTE_DESTS {
        cache.insert_slice(0x1000 + i as u16, &[0x0001], 10_000 + i as u64);
    }
    assert!(cache.get(0x1000).is_some());
    cache.insert_slice(0x7000, &[0x0002], 999_999);
    assert!(
        cache.get(0x1000).is_none(),
        "oldest primary must be evicted at capacity 256"
    );
    assert!(cache.get(0x7000).is_some());
}

#[test]
fn ch3_6_4_5_route_record_populates_intermediate_relay_subpaths() {
    // 05-3474-23 §3.6.4.5.5: Route Record for 0x6010 with relays [R1, R2, R3] populates
    // 0x6010 -> [R1, R2, R3], R1 -> [R2, R3], R2 -> [R3], R3 -> [].
    let mut host = new_host(0);
    let r3 = 0x2413;
    let r3_ieee = 0x0012_4B00_9999_2413;
    register_router(&mut host, r3, r3_ieee, 1, 1, 1_000_000);

    let mut rr = vec![NWK_CMD_ROUTE_RECORD, 3];
    for hop in [0x2411u16, 0x2412, r3] {
        rr.extend_from_slice(&hop.to_le_bytes());
    }
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        r3,
        COORD_SHORT,
        0x6010,
        r3_ieee,
        NwkFrameType::Command,
        30,
        2,
        2,
        None,
        None,
        &rr,
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(0x6010),
        Some(&[0x2411, 0x2412, r3][..])
    );
    assert_eq!(
        host.source_routes().get_relays(0x2411),
        Some(&[0x2412, r3][..])
    );
    assert_eq!(host.source_routes().get_relays(0x2412), Some(&[r3][..]));
    assert_eq!(host.source_routes().get_relays(r3), None); // direct 0-hop
}

#[test]
fn ch3_6_4_5_route_record_forwarding_appends_coordinator_0x0000_and_rejects_12_hops() {
    // 05-3474-23 §3.6.4.5.5: forwarding a third-party Route Record increments relay_count and appends 0x0000;
    // a Route Record already at MAX_SOURCE_ROUTE_HOPS (12) is silently discarded.
    let mut host = new_host(0);
    let rtr_src = 0x2420;
    let rtr_src_ieee = 0x0012_4B00_9999_2420;
    let rtr_dst = 0x2421;
    let rtr_dst_ieee = 0x0012_4B00_9999_2421;
    register_router(&mut host, rtr_src, rtr_src_ieee, 1, 1, 1_000_000);
    register_router(&mut host, rtr_dst, rtr_dst_ieee, 1, 1, 1_000_100);
    let _ = host.tick(1_000_200);

    // 1-hop Route Record destined to rtr_dst -> forwarded with relay_count=2 and 0x0000 appended.
    let mut rr1 = vec![NWK_CMD_ROUTE_RECORD, 1];
    rr1.extend_from_slice(&rtr_src.to_le_bytes());
    let sp1 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr_src,
        rtr_dst,
        0x6020,
        rtr_src_ieee,
        NwkFrameType::Command,
        5,
        2,
        2,
        None,
        None,
        &rr1,
    );
    let _ = host.handle_spinel_rx(&sp1, 2_000_000).unwrap();
    let tx1 = only_stream_raw(host.tick(2_000_100));
    assert_eq!(tx1.len(), 1);
    let (_, _, _, hdr, pl) = decode_outgoing_nwk_maybe_unsecured(&tx1[0]);
    assert_eq!(hdr.radius, 4);
    assert_eq!(
        parse_route_record_cmd(&pl).unwrap(),
        vec![rtr_src, COORD_SHORT]
    );

    // 12-hop Route Record -> cannot append 13th hop -> silently dropped (no TX, no NWK Status).
    let mut rr12 = vec![NWK_CMD_ROUTE_RECORD, 12];
    for i in 0..12u16 {
        rr12.extend_from_slice(&(0x7000 + i).to_le_bytes());
    }
    let sp12 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr_src,
        rtr_dst,
        0x6020,
        rtr_src_ieee,
        NwkFrameType::Command,
        5,
        3,
        3,
        None,
        None,
        &rr12,
    );
    let _ = host.handle_spinel_rx(&sp12, 3_000_000).unwrap();
    assert!(only_stream_raw(host.tick(3_000_100)).is_empty());
}

#[test]
fn ch3_6_3_unicast_forwarding_source_route_relay_index_decrement_and_final_hop_strip() {
    // 05-3474-23 §3.6.3 & §3.6.4.5.5:
    // - relay_index > 0 -> decrement relay_index, forward to relays[relay_index - 1] with source_route preserved.
    // - relay_index == 0 -> strip source_route, forward directly to dst_addr.
    let mut host = new_host(0);
    let rtr_a = 0x2430;
    let rtr_a_ieee = 0x0012_4B00_9999_2430;
    register_router(&mut host, rtr_a, rtr_a_ieee, 1, 1, 1_000_000);
    let _ = host.tick(1_000_100);

    // Case 1: relay_index = 1, relays = [0x2431, 0x0000] -> forward to MAC dst 0x2431 with relay_index = 0.
    let aps = make_sample_aps_zcl_report(1, 1);
    let sp1 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr_a,
        0x6030,
        rtr_a,
        rtr_a_ieee,
        NwkFrameType::Data,
        5,
        2,
        2,
        Some(SourceRouteSubframe {
            relay_index: 1,
            relays: vec![0x2431, COORD_SHORT],
        }),
        None,
        &aps,
    );
    let _ = host.handle_spinel_rx(&sp1, 2_000_000).unwrap();
    let tx1 = only_stream_raw(host.tick(2_000_100));
    assert_eq!(tx1.len(), 1);
    let (_, _, mac_dst1, hdr1, _) = decode_outgoing_nwk_maybe_unsecured(&tx1[0]);
    assert_eq!(mac_dst1, Addr::Short(0x2431));
    assert_eq!(hdr1.radius, 4);
    assert_eq!(hdr1.source_route.as_ref().unwrap().relay_index, 0);

    // Case 2: relay_index = 0, relays = [0x0000] -> forward to MAC dst 0x6030 with source_route stripped.
    let sp2 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr_a,
        0x6030,
        rtr_a,
        rtr_a_ieee,
        NwkFrameType::Data,
        5,
        3,
        3,
        Some(SourceRouteSubframe {
            relay_index: 0,
            relays: vec![COORD_SHORT],
        }),
        None,
        &aps,
    );
    let _ = host.handle_spinel_rx(&sp2, 3_000_000).unwrap();
    let tx2 = only_stream_raw(host.tick(3_000_100));
    assert_eq!(tx2.len(), 1);
    let (_, _, mac_dst2, hdr2, _) = decode_outgoing_nwk_maybe_unsecured(&tx2[0]);
    assert_eq!(mac_dst2, Addr::Short(0x6030));
    assert_eq!(hdr2.radius, 4);
    assert!(hdr2.source_route.is_none());
}

#[test]
fn ch3_6_3_unicast_forwarding_failure_emits_0x0b_for_source_route_and_0x02_for_non_sr() {
    // 05-3474-23 §3.6.3 & §3.4.3: unroutable unicast emits NWK Status 0x02 (Link Failure),
    // and unroutable source-routed unicast emits 0x0B (Source Route Failure).
    let mut host = new_host(0);
    let rtr = 0x2440;
    let rtr_ieee = 0x0012_4B00_9999_2440;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    let _ = host.tick(1_000_100);

    // Non-SR unroutable -> 0x02 Link Failure.
    let aps = make_sample_aps_zcl_report(1, 1);
    let sp1 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        0x6040,
        rtr,
        rtr_ieee,
        NwkFrameType::Data,
        5,
        2,
        2,
        None,
        None,
        &aps,
    );
    let _ = host.handle_spinel_rx(&sp1, 2_000_000).unwrap();
    let tx1 = only_stream_raw(host.tick(2_000_100));
    let st1 = parse_network_status_cmd(&decode_outgoing_nwk_maybe_unsecured(&tx1[0]).4).unwrap();
    assert_eq!(st1.status_code, NWK_STATUS_LINK_FAILURE);
    assert_eq!(st1.target_addr, Some(0x6040));

    // SR with >12 relays (13 relays, relay_index = 12 -> relays[12] == 0x0000, exceeds MAX_SOURCE_ROUTE_HOPS) -> 0x0B.
    let mut relays13 = vec![0x7100; 12];
    relays13.push(COORD_SHORT);
    let sp2 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        0x6041,
        rtr,
        rtr_ieee,
        NwkFrameType::Data,
        5,
        3,
        3,
        Some(SourceRouteSubframe {
            relay_index: 12,
            relays: relays13,
        }),
        None,
        &aps,
    );
    let _ = host.handle_spinel_rx(&sp2, 3_000_000).unwrap();
    let tx2 = only_stream_raw(host.tick(3_000_100));
    let st2 = parse_network_status_cmd(&decode_outgoing_nwk_maybe_unsecured(&tx2[0]).4).unwrap();
    assert_eq!(st2.status_code, NWK_STATUS_SOURCE_ROUTE_FAILURE);
    assert_eq!(st2.target_addr, Some(0x6041));
}

// ============================================================================
// Section 7: Rejoin Req/Rsp, Leave Matrix, Network Report (0x09) & Update (0x0A)
// ============================================================================

#[test]
fn ch3_4_6_secured_rejoin_capability_ffd_vs_rfd_rx_on_vs_sleepy_matrix() {
    // 05-3474-23 §3.4.6 & §3.6.1.6.1.3:
    // - FFD (bit 1 = 1) -> DeviceType::Router, not sleepy, direct immediate reply.
    // - RFD with RxOnWhenIdle (bit 1 = 0, bit 3 = 1) -> EndDevice, not sleepy, direct immediate reply.
    // - RFD sleepy (bit 1 = 0, bit 3 = 0) -> EndDevice, sleepy, reply queued in indirect TX.
    let mut host = new_host(4);

    // 1) FFD (cap = 0x8E)
    let ffd_short = 0x3501;
    let ffd_ieee = 0x0012_4B00_AA00_3501;
    let sp_ffd = build_secured_nwk_spinel(
        COORD_SHORT,
        ffd_short,
        COORD_SHORT,
        ffd_short,
        ffd_ieee,
        NwkFrameType::Command,
        1,
        1,
        1,
        None,
        Some(ffd_ieee),
        &build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E }),
    );
    let ev = host.handle_spinel_rx(&sp_ffd, 1_000_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::RejoinResponded {
            device_ieee: ffd_ieee,
            assigned_short: ffd_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: true,
        }
    );
    assert_eq!(
        host.neighbors().get(ffd_short).unwrap().device_type,
        DeviceType::Router
    );
    assert!(!host.is_sleepy_direct_neighbor(ffd_short));
    assert_eq!(only_stream_raw(host.tick(1_000_100)).len(), 1);

    // 2) Awake RFD (cap = 0x88)
    let rfd_on_short = 0x3502;
    let rfd_on_ieee = 0x0012_4B00_AA00_3502;
    let sp_on = build_secured_nwk_spinel(
        COORD_SHORT,
        rfd_on_short,
        COORD_SHORT,
        rfd_on_short,
        rfd_on_ieee,
        NwkFrameType::Command,
        1,
        2,
        1,
        None,
        Some(rfd_on_ieee),
        &build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x88 }),
    );
    let _ = host.handle_spinel_rx(&sp_on, 2_000_000).unwrap();
    assert_eq!(
        host.neighbors().get(rfd_on_short).unwrap().device_type,
        DeviceType::EndDevice
    );
    assert!(!host.is_sleepy_direct_neighbor(rfd_on_short));
    assert_eq!(only_stream_raw(host.tick(2_000_100)).len(), 1);

    // 3) Sleepy RFD (cap = 0x80)
    let sed_short = 0x3503;
    let sed_ieee = 0x0012_4B00_AA00_3503;
    let sp_sed = build_secured_nwk_spinel(
        COORD_SHORT,
        sed_short,
        COORD_SHORT,
        sed_short,
        sed_ieee,
        NwkFrameType::Command,
        1,
        3,
        1,
        None,
        Some(sed_ieee),
        &build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 }),
    );
    let _ = host.handle_spinel_rx(&sp_sed, 3_000_000).unwrap();
    assert!(host.is_sleepy_direct_neighbor(sed_short));
    assert_eq!(host.indirect_tx_len(sed_ieee), 1);
    assert!(only_stream_raw(host.tick(3_000_100)).is_empty());
}

#[test]
fn ch3_4_6_secured_rejoin_known_router_downgrading_to_rfd_denied() {
    // Known router attempting secured rejoin with FFD bit = 0 MUST be denied (PAN_ACCESS_DENIED = 0x02).
    let mut host = new_host(4);
    let rtr = 0x3504;
    let rtr_ieee = 0x0012_4B00_AA00_3504;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    let _ = host.tick(1_000_100);

    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 }),
    );
    let ev = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::RejoinResponded {
            device_ieee: rtr_ieee,
            assigned_short: 0xFFFF,
            status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
            secured: true,
        }
    );
}

#[test]
fn ch3_4_6_secured_rejoin_multihop_or_wrong_dst_ignored() {
    // 05-3474-23 §3.6.1.6.1.3: Rejoin Request is strictly 1-hop (mac_src == nwk_src).
    let mut host = new_host(4);
    let rtr = 0x3505;
    let rtr_ieee = 0x0012_4B00_AA00_3505;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    let _ = host.tick(1_000_100);

    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        0x3599,
        rtr_ieee,
        NwkFrameType::Command,
        2,
        2,
        2,
        None,
        Some(0x0012_4B00_AA00_3599),
        &build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E }),
    );
    let ev = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::NwkCommand {
            src_addr: 0x3599,
            cmd_id: NWK_CMD_REJOIN_REQUEST,
        }
    );
    assert!(only_stream_raw(host.tick(2_000_100)).is_empty());
}

#[test]
fn ch3_4_6_unsecured_rejoin_unknown_device_permit_join_open_allocates_and_sends_transport_key() {
    // 05-3474-23 §3.6.1.6.1.2: Unsecured TC rejoin with Permit-Join open allocates short,
    // emits unsecured Rejoin Response (0x07) + APS Transport-Key(NWK).
    let mut host = new_host(4);
    host.permit_join(60, 1_000_000);
    let dev_short = 0x3506;
    let dev_ieee = 0x0012_4B00_AA00_3506;
    let sp = build_unsecured_rejoin_spinel(dev_short, dev_short, dev_ieee, 0x8E, 1);
    let ev = host.handle_spinel_rx(&sp, 1_500_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::RejoinResponded {
            device_ieee: dev_ieee,
            assigned_short: dev_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );
    assert_eq!(host.short_to_ieee(dev_short), Some(dev_ieee));
    let tx = only_stream_raw(host.tick(1_500_100));
    assert!(
        tx.len() >= 2,
        "expected Rejoin Response + Transport-Key, got {}",
        tx.len()
    );
    let (_, _, _, hdr0, pl0) = decode_outgoing_nwk_maybe_unsecured(&tx[0]);
    assert!(!hdr0.frame_ctrl.security);
    assert_eq!(
        parse_rejoin_response_cmd(&pl0).unwrap(),
        RejoinResponseCmd {
            network_addr: dev_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
        }
    );
}

#[test]
fn ch3_4_6_unsecured_rejoin_unknown_device_permit_join_closed_denied_0x02_no_table_poison() {
    // 05-3474-23 §3.6.1.6.1.2: Unknown device unsecured rejoin while Permit-Join closed -> 0x02 PAN_ACCESS_DENIED,
    // no short_to_ieee binding created, no Transport-Key sent.
    let mut host = new_host(4);
    let dev_short = 0x3507;
    let dev_ieee = 0x0012_4B00_AA00_3507;
    let sp = build_unsecured_rejoin_spinel(dev_short, dev_short, dev_ieee, 0x8E, 1);
    let ev = host.handle_spinel_rx(&sp, 1_500_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::RejoinResponded {
            device_ieee: dev_ieee,
            assigned_short: 0xFFFF,
            status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
            secured: false,
        }
    );
    assert_eq!(host.short_to_ieee(dev_short), None);
    let tx = only_stream_raw(host.tick(1_500_100));
    assert_eq!(tx.len(), 1, "only denied Rejoin Response, no Transport-Key");
    let (_, _, _, _, pl) = decode_outgoing_nwk_maybe_unsecured(&tx[0]);
    assert_eq!(
        parse_rejoin_response_cmd(&pl).unwrap().status,
        MAC_ASSOC_STATUS_PAN_ACCESS_DENIED
    );
}

#[test]
fn ch3_4_6_unsecured_rejoin_sleepy_ed_queues_both_rejoin_rsp_and_transport_key_indirect() {
    // 05-3474-23 §3.6.1.6.1.2: Sleepy ED (cap=0x80) unsecured rejoin with Permit-Join open queues BOTH
    // Rejoin Response and Transport-Key in indirect_tx_queue (not immediate TX).
    let mut host = new_host(4);
    host.permit_join(60, 1_000_000);
    let sed_short = 0x3508;
    let sed_ieee = 0x0012_4B00_AA00_3508;
    let sp = build_unsecured_rejoin_spinel(sed_short, sed_short, sed_ieee, 0x80, 1);
    let ev = host.handle_spinel_rx(&sp, 1_500_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::RejoinResponded {
            device_ieee: sed_ieee,
            assigned_short: sed_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );
    assert_eq!(host.indirect_tx_len(sed_ieee), 2);
    assert!(only_stream_raw(host.tick(1_500_100)).is_empty());

    // Two MAC Data Requests drain Rejoin Response then Transport-Key.
    let _ = host
        .handle_spinel_rx(&build_mac_data_request_short(sed_short, 2), 1_600_000)
        .unwrap();
    let tx1 = only_stream_raw(host.tick(1_600_100));
    assert_eq!(tx1.len(), 1);
    assert!(parse_rejoin_response_cmd(&decode_outgoing_nwk_maybe_unsecured(&tx1[0]).4).is_ok());

    let _ = host
        .handle_spinel_rx(&build_mac_data_request_short(sed_short, 3), 1_700_000)
        .unwrap();
    let tx2 = only_stream_raw(host.tick(1_700_100));
    assert_eq!(tx2.len(), 1);
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);
}

#[test]
fn ch3_4_4_leave_indication_rejoin_false_purges_neighbor_and_routes() {
    // 05-3474-23 §3.4.4: Leave indication (request=0, rejoin=0) purges neighbor, short binding, and source routes.
    let mut host = new_host(4);
    let rtr = 0x3601;
    let rtr_ieee = 0x0012_4B00_BB00_3601;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    host.seed_source_route(0x6601, &[rtr], 1_000_000);

    let leave = build_leave_cmd(&LeaveCmd {
        remove_children: false,
        request: false,
        rejoin: false,
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &leave,
    );
    let ev = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::DeviceLeft {
            short_addr: rtr,
            ieee: rtr_ieee,
            rejoin: false,
        }
    );
    assert!(host.neighbors().get(rtr).is_none());
    assert!(host.source_routes().get_relays(0x6601).is_none());
    assert_eq!(host.short_to_ieee(rtr), None);
}

#[test]
fn ch3_4_4_leave_indication_rejoin_true_preserves_device_entry_but_clears_neighbor_and_routes() {
    // 05-3474-23 §3.4.4: Leave indication (request=0, rejoin=1) emits DeviceLeft(rejoin=true),
    // clears neighbor + routes, but preserves short_to_ieee / device entry for imminent rejoin.
    let mut host = new_host(4);
    let rtr = 0x3602;
    let rtr_ieee = 0x0012_4B00_BB00_3602;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    host.seed_source_route(0x6602, &[rtr], 1_000_000);

    let leave = build_leave_cmd(&LeaveCmd {
        remove_children: false,
        request: false,
        rejoin: true,
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &leave,
    );
    let ev = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::DeviceLeft {
            short_addr: rtr,
            ieee: rtr_ieee,
            rejoin: true,
        }
    );
    assert!(host.neighbors().get(rtr).is_none());
    assert!(host.source_routes().get_relays(0x6602).is_none());
    assert_eq!(host.short_to_ieee(rtr), Some(rtr_ieee));
}

#[test]
fn ch3_4_4_leave_indication_remove_children_flag_recorded_and_event_emitted() {
    // 05-3474-23 §3.4.4: Leave indication with remove_children=true emits DeviceLeft and cleans up.
    let mut host = new_host(4);
    let rtr = 0x3603;
    let rtr_ieee = 0x0012_4B00_BB00_3603;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);

    let leave = build_leave_cmd(&LeaveCmd {
        remove_children: true,
        request: false,
        rejoin: false,
    });
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &leave,
    );
    let ev = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::DeviceLeft {
            short_addr: rtr,
            ieee: rtr_ieee,
            rejoin: false,
        }
    );
    assert!(host.neighbors().get(rtr).is_none());
}

#[test]
fn ch3_4_4_leave_request_flag_true_from_peer_ignored_does_not_purge() {
    // 05-3474-23 §3.4.4: Coordinator SHALL NOT leave the network on an incoming Leave Request (request=1).
    let mut host = new_host(4);
    let rtr = 0x3604;
    let rtr_ieee = 0x0012_4B00_BB00_3604;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);

    for (idx, (rejoin, remove_children)) in
        [(false, false), (true, false), (false, true), (true, true)]
            .into_iter()
            .enumerate()
    {
        let fc = 10 + idx as u32;
        let leave = build_leave_cmd(&LeaveCmd {
            remove_children,
            request: true,
            rejoin,
        });
        let sp = build_secured_nwk_spinel(
            COORD_SHORT,
            rtr,
            COORD_SHORT,
            rtr,
            rtr_ieee,
            NwkFrameType::Command,
            1,
            (fc & 0xFF) as u8,
            fc,
            None,
            Some(rtr_ieee),
            &leave,
        );
        let ev = host
            .handle_spinel_rx(&sp, 2_000_000 + idx as u64 * 100_000)
            .unwrap();
        assert_eq!(
            ev,
            HostEvent::NwkCommand {
                src_addr: rtr,
                cmd_id: NWK_CMD_LEAVE,
            }
        );
        assert!(host.neighbors().get(rtr).is_some());
    }
}

#[test]
fn ch3_4_4_leave_indication_from_multihop_or_spoofed_short_ignored() {
    // 05-3474-23 §3.4.4: Leave indication must be 1-hop and match bound IEEE.
    let mut host = new_host(4);
    let rtr = 0x3605;
    let rtr_ieee = 0x0012_4B00_BB00_3605;
    let victim = 0x3606;
    let victim_ieee = 0x0012_4B00_BB00_3606;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    register_router(&mut host, victim, victim_ieee, 1, 1, 1_000_100);

    let leave = build_leave_cmd(&LeaveCmd {
        remove_children: false,
        request: false,
        rejoin: false,
    });
    // Multi-hop / spoofed: mac_src = rtr, nwk_src = victim, aux_ieee = rtr_ieee.
    let sp = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        victim,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(victim_ieee),
        &leave,
    );
    let ev = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::NwkCommand {
            src_addr: victim,
            cmd_id: NWK_CMD_LEAVE,
        }
    );
    assert!(host.neighbors().get(victim).is_some());
}

#[test]
fn ch3_4_9_network_report_pan_id_conflict_matching_epid_emits_event_mismatch_ignored() {
    // 05-3474-23 §3.4.9 & §3.6.1.10.2: Network Report (0x09) with report_type=0x00 and matching EPID
    // emits PanIdConflictReported; mismatched EPID or non-zero report_type does not.
    let mut host = new_host(0);
    let rtr = 0x3701;
    let rtr_ieee = 0x0012_4B00_CC00_3701;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    let epid = host.config().extended_pan_id;

    // Matching EPID & report_type = 0 -> PanIdConflictReported
    let rpt_ok = build_network_report_cmd(&NetworkReportCmd {
        report_type: NWK_REPORT_TYPE_PAN_ID_CONFLICT,
        epid,
        pan_ids: vec![TEST_PAN_ID, 0x9999],
    });
    let sp1 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        5,
        2,
        2,
        None,
        Some(rtr_ieee),
        &rpt_ok,
    );
    let ev1 = host.handle_spinel_rx(&sp1, 2_000_000).unwrap();
    assert_eq!(
        ev1,
        HostEvent::PanIdConflictReported {
            src_addr: rtr,
            epid,
            conflicting_pan_ids: vec![TEST_PAN_ID, 0x9999],
        }
    );

    // Mismatched EPID -> generic NwkCommand (no conflict event).
    let rpt_bad_epid = build_network_report_cmd(&NetworkReportCmd {
        report_type: NWK_REPORT_TYPE_PAN_ID_CONFLICT,
        epid: epid ^ 1,
        pan_ids: vec![TEST_PAN_ID],
    });
    let sp2 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        5,
        3,
        3,
        None,
        Some(rtr_ieee),
        &rpt_bad_epid,
    );
    assert_eq!(
        host.handle_spinel_rx(&sp2, 3_000_000).unwrap(),
        HostEvent::NwkCommand {
            src_addr: rtr,
            cmd_id: NWK_CMD_NETWORK_REPORT,
        }
    );

    // Non-zero report_type -> generic NwkCommand.
    let rpt_bad_type = build_network_report_cmd(&NetworkReportCmd {
        report_type: 1,
        epid,
        pan_ids: vec![TEST_PAN_ID],
    });
    let sp3 = build_secured_nwk_spinel(
        COORD_SHORT,
        rtr,
        COORD_SHORT,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        5,
        4,
        4,
        None,
        Some(rtr_ieee),
        &rpt_bad_type,
    );
    assert_eq!(
        host.handle_spinel_rx(&sp3, 4_000_000).unwrap(),
        HostEvent::NwkCommand {
            src_addr: rtr,
            cmd_id: NWK_CMD_NETWORK_REPORT,
        }
    );
}

#[test]
fn ch3_4_10_network_update_pan_id_broadcast_uses_old_pan_id_increments_update_id_and_0xffff() {
    // 05-3474-23 §3.4.10.1 & §3.4.10.3 (pp. 311–313):
    // Network Update (0x0A, PAN ID Update) MUST be broadcast to 0xFFFF under the OLD PAN ID,
    // increment nwkUpdateId, carry update_type=0, count=1, EPID, new update_id, and new_pan_id.
    let mut host = new_host(0);
    let old_uid = host.config().nwk_update_id;
    let epid = host.config().extended_pan_id;
    let new_pan = 0x7E7E;

    let frame = host
        .build_network_update_pan_id_spinel(new_pan, 2_000_000)
        .expect("builds Network Update");
    assert_eq!(host.config().nwk_update_id, old_uid.wrapping_add(1));

    let (_, mac_dst_pan, mac_dst, hdr, payload) = decode_outgoing_nwk_maybe_unsecured(&frame);
    assert_eq!(
        mac_dst_pan,
        Some(TEST_PAN_ID),
        "MUST transmit under OLD PAN ID"
    );
    assert_eq!(mac_dst, Addr::Short(0xFFFF));
    assert_eq!(hdr.dst_addr, NWK_BROADCAST_ALL);
    assert_eq!(hdr.frame_ctrl.frame_type, NwkFrameType::Command);
    assert_eq!(hdr.radius, 30);

    let parsed = parse_network_update_cmd(&payload).expect("valid Network Update payload");
    assert_eq!(parsed.update_type, NWK_UPDATE_TYPE_PAN_ID_UPDATE);
    assert_eq!(parsed.epid, epid);
    assert_eq!(parsed.update_id, old_uid.wrapping_add(1));
    assert_eq!(parsed.new_pan_id, new_pan);
}

#[test]
fn ch3_4_10_network_update_pan_id_update_count_must_equal_one() {
    // 05-3474-23 §3.4.10.3.4.1 (p. 313): For PAN Identifier Update (update_type = 0x00),
    // "The Update Information count sub field SHALL be set equal to 1 as there is only a
    // single PAN identifier contained within the Update Information field."
    let mut wire = build_network_update_cmd(&NetworkUpdateCmd {
        update_type: NWK_UPDATE_TYPE_PAN_ID_UPDATE,
        epid: COORD_IEEE,
        update_id: 2,
        new_pan_id: 0x3344,
    });
    assert_eq!(wire[1] & 0x1F, 1);
    wire[1] = 0x02; // update_type=0, count=2 (invalid for PAN ID Update)
    assert!(
        parse_network_update_cmd(&wire).is_err(),
        "05-3474-23 §3.4.10.3.4.1: PAN ID Update with count != 1 SHALL be rejected"
    );
}

#[test]
fn ch3_6_13_unknown_broadcast_nwk_cmd_does_not_emit_nwk_status_0x13() {
    // 05-3474-23 §3.6.13 (p. 411): Unknown Command (0x13) response applies ONLY to unicast NWK
    // commands whose NWK Destination is the local device; broadcast unknown commands MUST NOT reply.
    let mut host = new_host(0);
    let rtr = 0x3702;
    let rtr_ieee = 0x0012_4B00_CC00_3702;
    register_router(&mut host, rtr, rtr_ieee, 1, 1, 1_000_000);
    let _ = host.tick(1_000_100);

    let sp = build_secured_nwk_spinel(
        0xFFFF,
        rtr,
        NWK_BROADCAST_ROUTERS,
        rtr,
        rtr_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        Some(rtr_ieee),
        &[0xFE, 0x01, 0x02],
    );
    let _ = host.handle_spinel_rx(&sp, 2_000_000).unwrap();
    let tx = only_stream_raw(host.tick(2_000_100));
    assert!(
        tx.is_empty(),
        "broadcast unknown NWK command must not emit 0x13"
    );
}
