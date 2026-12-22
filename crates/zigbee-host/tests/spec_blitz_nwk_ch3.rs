// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zigbee PRO `05-3474-23` (R23.1) Chapter 3 Spec-First Conformance & Edge-Case Blitz.
//!
//! Covers:
//! 1. NWK Header framing (§3.3.1, Tables 3-51..3-53, Figs 3-4..3-6): frame types 0..=3,
//!    protocol version != 2, discover_route 0..=3, multicast flag + control, security flag,
//!    source route subframe (0..=12 relays, OOB relay_index, invalid/loop hops), dst/src IEEE,
//!    end_device_initiator, radius 0/1/2/30/255, seq wrap 0xFE -> 0xFF -> 0x00.
//! 2. Broadcasts & BTT (§3.6.6, Tables 3-80..3-81): 0xFFFF, 0xFFFD, 0xFFFC, 0xFFF8..=0xFFFB,
//!    0xFFFE, 9 s BTT window, duplicate suppression, passive ACK, sleepy child 0xFFFF buffering,
//!    radius <= 1 non-relay.
//! 3. Link Status (§3.4.8, §3.6.4.4, Figs 3-19..3-21): 0..=30 neighbors, first/last frame bits,
//!    asymmetric outgoing_cost == 0 aging (age 0..=6) & Top-20 selection, dead-router eviction
//!    & source-route invalidation.
//! 4. Routing (§3.4.1–§3.4.3, §3.4.5, §3.6.3–§3.6.4): Route Request (unicast, MTORR, multicast
//!    0x40, dst_ieee 0x20, reserved bits), Route Reply (path_cost, residual cost comparison,
//!    asymmetric first hop, direct 1-hop superseding stale multi-hop), Route Record (0..=12
//!    relays, asymmetric hop, invalid hops), Network Status (all status codes 0x00..=0x14 +
//!    reserved, address conflict 0x0D).
//! 5. NWK Rejoin (§3.4.6–§3.4.7, §3.6.1.6) secured & unsecured, NWK Leave (§3.4.4), End Device
//!    Timeout (§3.4.11–§3.4.12, Tables 3-58..3-62, every timeout enum 0..=14 and invalid
//!    15..=255, child aging & orphan Leave).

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
    parse_route_record_cmd, NWK_BROADCAST_ALL, NWK_BROADCAST_ROUTERS, NWK_BROADCAST_RX_ON_IDLE,
    NWK_MAX_BROADCAST_RETRIES, NWK_PASSIVE_ACK_TIMEOUT_US, NWK_PROTOCOL_VERSION_PRO,
};
use zigbee_host::{
    build_end_device_timeout_req_cmd, build_end_device_timeout_rsp_cmd, build_leave_cmd,
    build_link_status_cmd, build_mtorr_cmd, build_network_status_cmd, build_rejoin_request_cmd,
    build_rejoin_response_cmd, build_route_reply_cmd, build_route_request_cmd, decrypt_nwk_frame,
    encrypt_nwk_frame, end_device_timeout_secs, is_green_power_nwk_fcf, is_interpan_nwk_fcf,
    network_status_has_target_addr, parse_end_device_timeout_req_cmd,
    parse_end_device_timeout_rsp_cmd, parse_leave_cmd, parse_link_status_cmd,
    parse_network_status_cmd, parse_rejoin_request_cmd, parse_rejoin_response_cmd,
    parse_route_reply_cmd, parse_route_request_cmd, ApsHeader, BroadcastTx, DeviceType,
    EndDeviceTimeoutReqCmd, EndDeviceTimeoutRspCmd, HostEvent, LeaveCmd, LinkStatusEntry,
    NeighborEntry, NeighborTable, NetworkStatusCmd, NwkAuxSecHeader, NwkDiscoverRoute, NwkError,
    NwkFrameControl, NwkFrameType, NwkHeader, RejoinRequestCmd, RejoinResponseCmd, RouteReplyCmd,
    RouteRequestCmd, SourceRouteCache, SourceRouteSubframe, StormShaper, StormShaperConfig,
    ZigbeeHost, ZigbeeHostConfig, BTT_MAX_ACTIVE, BTT_WINDOW_US, CLUSTER_ON_OFF,
    ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE, ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE,
    ED_TIMEOUT_STATUS_INCORRECT_VALUE, ED_TIMEOUT_STATUS_SUCCESS,
    ED_TIMEOUT_STATUS_UNSUPPORTED_FEATURE, LINK_STATUS_MAX_ENTRIES, LINK_STATUS_MAX_MISSED,
    LINK_STATUS_PERIOD_US, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED, MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
    MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST, MAC_CMD_DATA_REQUEST,
    MAX_SOURCE_ROUTE_HOPS, NWK_CMD_END_DEVICE_TIMEOUT_REQ, NWK_CMD_END_DEVICE_TIMEOUT_RSP,
    NWK_CMD_LEAVE, NWK_CMD_LINK_STATUS, NWK_CMD_NETWORK_STATUS, NWK_CMD_REJOIN_REQUEST,
    NWK_CMD_REJOIN_RESPONSE, NWK_CMD_ROUTE_RECORD, NWK_CMD_ROUTE_REPLY, NWK_CMD_ROUTE_REQUEST,
    NWK_INTERPAN_FCF, NWK_STATUS_ADDRESS_CONFLICT, NWK_STATUS_LEGACY_LINK_FAILURE,
    NWK_STATUS_LINK_FAILURE, NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE,
    NWK_STATUS_NETWORK_ADDRESS_UPDATE, NWK_STATUS_NO_ROUTE_AVAILABLE,
    NWK_STATUS_PAN_ID_CONFLICT_REPORT, NWK_STATUS_PAN_ID_UPDATE, NWK_STATUS_SOURCE_ROUTE_FAILURE,
    NWK_STATUS_UNKNOWN_COMMAND,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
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

fn build_mac_data_request_ext(child_ieee: u64, seq: u8) -> Vec<u8> {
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
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Extended(child_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_DATA_REQUEST],
        },
        &mut psdu,
    )
    .expect("MAC ext data request encodes");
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
    end_device_initiator: bool,
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fcf.source_route = source_route.is_some();
    fcf.end_device_initiator = end_device_initiator;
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
        src_ieee: None,
        multicast_ctrl: None,
        source_route,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, aux_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, payload, &TEST_NWK_KEY).expect("NWK encrypts");
    wrap_mac_data_spinel(mac_dst, mac_src, mac_dst != 0xFFFF, nwk_seq, &enc)
}

fn only_stream_raw(frames: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    frames
        .into_iter()
        .filter(|raw| {
            decode_spinel_frame(raw).ok().and_then(|sp| sp.prop) == Some(SpinelProp::StreamRaw)
        })
        .collect()
}

fn decode_outgoing_nwk(spinel_bytes: &[u8]) -> (FrameControl, Addr, NwkHeader, Vec<u8>) {
    let sp = decode_spinel_frame(spinel_bytes).expect("valid Spinel frame");
    assert_eq!(sp.header.iid, Iid::Zigbee);
    assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
    let mac = parse_frame(sp.payload).expect("valid MAC frame");
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::Data);
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
        .expect("outgoing NWK decrypts");
    (mac.prefix.fcf, mac.prefix.dst_addr, dec.header, dec.payload)
}

fn decode_outgoing_nwk_maybe_unsecured(
    spinel_bytes: &[u8],
) -> (FrameControl, Addr, NwkHeader, Vec<u8>) {
    let sp = decode_spinel_frame(spinel_bytes).expect("valid Spinel frame");
    let mac = parse_frame(sp.payload).expect("valid MAC frame");
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::Data);
    let (hdr, hdr_len) = NwkHeader::parse(mac.payload).expect("valid NWK header");
    if hdr.frame_ctrl.security {
        let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
            .expect("outgoing secured NWK decrypts");
        (mac.prefix.fcf, mac.prefix.dst_addr, dec.header, dec.payload)
    } else {
        (
            mac.prefix.fcf,
            mac.prefix.dst_addr,
            hdr,
            mac.payload[hdr_len..].to_vec(),
        )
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

/// Join a direct Sleepy End Device via secured NWK Rejoin and drain its Rejoin Response.
fn join_direct_sleepy_child(
    host: &mut ZigbeeHost,
    child_short: u16,
    child_ieee: u64,
    now_us: u64,
    fc: u32,
) {
    // Capability 0x80: allocate_address=1, rx_on_when_idle=0, device_type=RFD(0).
    let req_payload = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 });
    let mut fcf = NwkFrameControl::command_secured();
    fcf.src_ieee = true;
    fcf.dst_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: child_short,
        radius: 1,
        seq_num: (fc & 0xFF) as u8,
        dst_ieee: Some(COORD_IEEE),
        src_ieee: Some(child_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(fc, child_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, &req_payload, &TEST_NWK_KEY).expect("encrypt rejoin");
    let frame = wrap_mac_data_spinel(COORD_SHORT, child_short, true, (fc & 0xFF) as u8, &enc);
    let _ = host
        .handle_spinel_rx(&frame, now_us)
        .expect("rejoin req handled");

    // Poll via MAC Data Request to drain Rejoin Response from indirect queue.
    let poll = build_mac_data_request_short(child_short, (fc.wrapping_add(1) & 0xFF) as u8);
    let _ = host
        .handle_spinel_rx(&poll, now_us + 50_000)
        .expect("poll handled");
    let _ = host.tick(now_us + 60_000);
}

/// Register a direct router neighbor via Link Status.
fn register_router_via_link_status(
    host: &mut ZigbeeHost,
    router_short: u16,
    router_ieee: u64,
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
    let frame = build_secured_nwk_spinel(
        0xFFFF,
        router_short,
        NWK_BROADCAST_ROUTERS,
        router_short,
        router_ieee,
        NwkFrameType::Command,
        1,
        (fc & 0xFF) as u8,
        fc,
        None,
        false,
        &ls,
    );
    let _ = host
        .handle_spinel_rx(&frame, now_us)
        .expect("link status handled");
}

// ============================================================================
// SECTION 1: NWK HEADER FRAMING (§3.3.1, Tables 3-51..3-53, Figs 3-4..3-6)
// ============================================================================

#[test]
fn nwk_fcf_frame_types_0_to_3_matrix() {
    // Table 3-52: 0b00=Data, 0b01=Command, 0b10=Reserved, 0b11=Inter-PAN
    let base_ver = (NWK_PROTOCOL_VERSION_PRO as u16) << 2;
    assert_eq!(
        NwkFrameControl::from_u16(base_ver).unwrap().frame_type,
        NwkFrameType::Data
    );
    assert_eq!(
        NwkFrameControl::from_u16(base_ver | 0b01)
            .unwrap()
            .frame_type,
        NwkFrameType::Command
    );
    assert_eq!(
        NwkFrameControl::from_u16(base_ver | 0b10),
        Err(NwkError::InvalidFrameType(2))
    );
    assert_eq!(
        NwkFrameControl::from_u16(base_ver | 0b11),
        Err(NwkError::InvalidFrameType(3))
    );

    // Inter-PAN and Green Power FCF classification helpers
    assert!(is_interpan_nwk_fcf(&NWK_INTERPAN_FCF));
    assert!(!is_interpan_nwk_fcf(&[0x08, 0x00])); // Data, proto ver 2
    assert!(!is_interpan_nwk_fcf(&[0x09, 0x00])); // Command, proto ver 2
    assert!(!is_interpan_nwk_fcf(&[0x0B])); // Too short
    assert!(is_green_power_nwk_fcf(&[0x0C, 0x00])); // Proto ver 3, Data
    assert!(is_green_power_nwk_fcf(&[0x0D, 0x00])); // Proto ver 3, Maint
    assert!(!is_green_power_nwk_fcf(&NWK_INTERPAN_FCF));
}

#[test]
fn nwk_fcf_protocol_version_all_16_values() {
    // §3.3.1.1.2: Zigbee PRO uses nwkcProtocolVersion = 2. Every other 4-bit value 0..=15 must fail.
    for ver in 0u8..=15 {
        for ft in [0u16, 1u16] {
            let raw = ft | ((ver as u16) << 2);
            let res = NwkFrameControl::from_u16(raw);
            if ver == NWK_PROTOCOL_VERSION_PRO {
                assert!(res.is_ok(), "ver={ver} ft={ft} should parse");
                assert_eq!(res.unwrap().protocol_version, 2);
            } else {
                assert_eq!(
                    res,
                    Err(NwkError::UnsupportedProtocolVersion(ver)),
                    "ver={ver} ft={ft} must be rejected"
                );
            }
        }
    }
}

#[test]
fn nwk_fcf_discover_route_all_4_values() {
    // Table 3-53: 0x00 = Suppress, 0x01 = Enable, 0x02 & 0x03 = Reserved.
    let base = (NWK_PROTOCOL_VERSION_PRO as u16) << 2;
    assert_eq!(
        NwkFrameControl::from_u16(base).unwrap().discover_route,
        NwkDiscoverRoute::Suppress
    );
    assert_eq!(
        NwkFrameControl::from_u16(base | (1 << 6))
            .unwrap()
            .discover_route,
        NwkDiscoverRoute::Enable
    );
    // Reserved values 2 and 3 must not enable route discovery (or must be rejected).
    for reserved in [2u16, 3u16] {
        if let Ok(fcf) = NwkFrameControl::from_u16(base | (reserved << 6)) {
            assert_eq!(
                fcf.discover_route,
                NwkDiscoverRoute::Suppress,
                "reserved discover_route={reserved} must not enable discovery"
            );
        }
    }
}

#[test]
fn nwk_fcf_all_64_flag_combinations_roundtrip() {
    // Exhaustive roundtrip across all 6 single-bit flags (bits 8..=13) x both frame types.
    for ft in [NwkFrameType::Data, NwkFrameType::Command] {
        for dr in [NwkDiscoverRoute::Suppress, NwkDiscoverRoute::Enable] {
            for mask in 0u8..64 {
                let fcf = NwkFrameControl {
                    frame_type: ft,
                    protocol_version: NWK_PROTOCOL_VERSION_PRO,
                    discover_route: dr,
                    multicast: (mask & 0x01) != 0,
                    security: (mask & 0x02) != 0,
                    source_route: (mask & 0x04) != 0,
                    dst_ieee: (mask & 0x08) != 0,
                    src_ieee: (mask & 0x10) != 0,
                    end_device_initiator: (mask & 0x20) != 0,
                };
                let raw = fcf.to_u16();
                // Reserved bits 14..=15 must always encode as 0.
                assert_eq!(raw & 0xC000, 0);
                let decoded = NwkFrameControl::from_u16(raw).expect("roundtrip FCF");
                assert_eq!(decoded, fcf);
            }
        }
    }
}

#[test]
fn nwk_fcf_reserved_bits_14_15_preserved_as_zero_on_encode() {
    // §3.3.1.1 Fig 3-5: bits 14-15 are Reserved.
    let base = NwkFrameControl::data_secured().to_u16();
    for res_bits in [0x4000u16, 0x8000u16, 0xC000u16] {
        let parsed = NwkFrameControl::from_u16(base | res_bits).expect("reserved bits ignored");
        assert_eq!(parsed, NwkFrameControl::data_secured());
        assert_eq!(parsed.to_u16() & 0xC000, 0);
    }
}

#[test]
fn nwk_header_optional_fields_order_and_lengths_matrix() {
    // §3.3.1 Fig 3-4 exact wire order:
    // FCF(2) | Dst(2) | Src(2) | Radius(1) | Seq(1) | [DstIEEE(8)] | [SrcIEEE(8)] | [Mcast(1)] | [SrcRoute(2+2N)]
    for has_dst_ieee in [false, true] {
        for has_src_ieee in [false, true] {
            for has_mcast in [false, true] {
                for has_sr in [false, true] {
                    let mut fcf = NwkFrameControl::data_secured();
                    fcf.dst_ieee = has_dst_ieee;
                    fcf.src_ieee = has_src_ieee;
                    fcf.multicast = has_mcast;
                    fcf.source_route = has_sr;
                    let hdr = NwkHeader {
                        frame_ctrl: fcf,
                        dst_addr: 0x1234,
                        src_addr: 0x5678,
                        radius: 30,
                        seq_num: 0xAB,
                        dst_ieee: has_dst_ieee.then_some(0x1122_3344_5566_7788),
                        src_ieee: has_src_ieee.then_some(0xAABB_CCDD_EEFF_0011),
                        multicast_ctrl: has_mcast.then_some(0x3D),
                        source_route: has_sr.then(|| SourceRouteSubframe {
                            relay_index: 1,
                            relays: vec![0x2001, 0x2002],
                        }),
                    };
                    let expected_len = 8
                        + if has_dst_ieee { 8 } else { 0 }
                        + if has_src_ieee { 8 } else { 0 }
                        + if has_mcast { 1 } else { 0 }
                        + if has_sr { 6 } else { 0 };
                    assert_eq!(hdr.encoded_len(), expected_len);
                    let wire = hdr.encode();
                    assert_eq!(wire.len(), expected_len);
                    let (parsed, consumed) = NwkHeader::parse(&wire).expect("parse header");
                    assert_eq!(consumed, expected_len);
                    assert_eq!(parsed, hdr);
                }
            }
        }
    }
}

#[test]
fn nwk_header_multicast_flag_and_control_byte() {
    // §3.3.1.1 / §3.3.1.7: Multicast control byte present iff multicast bit = 1.
    for mcast_ctrl in [0x00u8, 0x01, 0x1F, 0x7E, 0xFF] {
        let mut fcf = NwkFrameControl::data_secured();
        fcf.multicast = true;
        let hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: 0x1001,
            src_addr: 0x0000,
            radius: 10,
            seq_num: 7,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: Some(mcast_ctrl),
            source_route: None,
        };
        let wire = hdr.encode();
        assert_eq!(wire.len(), 9);
        assert_eq!(wire[8], mcast_ctrl);
        let (parsed, len) = NwkHeader::parse(&wire).expect("parse mcast");
        assert_eq!(len, 9);
        assert_eq!(parsed.multicast_ctrl, Some(mcast_ctrl));

        // Truncated right before multicast_ctrl byte -> TooShort
        assert_eq!(NwkHeader::parse(&wire[..8]), Err(NwkError::TooShort));
    }
}

#[test]
fn nwk_header_source_route_0_to_12_relays_and_oob_relay_index() {
    // §3.3.1.8: Relay count 0..=12, relay index 0..count, and OOB relay_index.
    for count in 0..=MAX_SOURCE_ROUTE_HOPS {
        let relays: Vec<u16> = (0..count).map(|i| 0x2000 + i as u16).collect();
        let relay_index = if count == 0 { 0 } else { (count - 1) as u8 };
        let mut fcf = NwkFrameControl::data_secured();
        fcf.discover_route = NwkDiscoverRoute::Suppress;
        fcf.source_route = true;
        let hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: 0x4000,
            src_addr: 0x0000,
            radius: 30,
            seq_num: count as u8,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: Some(SourceRouteSubframe {
                relay_index,
                relays: relays.clone(),
            }),
        };
        let wire = hdr.encode();
        assert_eq!(wire.len(), 10 + count * 2);
        let (parsed, consumed) = NwkHeader::parse(&wire).expect("parse source route");
        assert_eq!(consumed, wire.len());
        let sr = parsed.source_route.expect("sr present");
        assert_eq!(sr.relay_index, relay_index);
        assert_eq!(sr.relays, relays);
    }

    // Truncated relay list: claim 3 relays, provide only 2 (4 bytes instead of 6).
    let mut fcf = NwkFrameControl::data_secured();
    fcf.source_route = true;
    let mut bad = Vec::new();
    bad.extend_from_slice(&fcf.to_u16().to_le_bytes());
    bad.extend_from_slice(&0x4000u16.to_le_bytes());
    bad.extend_from_slice(&0x0000u16.to_le_bytes());
    bad.push(10); // radius
    bad.push(1); // seq
    bad.push(3); // relay_count = 3
    bad.push(2); // relay_index = 2
    bad.extend_from_slice(&0x2001u16.to_le_bytes());
    bad.extend_from_slice(&0x2002u16.to_le_bytes());
    assert_eq!(NwkHeader::parse(&bad), Err(NwkError::TooShort));

    // OOB relay_index (relay_index >= relay_count) must still not panic on parse,
    // and host forwarding must reject it (tested in next test).
    let mut oob = bad.clone();
    oob.extend_from_slice(&0x2003u16.to_le_bytes()); // now 3 relays present
    oob[9] = 3; // relay_index = 3 == relay_count (OOB!)
    let _ = NwkHeader::parse(&oob);
    oob[9] = 255; // relay_index = 255 (OOB!)
    let _ = NwkHeader::parse(&oob);
}

#[test]
fn nwk_header_source_route_invalid_hops_and_loops_never_forwarded() {
    // §3.6.3.3.2: Forwarding a source-routed frame with invalid hops (0x0000, >= 0xFFF8,
    // duplicate loop hops, or OOB relay_index) must NOT emit a looping forwarded frame.
    let cases: &[(&str, u8, &[u16])] = &[
        ("oob_relay_index_eq_len", 2, &[0x2001, 0x2002]),
        ("oob_relay_index_empty", 0, &[]),
        ("oob_relay_index_255", 255, &[0x2001]),
        ("next_hop_is_coordinator_0000", 1, &[0x0000, 0x2001]),
        ("hop_is_broadcast_ffff", 1, &[0x2001, 0xFFFF]),
        ("hop_is_broadcast_fffc", 1, &[0x2001, 0xFFFC]),
        ("hop_is_reserved_fff8", 1, &[0x2001, 0xFFF8]),
        ("duplicate_loop_hops", 1, &[0x2001, 0x2001]),
    ];

    for (idx, (label, relay_idx, relays)) in cases.iter().enumerate() {
        let mut host = new_host(0);
        let src_short = 0x3001u16;
        let src_ieee = 0x0015_8D00_BB00_0001u64;
        let dst_short = 0x4001u16;
        let aps = make_sample_aps_zcl_report(1, 1);
        let frame = build_secured_nwk_spinel(
            COORD_SHORT,
            src_short,
            dst_short,
            src_short,
            src_ieee,
            NwkFrameType::Data,
            10,
            (idx + 1) as u8,
            (idx + 1) as u32,
            Some(SourceRouteSubframe {
                relay_index: *relay_idx,
                relays: relays.to_vec(),
            }),
            false,
            &aps,
        );
        let _ = host.handle_spinel_rx(&frame, 10_000);
        let tx = only_stream_raw(host.tick(20_000));
        // Must not forward a Data frame to any invalid/looping relay!
        for raw in &tx {
            let (_fcf, mac_dst, hdr, _pl) = decode_outgoing_nwk_maybe_unsecured(raw);
            assert_ne!(
                hdr.frame_ctrl.frame_type,
                NwkFrameType::Data,
                "case `{label}` must NOT forward a data frame (mac_dst={mac_dst:?}, hdr={hdr:?})"
            );
        }
    }
}

#[test]
fn nwk_header_radius_boundary_values_0_1_2_30_255() {
    // Codec roundtrip for radius boundary values
    for r in [0u8, 1, 2, 30, 255] {
        let hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x1234,
            src_addr: 0x0000,
            radius: r,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let wire = hdr.encode();
        let (parsed, _) = NwkHeader::parse(&wire).expect("parse radius");
        assert_eq!(parsed.radius, r);
    }

    // §3.6.2.2: Incoming unicast frame to another destination with radius = 0 or 1 must NOT be forwarded!
    for r in [0u8, 1u8] {
        let mut host = new_host(0);
        host.seed_source_route(0x4001, &[0x2001], 1_000);
        let aps = make_sample_aps_zcl_report(1, 1);
        let frame = build_secured_nwk_spinel(
            COORD_SHORT,
            0x3001,
            0x4001,
            0x3001,
            0x0015_8D00_CC00_0001,
            NwkFrameType::Data,
            r,
            10 + r,
            10 + u32::from(r),
            None,
            false,
            &aps,
        );
        let _ = host.handle_spinel_rx(&frame, 10_000);
        let tx = only_stream_raw(host.tick(20_000));
        for raw in &tx {
            let (_fcf, _mac_dst, hdr, _pl) = decode_outgoing_nwk_maybe_unsecured(raw);
            assert_ne!(
                hdr.frame_ctrl.frame_type,
                NwkFrameType::Data,
                "unicast frame with radius={r} must NOT be forwarded"
            );
        }
    }
}

#[test]
fn nwk_header_seq_num_wraparound_fe_ff_00() {
    // §3.3.1.5: Outbound NWK sequence number increments by 1 mod 256 (0xFE -> 0xFF -> 0x00 -> 0x01).
    let mut host = new_host(0);
    let mut seqs = Vec::with_capacity(260);
    for i in 0..260u32 {
        let frame = host
            .build_encrypted_nwk_leave_request_spinel(0x2001, 0x0015_8D00_0000_2001, false, true)
            .expect("leave builds");
        let (_fcf, _dst, hdr, _pl) = decode_outgoing_nwk(&frame);
        seqs.push(hdr.seq_num);
        if i > 0 {
            let prev = seqs[(i - 1) as usize];
            assert_eq!(
                hdr.seq_num,
                prev.wrapping_add(1),
                "NWK seq must wrap cleanly at step {i}"
            );
        }
    }
    assert!(seqs.windows(3).any(|w| w == [0xFE, 0xFF, 0x00]));
}

#[test]
fn nwk_header_truncation_every_byte_boundary() {
    let mut fcf = NwkFrameControl::data_secured();
    fcf.dst_ieee = true;
    fcf.src_ieee = true;
    fcf.multicast = true;
    fcf.source_route = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: 0x1111,
        src_addr: 0x2222,
        radius: 15,
        seq_num: 99,
        dst_ieee: Some(0x0102_0304_0506_0708),
        src_ieee: Some(0x0807_0605_0403_0201),
        multicast_ctrl: Some(0x12),
        source_route: Some(SourceRouteSubframe {
            relay_index: 1,
            relays: vec![0x3333, 0x4444],
        }),
    };
    let wire = hdr.encode();
    for trunc_len in 0..wire.len() {
        assert_eq!(
            NwkHeader::parse(&wire[..trunc_len]),
            Err(NwkError::TooShort),
            "truncated at {trunc_len}/{} must return TooShort",
            wire.len()
        );
    }
    assert!(NwkHeader::parse(&wire).is_ok());
}

#[test]
fn nwk_header_security_flag_mismatch_and_truncated_aux() {
    let mut fcf = NwkFrameControl::data_secured();
    fcf.security = false;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: 0x0000,
        src_addr: 0x2001,
        radius: 5,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    // encrypt_nwk_frame on header with security=false -> Err(SecurityNotEnabled)
    let aux = NwkAuxSecHeader::network_key(1, COORD_IEEE, 0);
    assert_eq!(
        encrypt_nwk_frame(&hdr, &aux, &[0xDE, 0xAD, 0xBE, 0xEF], &TEST_NWK_KEY),
        Err(NwkError::SecurityNotEnabled)
    );
    // decrypt_nwk_frame passes through unsecured frame with aux_sec = None
    let mut wire = hdr.encode();
    wire.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let dec = decrypt_nwk_frame(&wire, &TEST_NWK_KEY, None).expect("unsecured passthrough");
    assert_eq!(dec.aux_sec, None);
    assert_eq!(dec.payload, vec![0xDE, 0xAD, 0xBE, 0xEF]);

    // Security = true but missing aux header -> TooShort
    let sec_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        ..hdr
    };
    let sec_wire = sec_hdr.encode();
    assert_eq!(
        decrypt_nwk_frame(&sec_wire, &TEST_NWK_KEY, None),
        Err(NwkError::TooShort)
    );
}

// ============================================================================
// SECTION 2: BROADCASTS & BTT (§3.6.6, Tables 3-80..3-81)
// ============================================================================

#[test]
fn bcast_addr_table_3_80_valid_targets_ffff_fffd_fffc_relayed() {
    // §3.6.6 Table 3-80: 0xFFFF, 0xFFFD, 0xFFFC with radius > 1 are relayed once with radius - 1,
    // preserving src_addr and seq_num, MAC dst = 0xFFFF, ack_request = false.
    for (idx, dst) in [
        NWK_BROADCAST_ALL,
        NWK_BROADCAST_RX_ON_IDLE,
        NWK_BROADCAST_ROUTERS,
    ]
    .iter()
    .enumerate()
    {
        let mut host = new_host(0);
        let src_short = 0x2010 + idx as u16;
        let src_ieee = 0x0015_8D00_1100_0001 + idx as u64;
        host.import_backup_device(src_short, src_ieee, None);
        let aps = make_sample_aps_zcl_report(1, 1);
        let rx = build_secured_nwk_spinel(
            0xFFFF,
            src_short,
            *dst,
            src_short,
            src_ieee,
            NwkFrameType::Data,
            5,
            40 + idx as u8,
            10 + idx as u32,
            None,
            false,
            &aps,
        );
        let _ = host.handle_spinel_rx(&rx, 1_000_000).expect("rx ok");
        let tx = only_stream_raw(host.tick(1_200_000));
        assert_eq!(
            tx.len(),
            1,
            "broadcast dst=0x{dst:04X} must be rebroadcast once"
        );
        let (mac_fcf, mac_dst, nwk_hdr, _pl) = decode_outgoing_nwk(&tx[0]);
        assert_eq!(mac_dst, Addr::Short(0xFFFF));
        assert!(
            !mac_fcf.ack_request,
            "§3.6.6 broadcast MUST NOT request MAC ACK"
        );
        assert_eq!(nwk_hdr.dst_addr, *dst);
        assert_eq!(nwk_hdr.src_addr, src_short);
        assert_eq!(nwk_hdr.seq_num, 40 + idx as u8);
        assert_eq!(nwk_hdr.radius, 4, "radius must decrement by 1");
    }
}

#[test]
fn bcast_addr_table_3_80_reserved_fff8_to_fffb_and_fffe_not_relayed() {
    // §3.6.6 Table 3-80: 0xFFF8..=0xFFFA and 0xFFFE are Reserved; 0xFFFB is Low power routers only.
    // A Zigbee Coordinator MUST NOT rebroadcast frames to these reserved/LPR-only addresses.
    for (idx, dst) in [0xFFF8u16, 0xFFF9, 0xFFFA, 0xFFFB, 0xFFFE]
        .iter()
        .enumerate()
    {
        let mut host = new_host(0);
        let src_short = 0x2050 + idx as u16;
        let src_ieee = 0x0015_8D00_1200_0001 + idx as u64;
        let aps = make_sample_aps_zcl_report(1, 1);
        let rx = build_secured_nwk_spinel(
            0xFFFF,
            src_short,
            *dst,
            src_short,
            src_ieee,
            NwkFrameType::Data,
            5,
            60 + idx as u8,
            20 + idx as u32,
            None,
            false,
            &aps,
        );
        let _ = host.handle_spinel_rx(&rx, 1_000_000);
        let tx = only_stream_raw(host.tick(1_200_000));
        assert!(
            tx.is_empty(),
            "broadcast to reserved/LPR-only dst=0x{dst:04X} must NOT be rebroadcast (got {} frames)",
            tx.len()
        );
    }
}

#[test]
fn bcast_radius_1_and_0_never_relayed() {
    for dst in [
        NWK_BROADCAST_ALL,
        NWK_BROADCAST_RX_ON_IDLE,
        NWK_BROADCAST_ROUTERS,
    ] {
        for radius in [0u8, 1u8] {
            let mut host = new_host(0);
            let aps = make_sample_aps_zcl_report(1, 1);
            let rx = build_secured_nwk_spinel(
                0xFFFF,
                0x2001,
                dst,
                0x2001,
                0x0015_8D00_1300_0001,
                NwkFrameType::Data,
                radius,
                77,
                5,
                None,
                false,
                &aps,
            );
            let _ = host.handle_spinel_rx(&rx, 100_000);
            let tx = host.tick(200_000);
            assert!(
                tx.is_empty(),
                "dst=0x{dst:04X} with radius={radius} must NOT be rebroadcast"
            );
        }
    }
}

#[test]
fn bcast_btt_9s_window_duplicate_suppression_and_expiry() {
    // §3.6.6: Incoming BTT suppresses duplicate (src_addr, seq_num) for nwkNetworkBroadcastDeliveryTime = 9s.
    let mut host = new_host(0);
    let src_short = 0x2001u16;
    let src_ieee = 0x0015_8D00_1400_0001u64;
    host.import_backup_device(src_short, src_ieee, None);
    let aps = make_sample_aps_zcl_report(1, 1);

    let make_rx = |fc: u32| {
        build_secured_nwk_spinel(
            0xFFFF,
            src_short,
            NWK_BROADCAST_RX_ON_IDLE,
            src_short,
            src_ieee,
            NwkFrameType::Data,
            4,
            0x55,
            fc,
            None,
            false,
            &aps,
        )
    };

    // t = 1s: First reception -> rebroadcast once (after <= 64ms broadcast jitter).
    let _ = host.handle_spinel_rx(&make_rx(1), 1_000_000).unwrap();
    assert_eq!(only_stream_raw(host.tick(1_100_000)).len(), 1);

    // Duplicates inside 9 s window (even with higher NWK frame counter, e.g., relayed by another router):
    for (i, t) in [1_200_000u64, 5_500_000, 9_999_999].iter().enumerate() {
        let _ = host.handle_spinel_rx(&make_rx(2 + i as u32), *t).unwrap();
        assert!(
            only_stream_raw(host.tick(*t + 100_000)).is_empty(),
            "duplicate at t={t} inside 9s BTT window must be suppressed"
        );
    }

    // At t = 1_000_000 + BTT_WINDOW_US (10_000_000): BTT entry expired -> accepted and rebroadcast!
    let t_exp = 1_000_000 + BTT_WINDOW_US;
    let _ = host.handle_spinel_rx(&make_rx(10), t_exp).unwrap();
    assert_eq!(
        only_stream_raw(host.tick(t_exp + 100_000)).len(),
        1,
        "after 9s BTT expiry, same (src, seq) must be accepted again"
    );
}

#[test]
fn bcast_btt_keyed_on_src_and_seq_including_ff_to_00_wrap() {
    let mut host = new_host(0);
    host.import_backup_device(0x2001, 0x0015_8D00_1500_0001, None);
    host.import_backup_device(0x2002, 0x0015_8D00_1500_0002, None);
    let aps = make_sample_aps_zcl_report(1, 1);

    // Source A seq 0xFF
    let f1 = build_secured_nwk_spinel(
        0xFFFF,
        0x2001,
        NWK_BROADCAST_ROUTERS,
        0x2001,
        0x0015_8D00_1500_0001,
        NwkFrameType::Data,
        3,
        0xFF,
        1,
        None,
        false,
        &aps,
    );
    let _ = host.handle_spinel_rx(&f1, 1_000_000).unwrap();
    assert_eq!(only_stream_raw(host.tick(1_100_000)).len(), 1);

    // Source B same seq 0xFF -> distinct BTT entry -> relayed!
    let f2 = build_secured_nwk_spinel(
        0xFFFF,
        0x2002,
        NWK_BROADCAST_ROUTERS,
        0x2002,
        0x0015_8D00_1500_0002,
        NwkFrameType::Data,
        3,
        0xFF,
        1,
        None,
        false,
        &aps,
    );
    let _ = host.handle_spinel_rx(&f2, 2_000_000).unwrap();
    assert_eq!(only_stream_raw(host.tick(2_100_000)).len(), 1);

    // Source A wrapped seq 0x00 -> distinct BTT entry -> relayed!
    let f3 = build_secured_nwk_spinel(
        0xFFFF,
        0x2001,
        NWK_BROADCAST_ROUTERS,
        0x2001,
        0x0015_8D00_1500_0001,
        NwkFrameType::Data,
        3,
        0x00,
        2,
        None,
        false,
        &aps,
    );
    let _ = host.handle_spinel_rx(&f3, 3_000_000).unwrap();
    assert_eq!(only_stream_raw(host.tick(3_100_000)).len(), 1);
}

#[test]
fn bcast_passive_ack_retries_when_unheard_and_stops_when_heard() {
    // §3.6.6: Originated broadcast with router neighbor retries up to NWK_MAX_BROADCAST_RETRIES
    // every NWK_PASSIVE_ACK_TIMEOUT_US (500ms) until passive ACK (overheard rebroadcast from neighbor).
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.passive_ack_retries = NWK_MAX_BROADCAST_RETRIES;
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);
    let r1 = 0x2001u16;
    let r1_ieee = 0x0015_8D00_1600_0001u64;
    host.import_backup_device(r1, r1_ieee, None);
    register_router_via_link_status(&mut host, r1, r1_ieee, 1, 1, 100_000);
    let _ = host.tick(110_000);

    // Originate a multi-hop broadcast (radius = 10).
    let aps = make_sample_aps_zcl_report(1, 1);
    assert!(host.enqueue_aps_broadcast(NWK_BROADCAST_RX_ON_IDLE, 10, aps));
    let t0 = 1_000_000u64;
    let first = host.tick(t0);
    assert_eq!(first.len(), 1);
    let (_fcf, _dst, hdr0, pl0) = decode_outgoing_nwk(&first[0]);
    let bcast_seq = hdr0.seq_num;

    // Without passive ACK, after 1st passive ACK timeout (500ms), retry #1 fires!
    let r1_tx = host.tick(t0 + NWK_PASSIVE_ACK_TIMEOUT_US + 1_000);
    assert_eq!(
        r1_tx.len(),
        1,
        "expected passive-ACK broadcast retry #1 after 500ms"
    );
    let (_fcf, _dst, hdr1, _pl1) = decode_outgoing_nwk(&r1_tx[0]);
    assert_eq!(hdr1.seq_num, bcast_seq, "retry must preserve NWK seq_num");

    // Now router r1 rebroadcasts our frame (MAC src = r1, NWK src = 0x0000, seq = bcast_seq, radius = 9).
    let passive_ack = build_secured_nwk_spinel(
        0xFFFF,
        r1,
        NWK_BROADCAST_RX_ON_IDLE,
        COORD_SHORT,
        r1_ieee,
        NwkFrameType::Data,
        9,
        bcast_seq,
        2,
        None,
        false,
        &pl0,
    );
    let _ = host
        .handle_spinel_rx(&passive_ack, t0 + NWK_PASSIVE_ACK_TIMEOUT_US + 50_000)
        .unwrap();

    // Subsequent passive ACK intervals must NOT emit any more retries!
    for step in 2..=(NWK_MAX_BROADCAST_RETRIES + 2) {
        let tx = host.tick(t0 + u64::from(step) * (NWK_PASSIVE_ACK_TIMEOUT_US + 10_000));
        assert!(
            tx.is_empty(),
            "no more retries expected after passive ACK heard (step={step})"
        );
    }
}

#[test]
fn bcast_ffff_buffered_for_sleepy_children_excluding_source() {
    // §3.6.6 items 1a-1c: 0xFFFF broadcasts buffered in indirect_tx_queue for all direct sleepy
    // children EXCEPT the child that originated the broadcast.
    let mut host = new_host(4);
    host.set_periodic_link_status(false);
    let child_a = 0x5001u16;
    let ieee_a = 0x0015_8D00_1700_0001u64;
    let child_b = 0x5002u16;
    let ieee_b = 0x0015_8D00_1700_0002u64;
    join_direct_sleepy_child(&mut host, child_a, ieee_a, 100_000, 1);
    join_direct_sleepy_child(&mut host, child_b, ieee_b, 200_000, 1);
    assert_eq!(host.indirect_tx_len(ieee_a), 0);
    assert_eq!(host.indirect_tx_len(ieee_b), 0);

    // Child A sends an 0xFFFF broadcast -> buffered for Child B, NOT Child A!
    let aps = make_sample_aps_zcl_report(1, 1);
    let rx = build_secured_nwk_spinel(
        COORD_SHORT,
        child_a,
        NWK_BROADCAST_ALL,
        child_a,
        ieee_a,
        NwkFrameType::Data,
        5,
        12,
        10,
        None,
        true,
        &aps,
    );
    let _ = host.handle_spinel_rx(&rx, 500_000).unwrap();
    let _ = host.tick(550_000);
    assert_eq!(
        host.indirect_tx_len(ieee_a),
        0,
        "originating sleepy child must NOT receive its own 0xFFFF broadcast"
    );
    assert_eq!(
        host.indirect_tx_len(ieee_b),
        1,
        "peer sleepy child MUST have 0xFFFF broadcast buffered"
    );

    // Child B polls -> receives the buffered 0xFFFF frame as MAC unicast to child_b.
    let poll = build_mac_data_request_short(child_b, 20);
    let _ = host.handle_spinel_rx(&poll, 600_000).unwrap();
    let delivered = only_stream_raw(host.tick(610_000));
    assert_eq!(delivered.len(), 1);
    let (_fcf, mac_dst, hdr, _pl) = decode_outgoing_nwk(&delivered[0]);
    assert_eq!(mac_dst, Addr::Short(child_b));
    assert_eq!(hdr.dst_addr, NWK_BROADCAST_ALL);
}

#[test]
fn bcast_fffd_and_fffc_not_buffered_for_sleepy_children() {
    let mut host = new_host(4);
    host.set_periodic_link_status(false);
    let child_a = 0x5011u16;
    let ieee_a = 0x0015_8D00_1800_0001u64;
    join_direct_sleepy_child(&mut host, child_a, ieee_a, 100_000, 1);

    for (i, dst) in [NWK_BROADCAST_RX_ON_IDLE, NWK_BROADCAST_ROUTERS]
        .iter()
        .enumerate()
    {
        let aps = make_sample_aps_zcl_report(1 + i as u8, 1 + i as u8);
        assert!(host.enqueue_aps_broadcast(*dst, 10, aps));
        let _ = host.tick(1_000_000 + (i as u64) * 1_000_000);
        assert_eq!(
            host.indirect_tx_len(ieee_a),
            0,
            "dst=0x{dst:04X} must NOT be buffered for sleepy children"
        );
    }
}

#[test]
fn bcast_storm_shaper_btt_governor_9s_window_boundaries() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    // Fill BTT slots with priority broadcasts (250ms spacing) up to BTT_MAX_ACTIVE.
    for i in 0..(BTT_MAX_ACTIVE + 1) {
        let mut aps = ApsHeader::groupcast_ha(1, 1, CLUSTER_ON_OFF, i as u8).encode();
        aps.extend_from_slice(&[0x11, i as u8, 0x00]); // OnOff::Off
        assert!(shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: NWK_BROADCAST_RX_ON_IDLE,
            is_nwk_command: false,
            radius: 30,
            payload: aps,
        }));
        let t = (i as u64) * 300_000;
        let out = shaper.tick(t);
        if i < BTT_MAX_ACTIVE {
            assert_eq!(out.len(), 1, "slot {i} should emit within BTT cap");
        } else {
            assert!(out.is_empty(), "slot {i} must block when BTT is full");
        }
    }
    assert_eq!(
        shaper.active_btt_count((BTT_MAX_ACTIVE as u64) * 300_000),
        BTT_MAX_ACTIVE
    );
    assert!(shaper.tick(BTT_WINDOW_US - 1).is_empty());
    assert_eq!(shaper.tick(BTT_WINDOW_US).len(), 1);
}

// ============================================================================
// SECTION 3: LINK STATUS & NEIGHBOR TABLE (§3.4.8, §3.6.4.4)
// ============================================================================

#[test]
fn link_status_codec_0_to_30_entries_and_first_last_bits() {
    // §3.4.8 Fig 3-20: 5-bit entry count supports 0..=31; test 0, 1, 10, 20, 30 across all 4 (first, last) flags.
    for count in [0usize, 1, 10, 20, 30] {
        let entries: Vec<LinkStatusEntry> = (0..count)
            .map(|i| LinkStatusEntry {
                neighbor_addr: 0x1000 + (i as u16) * 0x10,
                incoming_cost: ((i % 7) + 1) as u8,
                outgoing_cost: (i % 8) as u8,
            })
            .collect();
        for first in [false, true] {
            for last in [false, true] {
                let wire = build_link_status_cmd(&entries, first, last);
                assert_eq!(wire.len(), 2 + count * 3);
                let (p_first, p_last, p_entries) =
                    parse_link_status_cmd(&wire).expect("parse link status");
                assert_eq!(p_first, first);
                assert_eq!(p_last, last);
                assert_eq!(p_entries, entries);
            }
        }
    }
}

#[test]
fn link_status_codec_wire_bit_layout_and_cost_masking() {
    // Fig 3-20: options = count[0..4] | first[5] | last[6] | reserved[7]=0
    // Fig 3-21: link_status byte = incoming[0..2] | res[3]=0 | outgoing[4..6] | res[7]=0
    let entry = LinkStatusEntry {
        neighbor_addr: 0x1234,
        incoming_cost: 5,
        outgoing_cost: 3,
    };
    let wire = build_link_status_cmd(&[entry], true, false);
    assert_eq!(wire[0], NWK_CMD_LINK_STATUS);
    assert_eq!(wire[1], 1 | (1 << 5));
    assert_eq!(wire[2], 0x34);
    assert_eq!(wire[3], 0x12);
    assert_eq!(wire[4], 5 | (3 << 4));
    assert_eq!(wire[4] & 0x88, 0, "reserved bits 3 and 7 must be 0");
}

#[test]
fn link_status_codec_malformed_and_truncated() {
    assert_eq!(parse_link_status_cmd(&[]), Err(NwkError::TooShort));
    assert_eq!(
        parse_link_status_cmd(&[NWK_CMD_LINK_STATUS]),
        Err(NwkError::TooShort)
    );
    assert_eq!(
        parse_link_status_cmd(&[0x01, 0x60]),
        Err(NwkError::InvalidCommand(0x01))
    );
    // Claims 2 entries (6 bytes needed) but only 3 bytes follow
    assert_eq!(
        parse_link_status_cmd(&[NWK_CMD_LINK_STATUS, 0x62, 0x01, 0x20, 0x11]),
        Err(NwkError::TooShort)
    );
}

#[test]
fn link_status_incoming_updates_outgoing_cost_and_resets_age() {
    let mut host = new_host(0);
    host.set_periodic_link_status(false);
    let r1 = 0x2001u16;
    let r1_ieee = 0x0015_8D00_2100_0001u64;

    register_router_via_link_status(&mut host, r1, r1_ieee, 5, 1, 1_000_000);
    assert_eq!(
        host.neighbors()
            .get(r1)
            .expect("router registered")
            .outgoing_cost,
        5
    );
    assert_eq!(host.neighbors().get(r1).unwrap().age, 0);

    // Update with new incoming_cost = 2
    register_router_via_link_status(&mut host, r1, r1_ieee, 2, 2, 2_000_000);
    assert_eq!(host.neighbors().get(r1).unwrap().outgoing_cost, 2);
    assert_eq!(host.neighbors().get(r1).unwrap().age, 0);
}

#[test]
fn link_status_asymmetric_missing_self_sets_outgoing_cost_zero() {
    // §3.6.4.4: Single-frame Link Status (first=true, last=true) that does NOT list 0x0000
    // means the neighbor does not hear us -> outgoing_cost MUST be set to 0 (asymmetric).
    let mut host = new_host(0);
    host.set_periodic_link_status(false);
    let r1 = 0x2001u16;
    let r1_ieee = 0x0015_8D00_2200_0001u64;
    register_router_via_link_status(&mut host, r1, r1_ieee, 2, 1, 1_000_000);
    assert_eq!(host.neighbors().get(r1).unwrap().outgoing_cost, 2);

    // Next Link Status from r1 lists only 0x2002 (not 0x0000), single frame (first=true, last=true).
    let ls = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: 0x2002,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    let frame = build_secured_nwk_spinel(
        0xFFFF,
        r1,
        NWK_BROADCAST_ROUTERS,
        r1,
        r1_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        false,
        &ls,
    );
    let _ = host.handle_spinel_rx(&frame, 2_000_000).unwrap();
    assert_eq!(
        host.neighbors().get(r1).unwrap().outgoing_cost,
        0,
        "omitting coordinator in complete single-frame Link Status must zero outgoing_cost"
    );
}

#[test]
fn link_status_multi_frame_first_last_does_not_falsely_zero_outgoing_cost() {
    // §3.4.8.3.2 & §3.6.4.4: Link Status entries are sorted strictly ascending by short_addr.
    // In a spec-compliant multi-frame Link Status, 0x0000 (smallest addr) is in Frame 1
    // (first=true, last=false), while Frame 2 (first=false, last=true) carries higher addrs
    // (e.g. 0x2002) and omits 0x0000 -> Frame 2 MUST NOT zero outgoing_cost!
    let mut host = new_host(0);
    host.set_periodic_link_status(false);
    let r1 = 0x2001u16;
    let r1_ieee = 0x0015_8D00_2300_0001u64;
    register_router_via_link_status(&mut host, r1, r1_ieee, 3, 1, 1_000_000);
    assert_eq!(host.neighbors().get(r1).unwrap().outgoing_cost, 3);

    // Frame 1: first=true, last=false (includes 0x0000 with incoming_cost = 4)
    let ls1 = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 4,
            outgoing_cost: 1,
        }],
        true,
        false,
    );
    let f1 = build_secured_nwk_spinel(
        0xFFFF,
        r1,
        NWK_BROADCAST_ROUTERS,
        r1,
        r1_ieee,
        NwkFrameType::Command,
        1,
        2,
        2,
        None,
        false,
        &ls1,
    );
    let _ = host.handle_spinel_rx(&f1, 2_000_000).unwrap();
    assert_eq!(host.neighbors().get(r1).unwrap().outgoing_cost, 4);

    // Frame 2: first=false, last=true (higher addresses only, omits 0x0000) -> MUST preserve cost 4!
    let ls2 = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: 0x2002,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        false,
        true,
    );
    let f2 = build_secured_nwk_spinel(
        0xFFFF,
        r1,
        NWK_BROADCAST_ROUTERS,
        r1,
        r1_ieee,
        NwkFrameType::Command,
        1,
        3,
        3,
        None,
        false,
        &ls2,
    );
    let _ = host.handle_spinel_rx(&f2, 2_050_000).unwrap();
    assert_eq!(
        host.neighbors().get(r1).unwrap().outgoing_cost,
        4,
        "continuation Link Status frame (first=false) omitting 0x0000 must NOT zero outgoing_cost"
    );
}

#[test]
fn link_status_neighbor_aging_0_to_6_and_eviction() {
    // §3.6.4.4: nwkRouterAgeLimit = 3. Each missed Link Status increments age.
    // Once age > 3 (i.e. 4th missed interval), outgoing_cost becomes 0 (asymmetric/unusable).
    // Continuing aging past max_age (e.g., 6) evicts the dead router.
    let mut table = NeighborTable::new();
    table.upsert(NeighborEntry {
        short_addr: 0x2001,
        ext_addr: Some(0xAAAA),
        device_type: DeviceType::Router,
        incoming_cost: 1,
        outgoing_cost: 2,
        age: 0,
        lqi: 240,
        last_seen_us: 0,
    });

    // Ages 1, 2, 3: still within LINK_STATUS_MAX_MISSED (3), outgoing_cost retained.
    for expected_age in 1..=LINK_STATUS_MAX_MISSED {
        let evicted = table.age_and_evict_stale_routers(LINK_STATUS_MAX_MISSED);
        assert!(evicted.is_empty());
        let e = table.get(0x2001).expect("still present");
        assert_eq!(e.age, expected_age);
        assert_eq!(e.outgoing_cost, 2);
    }

    // Age 4 (> LINK_STATUS_MAX_MISSED): outgoing_cost zeroed, still retained to advertise cost 0.
    let evicted4 = table.age_and_evict_stale_routers(LINK_STATUS_MAX_MISSED);
    assert!(evicted4.is_empty());
    let e4 = table.get(0x2001).expect("still present at age 4");
    assert_eq!(e4.age, 4);
    assert_eq!(e4.outgoing_cost, 0);

    // Age 5 (>= max_age + 2): dead router evicted!
    let evicted5 = table.age_and_evict_stale_routers(LINK_STATUS_MAX_MISSED);
    assert_eq!(evicted5, vec![0x2001]);
    assert!(table.get(0x2001).is_none());
}

#[test]
fn link_status_non_link_status_traffic_does_not_reset_age() {
    // §3.6.4.4: Neighbor `age` resets ONLY on Link Status, NOT on arbitrary data frames.
    let mut host = new_host(0);
    host.set_periodic_link_status(true);
    host.set_link_status_jitter_us(0);
    let r1 = 0x2001u16;
    let r1_ieee = 0x0015_8D00_2400_0001u64;
    register_router_via_link_status(&mut host, r1, r1_ieee, 2, 1, 1_000_000);
    assert_eq!(host.neighbors().get(r1).unwrap().age, 0);

    // Trigger 2 periodic Link Status intervals without receiving Link Status from r1 -> age == 2.
    let t1 = 1_000_000 + LINK_STATUS_PERIOD_US;
    let _ = host.tick(t1);
    let t2 = t1 + LINK_STATUS_PERIOD_US;
    let _ = host.tick(t2);
    let age_before = host.neighbors().get(r1).unwrap().age;
    assert!(age_before >= 1, "expected router to have aged");

    // Receive a regular APS Data frame from r1 -> age MUST NOT reset to 0!
    let aps = make_sample_aps_zcl_report(1, 1);
    let data = build_secured_nwk_spinel(
        COORD_SHORT,
        r1,
        COORD_SHORT,
        r1,
        r1_ieee,
        NwkFrameType::Data,
        10,
        5,
        2,
        None,
        false,
        &aps,
    );
    let _ = host.handle_spinel_rx(&data, t2 + 100_000).unwrap();
    assert_eq!(
        host.neighbors().get(r1).unwrap().age,
        age_before,
        "non-Link-Status data frame must NOT reset router age"
    );
}

#[test]
fn link_status_top_20_selection_and_ascending_sort() {
    // §3.4.8.3.2: Link Status entries sorted strictly ascending by short_addr;
    // when > 20 routers exist, Top-20 selection chooses the best 20 by link quality.
    let mut table = NeighborTable::new();
    for i in 0..30u16 {
        // Insert in descending address order with varying costs/LQI.
        let addr = 0x3000 - i * 0x10;
        let is_good = i < 20;
        table.upsert(NeighborEntry {
            short_addr: addr,
            ext_addr: Some(0x0015_8D00_0000_0000 | u64::from(addr)),
            device_type: DeviceType::Router,
            incoming_cost: if is_good { 1 } else { 7 },
            outgoing_cost: if is_good { 1 } else { 7 },
            age: 0,
            lqi: if is_good { 250 } else { 40 },
            last_seen_us: 1_000,
        });
    }

    let top = table.top_k_routers_sorted(LINK_STATUS_MAX_ENTRIES);
    assert_eq!(top.len(), LINK_STATUS_MAX_ENTRIES);
    // Strictly ascending by short_addr (§3.4.8.3.2)
    for w in top.windows(2) {
        assert!(
            w[0].short_addr < w[1].short_addr,
            "Link Status list must be sorted ascending: 0x{:04X} vs 0x{:04X}",
            w[0].short_addr,
            w[1].short_addr
        );
    }
    // Every selected router should be one of the 20 good routers (cost 1, not cost 7).
    for r in &top {
        assert_eq!(r.incoming_cost, 1, "Top-20 must prefer better link quality");
    }
}

#[test]
fn link_status_dead_router_eviction_invalidates_source_routes() {
    let mut host = new_host(0);
    host.set_periodic_link_status(true);
    host.set_link_status_jitter_us(0);
    let dead_r = 0x2001u16;
    let dead_ieee = 0x0015_8D00_2500_0001u64;
    let behind = 0x3005u16;

    register_router_via_link_status(&mut host, dead_r, dead_ieee, 1, 1, 1_000_000);
    host.seed_source_route(behind, &[dead_r], 1_000_000);
    assert!(host.source_routes().get(behind).is_some());

    // Advance enough periodic Link Status intervals for dead_r to age out and be evicted.
    let mut now = 1_000_000u64;
    for _ in 0..10 {
        now += LINK_STATUS_PERIOD_US;
        let _ = host.tick(now);
    }
    assert!(
        host.neighbors().get(dead_r).is_none(),
        "dead router must be evicted after repeated missed Link Status intervals"
    );
    assert!(
        host.source_routes().get(behind).is_none(),
        "source routes through evicted dead router must be invalidated"
    );
}

#[test]
fn link_status_emitted_frame_has_radius_1_and_dst_fffc() {
    let mut host = new_host(0);
    host.set_periodic_link_status(false);
    register_router_via_link_status(&mut host, 0x2001, 0x0015_8D00_2600_0001, 2, 1, 100_000);
    let _ = host.tick(110_000);

    assert!(host.enqueue_link_status());
    let tx = host.tick(1_000_000);
    assert_eq!(tx.len(), 1);
    let (mac_fcf, mac_dst, nwk_hdr, pl) = decode_outgoing_nwk(&tx[0]);
    assert_eq!(mac_dst, Addr::Short(0xFFFF));
    assert!(!mac_fcf.ack_request);
    assert_eq!(nwk_hdr.frame_ctrl.frame_type, NwkFrameType::Command);
    assert_eq!(
        nwk_hdr.frame_ctrl.discover_route,
        NwkDiscoverRoute::Suppress
    );
    assert_eq!(nwk_hdr.dst_addr, NWK_BROADCAST_ROUTERS);
    assert_eq!(nwk_hdr.radius, 1, "§3.4.8.2 Link Status radius MUST be 1");
    let (first, last, entries) = parse_link_status_cmd(&pl).expect("valid Link Status");
    assert!(first && last);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].neighbor_addr, 0x2001);
}

// ============================================================================
// SECTION 4: ROUTING -- RREQ, RREP, ROUTE RECORD, NETWORK STATUS
// (§3.4.1–§3.4.3, §3.4.5, §3.6.3–§3.6.4)
// ============================================================================

#[test]
fn rreq_codec_unicast_mtorr_multicast_dst_ieee_and_reserved_bits() {
    // §3.4.1 Fig 3-10 & Table 3-55:
    // options: bits 0-2 reserved, 3-4 many-to-one (0,1,2; 3 reserved), 5 dst_ieee, 6 multicast, 7 reserved.
    let cases = [
        ("unicast_plain", 0x00u8, 0x1234u16, 0u8, None),
        (
            "mtorr_with_rr_table",
            0x08u8,
            NWK_BROADCAST_ROUTERS,
            0u8,
            None,
        ),
        (
            "mtorr_no_rr_table",
            0x10u8,
            NWK_BROADCAST_ROUTERS,
            0u8,
            None,
        ),
        ("mtorr_reserved_3", 0x18u8, NWK_BROADCAST_ROUTERS, 2u8, None),
        (
            "unicast_with_dst_ieee",
            0x20u8,
            0x4567u16,
            3u8,
            Some(0x0015_8D00_AAAA_BBBB),
        ),
        ("multicast_0x40", 0x40u8, 0x1001u16, 1u8, None),
        (
            "multicast_and_dst_ieee_and_reserved",
            0xE7u8,
            0x2222u16,
            7u8,
            Some(0x1122_3344_5566_7788),
        ),
    ];

    for (label, options, dst_addr, path_cost, dst_ieee) in cases {
        let cmd = RouteRequestCmd {
            options,
            route_req_id: 0x42,
            dst_addr,
            path_cost,
            dst_ieee,
        };
        let wire = build_route_request_cmd(&cmd);
        let expected_len = if dst_ieee.is_some() { 14 } else { 6 };
        assert_eq!(wire.len(), expected_len, "case {label}");
        assert_eq!(wire[0], NWK_CMD_ROUTE_REQUEST);
        let parsed = parse_route_request_cmd(&wire).expect("parse RREQ");
        assert_eq!(parsed, cmd, "case {label}");
    }

    // MTORR helper check
    let m1 = build_mtorr_cmd(9, true);
    assert_eq!(m1, [NWK_CMD_ROUTE_REQUEST, 0x08, 9, 0xFC, 0xFF, 0x00]);
    let m2 = build_mtorr_cmd(10, false);
    assert_eq!(m2, [NWK_CMD_ROUTE_REQUEST, 0x10, 10, 0xFC, 0xFF, 0x00]);

    // Truncated when dst_ieee bit (0x20) is set but only 6 bytes present -> TooShort
    assert_eq!(
        parse_route_request_cmd(&[NWK_CMD_ROUTE_REQUEST, 0x20, 1, 0x34, 0x12, 0x00]),
        Err(NwkError::TooShort)
    );
    // Wrong cmd ID
    assert_eq!(
        parse_route_request_cmd(&[0x02, 0x00, 1, 0x34, 0x12, 0x00]),
        Err(NwkError::InvalidCommand(0x02))
    );
}

#[test]
fn rrep_codec_options_and_optional_ieee_fields() {
    // §3.4.2 Fig 3-12: options bit 4 = originator_ieee, bit 5 = responder_ieee, bit 6 = multicast.
    for orig_ieee in [None, Some(0x0015_8D00_0000_1111u64)] {
        for resp_ieee in [None, Some(0x0015_8D00_0000_2222u64)] {
            for mcast in [false, true] {
                let mut opts = 0u8;
                if orig_ieee.is_some() {
                    opts |= 0x10;
                }
                if resp_ieee.is_some() {
                    opts |= 0x20;
                }
                if mcast {
                    opts |= 0x40;
                }
                let cmd = RouteReplyCmd {
                    options: opts,
                    route_req_id: 0x77,
                    originator_addr: 0x2001,
                    responder_addr: 0x3002,
                    path_cost: 5,
                    originator_ieee: orig_ieee,
                    responder_ieee: resp_ieee,
                };
                let wire = build_route_reply_cmd(&cmd);
                let expected_len = 8
                    + if orig_ieee.is_some() { 8 } else { 0 }
                    + if resp_ieee.is_some() { 8 } else { 0 };
                assert_eq!(wire.len(), expected_len);
                let parsed = parse_route_reply_cmd(&wire).expect("parse RREP");
                assert_eq!(parsed, cmd);
                // Truncated by 1 byte -> TooShort
                assert_eq!(
                    parse_route_reply_cmd(&wire[..wire.len() - 1]),
                    Err(NwkError::TooShort)
                );
            }
        }
    }
}

#[test]
fn route_record_codec_0_to_12_relays_and_limits() {
    // §3.4.5: cmd_id(1) | relay_count(1) | relays(2 * count)
    for count in 0..=MAX_SOURCE_ROUTE_HOPS {
        let mut wire = vec![NWK_CMD_ROUTE_RECORD, count as u8];
        let mut expected = Vec::with_capacity(count);
        for i in 0..count {
            let addr = 0x2100 + i as u16;
            expected.push(addr);
            wire.extend_from_slice(&addr.to_le_bytes());
        }
        let parsed = parse_route_record_cmd(&wire).expect("parse route record");
        assert_eq!(parsed, expected);
        if count > 0 {
            assert_eq!(
                parse_route_record_cmd(&wire[..wire.len() - 1]),
                Err(NwkError::TooShort)
            );
        }
    }

    // Wrong command ID
    assert_eq!(
        parse_route_record_cmd(&[0x01, 0x00]),
        Err(NwkError::InvalidCommand(0x01))
    );
    // Truncated
    assert_eq!(
        parse_route_record_cmd(&[NWK_CMD_ROUTE_RECORD]),
        Err(NwkError::TooShort)
    );
}

#[test]
fn rreq_incoming_for_coordinator_replies_with_rrep() {
    // §3.6.4.5: Receiving unicast RREQ targeting 0x0000 -> emit Route Reply (0x02)
    // with matching route_req_id, originator_addr = rreq_src, responder_addr = 0x0000.
    let mut host = new_host(0);
    host.set_periodic_link_status(false);
    let r1 = 0x2001u16;
    let r1_ieee = 0x0015_8D00_3100_0001u64;
    register_router_via_link_status(&mut host, r1, r1_ieee, 1, 1, 100_000);
    let _ = host.tick(110_000);

    let rreq = build_route_request_cmd(&RouteRequestCmd {
        options: 0x00,
        route_req_id: 0x33,
        dst_addr: COORD_SHORT,
        path_cost: 0,
        dst_ieee: None,
    });
    let frame = build_secured_nwk_spinel(
        0xFFFF,
        r1,
        NWK_BROADCAST_ROUTERS,
        r1,
        r1_ieee,
        NwkFrameType::Command,
        10,
        2,
        2,
        None,
        false,
        &rreq,
    );
    let _ = host.handle_spinel_rx(&frame, 200_000).unwrap();
    let tx = host.tick(250_000);
    let rrep = tx
        .iter()
        .find_map(|raw| {
            let (_fcf, _dst, hdr, pl) = decode_outgoing_nwk_maybe_unsecured(raw);
            if hdr.frame_ctrl.frame_type == NwkFrameType::Command
                && pl.first() == Some(&NWK_CMD_ROUTE_REPLY)
            {
                Some(parse_route_reply_cmd(&pl).expect("valid RREP"))
            } else {
                None
            }
        })
        .expect("coordinator must reply with Route Reply for RREQ targeting 0x0000");
    assert_eq!(rrep.route_req_id, 0x33);
    assert_eq!(rrep.originator_addr, r1);
    assert_eq!(rrep.responder_addr, COORD_SHORT);
}

#[test]
fn rreq_incoming_for_direct_end_device_child_replies_with_rrep() {
    // §3.6.4.5: Coordinator answers unicast RREQ targeting a direct End Device child with RREP.
    let mut host = new_host(4);
    host.set_periodic_link_status(false);
    let child = 0x5101u16;
    let child_ieee = 0x0015_8D00_3200_0001u64;
    let r1 = 0x2001u16;
    let r1_ieee = 0x0015_8D00_3200_0002u64;

    join_direct_sleepy_child(&mut host, child, child_ieee, 100_000, 1);
    register_router_via_link_status(&mut host, r1, r1_ieee, 1, 1, 200_000);
    let _ = host.tick(210_000);

    let rreq = build_route_request_cmd(&RouteRequestCmd {
        options: 0x00,
        route_req_id: 0x44,
        dst_addr: child,
        path_cost: 1,
        dst_ieee: None,
    });
    let frame = build_secured_nwk_spinel(
        0xFFFF,
        r1,
        NWK_BROADCAST_ROUTERS,
        r1,
        r1_ieee,
        NwkFrameType::Command,
        10,
        2,
        2,
        None,
        false,
        &rreq,
    );
    let _ = host.handle_spinel_rx(&frame, 300_000).unwrap();
    let tx = host.tick(350_000);
    let rrep = tx
        .iter()
        .find_map(|raw| {
            let (_fcf, _dst, hdr, pl) = decode_outgoing_nwk_maybe_unsecured(raw);
            if hdr.frame_ctrl.frame_type == NwkFrameType::Command
                && pl.first() == Some(&NWK_CMD_ROUTE_REPLY)
            {
                Some(parse_route_reply_cmd(&pl).expect("valid RREP"))
            } else {
                None
            }
        })
        .expect("coordinator must reply with Route Reply for direct End Device child");
    assert_eq!(rrep.route_req_id, 0x44);
    assert_eq!(rrep.originator_addr, r1);
    assert_eq!(rrep.responder_addr, child);
}

#[test]
fn rreq_incoming_mtorr_does_not_emit_unicast_rrep_to_fffc() {
    // §3.6.4.5.1: Many-to-one Route Request (options = 0x08 or 0x10) must NOT generate a Route Reply.
    let mut host = new_host(0);
    host.set_periodic_link_status(false);
    let r1 = 0x2001u16;
    let r1_ieee = 0x0015_8D00_3300_0001u64;
    register_router_via_link_status(&mut host, r1, r1_ieee, 1, 1, 100_000);
    let _ = host.tick(110_000);

    for (i, with_rr) in [true, false].iter().enumerate() {
        let mtorr = build_mtorr_cmd(10 + i as u8, *with_rr);
        let frame = build_secured_nwk_spinel(
            0xFFFF,
            r1,
            NWK_BROADCAST_ROUTERS,
            r1,
            r1_ieee,
            NwkFrameType::Command,
            10,
            2 + i as u8,
            2 + i as u32,
            None,
            false,
            &mtorr,
        );
        let _ = host.handle_spinel_rx(&frame, 300_000 + (i as u64) * 50_000);
        let tx = host.tick(360_000 + (i as u64) * 50_000);
        for raw in &tx {
            let (_fcf, _dst, _hdr, pl) = decode_outgoing_nwk_maybe_unsecured(raw);
            assert_ne!(
                pl.first(),
                Some(&NWK_CMD_ROUTE_REPLY),
                "MTORR must NOT trigger a Route Reply"
            );
        }
    }
}

#[test]
fn rreq_incoming_multicast_flag_0x40_handled_cleanly() {
    // §3.4.1 Fig 3-10: Multicast flag (0x40) is deprecated in R23; must not crash or send RREP for 0x0000.
    let mut host = new_host(0);
    host.set_periodic_link_status(false);
    let r1 = 0x2001u16;
    let r1_ieee = 0x0015_8D00_3400_0001u64;
    register_router_via_link_status(&mut host, r1, r1_ieee, 1, 1, 100_000);
    let _ = host.tick(110_000);

    let rreq = build_route_request_cmd(&RouteRequestCmd {
        options: 0x40,
        route_req_id: 0x55,
        dst_addr: 0x0001,
        path_cost: 0,
        dst_ieee: None,
    });
    let frame = build_secured_nwk_spinel(
        0xFFFF,
        r1,
        NWK_BROADCAST_ROUTERS,
        r1,
        r1_ieee,
        NwkFrameType::Command,
        5,
        2,
        2,
        None,
        false,
        &rreq,
    );
    assert!(host.handle_spinel_rx(&frame, 200_000).is_ok());
    let _ = host.tick(250_000);
}

#[test]
fn rrep_residual_cost_comparison_prefers_lower_cost_path() {
    // §3.6.4.5: When coordinator initiates Route Discovery for dst=0x4001 and receives two RREPs
    // for the same route_req_id -- first via r_slow (path_cost=6), then via r_fast (path_cost=1) --
    // the lower-cost path MUST supersede the higher-cost path; a subsequent worse RREP (path_cost=7)
    // MUST NOT overwrite the better path.
    let mut host = new_host(0);
    host.set_periodic_link_status(false);
    let r_slow = 0x2001u16;
    let r_slow_ieee = 0x0015_8D00_3500_0001u64;
    let r_fast = 0x2002u16;
    let r_fast_ieee = 0x0015_8D00_3500_0002u64;
    let r_worst = 0x2003u16;
    let r_worst_ieee = 0x0015_8D00_3500_0003u64;
    let dst = 0x4001u16;

    register_router_via_link_status(&mut host, r_slow, r_slow_ieee, 1, 1, 100_000);
    register_router_via_link_status(&mut host, r_fast, r_fast_ieee, 1, 1, 110_000);
    register_router_via_link_status(&mut host, r_worst, r_worst_ieee, 1, 1, 120_000);
    let _ = host.tick(150_000);

    // Originate RREQ for dst=0x4001
    assert!(host.enqueue_route_request(dst, 0x00, 10));
    let tx = host.tick(1_000_000);
    assert_eq!(tx.len(), 1);
    let (_fcf, _dst, _hdr, rreq_pl) = decode_outgoing_nwk(&tx[0]);
    let sent_rreq = parse_route_request_cmd(&rreq_pl).expect("sent RREQ");
    let req_id = sent_rreq.route_req_id;

    // 1) Slow RREP arrives via r_slow (path_cost = 6)
    let rrep1 = build_route_reply_cmd(&RouteReplyCmd {
        options: 0x00,
        route_req_id: req_id,
        originator_addr: COORD_SHORT,
        responder_addr: dst,
        path_cost: 6,
        originator_ieee: None,
        responder_ieee: None,
    });
    let f1 = build_secured_nwk_spinel(
        COORD_SHORT,
        r_slow,
        COORD_SHORT,
        dst,
        r_slow_ieee,
        NwkFrameType::Command,
        10,
        2,
        2,
        None,
        false,
        &rrep1,
    );
    let _ = host.handle_spinel_rx(&f1, 1_100_000).unwrap();
    assert_eq!(host.source_routes().get_relays(dst), Some(&[r_slow][..]));

    // 2) Better RREP arrives via r_fast (path_cost = 1) -> MUST replace r_slow as primary!
    let rrep2 = build_route_reply_cmd(&RouteReplyCmd {
        options: 0x00,
        route_req_id: req_id,
        originator_addr: COORD_SHORT,
        responder_addr: dst,
        path_cost: 1,
        originator_ieee: None,
        responder_ieee: None,
    });
    let f2 = build_secured_nwk_spinel(
        COORD_SHORT,
        r_fast,
        COORD_SHORT,
        dst,
        r_fast_ieee,
        NwkFrameType::Command,
        10,
        2,
        2,
        None,
        false,
        &rrep2,
    );
    let _ = host.handle_spinel_rx(&f2, 1_150_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(dst),
        Some(&[r_fast][..]),
        "lower-cost RREP must become primary route"
    );

    // 3) Worse RREP arrives via r_worst (path_cost = 7) -> MUST NOT displace r_fast!
    let rrep3 = build_route_reply_cmd(&RouteReplyCmd {
        options: 0x00,
        route_req_id: req_id,
        originator_addr: COORD_SHORT,
        responder_addr: dst,
        path_cost: 7,
        originator_ieee: None,
        responder_ieee: None,
    });
    let f3 = build_secured_nwk_spinel(
        COORD_SHORT,
        r_worst,
        COORD_SHORT,
        dst,
        r_worst_ieee,
        NwkFrameType::Command,
        10,
        2,
        2,
        None,
        false,
        &rrep3,
    );
    let _ = host.handle_spinel_rx(&f3, 1_200_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(dst),
        Some(&[r_fast][..]),
        "higher-cost RREP must NOT displace lower-cost route"
    );
}

#[test]
fn rrep_and_route_record_asymmetric_first_hop_rejected() {
    // §3.6.4.4 / §3.6.3.1: A neighbor with outgoing_cost == 0 has an asymmetric link
    // (we hear it, it does NOT hear us). It must NOT be installed as a primary next-hop
    // via RREP or Route Record when we know outgoing_cost == 0!
    let mut host = new_host(0);
    host.set_periodic_link_status(false);
    let r_asym = 0x2001u16;
    let r_asym_ieee = 0x0015_8D00_3600_0001u64;
    let dst = 0x4005u16;

    // Register r_asym with outgoing_cost == 0 (single-frame Link Status omitting 0x0000).
    let ls = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: 0x2099,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    let ls_frame = build_secured_nwk_spinel(
        0xFFFF,
        r_asym,
        NWK_BROADCAST_ROUTERS,
        r_asym,
        r_asym_ieee,
        NwkFrameType::Command,
        1,
        1,
        1,
        None,
        false,
        &ls,
    );
    let _ = host.handle_spinel_rx(&ls_frame, 100_000).unwrap();
    assert_eq!(host.neighbors().get(r_asym).unwrap().outgoing_cost, 0);

    // Send a Route Record via asymmetric first hop r_asym for dst=0x4005.
    let rr = [NWK_CMD_ROUTE_RECORD, 1, 0x01, 0x20];
    let rr_frame = build_secured_nwk_spinel(
        COORD_SHORT,
        r_asym,
        COORD_SHORT,
        dst,
        r_asym_ieee,
        NwkFrameType::Command,
        10,
        2,
        2,
        None,
        false,
        &rr,
    );
    let _ = host.handle_spinel_rx(&rr_frame, 200_000).unwrap();
    assert!(
        host.source_routes().get(dst).is_none(),
        "Route Record with asymmetric first hop (outgoing_cost == 0) must NOT be installed as primary route"
    );
}

#[test]
fn direct_1hop_rrep_supersedes_stale_multihop_source_route() {
    // If dst=0x4001 had a stale 2-hop source route [0x2001], and later sends a direct 1-hop
    // Route Reply (mac_src == dst, responder_addr == dst), the direct 1-hop route (empty relays)
    // must supersede the stale multi-hop route!
    let mut host = new_host(0);
    host.set_periodic_link_status(false);
    let dst = 0x4001u16;
    let dst_ieee = 0x0015_8D00_3700_0001u64;

    register_router_via_link_status(&mut host, dst, dst_ieee, 1, 1, 100_000);
    host.seed_source_route(dst, &[0x2001], 100_000);
    assert_eq!(host.source_routes().get_relays(dst), Some(&[0x2001][..]));

    assert!(host.enqueue_route_request(dst, 0x00, 10));
    let tx = host.tick(1_000_000);
    let (_fcf, _dst, _hdr, rreq_pl) = decode_outgoing_nwk(&tx[0]);
    let req_id = parse_route_request_cmd(&rreq_pl).unwrap().route_req_id;

    // Direct 1-hop RREP from dst itself (mac_src == dst, path_cost = 0)
    let rrep = build_route_reply_cmd(&RouteReplyCmd {
        options: 0x00,
        route_req_id: req_id,
        originator_addr: COORD_SHORT,
        responder_addr: dst,
        path_cost: 0,
        originator_ieee: None,
        responder_ieee: None,
    });
    let frame = build_secured_nwk_spinel(
        COORD_SHORT,
        dst,
        COORD_SHORT,
        dst,
        dst_ieee,
        NwkFrameType::Command,
        10,
        2,
        2,
        None,
        false,
        &rrep,
    );
    let _ = host.handle_spinel_rx(&frame, 1_100_000).unwrap();
    // Stale multi-hop [0x2001] must be superseded by direct 1-hop (None or empty relays).
    let relays = host.source_routes().get_relays(dst).unwrap_or(&[]);
    assert!(
        relays.is_empty(),
        "direct 1-hop RREP must supersede stale multi-hop route (got {relays:?})"
    );
}

#[test]
fn route_record_0_to_12_relays_stored_and_subframe_order() {
    // §3.3.1.8.3 & §3.6.3.3.1: In a Route Record, relay[0] is closest to originator (target device)
    // and relay[N-1] is closest to concentrator (coordinator). Outbound Source Route Subframe has
    // relay_index = N - 1 and MAC dst = relay[N - 1].
    let mut cache = SourceRouteCache::new();
    for count in 1..=MAX_SOURCE_ROUTE_HOPS {
        let dst = 0x4000 + count as u16;
        let relays: Vec<u16> = (0..count).map(|i| 0x2001 + i as u16).collect();
        cache.insert_slice(dst, &relays, 1_000);
        let sf = cache.build_subframe(dst).expect("subframe built");
        assert_eq!(sf.relays, relays);
        assert_eq!(sf.relay_index, (count - 1) as u8);
    }

    // 0-relay (direct) route record produces no source route subframe.
    cache.insert_slice(0x4100, &[], 1_000);
    assert!(cache.build_subframe(0x4100).is_none());
}

#[test]
fn route_record_invalid_hops_rejected() {
    // Incoming Route Record with 0x0000, >= 0xFFF8, dst_addr itself, or duplicate loop hops
    // must NOT be stored in SourceRouteCache.
    let bad_lists: &[(&str, &[u16])] = &[
        ("contains_coord_0000", &[0x2001, 0x0000]),
        ("contains_bcast_ffff", &[0xFFFF, 0x2001]),
        ("contains_bcast_fff8", &[0xFFF8, 0x2001]),
        ("contains_self_dst", &[0x4001, 0x2001]),
        ("contains_duplicate_loop", &[0x2002, 0x2002, 0x2001]),
    ];

    for (idx, (label, relays)) in bad_lists.iter().enumerate() {
        let mut host = new_host(0);
        host.set_periodic_link_status(false);
        let last_hop = 0x2001u16;
        let last_ieee = 0x0015_8D00_3800_0001u64;
        register_router_via_link_status(&mut host, last_hop, last_ieee, 1, 1, 100_000);

        let mut rr = vec![NWK_CMD_ROUTE_RECORD, relays.len() as u8];
        for r in *relays {
            rr.extend_from_slice(&r.to_le_bytes());
        }
        let frame = build_secured_nwk_spinel(
            COORD_SHORT,
            last_hop,
            COORD_SHORT,
            0x4001,
            last_ieee,
            NwkFrameType::Command,
            10,
            2 + idx as u8,
            2 + idx as u32,
            None,
            false,
            &rr,
        );
        let _ = host.handle_spinel_rx(&frame, 200_000);
        assert!(
            host.source_routes().get(0x4001).is_none(),
            "Route Record case `{label}` with invalid/looping hops must be rejected"
        );
    }
}

#[test]
fn network_status_codec_all_codes_0x00_to_0x14_and_reserved() {
    // §3.4.3 Table 3-56 & §3.4.3.3.2:
    // Codes with 2-byte target_addr: 0x00, 0x01, 0x02, 0x0B, 0x0C, 0x0D (routing failure / addr conflict).
    // Codes WITHOUT target_addr (2 bytes total): 0x0F, 0x10, 0x13, 0x14.
    let with_target = [
        NWK_STATUS_NO_ROUTE_AVAILABLE,        // 0x00
        NWK_STATUS_LEGACY_LINK_FAILURE,       // 0x01
        NWK_STATUS_LINK_FAILURE,              // 0x02
        NWK_STATUS_SOURCE_ROUTE_FAILURE,      // 0x0B
        NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE, // 0x0C
        NWK_STATUS_ADDRESS_CONFLICT,          // 0x0D
    ];
    let without_target = [
        NWK_STATUS_PAN_ID_UPDATE,          // 0x0F
        NWK_STATUS_NETWORK_ADDRESS_UPDATE, // 0x10
        NWK_STATUS_UNKNOWN_COMMAND,        // 0x13
        NWK_STATUS_PAN_ID_CONFLICT_REPORT, // 0x14
    ];

    for code in with_target {
        assert!(
            network_status_has_target_addr(code),
            "code 0x{code:02X} must require target_addr"
        );
        let cmd = NetworkStatusCmd {
            status_code: code,
            target_addr: Some(0x3456),
        };
        let wire = build_network_status_cmd(&cmd);
        assert_eq!(wire.len(), 4, "code 0x{code:02X} must encode as 4 bytes");
        assert_eq!(parse_network_status_cmd(&wire).unwrap(), cmd);
        // 2-byte frame for a target_addr-requiring code must fail TooShort
        assert_eq!(
            parse_network_status_cmd(&[NWK_CMD_NETWORK_STATUS, code]),
            Err(NwkError::TooShort),
            "code 0x{code:02X} without target_addr must return TooShort"
        );
    }

    for code in without_target {
        assert!(
            !network_status_has_target_addr(code),
            "code 0x{code:02X} must NOT require target_addr"
        );
        let parsed = parse_network_status_cmd(&[NWK_CMD_NETWORK_STATUS, code])
            .expect("2-byte Network Status without target_addr must parse");
        assert_eq!(parsed.status_code, code);
        assert_eq!(parsed.target_addr, None);
    }

    // Wrong command ID & truncated
    assert_eq!(
        parse_network_status_cmd(&[0x01, 0x02, 0x34, 0x12]),
        Err(NwkError::InvalidCommand(0x01))
    );
    assert_eq!(
        parse_network_status_cmd(&[NWK_CMD_NETWORK_STATUS]),
        Err(NwkError::TooShort)
    );
}

#[test]
fn network_status_legacy_0x00_and_0x01_treated_as_link_failure_0x02() {
    // R23.1 Table 3-56: Devices SHALL accept and act on 0x00 (Legacy No Route Available)
    // and 0x01 (Legacy Link Failure) the same as 0x02 (Link Failure).
    for code in [
        NWK_STATUS_NO_ROUTE_AVAILABLE,
        NWK_STATUS_LEGACY_LINK_FAILURE,
        NWK_STATUS_LINK_FAILURE,
    ] {
        let mut host = new_host(0);
        host.set_periodic_link_status(false);
        let reporter = 0x2001u16;
        let reporter_ieee = 0x0015_8D00_3900_0001u64;
        let target = 0x3001u16;
        host.import_backup_device(reporter, reporter_ieee, None);

        // Seed primary [reporter] and backup [0x2003] (most recent becomes primary in SourceRouteCache).
        host.seed_source_route(target, &[0x2003], 1_000);
        host.seed_source_route(target, &[reporter], 2_000);
        assert_eq!(
            host.source_routes().get_relays(target),
            Some(&[reporter][..])
        );

        let ns = build_network_status_cmd(&NetworkStatusCmd {
            status_code: code,
            target_addr: Some(target),
        });
        let frame = build_secured_nwk_spinel(
            COORD_SHORT,
            reporter,
            COORD_SHORT,
            reporter,
            reporter_ieee,
            NwkFrameType::Command,
            10,
            1,
            1,
            None,
            false,
            &ns,
        );
        let _ = host.handle_spinel_rx(&frame, 100_000).unwrap();
        assert_eq!(
            host.source_routes().get_relays(target),
            Some(&[0x2003][..]),
            "Network Status 0x{code:02X} must fail over primary route just like 0x02"
        );
    }
}

#[test]
fn network_status_source_route_failure_0x0b_and_mtorr_failure_0x0c() {
    // 0x0B (Source Route Failure) fails over to backup; when exhausted, triggers MTORR.
    // 0x0C (Many-to-One Route Failure) triggers MTORR.
    let mut host = new_host(0);
    host.set_periodic_link_status(false);
    let reporter = 0x2001u16;
    let reporter_ieee = 0x0015_8D00_3A00_0001u64;
    let target = 0x3010u16;
    host.import_backup_device(reporter, reporter_ieee, None);

    host.seed_source_route(target, &[reporter], 1_000);
    let ns_sr = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_SOURCE_ROUTE_FAILURE,
        target_addr: Some(target),
    });
    let f1 = build_secured_nwk_spinel(
        COORD_SHORT,
        reporter,
        COORD_SHORT,
        reporter,
        reporter_ieee,
        NwkFrameType::Command,
        10,
        1,
        1,
        None,
        false,
        &ns_sr,
    );
    let _ = host.handle_spinel_rx(&f1, 100_000).unwrap();
    let tx1 = host.tick(200_000);
    assert!(
        tx1.iter().any(|raw| {
            let (_fcf, _dst, _hdr, pl) = decode_outgoing_nwk_maybe_unsecured(raw);
            pl.first() == Some(&NWK_CMD_ROUTE_REQUEST)
                && (pl.get(1).copied().unwrap_or(0) & 0x18) != 0
        }),
        "exhausted 0x0B Source Route Failure must trigger MTORR"
    );

    // 0x0C Many-to-One Route Failure -> triggers MTORR (use fresh host to avoid 0x0B failover cooldown)
    let mut host2 = new_host(0);
    host2.set_periodic_link_status(false);
    host2.import_backup_device(reporter, reporter_ieee, None);
    let ns_mto = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE,
        target_addr: Some(COORD_SHORT),
    });
    let f2 = build_secured_nwk_spinel(
        COORD_SHORT,
        reporter,
        COORD_SHORT,
        reporter,
        reporter_ieee,
        NwkFrameType::Command,
        10,
        2,
        2,
        None,
        false,
        &ns_mto,
    );
    let _ = host2.handle_spinel_rx(&f2, 2_000_000).unwrap();
    let tx2 = only_stream_raw(host2.tick(2_100_000));
    assert!(
        tx2.iter().any(|raw| {
            let (_fcf, _dst, _hdr, pl) = decode_outgoing_nwk_maybe_unsecured(raw);
            pl.first() == Some(&NWK_CMD_ROUTE_REQUEST)
                && (pl.get(1).copied().unwrap_or(0) & 0x18) != 0
        }),
        "0x0C Many-to-One Route Failure must trigger MTORR"
    );
}

#[test]
fn network_status_address_conflict_0x0d_invalidates_routes() {
    // §3.6.1.10.5: Receiving Network Status 0x0D (Address Conflict) for addr 0x2002
    // must invalidate routes targeting or relaying through 0x2002.
    let mut host = new_host(0);
    host.set_periodic_link_status(false);
    let reporter = 0x2001u16;
    let reporter_ieee = 0x0015_8D00_3B00_0001u64;
    host.import_backup_device(reporter, reporter_ieee, None);

    host.seed_source_route(0x3005, &[0x2002], 1_000);
    host.seed_source_route(0x2002, &[0x2001], 1_000);
    assert!(host.source_routes().get(0x3005).is_some());
    assert!(host.source_routes().get(0x2002).is_some());

    let ns = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_ADDRESS_CONFLICT,
        target_addr: Some(0x2002),
    });
    let frame = build_secured_nwk_spinel(
        0xFFFF,
        reporter,
        NWK_BROADCAST_RX_ON_IDLE,
        reporter,
        reporter_ieee,
        NwkFrameType::Command,
        10,
        1,
        1,
        None,
        false,
        &ns,
    );
    let _ = host.handle_spinel_rx(&frame, 100_000).unwrap();
    assert!(
        host.source_routes().get(0x3005).is_none(),
        "routes relaying through conflicting address 0x2002 must be invalidated"
    );
    assert!(
        host.source_routes().get(0x2002).is_none(),
        "routes targeting conflicting address 0x2002 must be invalidated"
    );
}

#[test]
fn network_status_deprecated_and_reserved_codes_silently_ignored() {
    // R23.1 §3.4.3.3.1: "A device receiving a reserved or deprecated status code SHALL ignore it."
    // (`0x07` Target Device Unavailable, `0x08` Target Address Unallocated, and `0x09` Parent Link
    // Failure are handled as routing failures per W6-04.)
    let ignored_codes = [0x03u8, 0x04, 0x05, 0x06, 0x0A, 0x0E, 0x11, 0x12, 0x15, 0xFF];
    let mut host = new_host(0);
    host.set_periodic_link_status(false);
    let reporter = 0x2001u16;
    let reporter_ieee = 0x0015_8D00_3C00_0001u64;
    let target = 0x3099u16;
    host.seed_source_route(target, &[0x2002], 1_000);

    for (idx, code) in ignored_codes.iter().enumerate() {
        let payload = [
            NWK_CMD_NETWORK_STATUS,
            *code,
            (target & 0xFF) as u8,
            (target >> 8) as u8,
        ];
        let frame = build_secured_nwk_spinel(
            COORD_SHORT,
            reporter,
            COORD_SHORT,
            reporter,
            reporter_ieee,
            NwkFrameType::Command,
            10,
            1 + idx as u8,
            1 + idx as u32,
            None,
            false,
            &payload,
        );
        let _ = host.handle_spinel_rx(&frame, 100_000 + (idx as u64) * 10_000);
        assert_eq!(
            host.source_routes().get_relays(target),
            Some(&[0x2002][..]),
            "deprecated/reserved status 0x{code:02X} must be ignored without disturbing routes"
        );
    }
}

// ============================================================================
// SECTION 5: NWK REJOIN, NWK LEAVE, END DEVICE TIMEOUT & CHILD AGING
// (§3.4.4, §3.4.6–§3.4.7, §3.4.11–§3.4.12, §3.6.1.6, §3.6.10)
// ============================================================================

#[test]
fn rejoin_req_rsp_codec_roundtrip_and_truncation() {
    for cap in [0x00u8, 0x01, 0x02, 0x08, 0x80, 0x84, 0x8E, 0xFF] {
        let req = RejoinRequestCmd { capability: cap };
        let wire = build_rejoin_request_cmd(&req);
        assert_eq!(wire, [NWK_CMD_REJOIN_REQUEST, cap]);
        assert_eq!(parse_rejoin_request_cmd(&wire).unwrap(), req);
    }
    assert_eq!(
        parse_rejoin_request_cmd(&[NWK_CMD_REJOIN_REQUEST]),
        Err(NwkError::TooShort)
    );
    assert_eq!(
        parse_rejoin_request_cmd(&[0x01, 0x80]),
        Err(NwkError::InvalidCommand(0x01))
    );

    for (addr, status) in [
        (0x0001u16, MAC_ASSOC_STATUS_SUCCESS),
        (0x1234, MAC_ASSOC_STATUS_PAN_AT_CAPACITY),
        (0xFFF7, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED),
    ] {
        let rsp = RejoinResponseCmd {
            network_addr: addr,
            status,
        };
        let wire = build_rejoin_response_cmd(&rsp);
        assert_eq!(wire.len(), 4);
        assert_eq!(parse_rejoin_response_cmd(&wire).unwrap(), rsp);
        assert_eq!(
            parse_rejoin_response_cmd(&wire[..3]),
            Err(NwkError::TooShort)
        );
    }
    assert_eq!(
        parse_rejoin_response_cmd(&[0x06, 0x01, 0x00, 0x00]),
        Err(NwkError::InvalidCommand(0x06))
    );
}

#[test]
fn rejoin_secured_router_direct_vs_sleepy_ed_indirect() {
    // §3.4.7.1: If rx_on_when_idle (cap bit 3) == 1 -> direct TX; if == 0 -> indirect TX.
    let mut host = new_host(4);
    host.set_periodic_link_status(false);

    // 1) Router (cap = 0x8E: rx_on_when_idle=1, FFD=1, mains=1, alloc=1) -> direct TX!
    let router_short = 0x2101u16;
    let router_ieee = 0x0015_8D00_4100_0001u64;
    let req_r = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E });
    let mut fcf = NwkFrameControl::command_secured();
    fcf.src_ieee = true;
    fcf.dst_ieee = true;
    let hdr_r = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: router_short,
        radius: 1,
        seq_num: 1,
        dst_ieee: Some(COORD_IEEE),
        src_ieee: Some(router_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux_r = NwkAuxSecHeader::network_key(1, router_ieee, 0);
    let enc_r = encrypt_nwk_frame(&hdr_r, &aux_r, &req_r, &TEST_NWK_KEY).unwrap();
    let frame_r = wrap_mac_data_spinel(COORD_SHORT, router_short, true, 1, &enc_r);
    let _ = host.handle_spinel_rx(&frame_r, 100_000).unwrap();
    assert_eq!(
        host.indirect_tx_len(router_ieee),
        0,
        "rx_on_when_idle router Rejoin Response must be direct, not indirect"
    );
    let tx_r = host.tick(120_000);
    assert_eq!(tx_r.len(), 1);
    let (_fcf, mac_dst, _nh, pl) = decode_outgoing_nwk(&tx_r[0]);
    assert_eq!(mac_dst, Addr::Short(router_short));
    let rsp_r = parse_rejoin_response_cmd(&pl).expect("valid Rejoin Response");
    assert_eq!(rsp_r.status, MAC_ASSOC_STATUS_SUCCESS);
    assert_eq!(rsp_r.network_addr, router_short);

    // 2) Sleepy ED (cap = 0x80: rx_on_when_idle=0) -> indirect TX!
    let sed_short = 0x5201u16;
    let sed_ieee = 0x0015_8D00_4100_0002u64;
    let req_s = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 });
    let hdr_s = NwkHeader {
        src_addr: sed_short,
        src_ieee: Some(sed_ieee),
        ..hdr_r
    };
    let aux_s = NwkAuxSecHeader::network_key(1, sed_ieee, 0);
    let enc_s = encrypt_nwk_frame(&hdr_s, &aux_s, &req_s, &TEST_NWK_KEY).unwrap();
    let frame_s = wrap_mac_data_spinel(COORD_SHORT, sed_short, true, 2, &enc_s);
    let _ = host.handle_spinel_rx(&frame_s, 200_000).unwrap();
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        1,
        "sleepy ED Rejoin Response MUST be queued in indirect_tx_queue"
    );
    assert!(
        only_stream_raw(host.tick(220_000)).is_empty(),
        "sleepy ED Rejoin Response must wait for MAC Data Request poll"
    );
    let poll = build_mac_data_request_short(sed_short, 3);
    let _ = host.handle_spinel_rx(&poll, 250_000).unwrap();
    let tx_s = only_stream_raw(host.tick(260_000));
    assert_eq!(tx_s.len(), 1);
    let (_fcf, mac_dst_s, _nh_s, pl_s) = decode_outgoing_nwk(&tx_s[0]);
    assert_eq!(mac_dst_s, Addr::Short(sed_short));
    let rsp_s = parse_rejoin_response_cmd(&pl_s).expect("valid Rejoin Response");
    assert_eq!(rsp_s.status, MAC_ASSOC_STATUS_SUCCESS);
}

#[test]
fn rejoin_secured_denied_when_capacity_zero_uses_indirect_for_sed() {
    // §3.6.1.6.1.2: Denied Rejoin Response to a sleepy ED MUST still go via indirect TX!
    let mut host = new_host(0); // MAX_END_DEVICE_CHILDREN = 0
    host.set_periodic_link_status(false);
    let sed_short = 0x5210u16;
    let sed_ieee = 0x0015_8D00_4200_0001u64;
    host.import_backup_device(sed_short, sed_ieee, None);

    let req = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 });
    let mut fcf = NwkFrameControl::command_secured();
    fcf.src_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: sed_short,
        radius: 1,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(sed_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(1, sed_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, &req, &TEST_NWK_KEY).unwrap();
    let frame = wrap_mac_data_spinel(COORD_SHORT, sed_short, true, 1, &enc);
    let _ = host.handle_spinel_rx(&frame, 100_000).unwrap();
    assert_eq!(host.indirect_tx_len(sed_ieee), 1);

    let poll = build_mac_data_request_short(sed_short, 2);
    let _ = host.handle_spinel_rx(&poll, 150_000).unwrap();
    let tx = only_stream_raw(host.tick(160_000));
    assert_eq!(tx.len(), 1);
    let (_fcf, _dst, _nh, pl) = decode_outgoing_nwk(&tx[0]);
    let rsp = parse_rejoin_response_cmd(&pl).expect("Rejoin Response");
    assert_eq!(rsp.status, MAC_ASSOC_STATUS_PAN_AT_CAPACITY);
}

#[test]
fn rejoin_unsecured_tc_rejoin_policy_allow_vs_deny() {
    // §3.6.1.6.1.3 & BDB §10.2.4: Unsecured TC Rejoin (security = false):
    // When allow_rejoins_with_well_known_key = false and device has no custom TCLK -> denied.
    // When allow_rejoins_with_well_known_key = true -> accepted (Rejoin Response SUCCESS).
    for allow in [false, true] {
        let mut host = new_host(4);
        host.set_periodic_link_status(false);
        host.set_allow_rejoins_with_well_known_key(allow);

        let sed_short = 0x5301u16;
        let sed_ieee = 0x0015_8D00_4300_0001u64;
        host.import_backup_device(sed_short, sed_ieee, None);
        let mut fcf = NwkFrameControl::command_secured();
        fcf.security = false;
        fcf.src_ieee = true;
        let hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: COORD_SHORT,
            src_addr: sed_short,
            radius: 1,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: Some(sed_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let mut wire = hdr.encode();
        wire.extend_from_slice(&build_rejoin_request_cmd(&RejoinRequestCmd {
            capability: 0x80,
        }));
        let frame = wrap_mac_data_spinel(COORD_SHORT, sed_short, true, 1, &wire);
        let _ = host.handle_spinel_rx(&frame, 100_000).unwrap();

        // Poll via MAC Data Request
        let poll = build_mac_data_request_short(sed_short, 2);
        let _ = host.handle_spinel_rx(&poll, 150_000).unwrap();
        let tx = only_stream_raw(host.tick(160_000));
        assert!(
            !tx.is_empty(),
            "unsecured TC rejoin (allow={allow}) must emit Rejoin Response"
        );
        let (_fcf, _dst, _nh, pl) = decode_outgoing_nwk_maybe_unsecured(&tx[0]);
        assert_eq!(pl[0], NWK_CMD_REJOIN_RESPONSE);
        let rsp = parse_rejoin_response_cmd(&pl).expect("Rejoin Response");
        if allow {
            assert_eq!(rsp.status, MAC_ASSOC_STATUS_SUCCESS);
        } else {
            assert_eq!(rsp.status, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED);
        }
    }
}

#[test]
fn nwk_leave_codec_all_8_flag_combinations_and_reserved_bits() {
    // §3.4.4.3.1 Fig 3-15:
    // Bits 0..4 = Reserved, Bit 5 = Rejoin (0x20), Bit 6 = Request (0x40), Bit 7 = Remove Children (0x80).
    for remove_children in [false, true] {
        for request in [false, true] {
            for rejoin in [false, true] {
                let cmd = LeaveCmd {
                    remove_children,
                    request,
                    rejoin,
                };
                let wire = build_leave_cmd(&cmd);
                assert_eq!(wire[0], NWK_CMD_LEAVE);
                let expected_opts =
                    ((rejoin as u8) << 5) | ((request as u8) << 6) | ((remove_children as u8) << 7);
                assert_eq!(wire[1], expected_opts);
                assert_eq!(wire[1] & 0x1F, 0, "reserved bits 0..=4 must be 0");
                assert_eq!(parse_leave_cmd(&wire).unwrap(), cmd);

                // With reserved bits 0..=4 set on wire, parser must still decode flags cleanly.
                let with_res = [NWK_CMD_LEAVE, expected_opts | 0x1F];
                assert_eq!(parse_leave_cmd(&with_res).unwrap(), cmd);
            }
        }
    }
    assert_eq!(parse_leave_cmd(&[NWK_CMD_LEAVE]), Err(NwkError::TooShort));
    assert_eq!(
        parse_leave_cmd(&[0x01, 0x00]),
        Err(NwkError::InvalidCommand(0x01))
    );
}

#[test]
fn nwk_leave_incoming_indication_purges_device_and_emits_event() {
    let mut host = new_host(4);
    host.set_periodic_link_status(false);
    let child = 0x5401u16;
    let child_ieee = 0x0015_8D00_4400_0001u64;
    join_direct_sleepy_child(&mut host, child, child_ieee, 100_000, 1);
    host.seed_source_route(child, &[0x2001], 100_000);

    // Child sends NWK Leave indication (request=false, rejoin=false, remove_children=true).
    let leave_pl = build_leave_cmd(&LeaveCmd {
        remove_children: true,
        request: false,
        rejoin: false,
    });
    let mut fcf = NwkFrameControl::command_secured();
    fcf.src_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        src_addr: child,
        radius: 1,
        seq_num: 10,
        dst_ieee: None,
        src_ieee: Some(child_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(10, child_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, &leave_pl, &TEST_NWK_KEY).unwrap();
    let frame = wrap_mac_data_spinel(0xFFFF, child, false, 10, &enc);
    let ev = host.handle_spinel_rx(&frame, 300_000).unwrap();
    assert!(
        matches!(
            ev,
            HostEvent::DeviceLeft {
                short_addr,
                ieee,
                rejoin: false,
            } if short_addr == child && ieee == child_ieee
        ),
        "expected DeviceLeft event, got {ev:?}"
    );
    assert_eq!(host.last_device_left_flags(), (false, true));
    assert!(
        host.source_routes().get(child).is_none(),
        "source routes for departed device must be purged"
    );
}

#[test]
fn nwk_leave_incoming_request_targeting_coordinator_ignored() {
    // §3.6.1.10.2: A coordinator cannot be forced to leave by a remote NWK Leave request (request=1).
    let mut host = new_host(0);
    host.set_periodic_link_status(false);
    let attacker = 0x2001u16;
    let attacker_ieee = 0x0015_8D00_4500_0001u64;

    let leave_pl = build_leave_cmd(&LeaveCmd {
        remove_children: true,
        request: true,
        rejoin: false,
    });
    let mut fcf = NwkFrameControl::command_secured();
    fcf.src_ieee = true;
    fcf.dst_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: attacker,
        radius: 1,
        seq_num: 1,
        dst_ieee: Some(COORD_IEEE),
        src_ieee: Some(attacker_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(1, attacker_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, &leave_pl, &TEST_NWK_KEY).unwrap();
    let frame = wrap_mac_data_spinel(COORD_SHORT, attacker, true, 1, &enc);
    let ev = host.handle_spinel_rx(&frame, 100_000).unwrap();
    assert!(
        !matches!(
            ev,
            HostEvent::DeviceLeft {
                short_addr: 0x0000,
                ..
            }
        ),
        "coordinator must NEVER emit DeviceLeft for itself on incoming Leave request"
    );
}

#[test]
fn nwk_leave_outbound_request_wire_format() {
    // §3.4.4.2: Outbound Leave request has src_ieee=1, dst_ieee=1 (when known), radius=1, request=1.
    let mut host = new_host(0);
    let target_short = 0x2222u16;
    let target_ieee = 0x0015_8D00_4600_0001u64;
    let spinel = host
        .build_encrypted_nwk_leave_request_spinel(target_short, target_ieee, true, false)
        .expect("builds leave");
    let (mac_fcf, mac_dst, nwk_hdr, pl) = decode_outgoing_nwk(&spinel);
    assert!(mac_fcf.ack_request);
    assert_eq!(mac_dst, Addr::Short(target_short));
    assert_eq!(nwk_hdr.frame_ctrl.frame_type, NwkFrameType::Command);
    assert_eq!(nwk_hdr.radius, 1);
    assert_eq!(nwk_hdr.dst_addr, target_short);
    assert_eq!(nwk_hdr.dst_ieee, Some(target_ieee));
    assert_eq!(nwk_hdr.src_ieee, Some(COORD_IEEE));
    let cmd = parse_leave_cmd(&pl).expect("valid leave cmd");
    assert_eq!(
        cmd,
        LeaveCmd {
            remove_children: true,
            request: true,
            rejoin: false,
        }
    );
}

#[test]
fn end_device_timeout_enum_all_256_values_spec_table_3_58() {
    // §3.4.11.3.1 Table 3-58:
    // 0 -> 10 seconds
    // 1..=14 -> 2^n minutes = 60 * (1 << n) seconds (2m, 4m, 8m, ..., 16384m = 983040s)
    // 15..=255 -> Reserved / invalid (None)
    assert_eq!(end_device_timeout_secs(0), Some(10));
    for v in 1u8..=14 {
        let expected_secs = 60u64 * (1u64 << v);
        assert_eq!(
            end_device_timeout_secs(v),
            Some(expected_secs),
            "Table 3-58 mismatch for enum={v}"
        );
    }
    assert_eq!(end_device_timeout_secs(14), Some(16_384 * 60));
    for v in 15u8..=255 {
        assert_eq!(
            end_device_timeout_secs(v),
            None,
            "Table 3-58 enum={v} must be None (invalid)"
        );
    }
}

#[test]
fn end_device_timeout_req_rsp_codec_roundtrip_and_truncation() {
    for (timeout, config) in [(0u8, 0u8), (14, 0), (15, 0), (255, 0x01), (3, 0xFF)] {
        let req = EndDeviceTimeoutReqCmd {
            requested_timeout: timeout,
            end_device_config: config,
        };
        let wire = build_end_device_timeout_req_cmd(&req);
        assert_eq!(wire, [NWK_CMD_END_DEVICE_TIMEOUT_REQ, timeout, config]);
        assert_eq!(parse_end_device_timeout_req_cmd(&wire).unwrap(), req);
    }
    assert_eq!(
        parse_end_device_timeout_req_cmd(&[NWK_CMD_END_DEVICE_TIMEOUT_REQ, 0]),
        Err(NwkError::TooShort)
    );
    assert_eq!(
        parse_end_device_timeout_req_cmd(&[0x0C, 0, 0]),
        Err(NwkError::InvalidCommand(0x0C))
    );

    for status in [
        ED_TIMEOUT_STATUS_SUCCESS,
        ED_TIMEOUT_STATUS_INCORRECT_VALUE,
        ED_TIMEOUT_STATUS_UNSUPPORTED_FEATURE,
    ] {
        for pinfo in [
            0x00u8,
            ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE,
            ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE,
            ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE
                | ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE,
        ] {
            let rsp = EndDeviceTimeoutRspCmd {
                status,
                parent_info: pinfo,
            };
            let wire = build_end_device_timeout_rsp_cmd(&rsp);
            assert_eq!(wire, [NWK_CMD_END_DEVICE_TIMEOUT_RSP, status, pinfo]);
            assert_eq!(parse_end_device_timeout_rsp_cmd(&wire).unwrap(), rsp);
        }
    }
    assert_eq!(
        parse_end_device_timeout_rsp_cmd(&[NWK_CMD_END_DEVICE_TIMEOUT_RSP, 0]),
        Err(NwkError::TooShort)
    );
    assert_eq!(
        parse_end_device_timeout_rsp_cmd(&[0x0B, 0, 0]),
        Err(NwkError::InvalidCommand(0x0B))
    );
}

#[test]
fn end_device_timeout_req_valid_0_to_14_accepted_and_sets_expiry() {
    // §3.4.11–§3.4.12: Every valid requested_timeout 0..=14 with config=0 is accepted with SUCCESS.
    let mut host = new_host(4);
    host.set_periodic_link_status(false);
    let child = 0x5501u16;
    let child_ieee = 0x0015_8D00_5100_0001u64;
    join_direct_sleepy_child(&mut host, child, child_ieee, 100_000, 1);

    let mut now = 500_000u64;
    for t_enum in 0u8..=14 {
        let fc = 10 + u32::from(t_enum);
        let req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
            requested_timeout: t_enum,
            end_device_config: 0x00,
        });
        let frame = build_secured_nwk_spinel(
            COORD_SHORT,
            child,
            COORD_SHORT,
            child,
            child_ieee,
            NwkFrameType::Command,
            1,
            (fc & 0xFF) as u8,
            fc,
            None,
            true,
            &req,
        );
        let _ = host.handle_spinel_rx(&frame, now).unwrap();
        let poll = build_mac_data_request_short(child, (fc + 100) as u8);
        let _ = host.handle_spinel_rx(&poll, now + 10_000).unwrap();
        let tx = only_stream_raw(host.tick(now + 20_000));
        assert_eq!(
            tx.len(),
            1,
            "expected EndDeviceTimeoutRsp for enum={t_enum}"
        );
        let (_fcf, _dst, _hdr, pl) = decode_outgoing_nwk(&tx[0]);
        let rsp = parse_end_device_timeout_rsp_cmd(&pl).expect("valid rsp");
        assert_eq!(rsp.status, ED_TIMEOUT_STATUS_SUCCESS, "enum={t_enum}");
        assert_ne!(
            rsp.parent_info & ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE,
            0
        );
        assert_ne!(
            rsp.parent_info & ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE,
            0
        );
        assert_eq!(host.end_device_timeout(child), Some(t_enum));
        assert_eq!(
            host.end_device_timeout_secs(child),
            end_device_timeout_secs(t_enum)
        );
        now += 100_000;
    }
}

#[test]
fn end_device_timeout_req_invalid_15_to_255_returns_incorrect_value() {
    // §3.4.12 Table 3-61: requested_timeout > 14 -> INCORRECT_VALUE (0x01).
    let mut host = new_host(4);
    host.set_periodic_link_status(false);
    let child = 0x5502u16;
    let child_ieee = 0x0015_8D00_5200_0001u64;
    join_direct_sleepy_child(&mut host, child, child_ieee, 100_000, 1);

    let mut now = 500_000u64;
    for (idx, bad_enum) in [15u8, 16, 32, 127, 254, 255].iter().enumerate() {
        let fc = 20 + idx as u32;
        let req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
            requested_timeout: *bad_enum,
            end_device_config: 0x00,
        });
        let frame = build_secured_nwk_spinel(
            COORD_SHORT,
            child,
            COORD_SHORT,
            child,
            child_ieee,
            NwkFrameType::Command,
            1,
            (fc & 0xFF) as u8,
            fc,
            None,
            true,
            &req,
        );
        let _ = host.handle_spinel_rx(&frame, now).unwrap();
        let poll = build_mac_data_request_short(child, (fc + 100) as u8);
        let _ = host.handle_spinel_rx(&poll, now + 10_000).unwrap();
        let tx = only_stream_raw(host.tick(now + 20_000));
        assert_eq!(tx.len(), 1, "expected Rsp for invalid enum={bad_enum}");
        let (_fcf, _dst, _hdr, pl) = decode_outgoing_nwk(&tx[0]);
        let rsp = parse_end_device_timeout_rsp_cmd(&pl).expect("valid rsp");
        assert_eq!(
            rsp.status, ED_TIMEOUT_STATUS_INCORRECT_VALUE,
            "invalid timeout enum={bad_enum} must return INCORRECT_VALUE (0x01)"
        );
        now += 100_000;
    }
}

#[test]
fn end_device_timeout_req_nonzero_config_rejected_unsupported_feature() {
    // §3.4.11.3.2 & Table 3-61: Non-zero end_device_config must be rejected with UNSUPPORTED_FEATURE (0x02).
    let mut host = new_host(4);
    host.set_periodic_link_status(false);
    let child = 0x5503u16;
    let child_ieee = 0x0015_8D00_5300_0001u64;
    join_direct_sleepy_child(&mut host, child, child_ieee, 100_000, 1);

    let mut now = 500_000u64;
    for (idx, cfg) in [0x01u8, 0x02, 0x80, 0xFF].iter().enumerate() {
        let fc = 20 + idx as u32;
        let req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
            requested_timeout: 0,
            end_device_config: *cfg,
        });
        let frame = build_secured_nwk_spinel(
            COORD_SHORT,
            child,
            COORD_SHORT,
            child,
            child_ieee,
            NwkFrameType::Command,
            1,
            (fc & 0xFF) as u8,
            fc,
            None,
            true,
            &req,
        );
        let _ = host.handle_spinel_rx(&frame, now).unwrap();
        let poll = build_mac_data_request_short(child, (fc + 100) as u8);
        let _ = host.handle_spinel_rx(&poll, now + 10_000).unwrap();
        let tx = only_stream_raw(host.tick(now + 20_000));
        assert_eq!(tx.len(), 1);
        let (_fcf, _dst, _hdr, pl) = decode_outgoing_nwk(&tx[0]);
        let rsp = parse_end_device_timeout_rsp_cmd(&pl).expect("valid rsp");
        assert_eq!(
            rsp.status, ED_TIMEOUT_STATUS_UNSUPPORTED_FEATURE,
            "non-zero end_device_config=0x{cfg:02X} must return UNSUPPORTED_FEATURE (0x02)"
        );
        now += 100_000;
    }
}

#[test]
fn child_aging_keepalive_and_expiry_orphan_poll_triggers_leave_rejoin() {
    // §3.6.10.4 & §3.6.10.4.1: Negotiate 10s timeout (enum 0).
    // Poll at t+9s refreshes keepalive; silence past 10s expires child;
    // subsequent MAC Data Request from aged-out child triggers indirect NWK Leave(req=1, rejoin=1).
    let mut host = new_host(4);
    host.set_periodic_link_status(false);
    let child = 0x5601u16;
    let child_ieee = 0x0015_8D00_5400_0001u64;
    join_direct_sleepy_child(&mut host, child, child_ieee, 1_000_000, 1);

    // Negotiate timeout = 0 (10 seconds = 10_000_000 us) at t = 2s.
    let req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 0,
        end_device_config: 0,
    });
    let frame = build_secured_nwk_spinel(
        COORD_SHORT,
        child,
        COORD_SHORT,
        child,
        child_ieee,
        NwkFrameType::Command,
        1,
        10,
        10,
        None,
        true,
        &req,
    );
    let _ = host.handle_spinel_rx(&frame, 2_000_000).unwrap();
    let poll1 = build_mac_data_request_short(child, 11);
    let _ = host.handle_spinel_rx(&poll1, 2_050_000).unwrap();
    let _ = host.tick(2_060_000);
    assert_eq!(host.end_device_timeout_secs(child), Some(10));

    // Poll at t = 11s (9s after last activity < 10s) -> keeps child alive!
    let poll2 = build_mac_data_request_short(child, 12);
    let _ = host.handle_spinel_rx(&poll2, 11_000_000).unwrap();
    let _ = host.tick(11_050_000);
    assert_eq!(
        host.end_device_timeout_secs(child),
        Some(10),
        "MAC Data Poll before timeout must refresh child keepalive"
    );

    // Go silent until t = 25s (14s > 10s timeout) -> child ages out!
    let _ = host.tick(25_000_000);
    assert_eq!(
        host.end_device_timeout_secs(child),
        None,
        "child must age out after exceeding 10s timeout"
    );

    // Aged-out child wakes up and polls -> coordinator queues NWK Leave(request=1, rejoin=1)!
    let poll_orphan = build_mac_data_request_short(child, 13);
    let _ = host.handle_spinel_rx(&poll_orphan, 26_000_000).unwrap();
    let tx = only_stream_raw(host.tick(26_050_000));
    // If queued on poll 1 and drained on poll 1 or poll 2, check either immediate or next poll.
    let leave_frame = if !tx.is_empty() {
        tx[0].clone()
    } else {
        let poll_drain = build_mac_data_request_short(child, 14);
        let _ = host.handle_spinel_rx(&poll_drain, 26_100_000).unwrap();
        let tx2 = only_stream_raw(host.tick(26_150_000));
        assert_eq!(
            tx2.len(),
            1,
            "aged-out child poll must trigger NWK Leave(request=1, rejoin=1)"
        );
        tx2[0].clone()
    };
    let (_fcf, mac_dst, hdr, pl) = decode_outgoing_nwk(&leave_frame);
    assert_eq!(mac_dst, Addr::Short(child));
    assert_eq!(hdr.frame_ctrl.frame_type, NwkFrameType::Command);
    assert_eq!(hdr.radius, 1);
    let leave = parse_leave_cmd(&pl).expect("valid NWK Leave");
    assert_eq!(
        leave,
        LeaveCmd {
            remove_children: false,
            request: true,
            rejoin: true,
        }
    );
}

#[test]
fn orphan_end_device_initiator_1hop_triggers_leave_rejoin_and_drops_payload() {
    // §3.3.1.1.8 & §3.6.2.2: 1-hop frame with end_device_initiator=1 from an unknown child
    // is dropped (no APS delivery) and triggers NWK Leave(request=1, rejoin=1, remove_children=0, radius=1).
    let mut host = new_host(4);
    host.set_periodic_link_status(false);
    let orphan_short = 0x5701u16;
    let orphan_ieee = 0x0015_8D00_5500_0001u64;

    let aps = make_sample_aps_zcl_report(1, 1);
    let frame = build_secured_nwk_spinel(
        COORD_SHORT,
        orphan_short,
        COORD_SHORT,
        orphan_short,
        orphan_ieee,
        NwkFrameType::Data,
        5,
        1,
        1,
        None,
        true, // end_device_initiator = true
        &aps,
    );
    let ev = host.handle_spinel_rx(&frame, 100_000).unwrap();
    assert!(
        !matches!(
            ev,
            HostEvent::AttributeReports { .. } | HostEvent::ZclFrame { .. }
        ),
        "orphan end_device_initiator frame must be dropped without APS delivery (got {ev:?})"
    );
    let tx = host.tick(150_000);
    assert_eq!(tx.len(), 1, "expected outbound NWK Leave to orphan ED");
    let (_fcf, mac_dst, hdr, pl) = decode_outgoing_nwk(&tx[0]);
    assert_eq!(mac_dst, Addr::Short(orphan_short));
    assert_eq!(hdr.radius, 1);
    let leave = parse_leave_cmd(&pl).expect("valid NWK Leave");
    assert_eq!(
        leave,
        LeaveCmd {
            remove_children: false,
            request: true,
            rejoin: true,
        }
    );
}

#[test]
fn end_device_initiator_cleared_when_relaying_known_child_broadcast() {
    // §3.3.1.1.8: "After validating the source (see section 3.6.2.2), a router parent device
    // SHALL clear this field when relaying a message sent by one of its end device children."
    let mut host = new_host(4);
    host.set_periodic_link_status(false);
    let child = 0x5801u16;
    let child_ieee = 0x0015_8D00_5600_0001u64;
    join_direct_sleepy_child(&mut host, child, child_ieee, 100_000, 1);

    let aps = make_sample_aps_zcl_report(1, 1);
    let rx = build_secured_nwk_spinel(
        COORD_SHORT,
        child,
        NWK_BROADCAST_RX_ON_IDLE,
        child,
        child_ieee,
        NwkFrameType::Data,
        5,
        22,
        10,
        None,
        true, // end_device_initiator = true from known direct child
        &aps,
    );
    let _ = host.handle_spinel_rx(&rx, 1_000_000).unwrap();
    let tx = only_stream_raw(host.tick(1_200_000));
    assert_eq!(tx.len(), 1, "known child broadcast must be relayed");
    let (_fcf, _dst, hdr, _pl) = decode_outgoing_nwk(&tx[0]);
    assert!(
        !hdr.frame_ctrl.end_device_initiator,
        "§3.3.1.1.8: end_device_initiator MUST be cleared when relaying"
    );
    assert_eq!(hdr.radius, 4);
}

#[test]
fn mac_assoc_denied_when_max_ed_children_zero_and_ext_poll_drains_response() {
    // Verify MAC Association Request from RFD when max_end_device_children == 0
    // queues PAN_AT_CAPACITY and delivers on extended-address MAC Data Request.
    let mut host = new_host(0);
    host.permit_join(60, 100_000);
    let child_ieee = 0x0015_8D00_5700_0001u64;

    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(1),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(child_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_ASSOCIATION_REQUEST, 0x80], // RFD sleepy
        },
        &mut psdu,
    )
    .unwrap();
    let assoc_rx = encode_stream_raw(&psdu[..psdu_len]);
    let _ = host.handle_spinel_rx(&assoc_rx, 110_000).unwrap();
    assert_eq!(host.indirect_tx_len(child_ieee), 1);

    let poll = build_mac_data_request_ext(child_ieee, 2);
    let _ = host.handle_spinel_rx(&poll, 150_000).unwrap();
    let tx = only_stream_raw(host.tick(160_000));
    assert_eq!(tx.len(), 1);
    let sp = decode_spinel_frame(&tx[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::MacCommand);
    assert_eq!(mac.payload[3], MAC_ASSOC_STATUS_PAN_AT_CAPACITY);
}
