// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spec Test Blitz -- Zigbee PRO Chapter 2 (APS §2.2 & ZDO §2.4–§2.5) Conformance & Edge-Case Suite.
//!
//! Derived strictly from CSA `05-3474-23-csg-zigbee-specificationR23.1.pdf`:
//! 1. APS Header Parsing & Building (§2.2.5.1, Tables 2-20..2-22, pp. 86–89)
//! 2. APS Duplicate Rejection Table (§2.2.8.4.2 & §2.2.8.4.3, pp. 101–102)
//! 3. APS Fragmentation (§2.2.8.4.5, Table 2-28, pp. 103–106)
//! 4. ZDO Discovery & Descriptors (§2.4.3.1 & §2.4.4.2, pp. 126–137, 173–185)
//! 5. ZDO Management (§2.4.3.3 & §2.4.4.3, pp. 143–151, 196–198)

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
use zigbee_host::aps_zcl::{
    build_active_ep_req, build_aps_ack, build_aps_ack_into, build_aps_frag_ack_into,
    build_mgmt_lqi_req, build_mgmt_rtg_req, build_node_desc_req, build_power_desc_req,
    build_simple_desc_req, build_zcl_report_attributes, build_zdo_mgmt_permit_joining_req,
    parse_active_ep_req, parse_aps_ack, parse_match_desc_req_header, parse_mgmt_lqi_req,
    parse_mgmt_rtg_req, parse_node_desc_req, parse_parent_annce_header, parse_power_desc_req,
    parse_simple_desc_req, parse_zdo_mgmt_permit_joining_req, ActiveEpRsp, AddrRsp,
    ApsDeliveryMode, ApsDupTable, ApsExtendedHeader, ApsFrameType, ApsHeader, ApsZclError,
    AttributeReport, DeviceAnnce, IeeeAddrReq, MatchDescReq, MatchDescRsp, MgmtLqiNeighborEntry,
    MgmtLqiRsp, MgmtRtgEntry, MgmtRtgRsp, NodeDescRsp, NodeDescriptor, NwkAddrReq, ParentAnnce,
    ParentAnnceRsp, PowerDescRsp, SimpleDescRsp, SimpleDescriptor, ZclValue, APS_DUP_TTL_US,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, COORDINATOR_POWER_DESC, MGMT_LQI_MAX_ENTRIES_PER_RSP,
    MGMT_RTG_MAX_ENTRIES_PER_RSP, PROFILE_HA, PROFILE_ZDO, PROFILE_ZLL, ZDO_ACTIVE_EP_REQ,
    ZDO_ACTIVE_EP_RSP, ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ, ZDO_DEVICE_ANNCE, ZDO_IEEE_ADDR_REQ,
    ZDO_IEEE_ADDR_RSP, ZDO_MATCH_DESC_REQ, ZDO_MATCH_DESC_RSP, ZDO_MGMT_LQI_REQ, ZDO_MGMT_LQI_RSP,
    ZDO_MGMT_RTG_REQ, ZDO_MGMT_RTG_RSP, ZDO_NODE_DESC_REQ, ZDO_NODE_DESC_RSP, ZDO_NWK_ADDR_REQ,
    ZDO_NWK_ADDR_RSP, ZDO_PARENT_ANNCE, ZDO_PARENT_ANNCE_RSP, ZDO_POWER_DESC_REQ,
    ZDO_POWER_DESC_RSP, ZDO_SIMPLE_DESC_REQ, ZDO_SIMPLE_DESC_RSP, ZDO_STATUS_DEVICE_NOT_FOUND,
    ZDO_STATUS_INVALID_EP, ZDO_STATUS_INV_REQUESTTYPE, ZDO_STATUS_NOT_ACTIVE,
    ZDO_STATUS_NOT_SUPPORTED, ZDO_STATUS_SUCCESS,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, HostEvent, LocalEndpointDesc, NwkAuxSecHeader,
    NwkFrameControl, NwkHeader, ZigbeeHost, ZigbeeHostConfig,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

const ZDO_SYSTEM_SERVER_DISCOVERY_REQ: u16 = 0x0015;
const ZDO_SYSTEM_SERVER_DISCOVERY_RSP: u16 = 0x8015;
const ZDO_MGMT_LEAVE_REQ: u16 = 0x0034;
const ZDO_MGMT_LEAVE_RSP: u16 = 0x8034;
const ZDO_MGMT_PERMIT_JOINING_RSP: u16 = 0x8036;
const ZDO_MGMT_NWK_UPDATE_REQ: u16 = 0x0038;
const ZDO_MGMT_NWK_UPDATE_NOTIFY: u16 = 0x8038;

const NWK_BCAST_RX_ON: u16 = 0xFFFD;
const NWK_BCAST_ROUTERS: u16 = 0xFFFC;

fn new_test_host() -> ZigbeeHost {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    ZigbeeHost::new(cfg)
}

fn wrap_psdu_in_spinel(psdu: &[u8]) -> Vec<u8> {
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
    .expect("Spinel frame encodes");
    sp_buf[..sp_len].to_vec()
}

fn build_device_nwk_data_spinel(
    src_short: u16,
    src_ieee: u64,
    dst_short: u16,
    mac_dst: u16,
    nwk_fc: u32,
    aps_payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: dst_short,
        src_addr: src_short,
        radius: 10,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let enc_nwk =
        encrypt_nwk_frame(&nwk_hdr, &aux, aps_payload, &TEST_NWK_KEY).expect("NWK encrypt");

    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: mac_dst != 0xFFFF,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some((nwk_fc & 0xFF) as u8),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        },
        &mut psdu,
    )
    .expect("MAC frame builds");
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

fn build_zdo_req_aps(
    delivery_mode: ApsDeliveryMode,
    cluster_id: u16,
    aps_counter: u8,
    ack_request: bool,
    zdo_payload: &[u8],
) -> Vec<u8> {
    let mut aps = ApsHeader::zdo(delivery_mode, cluster_id, aps_counter, ack_request).encode();
    aps.extend_from_slice(zdo_payload);
    aps
}

fn build_report_on_off_aps(aps_counter: u8, ack_request: bool, on: bool) -> Vec<u8> {
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, ack_request).encode();
    let zcl = build_zcl_report_attributes(
        aps_counter,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(on),
        }],
    );
    aps.extend_from_slice(&zcl);
    aps
}

#[derive(Debug)]
struct DecodedOutgoingAps {
    nwk_hdr: NwkHeader,
    aps_hdr: ApsHeader,
    aps_payload: Vec<u8>,
}

fn decode_outgoing_aps_frames(spinel_frames: &[Vec<u8>]) -> Vec<DecodedOutgoingAps> {
    let mut out = Vec::new();
    for sp in spinel_frames {
        let sf = match decode_spinel_frame(sp) {
            Ok(f) => f,
            Err(_) => continue,
        };
        if sf.prop != Some(SpinelProp::StreamRaw) {
            continue;
        }
        let mac = match parse_frame(sf.payload) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if mac.prefix.fcf.frame_type != FrameType::Data {
            continue;
        }
        let dec = match decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)) {
            Ok(d) => d,
            Err(_) => continue,
        };
        if let Ok((aps_hdr, hdr_len)) = ApsHeader::parse(&dec.payload) {
            out.push(DecodedOutgoingAps {
                nwk_hdr: dec.header,
                aps_hdr,
                aps_payload: dec.payload[hdr_len..].to_vec(),
            });
        }
    }
    out
}

fn drain_tx(host: &mut ZigbeeHost, now_us: u64) -> Vec<DecodedOutgoingAps> {
    let mut frames = host.tick(now_us);
    frames.extend(host.tick(now_us + 20_000));
    frames.extend(host.tick(now_us + 50_000));
    decode_outgoing_aps_frames(&frames)
}

#[allow(clippy::too_many_arguments)]
fn send_zdo_and_collect_replies(
    host: &mut ZigbeeHost,
    src_short: u16,
    src_ieee: u64,
    dst_short: u16,
    nwk_fc: u32,
    aps_counter: u8,
    cluster_id: u16,
    zdo_payload: &[u8],
    now_us: u64,
) -> (HostEvent, Vec<DecodedOutgoingAps>) {
    let is_bcast = dst_short >= 0xFFF8;
    let delivery = if is_bcast {
        ApsDeliveryMode::Broadcast
    } else {
        ApsDeliveryMode::Unicast
    };
    let mac_dst = if is_bcast { 0xFFFF } else { COORD_SHORT };
    let aps = build_zdo_req_aps(delivery, cluster_id, aps_counter, !is_bcast, zdo_payload);
    let rx = build_device_nwk_data_spinel(src_short, src_ieee, dst_short, mac_dst, nwk_fc, &aps);
    let ev = host
        .handle_spinel_rx(&rx, now_us)
        .expect("handle_spinel_rx succeeds");
    let decoded = drain_tx(host, now_us);
    (ev, decoded)
}

fn announce_device(
    host: &mut ZigbeeHost,
    short: u16,
    ieee: u64,
    capability: u8,
    nwk_fc: u32,
    aps_counter: u8,
    now_us: u64,
) {
    let annce = DeviceAnnce {
        tsn: aps_counter,
        nwk_addr: short,
        ieee_addr: ieee,
        capability,
    };
    let aps = build_zdo_req_aps(
        ApsDeliveryMode::Broadcast,
        ZDO_DEVICE_ANNCE,
        aps_counter,
        false,
        &annce.encode(),
    );
    let rx = build_device_nwk_data_spinel(short, ieee, NWK_BCAST_RX_ON, 0xFFFF, nwk_fc, &aps);
    let ev = host
        .handle_spinel_rx(&rx, now_us)
        .expect("Device_annce handled");
    assert_eq!(ev, HostEvent::DeviceAnnounced(annce));
    let _ = host.tick(now_us);
}

// ============================================================================
// SECTION 1: APS HEADER PARSING & BUILDING (§2.2.5.1, Tables 2-20..2-22)
// ============================================================================

#[test]
fn s1_aps_fcf_matrix_all_frame_types_and_delivery_modes() {
    // Table 2-20: FrameType 0..=3 are all valid.
    // Table 2-21: DeliveryMode 0b00 (Unicast), 0b10 (Broadcast), 0b11 (Group) valid; 0b01 Reserved!
    for ft in 0u8..=3 {
        assert!(ApsFrameType::from_u8(ft).is_ok(), "frame_type {ft} valid");
        for dm in 0u8..=3 {
            let fcf = ft | (dm << 2);
            let mut raw = [0u8; 16];
            raw[0] = fcf;
            let res = ApsHeader::parse(&raw);
            if dm == 1 {
                assert_eq!(
                    res,
                    Err(ApsZclError::InvalidDeliveryMode(1)),
                    "reserved delivery_mode 0b01 MUST be rejected for frame_type={ft}"
                );
            } else {
                let (hdr, len) = res.expect("valid (frame_type, delivery_mode) parses");
                assert_eq!(hdr.frame_type as u8, ft);
                assert_eq!(hdr.delivery_mode as u8, dm);
                assert_eq!(len, hdr.encoded_len());
            }
        }
    }
}

#[test]
fn s1_aps_fcf_bit_positions_exact_per_figure_2_4() {
    // Figure 2-4 (p. 86):
    // bits 0-1: FrameType, bits 2-3: DeliveryMode, bit 4: ack_format,
    // bit 5: security, bit 6: ack_request, bit 7: extended_header.
    let hdr = ApsHeader {
        frame_type: ApsFrameType::Ack,           // 0b10 -> 0x02
        delivery_mode: ApsDeliveryMode::Unicast, // 0b00 -> 0x00
        ack_format: true,                        // bit 4 -> 0x10
        security: true,                          // bit 5 -> 0x20
        ack_request: false,                      // bit 6 -> 0x00
        extended_header: true,                   // bit 7 -> 0x80
        dst_endpoint: None,
        group_id: None,
        cluster_id: None,
        profile_id: None,
        src_endpoint: None,
        aps_counter: 0x5A,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 0,
            block_number: None,
            ack_bitfield: None,
        }),
    };
    assert_eq!(hdr.frame_control_byte(), 0x02 | 0x10 | 0x20 | 0x80);
    let wire = hdr.encode();
    assert_eq!(wire, [0xB2, 0x5A, 0x00]);
    // Per Zigbee PRO §2.2.5.1.1, APS command ACKs (ack_format=1) do not carry an extended header.
    assert_eq!(
        ApsHeader::parse(&wire),
        Err(ApsZclError::UnsupportedExtendedHeader)
    );

    // Data ACK (ack_format=0) with security + extended_header round-trips cleanly.
    let data_ack = ApsHeader {
        frame_type: ApsFrameType::Ack,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: true,
        ack_request: false,
        extended_header: true,
        dst_endpoint: Some(0x01),
        group_id: None,
        cluster_id: Some(0x0006),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(0x0B),
        aps_counter: 0x5A,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 0,
            block_number: None,
            ack_bitfield: None,
        }),
    };
    assert_eq!(data_ack.frame_control_byte(), 0x02 | 0x20 | 0x80);
    let wire_data_ack = data_ack.encode();
    let (parsed, n) = ApsHeader::parse(&wire_data_ack).expect("parse data ack");
    assert_eq!(n, wire_data_ack.len());
    assert_eq!(parsed, data_ack);
}

#[test]
fn s1_aps_data_unicast_broadcast_groupcast_roundtrip_and_lengths() {
    let cases = [
        (
            ApsHeader {
                frame_type: ApsFrameType::Data,
                delivery_mode: ApsDeliveryMode::Unicast,
                ack_format: false,
                security: false,
                ack_request: true,
                extended_header: false,
                dst_endpoint: Some(0x01),
                group_id: None,
                cluster_id: Some(0x0006),
                profile_id: Some(PROFILE_HA),
                src_endpoint: Some(0x0B),
                aps_counter: 0xAA,
                ext_hdr: None,
            },
            8usize,
        ),
        (
            ApsHeader {
                frame_type: ApsFrameType::Data,
                delivery_mode: ApsDeliveryMode::Broadcast,
                ack_format: false,
                security: true,
                ack_request: false,
                extended_header: false,
                dst_endpoint: Some(0xFF),
                group_id: None,
                cluster_id: Some(0x0008),
                profile_id: Some(PROFILE_HA),
                src_endpoint: Some(0x01),
                aps_counter: 0x00,
                ext_hdr: None,
            },
            8usize,
        ),
        (
            ApsHeader {
                frame_type: ApsFrameType::Data,
                delivery_mode: ApsDeliveryMode::Group,
                ack_format: false,
                security: false,
                ack_request: false,
                extended_header: false,
                dst_endpoint: None,
                group_id: Some(0xBEEF),
                cluster_id: Some(0x0300),
                profile_id: Some(PROFILE_HA),
                src_endpoint: Some(0x01),
                aps_counter: 0xFF,
                ext_hdr: None,
            },
            9usize,
        ),
    ];

    for (hdr, expected_len) in cases {
        assert_eq!(hdr.encoded_len(), expected_len);
        let wire = hdr.encode();
        assert_eq!(wire.len(), expected_len);
        let (parsed, consumed) = ApsHeader::parse(&wire).expect("parse roundtrip");
        assert_eq!(consumed, expected_len);
        assert_eq!(parsed, hdr);

        for short_len in 0..expected_len {
            let mut small = vec![0u8; short_len];
            assert_eq!(
                hdr.try_encode_into(&mut small),
                Err(ApsZclError::BufferTooSmall)
            );
        }
        let mut exact = vec![0u8; expected_len];
        assert_eq!(hdr.try_encode_into(&mut exact), Ok(expected_len));
        assert_eq!(exact, wire);
    }
}

#[test]
fn s1_aps_zdo_header_constructor_wire_layout() {
    let hdr = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 0x3C, true);
    assert_eq!(hdr.profile_id, Some(PROFILE_ZDO));
    assert_eq!(hdr.dst_endpoint, Some(0));
    assert_eq!(hdr.src_endpoint, Some(0));
    assert_eq!(hdr.cluster_id, Some(ZDO_NODE_DESC_REQ));
    let wire = hdr.encode();
    assert_eq!(wire, [0x40, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x3C]);
    let (parsed, n) = ApsHeader::parse(&wire).expect("parse zdo");
    assert_eq!(n, 8);
    assert_eq!(parsed, hdr);
}

#[test]
fn s1_aps_ack_format_0_data_ack_vs_1_cmd_ack() {
    // §2.2.5.1.1.3 (p. 87): ack_format=0 for Data ACK (8 B), ack_format=1 for Command ACK (2 B).
    let rx_data = ApsHeader::unicast_ha(0x01, 0x0B, CLUSTER_ON_OFF, 0x7E, true);
    let data_ack_wire = build_aps_ack(&rx_data);
    assert_eq!(data_ack_wire.len(), 8);
    let data_ack = parse_aps_ack(&data_ack_wire).expect("data ACK parses");
    assert_eq!(data_ack.frame_type, ApsFrameType::Ack);
    assert!(!data_ack.ack_format);
    assert!(
        !data_ack.ack_request,
        "§2.2.8.4.3: ACK MUST NOT set ack_request"
    );
    assert_eq!(data_ack.dst_endpoint, Some(0x0B));
    assert_eq!(data_ack.src_endpoint, Some(0x01));
    assert_eq!(data_ack.cluster_id, Some(CLUSTER_ON_OFF));
    assert_eq!(data_ack.profile_id, Some(PROFILE_HA));
    assert_eq!(data_ack.aps_counter, 0x7E);

    let rx_cmd = ApsHeader::command(0x99, true, true);
    let mut cmd_ack_buf = [0u8; 16];
    let cmd_ack_len = build_aps_ack_into(&rx_cmd, &mut cmd_ack_buf);
    assert_eq!(cmd_ack_len, 2);
    let cmd_ack = parse_aps_ack(&cmd_ack_buf[..cmd_ack_len]).expect("command ACK parses");
    assert_eq!(cmd_ack.frame_type, ApsFrameType::Ack);
    assert!(cmd_ack.ack_format);
    assert!(
        !cmd_ack.ack_request,
        "§2.2.8.4.3: ACK MUST NOT set ack_request"
    );
    assert_eq!(cmd_ack.dst_endpoint, None);
    assert_eq!(cmd_ack.src_endpoint, None);
    assert_eq!(cmd_ack.cluster_id, None);
    assert_eq!(cmd_ack.profile_id, None);
    assert_eq!(cmd_ack.aps_counter, 0x99);
}

#[test]
fn s1_aps_command_header_all_flag_combinations() {
    for security in [false, true] {
        for ack_request in [false, true] {
            for counter in [0x00u8, 0x01, 0x7F, 0xFE, 0xFF] {
                let hdr = ApsHeader::command(counter, security, ack_request);
                assert_eq!(hdr.encoded_len(), 2);
                let wire = hdr.encode();
                assert_eq!(wire.len(), 2);
                assert_eq!(wire[0] & 0x03, 0x01);
                assert_eq!((wire[0] >> 5) & 1, security as u8);
                assert_eq!((wire[0] >> 6) & 1, ack_request as u8);
                assert_eq!(wire[1], counter);
                let (parsed, n) = ApsHeader::parse(&wire).expect("command header parses");
                assert_eq!(n, 2);
                assert_eq!(parsed, hdr);
            }
        }
    }
}

#[test]
fn s1_aps_interpan_header_unicast_broadcast_groupcast() {
    let unicast = ApsHeader::interpan(ApsDeliveryMode::Unicast, None, 0x1000, PROFILE_ZLL);
    assert_eq!(unicast.encoded_len(), 5);
    let u_wire = unicast.encode();
    assert_eq!(u_wire, [0x03, 0x00, 0x10, 0x5E, 0xC0]);
    let (u_parsed, u_len) = ApsHeader::parse(&u_wire).expect("interpan unicast");
    assert_eq!(u_len, 5);
    assert_eq!(u_parsed, unicast);

    let bcast = ApsHeader::interpan(ApsDeliveryMode::Broadcast, None, 0x1000, PROFILE_ZLL);
    assert_eq!(bcast.encoded_len(), 5);
    let b_wire = bcast.encode();
    assert_eq!(b_wire[0], 0x0B);
    let (b_parsed, b_len) = ApsHeader::parse(&b_wire).expect("interpan broadcast");
    assert_eq!(b_len, 5);
    assert_eq!(b_parsed, bcast);

    let grp = ApsHeader::interpan(ApsDeliveryMode::Group, Some(0x1234), 0x1000, PROFILE_ZLL);
    assert_eq!(grp.encoded_len(), 7);
    let g_wire = grp.encode();
    assert_eq!(g_wire, [0x0F, 0x34, 0x12, 0x00, 0x10, 0x5E, 0xC0]);
    let (g_parsed, g_len) = ApsHeader::parse(&g_wire).expect("interpan group");
    assert_eq!(g_len, 7);
    assert_eq!(g_parsed, grp);
}

#[test]
fn s1_aps_extended_header_fragmentation_0_1_2_and_reserved_3() {
    let base_data = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x42, true);

    // frag = 0: 8 + 1 = 9 bytes
    let mut h0 = base_data;
    h0.extended_header = true;
    h0.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 0,
        block_number: None,
        ack_bitfield: None,
    });
    let w0 = h0.encode();
    assert_eq!(w0.len(), 9);
    let (p0, l0) = ApsHeader::parse(&w0).expect("frag=0 parses");
    assert_eq!(l0, 9);
    assert_eq!(p0, h0);

    // frag = 1: 8 + 2 = 10 bytes
    let mut h1 = base_data;
    h1.extended_header = true;
    h1.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 1,
        block_number: Some(3),
        ack_bitfield: None,
    });
    let w1 = h1.encode();
    assert_eq!(w1.len(), 10);
    let (p1, l1) = ApsHeader::parse(&w1).expect("frag=1 parses");
    assert_eq!(l1, 10);
    assert_eq!(p1, h1);

    // frag = 2: 8 + 2 = 10 bytes
    let mut h2 = base_data;
    h2.extended_header = true;
    h2.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 2,
        block_number: Some(1),
        ack_bitfield: None,
    });
    let w2 = h2.encode();
    assert_eq!(w2.len(), 10);
    let (p2, l2) = ApsHeader::parse(&w2).expect("frag=2 parses");
    assert_eq!(l2, 10);
    assert_eq!(p2, h2);

    // frag = 3: RESERVED (Table 2-22, p. 89) -> MUST be rejected!
    let mut w3 = w1.clone();
    w3[8] = 0x03;
    assert!(
        ApsHeader::parse(&w3).is_err(),
        "§2.2.5.1.8.1 Table 2-22: fragmentation=0b11 is RESERVED and MUST be rejected"
    );
}

#[test]
fn s1_aps_extended_header_reserved_upper_bits_2_to_7_rejected() {
    // §2.2.5 (p. 86) & Fig 2-6 (p. 89): reserved bits 2..7 in Extended FCF SHALL be checked for 0.
    let mut base = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x10, true);
    base.extended_header = true;
    base.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 1,
        block_number: Some(2),
        ack_bitfield: None,
    });
    let valid_wire = base.encode();
    for bit in 2u8..=7 {
        let mut bad = valid_wire.clone();
        bad[8] |= 1 << bit;
        assert!(
            ApsHeader::parse(&bad).is_err(),
            "§2.2.5 / Fig 2-6: reserved bit {bit} in Extended FCF (0x{:02X}) MUST be rejected",
            bad[8]
        );
    }
}

#[test]
fn s1_aps_header_truncated_buffers_matrix() {
    let valid_headers = [
        ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x11, true).encode(),
        ApsHeader::groupcast_ha(0x1234, 1, CLUSTER_ON_OFF, 0x22).encode(),
        ApsHeader::command(0x33, true, true).encode(),
        build_aps_ack(&ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x44, true)),
        build_aps_ack(&ApsHeader::command(0x55, false, true)),
        ApsHeader::interpan(ApsDeliveryMode::Unicast, None, 0x1000, PROFILE_ZLL).encode(),
        ApsHeader::interpan(ApsDeliveryMode::Group, Some(0x2222), 0x1000, PROFILE_ZLL).encode(),
        {
            let mut h = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x66, true);
            h.extended_header = true;
            h.ext_hdr = Some(ApsExtendedHeader {
                fragmentation: 1,
                block_number: Some(2),
                ack_bitfield: None,
            });
            h.encode()
        },
        {
            let mut buf = [0u8; 16];
            let mut rx = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x77, true);
            rx.extended_header = true;
            rx.ext_hdr = Some(ApsExtendedHeader {
                fragmentation: 1,
                block_number: Some(2),
                ack_bitfield: None,
            });
            let n = build_aps_frag_ack_into(&rx, 0, 0xFF, &mut buf);
            buf[..n].to_vec()
        },
    ];

    for wire in &valid_headers {
        let (_, consumed) = ApsHeader::parse(wire).expect("full header parses");
        assert_eq!(consumed, wire.len());
        // With trailing payload bytes, consumed must still equal header len
        let mut with_payload = wire.clone();
        with_payload.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let (_, consumed2) = ApsHeader::parse(&with_payload).expect("header+payload parses");
        assert_eq!(consumed2, wire.len());

        for trunc in 0..wire.len() {
            assert_eq!(
                ApsHeader::parse(&wire[..trunc]),
                Err(ApsZclError::TooShort),
                "truncated slice len={trunc} of full len={} must fail with TooShort",
                wire.len()
            );
        }
    }
}

#[test]
fn s1_aps_counter_wrap_fe_ff_00_01() {
    let mut host = new_test_host();
    let first = host.alloc_aps_counter();
    let mut prev = first;
    let mut saw_fe_ff_00 = false;
    let mut last_two = (0u8, first);
    for _ in 0..260 {
        let cur = host.alloc_aps_counter();
        assert_eq!(
            cur,
            prev.wrapping_add(1),
            "APS counter must increment mod 256"
        );
        if last_two == (0xFE, 0xFF) && cur == 0x00 {
            saw_fe_ff_00 = true;
        }
        last_two = (prev, cur);
        prev = cur;
    }
    assert!(saw_fe_ff_00, "must observe 0xFE -> 0xFF -> 0x00 wrap");
}

#[test]
fn s1_parse_aps_ack_rejects_non_ack_frame_types() {
    let data = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x01, false).encode();
    let cmd = ApsHeader::command(0x02, false, false).encode();
    let ipan = ApsHeader::interpan(ApsDeliveryMode::Unicast, None, 0x1000, PROFILE_ZLL).encode();
    assert!(parse_aps_ack(&data).is_err());
    assert!(parse_aps_ack(&cmd).is_err());
    assert!(parse_aps_ack(&ipan).is_err());
}

// ============================================================================
// SECTION 2: APS DUPLICATE REJECTION TABLE (§2.2.8.4.2, pp. 101–102)
// ============================================================================

#[test]
fn s2_aps_dup_table_basic_insert_reject_and_contains() {
    let mut tbl = ApsDupTable::new(APS_DUP_TTL_US);
    assert!(tbl.is_empty());
    assert_eq!(tbl.len(), 0);
    assert!(!tbl.contains(0x1234, 0x05, 1_000));

    assert!(
        !tbl.check_and_insert(0x1234, 0x05, 1_000),
        "first insert is new"
    );
    assert!(!tbl.is_empty());
    assert_eq!(tbl.len(), 1);
    assert!(tbl.contains(0x1234, 0x05, 1_000));
    assert!(
        tbl.check_and_insert(0x1234, 0x05, 2_000),
        "repeat within TTL is dup"
    );

    assert!(!tbl.check_and_insert(0x1234, 0x06, 2_000));
    assert!(!tbl.check_and_insert(0x5678, 0x05, 2_000));
    assert_eq!(tbl.len(), 3);
}

#[test]
fn s2_aps_dup_table_exact_8s_ttl_boundary() {
    assert_eq!(APS_DUP_TTL_US, 8_000_000);
    let mut tbl = ApsDupTable::new(APS_DUP_TTL_US);
    let t0 = 50_000_000u64;

    assert!(!tbl.check_and_insert(0x2000, 0x77, t0));
    assert!(tbl.contains(0x2000, 0x77, t0));
    assert!(tbl.contains(0x2000, 0x77, t0 + APS_DUP_TTL_US - 1));
    assert!(
        tbl.check_and_insert(0x2000, 0x77, t0 + APS_DUP_TTL_US - 1),
        "1 us before 8s TTL must still be duplicate"
    );

    // At exact 8s boundary (now - ts >= TTL), entry has expired
    assert!(!tbl.contains(0x2000, 0x77, t0 + APS_DUP_TTL_US));
    assert!(
        !tbl.check_and_insert(0x2000, 0x77, t0 + APS_DUP_TTL_US),
        "at exact 8s TTL boundary entry must expire and be accepted again"
    );
    assert!(tbl.check_and_insert(0x2000, 0x77, t0 + APS_DUP_TTL_US + 1));
}

#[test]
fn s2_aps_dup_table_security_bit_isolation() {
    let mut tbl = ApsDupTable::new(APS_DUP_TTL_US);
    let t0 = 10_000_000u64;

    assert!(!tbl.check_and_insert_with_security(0x3333, 0x10, false, t0));
    assert!(tbl.contains_with_security(0x3333, 0x10, false, t0 + 100));
    assert!(
        !tbl.contains_with_security(0x3333, 0x10, true, t0 + 100),
        "unsecured entry MUST NOT poison APS-secured slot"
    );

    assert!(!tbl.check_and_insert_with_security(0x3333, 0x10, true, t0 + 200));
    assert!(tbl.check_and_insert_with_security(0x3333, 0x10, true, t0 + 300));
    assert!(tbl.check_and_insert_with_security(0x3333, 0x10, false, t0 + 300));
}

#[test]
fn s2_aps_dup_table_per_source_fairness_under_flood() {
    let mut tbl = ApsDupTable::new(APS_DUP_TTL_US);
    let t0 = 20_000_000u64;

    assert!(!tbl.check_and_insert(0x4444, 0x42, t0));

    // Noisy source A floods 200 distinct APS counters within 1 second
    for i in 0u8..200 {
        assert!(!tbl.check_and_insert(0xAAAA, i, t0 + (i as u64) * 1_000));
    }

    assert!(
        tbl.contains(0x4444, 0x42, t0 + 300_000),
        "Source A flooding must NOT evict Source B's recent APS dup entry"
    );
    assert!(tbl.check_and_insert(0x4444, 0x42, t0 + 300_000));
}

#[test]
fn s2_aps_dup_table_counter_wrap_and_remove_src() {
    let mut tbl = ApsDupTable::new(APS_DUP_TTL_US);
    let t0 = 5_000_000u64;

    for ctr in [0xFEu8, 0xFF, 0x00, 0x01] {
        assert!(!tbl.check_and_insert(0x1111, ctr, t0));
    }
    assert!(!tbl.check_and_insert(0x2222, 0xFE, t0));

    for ctr in [0xFEu8, 0xFF, 0x00, 0x01] {
        assert!(tbl.contains(0x1111, ctr, t0 + 10));
    }

    tbl.remove_src(0x1111);
    for ctr in [0xFEu8, 0xFF, 0x00, 0x01] {
        assert!(!tbl.contains(0x1111, ctr, t0 + 10));
    }
    assert!(tbl.contains(0x2222, 0xFE, t0 + 10));
}

#[test]
fn s2_aps_dup_table_clock_regression_does_not_underflow() {
    let mut tbl = ApsDupTable::new(APS_DUP_TTL_US);
    assert!(!tbl.check_and_insert(0x1234, 0x01, 50_000_000));
    // Timestamp earlier than insert must saturate (elapsed = 0 < TTL) and not panic
    assert!(tbl.contains(0x1234, 0x01, 10_000_000));
    assert!(tbl.check_and_insert(0x1234, 0x01, 10_000_000));
}

#[test]
fn s2_aps_dup_host_e2e_ack_request_true_reemits_ack_without_redelivery() {
    // §2.2.8.4.2 & §2.2.8.4.3.2 (pp. 101–102):
    // When a peer retries an ACK-requested unicast frame (same APS counter, newer NWK FC) because
    // the first APS ACK was lost, the receiver MUST NOT re-deliver to NHLE, AND MUST re-emit
    // an APS ACK so the sender stops retrying!
    let mut host = new_test_host();
    let dev_short = 0x2410u16;
    let dev_ieee = 0x0015_8D00_2410_0001u64;
    let t0 = 10_000_000u64;

    let aps = build_report_on_off_aps(0x55, true, true);
    let rx1 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps);
    let ev1 = host.handle_spinel_rx(&rx1, t0).expect("rx1");
    assert!(matches!(
        ev1,
        HostEvent::AttributeReports { .. } | HostEvent::ZclFrame { .. }
    ));
    let acks1: Vec<_> = drain_tx(&mut host, t0)
        .into_iter()
        .filter(|f| f.aps_hdr.frame_type == ApsFrameType::Ack)
        .collect();
    assert_eq!(acks1.len(), 1, "initial AR=1 unicast must emit APS ACK");
    assert_eq!(acks1[0].aps_hdr.aps_counter, 0x55);

    // Duplicate retry within 8 s (newer NWK FC = 2, same APS counter = 0x55, AR=1)
    let rx2 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 2, &aps);
    let ev2 = host.handle_spinel_rx(&rx2, t0 + 1_600_000).expect("rx2");
    assert_eq!(
        ev2,
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 0x55
        },
        "duplicate must be suppressed from NHLE"
    );
    let acks2: Vec<_> = drain_tx(&mut host, t0 + 1_600_000)
        .into_iter()
        .filter(|f| f.aps_hdr.frame_type == ApsFrameType::Ack)
        .collect();
    assert_eq!(
        acks2.len(),
        1,
        "§2.2.8.4.2 / §2.2.8.4.3.2: duplicate AR=1 unicast MUST re-emit APS ACK so sender stops retrying"
    );
    assert_eq!(acks2[0].aps_hdr.aps_counter, 0x55);
}

#[test]
fn s2_aps_dup_host_e2e_ack_request_false_no_ack_and_ttl_expiry() {
    let mut host = new_test_host();
    let dev_short = 0x2411u16;
    let dev_ieee = 0x0015_8D00_2411_0001u64;
    let t0 = 10_000_000u64;

    let aps = build_report_on_off_aps(0x66, false, false);
    let rx1 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps);
    let ev1 = host.handle_spinel_rx(&rx1, t0).expect("rx1");
    assert!(matches!(
        ev1,
        HostEvent::AttributeReports { .. } | HostEvent::ZclFrame { .. }
    ));
    assert!(
        drain_tx(&mut host, t0)
            .iter()
            .all(|f| f.aps_hdr.frame_type != ApsFrameType::Ack),
        "AR=0 must NOT emit APS ACK"
    );

    // Duplicate at t0 + 7_999_999 us -> dropped, NO ACK
    let rx2 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 2, &aps);
    let ev2 = host
        .handle_spinel_rx(&rx2, t0 + APS_DUP_TTL_US - 1)
        .expect("rx2");
    assert_eq!(
        ev2,
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 0x66
        }
    );
    assert!(drain_tx(&mut host, t0 + APS_DUP_TTL_US - 1)
        .iter()
        .all(|f| f.aps_hdr.frame_type != ApsFrameType::Ack));

    // After 8 s TTL expiry -> accepted again!
    let rx3 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 3, &aps);
    let ev3 = host
        .handle_spinel_rx(&rx3, t0 + APS_DUP_TTL_US)
        .expect("rx3");
    assert!(
        matches!(
            ev3,
            HostEvent::AttributeReports { .. } | HostEvent::ZclFrame { .. }
        ),
        "same counter after 8s TTL expiry MUST be delivered"
    );
}

#[test]
fn s2_aps_dup_host_e2e_distinct_sources_same_counter_both_delivered() {
    let mut host = new_test_host();
    let t0 = 10_000_000u64;
    let aps = build_report_on_off_aps(0x99, false, true);

    let rx_a = build_device_nwk_data_spinel(
        0x3001,
        0x0015_8D00_3001_0001,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &aps,
    );
    let rx_b = build_device_nwk_data_spinel(
        0x3002,
        0x0015_8D00_3002_0002,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_a, t0).expect("rx_a"),
        HostEvent::AttributeReports {
            src_addr: 0x3001,
            ..
        } | HostEvent::ZclFrame {
            src_addr: 0x3001,
            ..
        }
    ));
    assert!(matches!(
        host.handle_spinel_rx(&rx_b, t0 + 1000).expect("rx_b"),
        HostEvent::AttributeReports {
            src_addr: 0x3002,
            ..
        } | HostEvent::ZclFrame {
            src_addr: 0x3002,
            ..
        }
    ));
}

#[test]
fn s2_aps_dup_host_e2e_zdo_duplicate_suppressed() {
    let mut host = new_test_host();
    let req_short = 0x3010u16;
    let req_ieee = 0x0015_8D00_3010_0001u64;
    let t0 = 10_000_000u64;

    let aps = build_zdo_req_aps(
        ApsDeliveryMode::Unicast,
        ZDO_NODE_DESC_REQ,
        0x44,
        true,
        &build_node_desc_req(0x01, COORD_SHORT),
    );
    let rx1 = build_device_nwk_data_spinel(req_short, req_ieee, COORD_SHORT, COORD_SHORT, 1, &aps);
    assert!(matches!(
        host.handle_spinel_rx(&rx1, t0).expect("rx1"),
        HostEvent::ZdoRequestReplied {
            cluster_id: ZDO_NODE_DESC_REQ,
            ..
        }
    ));
    let tx1 = drain_tx(&mut host, t0);
    assert!(tx1
        .iter()
        .any(|f| f.aps_hdr.cluster_id == Some(ZDO_NODE_DESC_RSP)));

    // Same APS counter 0x44 within 8s -> DuplicateApsFrame, no second Node_Desc_rsp!
    let rx2 = build_device_nwk_data_spinel(req_short, req_ieee, COORD_SHORT, COORD_SHORT, 2, &aps);
    let ev2 = host.handle_spinel_rx(&rx2, t0 + 500_000).expect("rx2");
    assert_eq!(
        ev2,
        HostEvent::DuplicateApsFrame {
            src_addr: req_short,
            aps_counter: 0x44
        }
    );
    let tx2 = drain_tx(&mut host, t0 + 500_000);
    assert!(tx2
        .iter()
        .all(|f| f.aps_hdr.cluster_id != Some(ZDO_NODE_DESC_RSP)));
}

// ============================================================================
// SECTION 3: APS FRAGMENTATION (§2.2.8.4.5, pp. 103–106)
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn build_frag_aps(
    dst_ep: u8,
    src_ep: u8,
    cluster_id: u16,
    profile_id: u16,
    aps_counter: u8,
    fragmentation: u8,
    block_number: u8,
    chunk: &[u8],
) -> Vec<u8> {
    let hdr = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: true,
        extended_header: true,
        dst_endpoint: Some(dst_ep),
        group_id: None,
        cluster_id: Some(cluster_id),
        profile_id: Some(profile_id),
        src_endpoint: Some(src_ep),
        aps_counter,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation,
            block_number: Some(block_number),
            ack_bitfield: None,
        }),
    };
    let mut out = hdr.encode();
    out.extend_from_slice(chunk);
    out
}

#[test]
fn s3_aps_frag_ack_codec_window1_bitfield_0xff() {
    let mut rx = ApsHeader::unicast_ha(0x01, 0x0A, CLUSTER_ON_OFF, 0xC3, true);
    rx.extended_header = true;
    rx.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 1,
        block_number: Some(3),
        ack_bitfield: None,
    });

    let mut buf = [0u8; 16];
    let n = build_aps_frag_ack_into(&rx, 0, 0xFF, &mut buf);
    assert_eq!(n, 11);

    let (parsed, consumed) = ApsHeader::parse(&buf[..n]).expect("frag ACK parses");
    assert_eq!(consumed, 11);
    assert_eq!(parsed.frame_type, ApsFrameType::Ack);
    assert!(!parsed.ack_format);
    assert!(!parsed.ack_request);
    assert!(parsed.extended_header);
    assert_eq!(parsed.dst_endpoint, Some(0x0A));
    assert_eq!(parsed.src_endpoint, Some(0x01));
    assert_eq!(parsed.aps_counter, 0xC3);
    let eh = parsed.ext_hdr.expect("ext_hdr present");
    assert_eq!(eh.block_number, Some(0));
    assert_eq!(eh.ack_bitfield, Some(0xFF));
}

#[test]
fn s3_aps_frag_host_two_block_reassembly_and_window1_acks() {
    let mut host = new_test_host();
    let src_short = 0x4100u16;
    let src_ieee = 0x0015_8D00_4100_0001u64;
    let t0 = 10_000_000u64;

    let full_zcl: Vec<u8> = (0u8..60).collect();
    let (b0, b1) = full_zcl.split_at(30);

    let aps0 = build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x2A, 1, 2, b0);
    let rx0 = build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 1, &aps0);
    let ev0 = host.handle_spinel_rx(&rx0, t0).expect("block 0");
    assert_eq!(
        ev0,
        HostEvent::ApsFragmentReceived {
            src_addr: src_short,
            aps_counter: 0x2A,
            block_number: 0,
            total_blocks: 2,
        }
    );
    let acks0: Vec<_> = drain_tx(&mut host, t0)
        .into_iter()
        .filter(|f| f.aps_hdr.frame_type == ApsFrameType::Ack)
        .collect();
    assert_eq!(acks0.len(), 1, "block 0 must emit fragmented APS ACK");
    let eh0 = acks0[0].aps_hdr.ext_hdr.expect("frag ACK has ext_hdr");
    assert_eq!(eh0.block_number, Some(0));
    assert_eq!(eh0.ack_bitfield, Some(0x01));

    let aps1 = build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x2A, 2, 1, b1);
    let rx1 = build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 2, &aps1);
    let ev1 = host.handle_spinel_rx(&rx1, t0 + 100_000).expect("block 1");
    assert_eq!(
        ev1,
        HostEvent::ZclFrame {
            src_addr: src_short,
            src_ep: 1,
            cluster_id: 0x0000,
            payload: full_zcl,
        }
    );
    let acks1: Vec<_> = drain_tx(&mut host, t0 + 100_000)
        .into_iter()
        .filter(|f| f.aps_hdr.frame_type == ApsFrameType::Ack)
        .collect();
    assert_eq!(acks1.len(), 1, "final block must emit fragmented APS ACK");
    let eh1 = acks1[0]
        .aps_hdr
        .ext_hdr
        .expect("final frag ACK has ext_hdr");
    assert_eq!(eh1.block_number, Some(1));
    assert_eq!(eh1.ack_bitfield, Some(0x01));
}

#[test]
fn s3_aps_frag_host_three_and_four_block_first_middle_last_reassembly() {
    let mut host = new_test_host();
    let src_short = 0x4101u16;
    let src_ieee = 0x0015_8D00_4101_0001u64;
    let t0 = 10_000_000u64;

    let mut fc = 1u32;
    for (run, total_blocks) in [(0u8, 3u8), (1u8, 4u8)] {
        let full_zcl: Vec<u8> = (0..(total_blocks as usize * 30))
            .map(|i| (i as u8).wrapping_mul(3) ^ (0x5A + run))
            .collect();
        let chunks: Vec<&[u8]> = full_zcl.chunks(30).collect();
        let aps_ctr = 0x71 + run;

        for (idx, chunk) in chunks.iter().enumerate() {
            let (frag, bnum) = if idx == 0 {
                (1u8, total_blocks)
            } else {
                (2u8, idx as u8)
            };
            let aps = build_frag_aps(1, 2, 0x0003, PROFILE_HA, aps_ctr, frag, bnum, chunk);
            let rx = build_device_nwk_data_spinel(
                src_short,
                src_ieee,
                COORD_SHORT,
                COORD_SHORT,
                fc,
                &aps,
            );
            fc += 1;
            let ev = host
                .handle_spinel_rx(&rx, t0 + (fc as u64) * 50_000)
                .expect("frag block");
            let _ = drain_tx(&mut host, t0 + (fc as u64) * 50_000);
            if idx + 1 < total_blocks as usize {
                assert_eq!(
                    ev,
                    HostEvent::ApsFragmentReceived {
                        src_addr: src_short,
                        aps_counter: aps_ctr,
                        block_number: idx as u8,
                        total_blocks,
                    }
                );
            } else {
                assert_eq!(
                    ev,
                    HostEvent::ZclFrame {
                        src_addr: src_short,
                        src_ep: 2,
                        cluster_id: 0x0003,
                        payload: full_zcl.clone(),
                    }
                );
            }
        }
    }
}

#[test]
fn s3_aps_frag_host_total_blocks_zero_rejected() {
    let mut host = new_test_host();
    let src_short = 0x4102u16;
    let src_ieee = 0x0015_8D00_4102_0001u64;
    let aps = build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x11, 1, 0, &[0xAA, 0xBB]);
    let rx = build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 1, &aps);
    let res = host.handle_spinel_rx(&rx, 10_000_000);
    assert!(
        res.is_err(),
        "§2.2.8.4.5.4: total_blocks=0 falls outside protocol bounds and MUST be rejected"
    );
}

#[test]
fn s3_aps_frag_host_total_blocks_one_edge_case() {
    let mut host = new_test_host();
    let src_short = 0x4103u16;
    let src_ieee = 0x0015_8D00_4103_0001u64;
    let payload = vec![0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01];
    let aps = build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x12, 1, 1, &payload);
    let rx = build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 1, &aps);
    let res = host.handle_spinel_rx(&rx, 10_000_000);
    assert!(
        !matches!(res, Ok(HostEvent::ApsFragmentReceived { .. })),
        "total_blocks=1 must either complete immediately or be rejected, never stall in ApsFragmentReceived"
    );
}

#[test]
fn s3_aps_frag_host_total_blocks_exceeds_max_rejected() {
    let mut host = new_test_host();
    let src_short = 0x4104u16;
    let src_ieee = 0x0015_8D00_4104_0001u64;

    for (fc, total) in [(1u32, 9u8), (2, 16), (3, 0xFF)] {
        let aps = build_frag_aps(
            1,
            1,
            0x0000,
            PROFILE_HA,
            0x20 + (fc as u8),
            1,
            total,
            &[0x01; 10],
        );
        let rx =
            build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, fc, &aps);
        assert!(
            host.handle_spinel_rx(&rx, 10_000_000).is_err(),
            "total_blocks={total} > max supported must be rejected cleanly"
        );
    }
}

#[test]
fn s3_aps_frag_host_out_of_order_block_1_before_block_0() {
    let mut host = new_test_host();
    let src_short = 0x4105u16;
    let src_ieee = 0x0015_8D00_4105_0001u64;
    let t0 = 10_000_000u64;

    let b0 = vec![0xAA; 20];
    let b1 = vec![0xBB; 20];

    let aps1 = build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x33, 2, 1, &b1);
    let rx1 = build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 1, &aps1);
    let res1 = host.handle_spinel_rx(&rx1, t0);
    assert!(
        res1.is_err() || matches!(res1, Ok(HostEvent::IgnoredMacFrame(_))),
        "for window=1, orphan block 1 before block 0 (no active transaction) must be rejected/ignored, got {res1:?}"
    );
    assert!(
        drain_tx(&mut host, t0)
            .iter()
            .all(|f| f.aps_hdr.frame_type != ApsFrameType::Ack),
        "rejected orphan block 1 must NOT emit APS ACK"
    );

    let aps0 = build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x33, 1, 2, &b0);
    let rx0 = build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 2, &aps0);
    assert!(matches!(
        host.handle_spinel_rx(&rx0, t0 + 50_000).expect("block 0"),
        HostEvent::ApsFragmentReceived {
            block_number: 0,
            total_blocks: 2,
            ..
        }
    ));
    let _ = drain_tx(&mut host, t0 + 50_000);
    let rx1b =
        build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 3, &aps1);
    let ev = host.handle_spinel_rx(&rx1b, t0 + 100_000).expect("block 1");
    let mut expected = b0;
    expected.extend_from_slice(&b1);
    assert_eq!(
        ev,
        HostEvent::ZclFrame {
            src_addr: src_short,
            src_ep: 1,
            cluster_id: 0x0000,
            payload: expected,
        }
    );
}

#[test]
fn s3_aps_frag_host_duplicate_block_does_not_corrupt_reassembly() {
    let mut host = new_test_host();
    let src_short = 0x4106u16;
    let src_ieee = 0x0015_8D00_4106_0001u64;
    let t0 = 10_000_000u64;

    let b0 = vec![0x11; 25];
    let b1 = vec![0x22; 25];

    let aps0 = build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x44, 1, 2, &b0);
    let rx0a =
        build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 1, &aps0);
    assert!(matches!(
        host.handle_spinel_rx(&rx0a, t0).expect("block 0 first"),
        HostEvent::ApsFragmentReceived {
            block_number: 0,
            ..
        }
    ));
    let _ = drain_tx(&mut host, t0);

    // Retransmission of block 0 (same APS counter, newer NWK FC)
    let rx0b =
        build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 2, &aps0);
    let _ = host
        .handle_spinel_rx(&rx0b, t0 + 100_000)
        .expect("duplicate block 0 handled");
    let acks: Vec<_> = drain_tx(&mut host, t0 + 100_000)
        .into_iter()
        .filter(|f| f.aps_hdr.frame_type == ApsFrameType::Ack)
        .collect();
    assert_eq!(
        acks.len(),
        1,
        "duplicate fragment block 0 must re-emit frag ACK"
    );

    let aps1 = build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x44, 2, 1, &b1);
    let rx1 = build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 3, &aps1);
    let ev = host.handle_spinel_rx(&rx1, t0 + 200_000).expect("block 1");
    let mut expected = b0;
    expected.extend_from_slice(&b1);
    assert_eq!(
        ev,
        HostEvent::ZclFrame {
            src_addr: src_short,
            src_ep: 1,
            cluster_id: 0x0000,
            payload: expected,
        }
    );
}

#[test]
fn s3_aps_frag_host_timeout_expiry_discards_stale_transaction() {
    let mut host = new_test_host();
    let src_short = 0x4107u16;
    let src_ieee = 0x0015_8D00_4107_0001u64;
    let t0 = 10_000_000u64;

    let aps0 = build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x55, 1, 2, &[0xDE; 20]);
    let rx0 = build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 1, &aps0);
    assert!(matches!(
        host.handle_spinel_rx(&rx0, t0).expect("block 0"),
        HostEvent::ApsFragmentReceived { .. }
    ));

    let aps1 = build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x55, 2, 1, &[0xAD; 20]);
    let rx1 = build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 2, &aps1);
    let res1 = host.handle_spinel_rx(&rx1, t0 + 9_000_000);
    assert!(
        res1.is_err() || matches!(res1, Ok(HostEvent::IgnoredMacFrame(_))),
        "block 1 arriving after 8s reassembly timeout must be rejected/ignored, got {res1:?}"
    );
}

#[test]
fn s3_aps_frag_host_oversize_reassembly_rejected() {
    let mut host = new_test_host();
    let src_short = 0x4108u16;
    let src_ieee = 0x0015_8D00_4108_0001u64;
    let t0 = 10_000_000u64;

    let mut rejected = false;
    for idx in 0u8..4 {
        let (frag, bnum) = if idx == 0 { (1, 4) } else { (2, idx) };
        let aps = build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x66, frag, bnum, &[0x55; 65]);
        let rx = build_device_nwk_data_spinel(
            src_short,
            src_ieee,
            COORD_SHORT,
            COORD_SHORT,
            (idx as u32) + 1,
            &aps,
        );
        if host
            .handle_spinel_rx(&rx, t0 + (idx as u64) * 10_000)
            .is_err()
        {
            rejected = true;
            break;
        }
    }
    assert!(
        rejected,
        "oversize (>230 B) fragmented reassembly MUST be rejected cleanly"
    );
}

#[test]
fn s3_aps_frag_host_block_number_out_of_range_rejected() {
    let mut host = new_test_host();
    let src_short = 0x4109u16;
    let src_ieee = 0x0015_8D00_4109_0001u64;
    let t0 = 10_000_000u64;

    let aps0 = build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x77, 1, 2, &[0x01; 16]);
    let rx0 = build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 1, &aps0);
    assert!(host.handle_spinel_rx(&rx0, t0).is_ok());

    let aps_oob = build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x77, 2, 2, &[0x02; 16]);
    let rx_oob =
        build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 2, &aps_oob);
    let res_oob = host.handle_spinel_rx(&rx_oob, t0 + 10_000);
    assert!(
        res_oob.is_err() || matches!(res_oob, Ok(HostEvent::IgnoredMacFrame(_))),
        "block_number >= total_blocks must be rejected/ignored, got {res_oob:?}"
    );

    let aps_zero = build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x77, 2, 0, &[0x03; 16]);
    let rx_zero =
        build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 3, &aps_zero);
    let res_zero = host.handle_spinel_rx(&rx_zero, t0 + 20_000);
    assert!(
        res_zero.is_err() || matches!(res_zero, Ok(HostEvent::IgnoredMacFrame(_))),
        "frag=2 with block_number=0 violates §2.2.5.1.8.2 and must be rejected/ignored, got {res_zero:?}"
    );
}

#[test]
fn s3_aps_frag_host_concurrent_transactions_isolated() {
    let mut host = new_test_host();
    let t0 = 10_000_000u64;
    let a_short = 0x4201u16;
    let a_ieee = 0x0015_8D00_4201_0001u64;
    let b_short = 0x4202u16;
    let b_ieee = 0x0015_8D00_4202_0002u64;

    let a0 = vec![0xA0; 15];
    let a1 = vec![0xA1; 15];
    let b0 = vec![0xB0; 18];
    let b1 = vec![0xB1; 18];

    let rx_a0 = build_device_nwk_data_spinel(
        a_short,
        a_ieee,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x80, 1, 2, &a0),
    );
    let rx_b0 = build_device_nwk_data_spinel(
        b_short,
        b_ieee,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x80, 1, 2, &b0),
    );
    let rx_a1 = build_device_nwk_data_spinel(
        a_short,
        a_ieee,
        COORD_SHORT,
        COORD_SHORT,
        2,
        &build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x80, 2, 1, &a1),
    );
    let rx_b1 = build_device_nwk_data_spinel(
        b_short,
        b_ieee,
        COORD_SHORT,
        COORD_SHORT,
        2,
        &build_frag_aps(1, 1, 0x0000, PROFILE_HA, 0x80, 2, 1, &b1),
    );

    assert!(matches!(
        host.handle_spinel_rx(&rx_a0, t0).expect("a0"),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x4201,
            ..
        }
    ));
    assert!(matches!(
        host.handle_spinel_rx(&rx_b0, t0 + 10_000).expect("b0"),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x4202,
            ..
        }
    ));

    let ev_a = host.handle_spinel_rx(&rx_a1, t0 + 20_000).expect("a1");
    let mut exp_a = a0;
    exp_a.extend_from_slice(&a1);
    assert_eq!(
        ev_a,
        HostEvent::ZclFrame {
            src_addr: a_short,
            src_ep: 1,
            cluster_id: 0x0000,
            payload: exp_a,
        }
    );

    let ev_b = host.handle_spinel_rx(&rx_b1, t0 + 30_000).expect("b1");
    let mut exp_b = b0;
    exp_b.extend_from_slice(&b1);
    assert_eq!(
        ev_b,
        HostEvent::ZclFrame {
            src_addr: b_short,
            src_ep: 1,
            cluster_id: 0x0000,
            payload: exp_b,
        }
    );
}

#[test]
fn s3_aps_frag_host_ext_hdr_frag_0_delivered_as_normal_unfragmented() {
    // Table 2-22: extended_header=1 with fragmentation=0 means "Transmission is not fragmented."
    let mut host = new_test_host();
    let src_short = 0x4210u16;
    let src_ieee = 0x0015_8D00_4210_0001u64;
    let mut hdr = ApsHeader::unicast_ha(1, 1, 0x0000, 0x91, true);
    hdr.extended_header = true;
    hdr.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 0,
        block_number: None,
        ack_bitfield: None,
    });
    let mut aps = hdr.encode();
    let payload = vec![0x18, 0x01, 0x00, 0x04, 0x00];
    aps.extend_from_slice(&payload);
    let rx = build_device_nwk_data_spinel(src_short, src_ieee, COORD_SHORT, COORD_SHORT, 1, &aps);
    let ev = host
        .handle_spinel_rx(&rx, 10_000_000)
        .expect("frag=0 normal");
    assert_eq!(
        ev,
        HostEvent::ZclFrame {
            src_addr: src_short,
            src_ep: 1,
            cluster_id: 0x0000,
            payload,
        }
    );
}

// ============================================================================
// SECTION 4: ZDO DISCOVERY & DESCRIPTORS (§2.4.3–§2.4.4)
// ============================================================================

#[test]
fn s4_zdo_nwk_addr_req_single_self_known_unknown_and_invalid_req_type() {
    let mut host = new_test_host();
    let req_short = 0x5001u16;
    let req_ieee = 0x0015_8D00_5001_0001u64;
    let peer_short = 0x5002u16;
    let peer_ieee = 0x0015_8D00_5002_0002u64;
    host.import_backup_device(peer_short, peer_ieee, None);
    assert!(host.mark_backup_end_device(peer_short, false));

    // 1. Coordinator's own IEEE, single response (request_type=0)
    let req = NwkAddrReq {
        tsn: 0x11,
        ieee_addr: COORD_IEEE,
        request_type: 0,
        start_index: 0,
    };
    let (_, replies) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        1,
        1,
        ZDO_NWK_ADDR_REQ,
        &req.encode(),
        10_000_000,
    );
    let rsp_frame = replies
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
        .expect("NWK_addr_rsp emitted");
    assert_eq!(rsp_frame.aps_payload.len(), 12);
    let rsp = AddrRsp::parse(&rsp_frame.aps_payload).expect("AddrRsp parses");
    assert_eq!(rsp.tsn, 0x11);
    assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp.ieee_addr, COORD_IEEE);
    assert_eq!(rsp.nwk_addr, COORD_SHORT);
    assert_eq!(rsp.extended, None);

    // 2. Known registered device IEEE
    let req2 = NwkAddrReq {
        tsn: 0x12,
        ieee_addr: peer_ieee,
        request_type: 0,
        start_index: 0,
    };
    let (_, replies2) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        2,
        2,
        ZDO_NWK_ADDR_REQ,
        &req2.encode(),
        11_000_000,
    );
    let rsp2 = AddrRsp::parse(
        &replies2
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
            .expect("peer NWK_addr_rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp2.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp2.ieee_addr, peer_ieee);
    assert_eq!(rsp2.nwk_addr, peer_short);

    // 3. Unknown IEEE (unicast) -> DEVICE_NOT_FOUND (0x81)
    let req3 = NwkAddrReq {
        tsn: 0x13,
        ieee_addr: 0xDEAD_BEEF_CAFE_BABE,
        request_type: 0,
        start_index: 0,
    };
    let (_, replies3) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        3,
        3,
        ZDO_NWK_ADDR_REQ,
        &req3.encode(),
        12_000_000,
    );
    let rsp3 = AddrRsp::parse(
        &replies3
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
            .expect("not found NWK_addr_rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp3.status, ZDO_STATUS_DEVICE_NOT_FOUND);

    // 4. Unknown IEEE (broadcast) -> MUST suppress response (§2.4.3.1.1.2)
    let req4 = NwkAddrReq {
        tsn: 0x14,
        ieee_addr: 0xDEAD_BEEF_CAFE_BABE,
        request_type: 0,
        start_index: 0,
    };
    let (_, replies4) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        NWK_BCAST_RX_ON,
        4,
        4,
        ZDO_NWK_ADDR_REQ,
        &req4.encode(),
        13_000_000,
    );
    assert!(
        replies4
            .iter()
            .all(|f| f.aps_hdr.cluster_id != Some(ZDO_NWK_ADDR_RSP)),
        "broadcast NWK_addr_req for unknown IEEE MUST NOT reply"
    );

    // 5. Invalid RequestType (0x02) -> INV_REQUESTTYPE (0x80)
    let req5 = NwkAddrReq {
        tsn: 0x15,
        ieee_addr: COORD_IEEE,
        request_type: 0x02,
        start_index: 0,
    };
    let (_, replies5) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        5,
        5,
        ZDO_NWK_ADDR_REQ,
        &req5.encode(),
        14_000_000,
    );
    let rsp5 = AddrRsp::parse(
        &replies5
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
            .expect("inv req type rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp5.status, ZDO_STATUS_INV_REQUESTTYPE);
}

#[test]
fn s4_zdo_nwk_addr_req_broadcast_for_self_replies_unicast() {
    let mut host = new_test_host();
    let req_short = 0x5010u16;
    let req_ieee = 0x0015_8D00_5010_0001u64;

    let req = NwkAddrReq {
        tsn: 0x1A,
        ieee_addr: COORD_IEEE,
        request_type: 0,
        start_index: 0,
    };
    let (_, replies) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        NWK_BCAST_RX_ON,
        1,
        1,
        ZDO_NWK_ADDR_REQ,
        &req.encode(),
        10_000_000,
    );
    let f = replies
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
        .expect("broadcast NWK_addr_req for coordinator IEEE MUST reply unicast");
    assert_eq!(f.nwk_hdr.dst_addr, req_short);
    let rsp = AddrRsp::parse(&f.aps_payload).expect("parse");
    assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp.nwk_addr, COORD_SHORT);
}

#[test]
fn s4_zdo_nwk_addr_req_extended_empty_and_paginated_start_index() {
    let mut host = new_test_host();
    let req_short = 0x5100u16;
    let req_ieee = 0x0015_8D00_5100_0001u64;

    // 1. Extended request with 0 associated devices:
    // Table 2-87 (p. 173): NumAssocDev = 0, StartIndex & NWKAddrAssocDevList SHALL NOT be included!
    let req0 = NwkAddrReq {
        tsn: 0x21,
        ieee_addr: COORD_IEEE,
        request_type: 1,
        start_index: 0,
    };
    let (_, replies0) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        1,
        1,
        ZDO_NWK_ADDR_REQ,
        &req0.encode(),
        10_000_000,
    );
    let frame0 = replies0
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
        .expect("extended empty NWK_addr_rsp");
    assert_eq!(
        frame0.aps_payload.len(),
        13,
        "Table 2-87 (p. 173): extended response with 0 associated devices MUST include NumAssocDev=0 and OMIT StartIndex (13 bytes total)"
    );
    assert_eq!(frame0.aps_payload[12], 0);

    // 2. Add 4 associated End Device children (§2.4.3.1.1.2) and paginate StartIndex = 0, 2, 99
    for i in 0u16..4 {
        let s = 0x5200 + i;
        let e = 0x0015_8D00_5200_0000 + (i as u64);
        host.import_backup_device(s, e, None);
        assert!(host.mark_backup_end_device(s, false));
    }

    let req_s0 = NwkAddrReq {
        tsn: 0x22,
        ieee_addr: COORD_IEEE,
        request_type: 1,
        start_index: 0,
    };
    let (_, rep_s0) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        2,
        2,
        ZDO_NWK_ADDR_REQ,
        &req_s0.encode(),
        11_000_000,
    );
    let rsp_s0 = AddrRsp::parse(
        &rep_s0
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
            .expect("s0 rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp_s0.status, ZDO_STATUS_SUCCESS);
    let (num0, start0, list0) = rsp_s0.extended.expect("extended fields present");
    assert_eq!(num0, 4);
    assert_eq!(start0, 0);
    assert_eq!(list0.len(), 4);

    // Mid StartIndex = 2
    let req_s2 = NwkAddrReq {
        tsn: 0x23,
        ieee_addr: COORD_IEEE,
        request_type: 1,
        start_index: 2,
    };
    let (_, rep_s2) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        3,
        3,
        ZDO_NWK_ADDR_REQ,
        &req_s2.encode(),
        12_000_000,
    );
    let rsp_s2 = AddrRsp::parse(
        &rep_s2
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
            .expect("s2 rsp")
            .aps_payload,
    )
    .expect("parse");
    // Table 2-87 (p. 173): NumAssocDev = "Count of the number of 16-bit short addresses to follow."
    let (num2, start2, list2) = rsp_s2.extended.expect("extended fields");
    assert_eq!(num2, 2);
    assert_eq!(start2, 2);
    assert_eq!(list2.len(), 2);
    assert_eq!(list2, list0[2..]);

    // Out-of-range StartIndex = 99 -> 0 addresses follow
    let req_oob = NwkAddrReq {
        tsn: 0x24,
        ieee_addr: COORD_IEEE,
        request_type: 1,
        start_index: 99,
    };
    let (_, rep_oob) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        4,
        4,
        ZDO_NWK_ADDR_REQ,
        &req_oob.encode(),
        13_000_000,
    );
    let rsp_oob = AddrRsp::parse(
        &rep_oob
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
            .expect("oob rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp_oob.status, ZDO_STATUS_SUCCESS);
    if let Some((num_oob, _start_oob, list_oob)) = rsp_oob.extended {
        assert_eq!(num_oob, 0);
        assert!(list_oob.is_empty());
    }
}

#[test]
fn s4_zdo_ieee_addr_req_single_extended_start_index_and_errors() {
    let mut host = new_test_host();
    let req_short = 0x5300u16;
    let req_ieee = 0x0015_8D00_5300_0001u64;

    // 1. Self single
    let req0 = IeeeAddrReq {
        tsn: 0x31,
        nwk_addr_of_interest: COORD_SHORT,
        request_type: 0,
        start_index: 0,
    };
    let (_, rep0) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        1,
        1,
        ZDO_IEEE_ADDR_REQ,
        &req0.encode(),
        10_000_000,
    );
    let f0 = rep0
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_IEEE_ADDR_RSP))
        .expect("IEEE_addr_rsp");
    assert_eq!(f0.aps_payload.len(), 12);
    let rsp0 = AddrRsp::parse(&f0.aps_payload).expect("parse");
    assert_eq!(rsp0.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp0.ieee_addr, COORD_IEEE);
    assert_eq!(rsp0.nwk_addr, COORD_SHORT);

    // 2. Extended with 0 associated devices -> 13 bytes (NumAssocDev=0, StartIndex omitted)
    let req_ext_empty = IeeeAddrReq {
        tsn: 0x32,
        nwk_addr_of_interest: COORD_SHORT,
        request_type: 1,
        start_index: 0,
    };
    let (_, rep_ee) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        2,
        2,
        ZDO_IEEE_ADDR_REQ,
        &req_ext_empty.encode(),
        11_000_000,
    );
    let f_ee = rep_ee
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_IEEE_ADDR_RSP))
        .expect("extended empty IEEE_addr_rsp");
    assert_eq!(
        f_ee.aps_payload.len(),
        13,
        "Table 2-88 (p. 174): extended IEEE_addr_rsp with 0 assoc devs MUST be 13 bytes"
    );
    assert_eq!(f_ee.aps_payload[12], 0);

    // 3. Unknown short addr -> DEVICE_NOT_FOUND
    let req_nf = IeeeAddrReq {
        tsn: 0x33,
        nwk_addr_of_interest: 0x9999,
        request_type: 0,
        start_index: 0,
    };
    let (_, rep_nf) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        3,
        3,
        ZDO_IEEE_ADDR_REQ,
        &req_nf.encode(),
        12_000_000,
    );
    let rsp_nf = AddrRsp::parse(
        &rep_nf
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_IEEE_ADDR_RSP))
            .expect("not found rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp_nf.status, ZDO_STATUS_DEVICE_NOT_FOUND);

    // 4. Broadcast for unknown short addr -> MUST suppress reply
    let req_bcast_nf = IeeeAddrReq {
        tsn: 0x34,
        nwk_addr_of_interest: 0x9999,
        request_type: 0,
        start_index: 0,
    };
    let (_, rep_bnf) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        NWK_BCAST_RX_ON,
        4,
        4,
        ZDO_IEEE_ADDR_REQ,
        &req_bcast_nf.encode(),
        12_500_000,
    );
    assert!(rep_bnf
        .iter()
        .all(|f| f.aps_hdr.cluster_id != Some(ZDO_IEEE_ADDR_RSP)));

    // 5. Invalid request_type = 0x05 -> INV_REQUESTTYPE
    let req_inv = IeeeAddrReq {
        tsn: 0x35,
        nwk_addr_of_interest: COORD_SHORT,
        request_type: 0x05,
        start_index: 0,
    };
    let (_, rep_inv) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        5,
        5,
        ZDO_IEEE_ADDR_REQ,
        &req_inv.encode(),
        13_000_000,
    );
    let rsp_inv = AddrRsp::parse(
        &rep_inv
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_IEEE_ADDR_RSP))
            .expect("inv req type rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp_inv.status, ZDO_STATUS_INV_REQUESTTYPE);
}

#[test]
fn s4_zdo_node_desc_req_self_and_unknown_nwk_addr() {
    let mut host = new_test_host();
    let req_short = 0x5400u16;
    let req_ieee = 0x0015_8D00_5400_0001u64;

    let (_, replies) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        1,
        1,
        ZDO_NODE_DESC_REQ,
        &build_node_desc_req(0x41, COORD_SHORT),
        10_000_000,
    );
    let f = replies
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NODE_DESC_RSP))
        .expect("Node_Desc_rsp");
    let rsp = NodeDescRsp::parse(&f.aps_payload).expect("NodeDescRsp parses");
    assert_eq!(rsp.tsn, 0x41);
    assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp.nwk_addr_of_interest, COORD_SHORT);
    assert_eq!(
        rsp.descriptor.logical_type(),
        0,
        "coordinator logical_type MUST be 0"
    );
    assert_ne!(
        rsp.descriptor.aps_flags_and_band & 0x40,
        0,
        "2.4 GHz band bit MUST be set"
    );
    assert_ne!(
        rsp.descriptor.server_mask & 0x0001,
        0,
        "Primary Trust Center bit MUST be set"
    );
    assert_ne!(
        rsp.descriptor.server_mask & 0x0040,
        0,
        "Network Manager bit MUST be set"
    );

    // Unknown NWKAddrOfInterest -> DEVICE_NOT_FOUND (4 bytes, no descriptor)
    let (_, replies_nf) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        2,
        2,
        ZDO_NODE_DESC_REQ,
        &build_node_desc_req(0x42, 0x7777),
        11_000_000,
    );
    let f_nf = replies_nf
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NODE_DESC_RSP))
        .expect("Node_Desc_rsp not found");
    assert_eq!(f_nf.aps_payload.len(), 4);
    let rsp_nf = NodeDescRsp::parse(&f_nf.aps_payload).expect("parse");
    assert_eq!(rsp_nf.tsn, 0x42);
    assert_eq!(rsp_nf.status, ZDO_STATUS_DEVICE_NOT_FOUND);
    assert_eq!(rsp_nf.nwk_addr_of_interest, 0x7777);
}

#[test]
fn s4_zdo_power_desc_req_self_and_unknown_nwk_addr() {
    let mut host = new_test_host();
    let req_short = 0x5500u16;
    let req_ieee = 0x0015_8D00_5500_0001u64;

    let (_, replies) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        1,
        1,
        ZDO_POWER_DESC_REQ,
        &build_power_desc_req(0x51, COORD_SHORT),
        10_000_000,
    );
    let f = replies
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_POWER_DESC_RSP))
        .expect("Power_Desc_rsp");
    assert_eq!(f.aps_payload.len(), 6);
    let rsp = PowerDescRsp::parse(&f.aps_payload).expect("parse");
    assert_eq!(rsp.tsn, 0x51);
    assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp.nwk_addr_of_interest, COORD_SHORT);
    assert_eq!(rsp.power_descriptor, COORDINATOR_POWER_DESC);

    let (_, replies_nf) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        2,
        2,
        ZDO_POWER_DESC_REQ,
        &build_power_desc_req(0x52, 0x8888),
        11_000_000,
    );
    let f_nf = replies_nf
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_POWER_DESC_RSP))
        .expect("Power_Desc_rsp not found");
    assert_eq!(f_nf.aps_payload.len(), 4);
    let rsp_nf = PowerDescRsp::parse(&f_nf.aps_payload).expect("parse");
    assert_eq!(rsp_nf.status, ZDO_STATUS_DEVICE_NOT_FOUND);
}

#[test]
fn s4_zdo_simple_desc_req_valid_unregistered_invalid_ep_and_unknown_addr() {
    let mut host = new_test_host();
    host.register_local_endpoint(LocalEndpointDesc {
        endpoint: 10,
        profile_id: PROFILE_HA,
        device_id: 0x0100,
        device_version: 1,
        in_clusters: vec![0x0000, CLUSTER_ON_OFF],
        out_clusters: vec![CLUSTER_LEVEL_CONTROL],
    });
    let req_short = 0x5600u16;
    let req_ieee = 0x0015_8D00_5600_0001u64;

    // 1. Registered custom EP 10 -> SUCCESS
    let (_, rep1) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        1,
        1,
        ZDO_SIMPLE_DESC_REQ,
        &build_simple_desc_req(0x61, COORD_SHORT, 10),
        10_000_000,
    );
    let rsp1 = SimpleDescRsp::parse(
        &rep1
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_SIMPLE_DESC_RSP))
            .expect("Simple_Desc_rsp ep10")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp1.tsn, 0x61);
    assert_eq!(rsp1.status, ZDO_STATUS_SUCCESS);
    let sd = rsp1.descriptor.expect("descriptor present");
    assert_eq!(sd.endpoint, 10);
    assert_eq!(sd.profile_id, PROFILE_HA);
    assert_eq!(sd.device_id, 0x0100);
    assert_eq!(sd.in_clusters, vec![0x0000, CLUSTER_ON_OFF]);
    assert_eq!(sd.out_clusters, vec![CLUSTER_LEVEL_CONTROL]);

    // 2. Unregistered valid EP (42) -> NOT_ACTIVE (0x83), Length=0
    let (_, rep2) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        2,
        2,
        ZDO_SIMPLE_DESC_REQ,
        &build_simple_desc_req(0x62, COORD_SHORT, 42),
        11_000_000,
    );
    let rsp2 = SimpleDescRsp::parse(
        &rep2
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_SIMPLE_DESC_RSP))
            .expect("Simple_Desc_rsp ep42")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp2.status, ZDO_STATUS_NOT_ACTIVE);
    assert!(rsp2.descriptor.is_none());

    // 3. Invalid EPs: 0x00 and 0xFF -> INVALID_EP (0x82) per Table 2-48 & §2.4.4.2.5.1
    for (idx, bad_ep) in [0x00u8, 0xFF].into_iter().enumerate() {
        let fc = 3 + idx as u32;
        let (_, rep_bad) = send_zdo_and_collect_replies(
            &mut host,
            req_short,
            req_ieee,
            COORD_SHORT,
            fc,
            fc as u8,
            ZDO_SIMPLE_DESC_REQ,
            &build_simple_desc_req(0x63 + idx as u8, COORD_SHORT, bad_ep),
            12_000_000 + (idx as u64) * 100_000,
        );
        let rsp_bad = SimpleDescRsp::parse(
            &rep_bad
                .iter()
                .find(|f| f.aps_hdr.cluster_id == Some(ZDO_SIMPLE_DESC_RSP))
                .expect("Simple_Desc_rsp bad_ep")
                .aps_payload,
        )
        .expect("parse");
        assert_eq!(
            rsp_bad.status, ZDO_STATUS_INVALID_EP,
            "EP 0x{bad_ep:02X} MUST return INVALID_EP (0x82)"
        );
        assert!(rsp_bad.descriptor.is_none());
    }

    // 4. Unknown NWKAddrOfInterest -> DEVICE_NOT_FOUND
    let (_, rep_nf) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        10,
        10,
        ZDO_SIMPLE_DESC_REQ,
        &build_simple_desc_req(0x69, 0x6666, 1),
        13_000_000,
    );
    let rsp_nf = SimpleDescRsp::parse(
        &rep_nf
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_SIMPLE_DESC_RSP))
            .expect("Simple_Desc_rsp not found")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp_nf.status, ZDO_STATUS_DEVICE_NOT_FOUND);
}

#[test]
fn s4_zdo_active_ep_req_dynamic_endpoints_and_unknown_addr() {
    let mut host = new_test_host();
    host.register_local_endpoint(LocalEndpointDesc {
        endpoint: 1,
        profile_id: PROFILE_HA,
        device_id: 0x0005,
        device_version: 0,
        in_clusters: vec![0x0000],
        out_clusters: vec![CLUSTER_ON_OFF],
    });
    host.register_local_endpoint(LocalEndpointDesc {
        endpoint: 242,
        profile_id: 0xA1E0,
        device_id: 0x0061,
        device_version: 0,
        in_clusters: vec![0x0021],
        out_clusters: vec![0x0021],
    });
    let req_short = 0x5700u16;
    let req_ieee = 0x0015_8D00_5700_0001u64;

    let (_, rep1) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        1,
        1,
        ZDO_ACTIVE_EP_REQ,
        &build_active_ep_req(0x71, COORD_SHORT),
        10_000_000,
    );
    let rsp1 = ActiveEpRsp::parse(
        &rep1
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_ACTIVE_EP_RSP))
            .expect("Active_EP_rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp1.tsn, 0x71);
    assert_eq!(rsp1.status, ZDO_STATUS_SUCCESS);
    assert!(rsp1.active_endpoints.contains(&1));
    assert!(rsp1.active_endpoints.contains(&242));

    assert!(host.unregister_local_endpoint(242));
    let (_, rep2) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        2,
        2,
        ZDO_ACTIVE_EP_REQ,
        &build_active_ep_req(0x72, COORD_SHORT),
        11_000_000,
    );
    let rsp2 = ActiveEpRsp::parse(
        &rep2
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_ACTIVE_EP_RSP))
            .expect("Active_EP_rsp 2")
            .aps_payload,
    )
    .expect("parse");
    assert!(!rsp2.active_endpoints.contains(&242));

    let (_, rep_nf) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        3,
        3,
        ZDO_ACTIVE_EP_REQ,
        &build_active_ep_req(0x73, 0x4444),
        12_000_000,
    );
    let rsp_nf = ActiveEpRsp::parse(
        &rep_nf
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_ACTIVE_EP_RSP))
            .expect("Active_EP_rsp not found")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp_nf.status, ZDO_STATUS_DEVICE_NOT_FOUND);
}

#[test]
fn s4_zdo_match_desc_req_unicast_vs_broadcast_empty_suppression() {
    let mut host = new_test_host();
    host.register_local_endpoint(LocalEndpointDesc {
        endpoint: 1,
        profile_id: PROFILE_HA,
        device_id: 0x0005,
        device_version: 0,
        in_clusters: vec![0x0000, 0x0019],
        out_clusters: vec![CLUSTER_ON_OFF],
    });
    let req_short = 0x5800u16;
    let req_ieee = 0x0015_8D00_5800_0001u64;

    // 1. Unicast matching in_cluster 0x0019 -> SUCCESS with EP 1
    let req_match = MatchDescReq {
        tsn: 0x81,
        nwk_addr_of_interest: COORD_SHORT,
        profile_id: PROFILE_HA,
        in_clusters: vec![0x0019],
        out_clusters: vec![],
    };
    let (_, rep1) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        1,
        1,
        ZDO_MATCH_DESC_REQ,
        &req_match.encode(),
        10_000_000,
    );
    let rsp1 = MatchDescRsp::parse(
        &rep1
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MATCH_DESC_RSP))
            .expect("Match_Desc_rsp match")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp1.tsn, 0x81);
    assert_eq!(rsp1.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp1.match_list, vec![1]);

    // 2. Unicast with NO match -> MUST reply with SUCCESS and empty match_list (§2.4.4.2.7.1)
    let req_nomatch = MatchDescReq {
        tsn: 0x82,
        nwk_addr_of_interest: COORD_SHORT,
        profile_id: PROFILE_HA,
        in_clusters: vec![0xFC00],
        out_clusters: vec![],
    };
    let (_, rep2) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        2,
        2,
        ZDO_MATCH_DESC_REQ,
        &req_nomatch.encode(),
        11_000_000,
    );
    let rsp2 = MatchDescRsp::parse(
        &rep2
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MATCH_DESC_RSP))
            .expect("unicast empty Match_Desc_rsp MUST be sent")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp2.status, ZDO_STATUS_SUCCESS);
    assert!(rsp2.match_list.is_empty());

    // 3. Broadcast with NO match -> MUST suppress response (§2.4.4.2.7.1)!
    let req_bcast_empty = MatchDescReq {
        tsn: 0x83,
        nwk_addr_of_interest: NWK_BCAST_RX_ON,
        profile_id: PROFILE_HA,
        in_clusters: vec![0xFC00],
        out_clusters: vec![],
    };
    let (_, rep3) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        NWK_BCAST_RX_ON,
        3,
        3,
        ZDO_MATCH_DESC_REQ,
        &req_bcast_empty.encode(),
        12_000_000,
    );
    assert!(
        rep3.iter()
            .all(|f| f.aps_hdr.cluster_id != Some(ZDO_MATCH_DESC_RSP)),
        "§2.4.4.2.7.1: broadcast Match_Desc_req with 0 matches MUST NOT send Match_Desc_rsp"
    );

    // 4. Broadcast WITH match -> MUST unicast Match_Desc_rsp
    let req_bcast_hit = MatchDescReq {
        tsn: 0x84,
        nwk_addr_of_interest: NWK_BCAST_RX_ON,
        profile_id: PROFILE_HA,
        in_clusters: vec![],
        out_clusters: vec![CLUSTER_ON_OFF],
    };
    let (_, rep4) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        NWK_BCAST_RX_ON,
        4,
        4,
        ZDO_MATCH_DESC_REQ,
        &req_bcast_hit.encode(),
        13_000_000,
    );
    let f4 = rep4
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MATCH_DESC_RSP))
        .expect("broadcast Match_Desc_req with hit MUST reply");
    assert_eq!(f4.nwk_hdr.dst_addr, req_short);
    let rsp4 = MatchDescRsp::parse(&f4.aps_payload).expect("parse");
    assert_eq!(rsp4.match_list, vec![1]);
}

#[test]
fn s4_zdo_match_desc_req_deduplicates_ep_when_both_in_and_out_match() {
    // §2.4.4.2.7.1 step 3b (p. 182): "add the endpoint once to MatchList"
    let mut host = new_test_host();
    host.register_local_endpoint(LocalEndpointDesc {
        endpoint: 5,
        profile_id: PROFILE_HA,
        device_id: 0x0005,
        device_version: 0,
        in_clusters: vec![0x0000, 0x0019],
        out_clusters: vec![CLUSTER_ON_OFF, CLUSTER_LEVEL_CONTROL],
    });
    let req = MatchDescReq {
        tsn: 0x8A,
        nwk_addr_of_interest: COORD_SHORT,
        profile_id: PROFILE_HA,
        in_clusters: vec![0x0019],
        out_clusters: vec![CLUSTER_ON_OFF],
    };
    let (_, rep) = send_zdo_and_collect_replies(
        &mut host,
        0x5810,
        0x0015_8D00_5810_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_MATCH_DESC_REQ,
        &req.encode(),
        10_000_000,
    );
    let rsp = MatchDescRsp::parse(
        &rep.iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MATCH_DESC_RSP))
            .expect("Match_Desc_rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp.match_list, vec![5], "EP 5 must appear only ONCE");
}

#[test]
fn s4_zdo_match_desc_req_wildcard_profile_0xffff_matches_any_profile() {
    // §2.4.4.2.7.2 step 1 (p. 183): "If the profile identifiers do not match and the ProfileID
    // is not 0xffff, the device SHALL note the match as unsuccessful" -> 0xFFFF is wildcard!
    let mut host = new_test_host();
    host.register_local_endpoint(LocalEndpointDesc {
        endpoint: 7,
        profile_id: PROFILE_HA,
        device_id: 0x0005,
        device_version: 0,
        in_clusters: vec![0x0019],
        out_clusters: vec![],
    });
    let req = MatchDescReq {
        tsn: 0x8B,
        nwk_addr_of_interest: COORD_SHORT,
        profile_id: 0xFFFF,
        in_clusters: vec![0x0019],
        out_clusters: vec![],
    };
    let (_, rep) = send_zdo_and_collect_replies(
        &mut host,
        0x5811,
        0x0015_8D00_5811_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_MATCH_DESC_REQ,
        &req.encode(),
        10_000_000,
    );
    let rsp = MatchDescRsp::parse(
        &rep.iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MATCH_DESC_RSP))
            .expect("Match_Desc_rsp for wildcard 0xFFFF")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(
        rsp.match_list,
        vec![7],
        "§2.4.4.2.7.2: ProfileID 0xFFFF MUST wildcard-match EP 7"
    );
}

#[test]
fn s4_zdo_device_annce_roaming_short_addr_update_and_tclk_preservation() {
    let mut host = new_test_host();
    let dev_ieee = 0x0015_8D00_6001_0001u64;
    let custom_tclk = [0x99u8; 16];
    let old_short = 0x6001u16;
    let new_short = 0x6099u16;

    host.import_backup_device(old_short, dev_ieee, Some(custom_tclk));
    assert_eq!(host.ieee_to_short(dev_ieee), Some(old_short));
    assert!(host.has_verified_tclk(dev_ieee));
    assert_eq!(host.device_link_key(dev_ieee), custom_tclk);

    announce_device(&mut host, new_short, dev_ieee, 0x8E, 1, 1, 10_000_000);

    assert_eq!(host.ieee_to_short(dev_ieee), Some(new_short));
    assert_eq!(host.short_to_ieee(new_short), Some(dev_ieee));
    assert_eq!(
        host.short_to_ieee(old_short),
        None,
        "old short address mapping must be cleared after roaming"
    );
    assert!(
        host.has_verified_tclk(dev_ieee),
        "verified TCLK MUST be preserved across Device_annce roaming"
    );
    assert_eq!(host.device_link_key(dev_ieee), custom_tclk);
}

#[test]
fn s4_zdo_device_annce_short_addr_reassignment_preserves_other_tclk() {
    let mut host = new_test_host();
    let ieee_a = 0x0015_8D00_6010_0001u64;
    let ieee_b = 0x0015_8D00_6010_0002u64;
    let ieee_c = 0x0015_8D00_6010_0003u64;
    let tclk_a = [0xAAu8; 16];
    let tclk_b = [0xBBu8; 16];
    host.import_backup_device(0x6010, ieee_a, Some(tclk_a));
    host.import_backup_device(0x6011, ieee_b, Some(tclk_b));
    host.import_backup_device(0x6012, ieee_c, None);

    // S11-2 anti-spoofing: Device B cannot displace Device A's short address while A has a
    // verified TCLK -- Device_annce is ignored and both TCLKS & A's binding are preserved.
    let annce_spoof = DeviceAnnce {
        tsn: 1,
        nwk_addr: 0x6010,
        ieee_addr: ieee_b,
        capability: 0x8E,
    };
    let aps_spoof = build_zdo_req_aps(
        ApsDeliveryMode::Broadcast,
        ZDO_DEVICE_ANNCE,
        1,
        false,
        &annce_spoof.encode(),
    );
    let rx_spoof =
        build_device_nwk_data_spinel(0x6010, ieee_b, NWK_BCAST_RX_ON, 0xFFFF, 1, &aps_spoof);
    let ev = host
        .handle_spinel_rx(&rx_spoof, 10_000_000)
        .expect("Device_annce handled");
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
    assert_eq!(host.short_to_ieee(0x6010), Some(ieee_a));
    assert_eq!(host.device_link_key(ieee_a), tclk_a);
    assert_eq!(host.device_link_key(ieee_b), tclk_b);

    // When permit_join is open and the previous owner (ieee_c) has NO verified TCLK,
    // legitimate short-address reassignment succeeds and preserves B's TCLK and A's TCLK.
    host.permit_join(60, 10_000_000);
    announce_device(&mut host, 0x6012, ieee_b, 0x8E, 2, 2, 10_100_000);
    assert_eq!(host.short_to_ieee(0x6012), Some(ieee_b));
    assert_eq!(host.ieee_to_short(ieee_b), Some(0x6012));
    assert_eq!(host.device_link_key(ieee_b), tclk_b);
    assert_eq!(host.device_link_key(ieee_a), tclk_a);
}

#[test]
fn s4_zdo_parent_annce_keepalive_retains_and_replies_vs_stale_child_eviction() {
    let mut host = new_test_host();
    let router_short = 0x6100u16;
    let router_ieee = 0x0015_8D00_6100_0001u64;
    let child_alive_short = 0x6101u16;
    let child_alive_ieee = 0x0015_8D00_6101_0001u64;
    let child_stale_short = 0x6102u16;
    let child_stale_ieee = 0x0015_8D00_6102_0002u64;

    host.import_backup_device(child_alive_short, child_alive_ieee, None);
    assert!(host.mark_backup_end_device(child_alive_short, false));
    host.import_backup_device(child_stale_short, child_stale_ieee, None);
    assert!(host.mark_backup_end_device(child_stale_short, false));

    // Send a frame from child_alive so keepalive_received becomes TRUE; leave child_stale silent
    let alive_aps = build_report_on_off_aps(1, false, true);
    let alive_rx = build_device_nwk_data_spinel(
        child_alive_short,
        child_alive_ieee,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &alive_aps,
    );
    let _ = host
        .handle_spinel_rx(&alive_rx, 10_000_000)
        .expect("alive child frame");

    let pa = ParentAnnce {
        tsn: 0x91,
        children: vec![child_alive_ieee, child_stale_ieee],
    };
    let (_, replies) = send_zdo_and_collect_replies(
        &mut host,
        router_short,
        router_ieee,
        NWK_BCAST_ROUTERS,
        1,
        1,
        ZDO_PARENT_ANNCE,
        &pa.encode(),
        11_000_000,
    );

    let f = replies
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_PARENT_ANNCE_RSP))
        .expect("Parent_annce_rsp emitted for kept child");
    assert_eq!(f.nwk_hdr.dst_addr, router_short);
    let rsp = ParentAnnceRsp::parse(&f.aps_payload).expect("ParentAnnceRsp parses");
    assert_eq!(rsp.tsn, 0x91);
    assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp.children, vec![child_alive_ieee]);

    assert!(host.neighbors().get(child_alive_short).is_some());
    assert!(
        host.neighbors().get(child_stale_short).is_none(),
        "§2.4.4.2.22.1: stale child with keepalive=FALSE MUST be evicted on Parent_annce"
    );

    // Second Parent_annce with only an unknown child -> NO Parent_annce_rsp emitted!
    let pa_none = ParentAnnce {
        tsn: 0x92,
        children: vec![0xDEAD_0000_0000_0001],
    };
    let (_, replies_none) = send_zdo_and_collect_replies(
        &mut host,
        router_short,
        router_ieee,
        NWK_BCAST_ROUTERS,
        2,
        2,
        ZDO_PARENT_ANNCE,
        &pa_none.encode(),
        12_000_000,
    );
    assert!(
        replies_none
            .iter()
            .all(|f| f.aps_hdr.cluster_id != Some(ZDO_PARENT_ANNCE_RSP)),
        "§2.4.4.2.22.1: when NumberOfChildren == 0, NO Parent_annce_rsp SHALL be sent"
    );
}

#[test]
fn s4_zdo_parent_annce_does_not_evict_router_neighbor() {
    // §2.4.4.2.22.1 (p. 185): "If a device is found and the Device Type is Zigbee end device (0x02)..."
    // Routers (Device Type 0x01) MUST NOT be evicted or included in Parent_annce_rsp!
    let mut host = new_test_host();
    let r1_short = 0x6150u16;
    let r1_ieee = 0x0015_8D00_6150_0001u64;
    announce_device(&mut host, r1_short, r1_ieee, 0x8E, 1, 1, 10_000_000);
    assert!(host.neighbors().get(r1_short).is_some());

    let pa = ParentAnnce {
        tsn: 0x95,
        children: vec![r1_ieee],
    };
    let (_, replies) = send_zdo_and_collect_replies(
        &mut host,
        0x6151,
        0x0015_8D00_6151_0001,
        NWK_BCAST_ROUTERS,
        1,
        1,
        ZDO_PARENT_ANNCE,
        &pa.encode(),
        11_000_000,
    );
    assert!(
        replies
            .iter()
            .all(|f| f.aps_hdr.cluster_id != Some(ZDO_PARENT_ANNCE_RSP)),
        "router neighbor must not be reported in Parent_annce_rsp"
    );
    assert!(
        host.neighbors().get(r1_short).is_some(),
        "router neighbor must NOT be evicted by Parent_annce"
    );
}

#[test]
fn s4_zdo_parent_annce_chunking_many_children() {
    let mut host = new_test_host();
    let router_short = 0x6200u16;
    let router_ieee = 0x0015_8D00_6200_0001u64;

    let mut all_ieees = Vec::new();
    for i in 0u16..12 {
        let s = 0x6210 + i;
        let e = 0x0015_8D00_6210_0000 + (i as u64);
        host.import_backup_device(s, e, None);
        assert!(host.mark_backup_end_device(s, false));
        let rx = build_device_nwk_data_spinel(
            s,
            e,
            COORD_SHORT,
            COORD_SHORT,
            1,
            &build_report_on_off_aps(1, false, true),
        );
        let _ = host.handle_spinel_rx(&rx, 10_000_000 + (i as u64) * 1000);
        all_ieees.push(e);
    }

    let mut returned = Vec::new();
    for (chunk_idx, chunk) in all_ieees.chunks(6).enumerate() {
        let pa = ParentAnnce {
            tsn: 0xA0 + chunk_idx as u8,
            children: chunk.to_vec(),
        };
        let (_, replies) = send_zdo_and_collect_replies(
            &mut host,
            router_short,
            router_ieee,
            NWK_BCAST_ROUTERS,
            1 + chunk_idx as u32,
            1 + chunk_idx as u8,
            ZDO_PARENT_ANNCE,
            &pa.encode(),
            12_000_000 + (chunk_idx as u64) * 100_000,
        );
        for f in replies
            .iter()
            .filter(|f| f.aps_hdr.cluster_id == Some(ZDO_PARENT_ANNCE_RSP))
        {
            let rsp = ParentAnnceRsp::parse(&f.aps_payload).expect("ParentAnnceRsp parses");
            assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
            returned.extend(rsp.children);
        }
    }
    assert_eq!(returned, all_ieees);
}

#[test]
fn s4_zdo_system_server_discovery_req_matching_and_non_matching_bits() {
    // §2.4.3.1.14 / §2.4.4.2.10 (pp. 137, 184):
    // Cluster 0x0015 -> 0x8015. Payload: [tsn(1), server_mask(2 LE)].
    // Response: [tsn(1), status(1)=SUCCESS, matching_server_mask(2 LE)], unicast with ack_request=true.
    let mut host = new_test_host();
    let req_short = 0x6300u16;
    let req_ieee = 0x0015_8D00_6300_0001u64;

    let mask_hit: u16 = 0x0001 | 0x0040 | 0x0002;
    let mut payload_hit = [0u8; 3];
    payload_hit[0] = 0xB1;
    payload_hit[1..3].copy_from_slice(&mask_hit.to_le_bytes());

    let (_, rep_hit) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        NWK_BCAST_RX_ON,
        1,
        1,
        ZDO_SYSTEM_SERVER_DISCOVERY_REQ,
        &payload_hit,
        10_000_000,
    );
    let f = rep_hit
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_SYSTEM_SERVER_DISCOVERY_RSP))
        .expect("§2.4.4.2.10: matching System_Server_Discovery_req MUST emit 0x8015 response");
    assert_eq!(f.nwk_hdr.dst_addr, req_short);
    assert!(
        f.aps_hdr.ack_request,
        "§2.4.4.2.10.1: System_Server_Discovery_rsp SHALL be unicast with Acknowledge request set"
    );
    assert_eq!(f.aps_payload.len(), 4);
    assert_eq!(f.aps_payload[0], 0xB1);
    assert_eq!(f.aps_payload[1], ZDO_STATUS_SUCCESS);
    let matched = u16::from_le_bytes([f.aps_payload[2], f.aps_payload[3]]);
    assert_ne!(matched & 0x0001, 0, "Primary Trust Center bit should match");
    assert_ne!(matched & 0x0040, 0, "Network Manager bit should match");
    assert_eq!(
        matched & 0x0002,
        0,
        "Backup TC bit should NOT be set on coordinator"
    );

    let mut payload_miss = [0u8; 3];
    payload_miss[0] = 0xB2;
    payload_miss[1..3].copy_from_slice(&0x0002u16.to_le_bytes());
    let (_, rep_miss) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        NWK_BCAST_RX_ON,
        2,
        2,
        ZDO_SYSTEM_SERVER_DISCOVERY_REQ,
        &payload_miss,
        11_000_000,
    );
    assert!(
        rep_miss
            .iter()
            .all(|f| f.aps_hdr.cluster_id != Some(ZDO_SYSTEM_SERVER_DISCOVERY_RSP)),
        "§2.4.4.2.10.1: non-matching System_Server_Discovery_req SHALL be ignored with NO response"
    );
}

// ============================================================================
// SECTION 5: ZDO MANAGEMENT (§2.4.3.3 & §2.4.4.3)
// ============================================================================

#[test]
fn s5_zdo_mgmt_lqi_req_pagination_stable_ordering_and_past_end() {
    let mut host = new_test_host();
    let req_short = 0x7000u16;
    let req_ieee = 0x0015_8D00_7000_0001u64;

    let (_, rep_empty) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        1,
        1,
        ZDO_MGMT_LQI_REQ,
        &build_mgmt_lqi_req(0xC0, 0),
        10_000_000,
    );
    let rsp_empty = MgmtLqiRsp::parse(
        &rep_empty
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_LQI_RSP))
            .expect("empty Mgmt_Lqi_rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp_empty.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp_empty.neighbor_table_entries, 0);
    assert_eq!(rsp_empty.start_index, 0);
    assert!(rsp_empty.entries.is_empty());

    // Populate 5 distinct router neighbors via import + Device_annce (spaced 10 s apart to avoid BTT cap)
    for i in 0u16..5 {
        let s = 0x7010 + i;
        let e = 0x0015_8D00_7010_0000 + (i as u64);
        host.import_backup_device(s, e, None);
        announce_device(
            &mut host,
            s,
            e,
            0x8E,
            1 + (i as u32),
            1 + (i as u8),
            11_000_000 + (i as u64) * 10_000_000,
        );
    }

    let mut collected = Vec::new();
    let mut fc = 10u32;
    let mut start = 0u8;
    loop {
        let (_, rep) = send_zdo_and_collect_replies(
            &mut host,
            req_short,
            req_ieee,
            COORD_SHORT,
            fc,
            fc as u8,
            ZDO_MGMT_LQI_REQ,
            &build_mgmt_lqi_req(0xC1 + start, start),
            12_000_000 + (fc as u64) * 10_000,
        );
        fc += 1;
        let rsp = MgmtLqiRsp::parse(
            &rep.iter()
                .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_LQI_RSP))
                .expect("Mgmt_Lqi_rsp page")
                .aps_payload,
        )
        .expect("parse");
        assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
        assert_eq!(rsp.neighbor_table_entries, 5);
        assert_eq!(rsp.start_index, start);
        assert!(rsp.entries.len() <= MGMT_LQI_MAX_ENTRIES_PER_RSP);
        if rsp.entries.is_empty() {
            break;
        }
        let n = rsp.entries.len() as u8;
        collected.extend(rsp.entries);
        start = start.saturating_add(n);
        if start >= 5 {
            break;
        }
    }
    assert_eq!(
        collected.len(),
        5,
        "pagination must yield all 5 unique neighbors"
    );

    // StartIndex = 3 must return exact same entries [3..5] (stable ordering!)
    let (_, rep3) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        fc,
        fc as u8,
        ZDO_MGMT_LQI_REQ,
        &build_mgmt_lqi_req(0xCA, 3),
        13_000_000,
    );
    fc += 1;
    let rsp3 = MgmtLqiRsp::parse(
        &rep3
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_LQI_RSP))
            .expect("Mgmt_Lqi_rsp start=3")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp3.entries.len(), 2);
    assert_eq!(rsp3.entries[0].network_addr, collected[3].network_addr);
    assert_eq!(rsp3.entries[1].network_addr, collected[4].network_addr);

    // Past-end StartIndex = 50 -> SUCCESS with empty list
    let (_, rep_past) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        fc,
        fc as u8,
        ZDO_MGMT_LQI_REQ,
        &build_mgmt_lqi_req(0xCB, 50),
        14_000_000,
    );
    let rsp_past = MgmtLqiRsp::parse(
        &rep_past
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_LQI_RSP))
            .expect("Mgmt_Lqi_rsp past end")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp_past.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp_past.neighbor_table_entries, 5);
    assert_eq!(rsp_past.start_index, 50);
    assert!(rsp_past.entries.is_empty());
}

#[test]
fn s5_zdo_mgmt_rtg_req_empty_and_past_end() {
    let mut host = new_test_host();
    let req_short = 0x7100u16;
    let req_ieee = 0x0015_8D00_7100_0001u64;

    for (idx, start_index) in [0u8, 5, 255].into_iter().enumerate() {
        let fc = 1 + idx as u32;
        let (_, rep) = send_zdo_and_collect_replies(
            &mut host,
            req_short,
            req_ieee,
            COORD_SHORT,
            fc,
            fc as u8,
            ZDO_MGMT_RTG_REQ,
            &build_mgmt_rtg_req(0xD0 + idx as u8, start_index),
            10_000_000 + (idx as u64) * 100_000,
        );
        let rsp = MgmtRtgRsp::parse(
            &rep.iter()
                .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_RTG_RSP))
                .expect("Mgmt_Rtg_rsp")
                .aps_payload,
        )
        .expect("parse");
        assert_eq!(rsp.tsn, 0xD0 + idx as u8);
        assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
        assert_eq!(rsp.routing_table_entries, 0);
        assert_eq!(rsp.start_index, start_index);
        assert!(rsp.entries.is_empty());
    }
}

#[test]
fn s5_zdo_mgmt_permit_joining_req_timed_0xff_clamp_0_close_supersede_and_bcast_suppression() {
    let mut host = new_test_host();
    let req_short = 0x7200u16;
    let req_ieee = 0x0015_8D00_7200_0001u64;
    let t0 = 10_000_000u64;

    assert!(!host.is_permit_join_open(t0));

    // 1. Trust Center security (`05-3474-23` §2.4.3.3.7.2 / BDB §8.1): OTA unicast
    //    `Mgmt_Permit_Joining_req` to the coordinator is intentionally rejected with
    //    `ZDO_STATUS_NOT_SUPPORTED` (0x84) so remote nodes cannot open TC joining.
    let (_, rep1) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        1,
        1,
        ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
        &build_zdo_mgmt_permit_joining_req(0xE1, 0xFF, false),
        t0,
    );
    let f1 = rep1
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_PERMIT_JOINING_RSP))
        .expect("unicast Mgmt_Permit_Joining_req MUST emit 0x8036 rsp");
    assert_eq!(f1.aps_payload, [0xE1, ZDO_STATUS_NOT_SUPPORTED]);
    assert!(
        !host.is_permit_join_open(t0 + 1_000),
        "OTA Mgmt_Permit_Joining_req must NOT open Trust Center permit_join"
    );

    // 2. Broadcast Mgmt_Permit_Joining_req suppresses 0x8036 rsp and does not open TC joining
    let t1 = t0 + 10_000_000;
    let (_, rep2) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        NWK_BCAST_ROUTERS,
        2,
        2,
        ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
        &build_zdo_mgmt_permit_joining_req(0xE2, 30, true),
        t1,
    );
    assert!(
        rep2.iter()
            .all(|f| f.aps_hdr.cluster_id != Some(ZDO_MGMT_PERMIT_JOINING_RSP)),
        "§2.4.4.3.7.1: broadcast Mgmt_Permit_Joining_req SHALL NOT send Mgmt_Permit_Joining_rsp"
    );
    assert!(!host.is_permit_join_open(t1 + 1_000));

    // 3. Local Trust Center `permit_join` enforces Zigbee 3.0 R23.1 §2.4.3.3.7.2:
    //    0xFF clamped to 254s, subsequent timed call supersedes, 0 closes immediately.
    host.permit_join(0xFF, t1);
    assert!(host.is_permit_join_open(t1 + 253_000_000), "open at 253s");
    assert!(
        !host.is_permit_join_open(t1 + 255_000_000),
        "§2.4.3.3.7.2: 0xFF MUST be clamped to 0xFE (254s), NOT forever!"
    );

    let t2 = t1 + 5_000_000;
    host.permit_join(30, t2);
    assert!(host.is_permit_join_open(t2 + 29_000_000));
    assert!(
        !host.is_permit_join_open(t2 + 31_000_000),
        "second permit_join must supersede previous 254s window with 30s"
    );

    let t3 = t2 + 5_000_000;
    host.permit_join(0, t3);
    assert!(!host.is_permit_join_open(t3 + 1_000));
}

#[test]
fn s5_zdo_mgmt_leave_req_unicast_returns_mgmt_leave_rsp() {
    let mut host = new_test_host();
    let req_short = 0x7300u16;
    let req_ieee = 0x0015_8D00_7300_0001u64;

    let mut payload = [0u8; 10];
    payload[0] = 0xF1;
    payload[1..9].copy_from_slice(&0x0000_0000_0000_0000u64.to_le_bytes());
    payload[9] = 0x00;

    let (_, replies) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        1,
        1,
        ZDO_MGMT_LEAVE_REQ,
        &payload,
        10_000_000,
    );
    let f = replies
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_LEAVE_RSP))
        .expect("unicast Mgmt_Leave_req (0x0034) MUST emit Mgmt_Leave_rsp (0x8034)");
    assert_eq!(f.aps_payload.len(), 2);
    assert_eq!(f.aps_payload[0], 0xF1);
    assert!(
        f.aps_payload[1] == ZDO_STATUS_NOT_SUPPORTED || f.aps_payload[1] == 0x8D,
        "unexpected Mgmt_Leave_rsp status for coordinator self-leave: 0x{:02X}",
        f.aps_payload[1]
    );
}

#[test]
fn s5_zdo_mgmt_nwk_update_req_unicast_scan_and_channel_change() {
    let mut host = new_test_host();
    let req_short = 0x7400u16;
    let req_ieee = 0x0015_8D00_7400_0001u64;

    let mut scan_req = [0u8; 7];
    scan_req[0] = 0xF2;
    scan_req[1..5].copy_from_slice(&(1u32 << 15).to_le_bytes());
    scan_req[5] = 0x03;
    scan_req[6] = 0x01;

    let (_, rep_scan) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        1,
        1,
        ZDO_MGMT_NWK_UPDATE_REQ,
        &scan_req,
        10_000_000,
    );
    let f_scan = rep_scan
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_NWK_UPDATE_NOTIFY))
        .expect("unicast Mgmt_NWK_Update_req (0x0038) MUST emit 0x8038 response");
    assert_eq!(f_scan.aps_payload[0], 0xF2);
    assert!(
        f_scan.aps_payload[1] == ZDO_STATUS_SUCCESS
            || f_scan.aps_payload[1] == ZDO_STATUS_NOT_SUPPORTED,
        "expected SUCCESS or NOT_SUPPORTED, got 0x{:02X}",
        f_scan.aps_payload[1]
    );

    let mut ch_req = [0u8; 7];
    ch_req[0] = 0xF3;
    ch_req[1..5].copy_from_slice(&(1u32 << 20).to_le_bytes());
    ch_req[5] = 0xFE;
    ch_req[6] = 0x01;
    let (_, rep_bcast) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        NWK_BCAST_RX_ON,
        2,
        2,
        ZDO_MGMT_NWK_UPDATE_REQ,
        &ch_req,
        11_000_000,
    );
    assert!(
        rep_bcast
            .iter()
            .all(|f| f.aps_hdr.cluster_id != Some(ZDO_MGMT_NWK_UPDATE_NOTIFY)),
        "broadcast Mgmt_NWK_Update_req (0xFE) must not emit unsolicited notify"
    );
}

#[test]
fn s5_zdo_unsupported_clusters_unicast_not_supported_0x84_vs_broadcast_suppression() {
    let mut host = new_test_host();
    let req_short = 0x7500u16;
    let req_ieee = 0x0015_8D00_7500_0001u64;

    let unsupported_clusters = [
        0x0010u16, // Complex_Desc_req
        0x0011,    // User_Desc_req
        0x0020,    // End_Device_Bind_req
        0x0021,    // Bind_req
        0x0022,    // Unbind_req
        0x0033,    // Mgmt_Bind_req
        0x0037,    // Mgmt_Cache_req
    ];

    let mut fc = 1u32;
    for &cid in &unsupported_clusters {
        let tsn = (0x10 + fc) as u8;
        let payload = [tsn, 0x00, 0x00];

        let (_, rep_u) = send_zdo_and_collect_replies(
            &mut host,
            req_short,
            req_ieee,
            COORD_SHORT,
            fc,
            fc as u8,
            cid,
            &payload,
            10_000_000 + (fc as u64) * 50_000,
        );
        fc += 1;
        let f_u = rep_u
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(cid | 0x8000))
            .unwrap_or_else(|| {
                panic!(
                    "unicast unsupported ZDO 0x{cid:04X} MUST emit 0x{:04X} NOT_SUPPORTED",
                    cid | 0x8000
                )
            });
        assert!(
            f_u.aps_payload.len() >= 2
                && f_u.aps_payload[0] == tsn
                && f_u.aps_payload[1] == ZDO_STATUS_NOT_SUPPORTED,
            "unicast unsupported ZDO 0x{cid:04X} must return [tsn=0x{tsn:02X}, NOT_SUPPORTED(0x84), ..], got {:02X?}",
            f_u.aps_payload
        );

        let (_, rep_b) = send_zdo_and_collect_replies(
            &mut host,
            req_short,
            req_ieee,
            NWK_BCAST_RX_ON,
            fc,
            fc as u8,
            cid,
            &payload,
            10_000_000 + (fc as u64) * 50_000,
        );
        fc += 1;
        assert!(
            rep_b
                .iter()
                .all(|f| f.aps_hdr.cluster_id != Some(cid | 0x8000)),
            "broadcast unsupported ZDO 0x{cid:04X} MUST NOT emit a response"
        );
    }
}

#[test]
fn s5_zdo_response_cluster_id_received_must_not_trigger_not_supported_loop() {
    let mut host = new_test_host();
    let req_short = 0x7600u16;
    let req_ieee = 0x0015_8D00_7600_0001u64;

    let (_, replies) = send_zdo_and_collect_replies(
        &mut host,
        req_short,
        req_ieee,
        COORD_SHORT,
        1,
        1,
        ZDO_NODE_DESC_RSP,
        &[0x01, ZDO_STATUS_SUCCESS, 0x00, 0x76],
        10_000_000,
    );
    assert!(
        replies
            .iter()
            .all(|f| f.aps_hdr.frame_type == ApsFrameType::Ack),
        "incoming ZDO response (0x80xx) MUST NOT generate any ZDO reply frame"
    );
}

// ============================================================================
// SECTION 6: ZDO CODEC MATRIX & MALFORMED / TRUNCATED BOUNDARY TESTS
// ============================================================================

#[test]
fn s6_zdo_device_annce_codec_roundtrip_and_truncation() {
    let annce = DeviceAnnce {
        tsn: 0xAB,
        nwk_addr: 0x1234,
        ieee_addr: 0x0123_4567_89AB_CDEF,
        capability: 0x8E,
    };
    let wire = annce.encode();
    assert_eq!(wire.len(), 12);
    assert_eq!(DeviceAnnce::parse(&wire), Ok(annce));
    for n in 0..wire.len() {
        assert_eq!(DeviceAnnce::parse(&wire[..n]), Err(ApsZclError::TooShort));
    }
}

#[test]
fn s6_zdo_node_desc_and_power_desc_codec_roundtrip_and_errors() {
    assert_eq!(
        parse_node_desc_req(&build_node_desc_req(0x11, 0x2233)),
        Ok((0x11, 0x2233))
    );
    assert_eq!(
        parse_node_desc_req(&[0x11, 0x22]),
        Err(ApsZclError::TooShort)
    );

    let nd = NodeDescriptor {
        logical_type_and_flags: 0x01,
        aps_flags_and_band: 0x40,
        mac_capability_flags: 0x8E,
        manufacturer_code: 0x115F,
        max_buffer_size: 82,
        max_incoming_transfer_size: 128,
        server_mask: 0x2C00,
        max_outgoing_transfer_size: 128,
        descriptor_capability_field: 0,
    };
    let nd_wire = nd.encode();
    assert_eq!(nd_wire.len(), 13);
    assert_eq!(NodeDescriptor::parse(&nd_wire), Ok(nd));
    for n in 0..13 {
        assert_eq!(
            NodeDescriptor::parse(&nd_wire[..n]),
            Err(ApsZclError::TooShort)
        );
    }

    let rsp = NodeDescRsp {
        tsn: 0x22,
        status: ZDO_STATUS_SUCCESS,
        nwk_addr_of_interest: 0x1234,
        descriptor: nd,
    };
    let rsp_wire = rsp.encode();
    assert_eq!(rsp_wire.len(), 17);
    assert_eq!(NodeDescRsp::parse(&rsp_wire), Ok(rsp));

    assert_eq!(
        parse_power_desc_req(&build_power_desc_req(0x33, 0x4455)),
        Ok((0x33, 0x4455))
    );
    assert_eq!(parse_power_desc_req(&[0x33]), Err(ApsZclError::TooShort));
    let prsp = PowerDescRsp {
        tsn: 0x33,
        status: ZDO_STATUS_SUCCESS,
        nwk_addr_of_interest: 0x4455,
        power_descriptor: COORDINATOR_POWER_DESC,
    };
    let prsp_wire = prsp.encode();
    assert_eq!(prsp_wire.len(), 6);
    assert_eq!(PowerDescRsp::parse(&prsp_wire), Ok(prsp));

    let prsp_err = PowerDescRsp::parse(&[0x33, ZDO_STATUS_DEVICE_NOT_FOUND, 0x55, 0x44])
        .expect("error PowerDescRsp parses");
    assert_eq!(prsp_err.status, ZDO_STATUS_DEVICE_NOT_FOUND);
    assert_eq!(prsp_err.power_descriptor, 0);
}

#[test]
fn s6_zdo_simple_desc_active_ep_and_match_desc_codecs() {
    assert_eq!(
        parse_simple_desc_req(&build_simple_desc_req(0x01, 0x1234, 0x0B)),
        Ok((0x01, 0x1234, 0x0B))
    );
    assert_eq!(
        parse_simple_desc_req(&[0x01, 0x34, 0x12]),
        Err(ApsZclError::TooShort)
    );

    let sd = SimpleDescriptor::coordinator_ep1();
    let sd_wire = sd.encode();
    assert_eq!(SimpleDescriptor::parse(&sd_wire), Ok(sd.clone()));
    for n in 0..sd_wire.len() {
        assert!(SimpleDescriptor::parse(&sd_wire[..n]).is_err());
    }

    let srsp = SimpleDescRsp {
        tsn: 0x05,
        status: ZDO_STATUS_SUCCESS,
        nwk_addr_of_interest: 0x0000,
        descriptor: Some(sd),
    };
    let srsp_wire = srsp.encode();
    assert_eq!(SimpleDescRsp::parse(&srsp_wire), Ok(srsp));

    assert_eq!(
        parse_active_ep_req(&build_active_ep_req(0x07, 0xABCD)),
        Ok((0x07, 0xABCD))
    );
    let aep = ActiveEpRsp {
        tsn: 0x07,
        status: ZDO_STATUS_SUCCESS,
        nwk_addr_of_interest: 0xABCD,
        active_endpoints: vec![1, 2, 242],
    };
    let aep_wire = aep.encode();
    assert_eq!(ActiveEpRsp::parse(&aep_wire), Ok(aep));
    assert_eq!(
        ActiveEpRsp::parse(&aep_wire[..aep_wire.len() - 1]),
        Err(ApsZclError::TooShort)
    );

    let md = MatchDescReq {
        tsn: 0x08,
        nwk_addr_of_interest: 0xFFFD,
        profile_id: PROFILE_HA,
        in_clusters: vec![0x0006, 0x0008],
        out_clusters: vec![0x0019],
    };
    let md_wire = md.encode();
    assert_eq!(MatchDescReq::parse(&md_wire), Ok(md));
    let (tsn, nwk, prof, in_bytes, out_bytes) =
        parse_match_desc_req_header(&md_wire).expect("zero-alloc header");
    assert_eq!((tsn, nwk, prof), (0x08, 0xFFFD, PROFILE_HA));
    assert_eq!(in_bytes.len(), 4);
    assert_eq!(out_bytes.len(), 2);

    let mdrsp = MatchDescRsp {
        tsn: 0x08,
        status: ZDO_STATUS_SUCCESS,
        nwk_addr_of_interest: 0x0000,
        match_list: vec![1, 10],
    };
    let mdrsp_wire = mdrsp.encode();
    assert_eq!(MatchDescRsp::parse(&mdrsp_wire), Ok(mdrsp));
}

#[test]
fn s6_zdo_addr_req_rsp_and_parent_annce_codecs() {
    let nr = NwkAddrReq {
        tsn: 0x10,
        ieee_addr: COORD_IEEE,
        request_type: 1,
        start_index: 2,
    };
    let nr_wire = nr.encode();
    assert_eq!(nr_wire.len(), 11);
    assert_eq!(NwkAddrReq::parse(&nr_wire), Ok(nr));
    assert_eq!(
        NwkAddrReq::parse(&nr_wire[..10]),
        Err(ApsZclError::TooShort)
    );

    let ir = IeeeAddrReq {
        tsn: 0x11,
        nwk_addr_of_interest: 0x1234,
        request_type: 1,
        start_index: 0,
    };
    let ir_wire = ir.encode();
    assert_eq!(ir_wire.len(), 5);
    assert_eq!(IeeeAddrReq::parse(&ir_wire), Ok(ir));
    assert_eq!(
        IeeeAddrReq::parse(&ir_wire[..4]),
        Err(ApsZclError::TooShort)
    );

    let ar_ext = AddrRsp {
        tsn: 0x12,
        status: ZDO_STATUS_SUCCESS,
        ieee_addr: COORD_IEEE,
        nwk_addr: 0x0000,
        extended: Some((2, 0, vec![0x1111, 0x2222])),
    };
    let ar_wire = ar_ext.encode();
    assert_eq!(AddrRsp::parse(&ar_wire), Ok(ar_ext));

    let pa = ParentAnnce {
        tsn: 0x20,
        children: vec![0x1111_2222_3333_4444, 0x5555_6666_7777_8888],
    };
    let pa_wire = pa.encode();
    assert_eq!(ParentAnnce::parse(&pa_wire), Ok(pa));
    let (tsn, cnt, raw) = parse_parent_annce_header(&pa_wire).expect("header");
    assert_eq!((tsn, cnt, raw.len()), (0x20, 2, 16));
    assert_eq!(
        ParentAnnce::parse(&pa_wire[..pa_wire.len() - 1]),
        Err(ApsZclError::TooShort)
    );

    let par = ParentAnnceRsp {
        tsn: 0x20,
        status: ZDO_STATUS_SUCCESS,
        children: vec![0x1111_2222_3333_4444],
    };
    let par_wire = par.encode();
    assert_eq!(ParentAnnceRsp::parse(&par_wire), Ok(par));
}

#[test]
fn s6_zdo_mgmt_lqi_rtg_permit_joining_codecs() {
    assert_eq!(
        parse_mgmt_lqi_req(&build_mgmt_lqi_req(0x01, 0x05)),
        Ok((0x01, 0x05))
    );
    assert_eq!(parse_mgmt_lqi_req(&[0x01]), Err(ApsZclError::TooShort));

    let entry = MgmtLqiNeighborEntry {
        extended_pan_id: COORD_IEEE,
        extended_addr: 0x0015_8D00_AAAA_BBBB,
        network_addr: 0x1234,
        flags1: 0x25,
        flags2: 0x02,
        depth: 1,
        lqi: 210,
    };
    let e_wire = entry.encode();
    assert_eq!(e_wire.len(), 22);
    assert_eq!(MgmtLqiNeighborEntry::parse(&e_wire), Ok(entry));

    let lqi_rsp = MgmtLqiRsp {
        tsn: 0x02,
        status: ZDO_STATUS_SUCCESS,
        neighbor_table_entries: 1,
        start_index: 0,
        entries: vec![entry],
    };
    let lqi_wire = lqi_rsp.encode();
    assert_eq!(MgmtLqiRsp::parse(&lqi_wire), Ok(lqi_rsp));

    assert_eq!(
        parse_mgmt_rtg_req(&build_mgmt_rtg_req(0x03, 0x04)),
        Ok((0x03, 0x04))
    );
    assert_eq!(parse_mgmt_rtg_req(&[0x03]), Err(ApsZclError::TooShort));
    let rtg_entry = MgmtRtgEntry {
        destination_addr: 0x2222,
        status_and_flags: 0x30,
        next_hop_addr: 0x1111,
    };
    let r_wire = rtg_entry.encode();
    assert_eq!(r_wire.len(), 5);
    assert_eq!(MgmtRtgEntry::parse(&r_wire), Ok(rtg_entry));
    let rtg_rsp = MgmtRtgRsp {
        tsn: 0x04,
        status: ZDO_STATUS_SUCCESS,
        routing_table_entries: 1,
        start_index: 0,
        entries: vec![rtg_entry],
    };
    assert_eq!(MgmtRtgRsp::parse(&rtg_rsp.encode()), Ok(rtg_rsp));
    assert_eq!(MGMT_RTG_MAX_ENTRIES_PER_RSP, 10);

    let pj = build_zdo_mgmt_permit_joining_req(0x09, 0xFE, true);
    assert_eq!(
        parse_zdo_mgmt_permit_joining_req(&pj),
        Ok((0x09, 0xFE, true))
    );
    assert_eq!(
        parse_zdo_mgmt_permit_joining_req(&pj[..2]),
        Err(ApsZclError::TooShort)
    );
}
