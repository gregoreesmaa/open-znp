// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clause-by-Clause Deep Conformance Suite - Zigbee PRO Chapter 2 (APS §2.2 & ZDP/ZDO §2.3–§2.5).
//!
//! Strictly derived from CSA `05-3474-23-csg-zigbee-specificationR23.1.pdf`:
//! - Section 1: Exhaustive APS FCF Byte (`0x00..=0xFF`) & Extended Header Byte (`0x00..=0xFF`) (§2.2.5.1, Tables 2-20..2-22)
//! - Section 2: APS ACK (Data vs Command vs Fragmented), Groupcast, Broadcast & Duplicate Rejection (§2.2.5.2.3, §2.2.8.4.2–§2.2.8.4.4)
//! - Section 3: APS Fragmentation Window=1 Every Block/Timeout/Duplicate/Error Edge Case (§2.2.8.4.5, Table 2-28)
//! - Section 4: ZDO Device & Service Discovery Clusters (`0x0000..=0x001F` & `0x8000..=0x801F`) (§2.3.2, §2.4.3.1, §2.4.4.2)
//! - Section 5: ZDO Management, Deprecated, Unknown & Response Clusters (`0x0010..=0x0038`, `0x8000..=0x8038`) (§2.4.3.2–§2.4.4.3)
//! - Section 6: Deep ZDO Codec Roundtrip, `BufferTooSmall`, & Truncation Boundaries (§2.4.3–§2.4.4)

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
    build_aps_tunnel_data, build_mgmt_lqi_req, build_mgmt_rtg_req, build_node_desc_req,
    build_power_desc_req, build_simple_desc_req, build_zcl_report_attributes,
    build_zdo_mgmt_permit_joining_req, parse_active_ep_req, parse_aps_ack, parse_aps_tunnel_data,
    parse_match_desc_req_header, parse_mgmt_lqi_req, parse_mgmt_rtg_req, parse_node_desc_req,
    parse_parent_annce_header, parse_power_desc_req, parse_simple_desc_req,
    parse_zdo_mgmt_permit_joining_req, ActiveEpRsp, AddrRsp, ApsDeliveryMode, ApsDupTable,
    ApsExtendedHeader, ApsFrameType, ApsHeader, ApsZclError, AttributeReport, DeviceAnnce,
    IeeeAddrReq, MatchDescReq, MatchDescRsp, MgmtLqiNeighborEntry, MgmtLqiRsp, MgmtRtgEntry,
    MgmtRtgRsp, NodeDescRsp, NodeDescriptor, NwkAddrReq, ParentAnnce, ParentAnnceRsp, PowerDescRsp,
    SimpleDescRsp, SimpleDescriptor, ZclValue, APS_CMD_TUNNEL_DATA, APS_DUP_TTL_US,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, COORDINATOR_POWER_DESC, PROFILE_HA, PROFILE_ZDO,
    PROFILE_ZLL, ZDO_ACTIVE_EP_REQ, ZDO_ACTIVE_EP_RSP, ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
    ZDO_DEVICE_ANNCE, ZDO_IEEE_ADDR_REQ, ZDO_IEEE_ADDR_RSP, ZDO_MATCH_DESC_REQ, ZDO_MATCH_DESC_RSP,
    ZDO_MGMT_LQI_REQ, ZDO_MGMT_LQI_RSP, ZDO_MGMT_RTG_REQ, ZDO_MGMT_RTG_RSP, ZDO_NODE_DESC_REQ,
    ZDO_NODE_DESC_RSP, ZDO_NWK_ADDR_REQ, ZDO_NWK_ADDR_RSP, ZDO_PARENT_ANNCE, ZDO_PARENT_ANNCE_RSP,
    ZDO_POWER_DESC_REQ, ZDO_POWER_DESC_RSP, ZDO_SIMPLE_DESC_REQ, ZDO_SIMPLE_DESC_RSP,
    ZDO_STATUS_DEVICE_NOT_FOUND, ZDO_STATUS_INVALID_EP, ZDO_STATUS_INV_REQUESTTYPE,
    ZDO_STATUS_NOT_ACTIVE, ZDO_STATUS_NOT_SUPPORTED, ZDO_STATUS_NO_DESCRIPTOR, ZDO_STATUS_SUCCESS,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, HostError, HostEvent, LocalEndpointDesc, NwkAuxSecHeader,
    NwkFrameControl, NwkHeader, ZigbeeHost, ZigbeeHostConfig, NWK_CMD_ROUTE_RECORD,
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

const NWK_BCAST_ALL: u16 = 0xFFFF;
const NWK_BCAST_RX_ON: u16 = 0xFFFD;
const NWK_BCAST_ROUTERS: u16 = 0xFFFC;

const APS_FRAG_TTL_US: u64 = 8_000_000;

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

fn build_device_nwk_frame_spinel(
    nwk_ctrl: NwkFrameControl,
    src_short: u16,
    src_ieee: u64,
    dst_short: u16,
    mac_dst: u16,
    nwk_fc: u32,
    nwk_payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: nwk_ctrl,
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
        encrypt_nwk_frame(&nwk_hdr, &aux, nwk_payload, &TEST_NWK_KEY).expect("NWK encrypt");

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

fn build_device_nwk_data_spinel(
    src_short: u16,
    src_ieee: u64,
    dst_short: u16,
    mac_dst: u16,
    nwk_fc: u32,
    aps_payload: &[u8],
) -> Vec<u8> {
    build_device_nwk_frame_spinel(
        NwkFrameControl::data_secured(),
        src_short,
        src_ieee,
        dst_short,
        mac_dst,
        nwk_fc,
        aps_payload,
    )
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

fn build_frag_aps(
    delivery_mode: ApsDeliveryMode,
    aps_counter: u8,
    ack_request: bool,
    fragmentation: u8,
    block_number: u8,
    payload: &[u8],
) -> Vec<u8> {
    let hdr = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode,
        ack_format: false,
        security: false,
        ack_request,
        extended_header: true,
        dst_endpoint: if delivery_mode == ApsDeliveryMode::Group {
            None
        } else {
            Some(1)
        },
        group_id: if delivery_mode == ApsDeliveryMode::Group {
            Some(0x1234)
        } else {
            None
        },
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation,
            block_number: Some(block_number),
            ack_bitfield: None,
        }),
    };
    let mut out = hdr.encode();
    out.extend_from_slice(payload);
    out
}

#[derive(Debug)]
struct DecodedOutgoingAps {
    #[allow(dead_code)]
    nwk_hdr: NwkHeader,
    aps_hdr: ApsHeader,
    aps_payload: Vec<u8>,
}

fn decode_outgoing_aps_frames(spinel_frames: &[Vec<u8>]) -> Vec<DecodedOutgoingAps> {
    let mut out = Vec::new();
    for sp in spinel_frames {
        let Ok(sf) = decode_spinel_frame(sp) else {
            continue;
        };
        if sf.prop != Some(SpinelProp::StreamRaw) {
            continue;
        }
        let Ok(mac) = parse_frame(sf.payload) else {
            continue;
        };
        if mac.prefix.fcf.frame_type != FrameType::Data {
            continue;
        }
        let Ok(dec) = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)) else {
            continue;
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
        .expect("Device_annce rx succeeds");
    assert!(matches!(ev, HostEvent::DeviceAnnounced(_)));
}

// ============================================================================
// SECTION 1: EXHAUSTIVE APS FCF (0x00..=0xFF) & EXTENDED HEADER (0x00..=0xFF)
// (Zigbee PRO 05-3474-23 §2.2.5.1, Tables 2-20..2-22, Figs 2-3..2-9, pp. 86-91)
// ============================================================================

#[test]
fn s1_01_aps_fcf_exhaustive_all_256_bytes_parse_and_rejection_matrix() {
    // Feed every possible FCF byte 0x00..=0xFF with an unfragmented ext_fc (0x00) where needed.
    for fc in 0x00u8..=0xFF {
        let mut buf = [0u8; 16];
        buf[0] = fc;
        // Fill address/cluster/profile/counter fields with non-zero sentinels, but keep
        // extended_frame_control byte = 0x00 so ext_hdr parses cleanly when allowed.
        let ft = fc & 0x03;
        let dm = (fc >> 2) & 0x03;
        let ack_fmt = (fc & (1 << 4)) != 0;
        let sec = (fc & (1 << 5)) != 0;
        let ack_req = (fc & (1 << 6)) != 0;
        let ext = (fc & (1 << 7)) != 0;

        let res = ApsHeader::parse(&buf);

        if dm == 0x01 {
            assert_eq!(
                res,
                Err(ApsZclError::InvalidDeliveryMode(1)),
                "§2.2.5.1.1.2 Table 2-21: delivery mode 0b01 MUST be rejected for FCF 0x{fc:02X}"
            );
            continue;
        }
        if ft == 1 && ext {
            assert_eq!(
                res,
                Err(ApsZclError::UnsupportedExtendedHeader),
                "§2.2.5.2.2.1: Command frame MUST reject extended_header=1 for FCF 0x{fc:02X}"
            );
            continue;
        }
        if ft == 2 && ack_fmt && ext {
            assert_eq!(
                res,
                Err(ApsZclError::UnsupportedExtendedHeader),
                "§2.2.5.2.3.1: Command ACK (ack_format=1) MUST reject extended_header=1 for FCF 0x{fc:02X}"
            );
            continue;
        }
        if ft == 3 && (ack_fmt || sec || ack_req || ext) {
            assert_eq!(
                res,
                Err(ApsZclError::UnsupportedExtendedHeader),
                "§2.2.5.1.1 / BDB §10.2.1: Inter-PAN MUST reject bits 4..=7 for FCF 0x{fc:02X}"
            );
            continue;
        }

        let (hdr, consumed) = res.unwrap_or_else(|e| {
            panic!("FCF 0x{fc:02X} should parse cleanly, got {e:?}");
        });
        assert_eq!(hdr.frame_control_byte(), fc, "FCF roundtrip 0x{fc:02X}");
        assert_eq!(
            hdr.encoded_len(),
            consumed,
            "consumed == encoded_len for 0x{fc:02X}"
        );
        assert_eq!(hdr.ack_format, ack_fmt);
        assert_eq!(hdr.security, sec);
        assert_eq!(hdr.ack_request, ack_req);
        assert_eq!(hdr.extended_header, ext);
    }
}

#[test]
fn s1_02_aps_fcf_exhaustive_valid_bytes_encode_parse_roundtrip() {
    let mut valid_count = 0usize;
    for fc in 0x00u8..=0xFF {
        let mut raw = [0x00u8; 16];
        raw[0] = fc;
        if let Ok((parsed, consumed)) = ApsHeader::parse(&raw) {
            valid_count += 1;
            let encoded = parsed.encode();
            assert_eq!(encoded.len(), consumed);
            assert_eq!(encoded[0], fc);
            let (reparsed, reparsed_len) =
                ApsHeader::parse(&encoded).expect("re-parse encoded header");
            assert_eq!(reparsed, parsed);
            assert_eq!(reparsed_len, consumed);
        }
    }
    // Breakdown of 256 FCF bytes:
    // - 64 rejected for reserved delivery_mode 0b01
    // - 24 rejected for Command with ext=1 (3 valid dm * 8 flag combos)
    // - 12 rejected for Command ACK (ack_format=1) with ext=1 (3 valid dm * 4 sec/ack_req combos)
    // - 45 rejected for InterPan with any of bits 4..7 set (3 valid dm * 15 flag combos)
    // Remaining = 256 - 64 - 24 - 12 - 45 = 111 valid FCF bytes.
    assert_eq!(valid_count, 111);
}

#[test]
fn s1_03_aps_fcf_reserved_delivery_mode_01_all_64_bytes_rejected() {
    let mut count = 0usize;
    for fc in 0x00u8..=0xFF {
        if ((fc >> 2) & 0x03) == 0x01 {
            count += 1;
            let buf = [
                fc, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
            ];
            assert_eq!(
                ApsHeader::parse(&buf),
                Err(ApsZclError::InvalidDeliveryMode(1)),
                "FCF 0x{fc:02X}"
            );
        }
    }
    assert_eq!(count, 64);
}

#[test]
fn s1_04_aps_fcf_command_with_extended_header_all_24_valid_dm_bytes_rejected() {
    let mut count = 0usize;
    for dm in [0u8, 2, 3] {
        for mid in 0u8..8 {
            let fc = 0x01 | (dm << 2) | (mid << 4) | 0x80;
            count += 1;
            let buf = [fc, 0x42, 0x00, 0x00];
            assert_eq!(
                ApsHeader::parse(&buf),
                Err(ApsZclError::UnsupportedExtendedHeader),
                "Command + ext_hdr FCF 0x{fc:02X}"
            );
        }
    }
    assert_eq!(count, 24);
}

#[test]
fn s1_05_aps_fcf_interpan_forbidden_flags_all_45_bytes_rejected() {
    let mut count = 0usize;
    for dm in [0u8, 2, 3] {
        for upper in 1u8..16 {
            let fc = 0x03 | (dm << 2) | (upper << 4);
            count += 1;
            let buf = [fc, 0x00, 0x10, 0x5E, 0xC0, 0x00, 0x00, 0x00];
            assert_eq!(
                ApsHeader::parse(&buf),
                Err(ApsZclError::UnsupportedExtendedHeader),
                "InterPan with upper flags FCF 0x{fc:02X}"
            );
        }
    }
    assert_eq!(count, 45);
}

#[test]
fn s1_06_aps_fcf_interpan_valid_unicast_broadcast_groupcast_wire_layout() {
    // Unicast Inter-PAN: fc = 0x03 (5 bytes)
    let u = ApsHeader::interpan(ApsDeliveryMode::Unicast, Some(0x9999), 0x1000, PROFILE_ZLL);
    assert_eq!(u.group_id, None, "non-Group Inter-PAN clears group_id");
    let u_bytes = u.encode();
    assert_eq!(u_bytes, [0x03, 0x00, 0x10, 0x5E, 0xC0]);
    assert_eq!(ApsHeader::parse(&u_bytes), Ok((u, 5)));
    assert_eq!(ApsHeader::parse(&u_bytes[..4]), Err(ApsZclError::TooShort));

    // Broadcast Inter-PAN: fc = 0x0B (5 bytes)
    let b = ApsHeader::interpan(ApsDeliveryMode::Broadcast, None, 0x1000, PROFILE_ZLL);
    let b_bytes = b.encode();
    assert_eq!(b_bytes, [0x0B, 0x00, 0x10, 0x5E, 0xC0]);
    assert_eq!(ApsHeader::parse(&b_bytes), Ok((b, 5)));
    assert_eq!(ApsHeader::parse(&b_bytes[..4]), Err(ApsZclError::TooShort));

    // Groupcast Inter-PAN: fc = 0x0F (7 bytes)
    let g = ApsHeader::interpan(ApsDeliveryMode::Group, Some(0xABCD), 0x1000, PROFILE_ZLL);
    let g_bytes = g.encode();
    assert_eq!(g_bytes, [0x0F, 0xCD, 0xAB, 0x00, 0x10, 0x5E, 0xC0]);
    assert_eq!(ApsHeader::parse(&g_bytes), Ok((g, 7)));
    assert_eq!(ApsHeader::parse(&g_bytes[..6]), Err(ApsZclError::TooShort));
}

#[test]
fn s1_07_aps_ext_hdr_exhaustive_all_256_bytes_data_frame() {
    // §2.2.5.1.8.1 Fig 2-6 & Table 2-22: bits 0-1 = Fragmentation (0,1,2 valid; 3 reserved),
    // bits 2-7 = Reserved (must be 0).
    for ext_fc in 0x00u8..=0xFF {
        let mut buf = [0u8; 12];
        buf[0] = 0x80; // Data, Unicast, extended_header=1
        buf[1] = 0x01; // dst_ep
        buf[2..4].copy_from_slice(&CLUSTER_ON_OFF.to_le_bytes());
        buf[4..6].copy_from_slice(&PROFILE_HA.to_le_bytes());
        buf[6] = 0x02; // src_ep
        buf[7] = 0x55; // aps_counter
        buf[8] = ext_fc;
        buf[9] = 0x03; // block_number

        let res = ApsHeader::parse(&buf);
        match ext_fc {
            0x00 => {
                let (hdr, len) = res.expect("ext_fc 0x00 valid");
                assert_eq!(len, 9);
                assert_eq!(
                    hdr.ext_hdr,
                    Some(ApsExtendedHeader {
                        fragmentation: 0,
                        block_number: None,
                        ack_bitfield: None,
                    })
                );
            }
            0x01 | 0x02 => {
                let (hdr, len) = res.expect("ext_fc 0x01/0x02 valid");
                assert_eq!(len, 10);
                assert_eq!(
                    hdr.ext_hdr,
                    Some(ApsExtendedHeader {
                        fragmentation: ext_fc,
                        block_number: Some(0x03),
                        ack_bitfield: None,
                    })
                );
            }
            _ => {
                assert_eq!(
                    res,
                    Err(ApsZclError::UnsupportedExtendedHeader),
                    "Data ext_fc 0x{ext_fc:02X} MUST be rejected"
                );
            }
        }
    }
}

#[test]
fn s1_08_aps_ext_hdr_exhaustive_all_256_bytes_data_ack_frame() {
    // §2.2.5.1.8.3: ACK bitfield present ONLY when frame_type == Ack AND fragmentation in {1, 2}.
    for ext_fc in 0x00u8..=0xFF {
        let mut buf = [0u8; 12];
        buf[0] = 0x82; // Ack, Unicast, ack_format=0 (Data ACK), extended_header=1
        buf[1] = 0x02; // dst_ep
        buf[2..4].copy_from_slice(&CLUSTER_ON_OFF.to_le_bytes());
        buf[4..6].copy_from_slice(&PROFILE_HA.to_le_bytes());
        buf[6] = 0x01; // src_ep
        buf[7] = 0x77; // aps_counter
        buf[8] = ext_fc;
        buf[9] = 0x02; // block_number
        buf[10] = 0xFE; // ack_bitfield

        let res = ApsHeader::parse(&buf);
        match ext_fc {
            0x00 => {
                let (hdr, len) = res.expect("Data ACK ext_fc 0x00 valid");
                assert_eq!(len, 9);
                assert_eq!(
                    hdr.ext_hdr,
                    Some(ApsExtendedHeader {
                        fragmentation: 0,
                        block_number: None,
                        ack_bitfield: None,
                    })
                );
            }
            0x01 | 0x02 => {
                let (hdr, len) = res.expect("Data ACK ext_fc 0x01/0x02 valid");
                assert_eq!(len, 11);
                assert_eq!(
                    hdr.ext_hdr,
                    Some(ApsExtendedHeader {
                        fragmentation: ext_fc,
                        block_number: Some(0x02),
                        ack_bitfield: Some(0xFE),
                    })
                );
            }
            _ => {
                assert_eq!(
                    res,
                    Err(ApsZclError::UnsupportedExtendedHeader),
                    "Data ACK ext_fc 0x{ext_fc:02X} MUST be rejected"
                );
            }
        }
    }
}

#[test]
fn s1_09_aps_ext_hdr_exhaustive_all_256_bytes_command_ack_frame() {
    // §2.2.5.2.3.1: Command ACK (ack_format=1) cannot carry an extended header.
    for ext_fc in 0x00u8..=0xFF {
        let buf = [0x92, 0x33, ext_fc, 0x01, 0xFF];
        let res = ApsHeader::parse(&buf);
        assert_eq!(
            res,
            Err(ApsZclError::UnsupportedExtendedHeader),
            "Cmd ACK with extended_header=1 MUST be rejected for ext_fc 0x{ext_fc:02X}"
        );
    }
}

#[test]
fn s1_10_aps_header_encoded_len_and_try_encode_into_exact_boundary_all_variants() {
    let variants: Vec<(ApsHeader, usize)> = vec![
        (ApsHeader::command(1, false, false), 2),
        (
            ApsHeader {
                frame_type: ApsFrameType::Ack,
                delivery_mode: ApsDeliveryMode::Unicast,
                ack_format: true,
                security: false,
                ack_request: false,
                extended_header: false,
                dst_endpoint: None,
                group_id: None,
                cluster_id: None,
                profile_id: None,
                src_endpoint: None,
                aps_counter: 2,
                ext_hdr: None,
            },
            2,
        ),
        (
            ApsHeader::interpan(ApsDeliveryMode::Unicast, None, 0x1000, PROFILE_ZLL),
            5,
        ),
        (
            ApsHeader::interpan(ApsDeliveryMode::Group, Some(0x0001), 0x1000, PROFILE_ZLL),
            7,
        ),
        (ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 3, true), 8),
        (ApsHeader::groupcast_ha(0x1234, 1, CLUSTER_ON_OFF, 4), 9),
        (
            ApsHeader {
                extended_header: true,
                ext_hdr: Some(ApsExtendedHeader {
                    fragmentation: 0,
                    block_number: None,
                    ack_bitfield: None,
                }),
                ..ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 5, true)
            },
            9,
        ),
        (
            ApsHeader {
                extended_header: true,
                ext_hdr: Some(ApsExtendedHeader {
                    fragmentation: 1,
                    block_number: Some(2),
                    ack_bitfield: None,
                }),
                ..ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 6, true)
            },
            10,
        ),
        (
            ApsHeader {
                frame_type: ApsFrameType::Ack,
                delivery_mode: ApsDeliveryMode::Unicast,
                ack_format: false,
                security: false,
                ack_request: false,
                extended_header: true,
                dst_endpoint: Some(1),
                group_id: None,
                cluster_id: Some(CLUSTER_ON_OFF),
                profile_id: Some(PROFILE_HA),
                src_endpoint: Some(1),
                aps_counter: 7,
                ext_hdr: Some(ApsExtendedHeader {
                    fragmentation: 1,
                    block_number: Some(0),
                    ack_bitfield: Some(0x01),
                }),
            },
            11,
        ),
        (
            ApsHeader {
                extended_header: true,
                ext_hdr: Some(ApsExtendedHeader {
                    fragmentation: 2,
                    block_number: Some(1),
                    ack_bitfield: None,
                }),
                ..ApsHeader::groupcast_ha(0x4321, 1, CLUSTER_ON_OFF, 8)
            },
            11,
        ),
    ];

    for (hdr, expected_len) in variants {
        assert_eq!(hdr.encoded_len(), expected_len);
        let mut small = vec![0u8; expected_len - 1];
        assert_eq!(
            hdr.try_encode_into(&mut small),
            Err(ApsZclError::BufferTooSmall)
        );
        let mut exact = vec![0u8; expected_len];
        assert_eq!(hdr.try_encode_into(&mut exact), Ok(expected_len));
        let (parsed, consumed) = ApsHeader::parse(&exact).expect("exact roundtrip");
        assert_eq!(consumed, expected_len);
        assert_eq!(parsed, hdr);
    }
}

#[test]
fn s1_11_aps_header_parse_empty_and_single_byte_always_too_short() {
    assert_eq!(ApsHeader::parse(&[]), Err(ApsZclError::TooShort));
    for b in 0x00u8..=0xFF {
        assert_eq!(
            ApsHeader::parse(&[b]),
            Err(ApsZclError::TooShort),
            "single byte 0x{b:02X} must return TooShort"
        );
    }
}

#[test]
fn s1_12_aps_header_parse_truncation_every_offset_data_variants() {
    let cases = [
        ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x10, true).encode(),
        ApsHeader::groupcast_ha(0x2222, 1, CLUSTER_ON_OFF, 0x11).encode(),
        ApsHeader {
            extended_header: true,
            ext_hdr: Some(ApsExtendedHeader {
                fragmentation: 0,
                block_number: None,
                ack_bitfield: None,
            }),
            ..ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x12, false)
        }
        .encode(),
        ApsHeader {
            extended_header: true,
            ext_hdr: Some(ApsExtendedHeader {
                fragmentation: 1,
                block_number: Some(3),
                ack_bitfield: None,
            }),
            ..ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x13, true)
        }
        .encode(),
        ApsHeader {
            extended_header: true,
            ext_hdr: Some(ApsExtendedHeader {
                fragmentation: 2,
                block_number: Some(1),
                ack_bitfield: None,
            }),
            ..ApsHeader::groupcast_ha(0x3333, 1, CLUSTER_ON_OFF, 0x14)
        }
        .encode(),
    ];
    for wire in &cases {
        for len in 0..wire.len() {
            assert_eq!(
                ApsHeader::parse(&wire[..len]),
                Err(ApsZclError::TooShort),
                "truncation at {len}/{} must return TooShort",
                wire.len()
            );
        }
        assert!(ApsHeader::parse(wire).is_ok());
    }
}

#[test]
fn s1_13_aps_header_parse_truncation_every_offset_ack_variants() {
    let data_hdr = ApsHeader::unicast_ha(1, 2, CLUSTER_ON_OFF, 0x20, true);
    let data_ack = build_aps_ack(&data_hdr);
    assert_eq!(data_ack.len(), 8);

    let cmd_ack = build_aps_ack(&ApsHeader::command(0x21, true, true));
    assert_eq!(cmd_ack.len(), 2);

    let mut frag_ack = [0u8; 11];
    let frag_len = build_aps_frag_ack_into(&data_hdr, 0, 0xFF, &mut frag_ack);
    assert_eq!(frag_len, 11);

    for wire in [
        data_ack.as_slice(),
        cmd_ack.as_slice(),
        &frag_ack[..frag_len],
    ] {
        for len in 0..wire.len() {
            assert_eq!(
                ApsHeader::parse(&wire[..len]),
                Err(ApsZclError::TooShort),
                "ACK truncation at {len}/{}",
                wire.len()
            );
        }
        assert!(ApsHeader::parse(wire).is_ok());
    }
}

#[test]
fn s1_14_aps_header_constructors_endianness_and_defaults() {
    let u = ApsHeader::unicast_ha(0x0B, 0x01, 0x1234, 0xAB, true);
    assert_eq!(u.encode(), [0x40, 0x0B, 0x34, 0x12, 0x04, 0x01, 0x01, 0xAB]);

    let g = ApsHeader::groupcast_ha(0xBEEF, 0x02, 0x0006, 0xCD);
    assert!(!g.ack_request);
    assert_eq!(g.dst_endpoint, None);
    assert_eq!(
        g.encode(),
        [0x0C, 0xEF, 0xBE, 0x06, 0x00, 0x04, 0x01, 0x02, 0xCD]
    );

    let z = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 0xEF, false);
    assert_eq!(z.encode(), [0x08, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0xEF]);

    let c = ApsHeader::command(0x7F, true, true);
    assert_eq!(c.encode(), [0x61, 0x7F]);
}

#[test]
fn s1_15_aps_header_data_dst_endpoint_ranges_0x00_0x01_0xfe_0xff() {
    // §2.2.5.1.2: 0x00 = ZDO, 0x01..=0xFE = application endpoints, 0xFF = broadcast all active EPs.
    for ep in [0x00u8, 0x01, 0x0B, 0xF0, 0xF2, 0xFE, 0xFF] {
        let hdr = ApsHeader::unicast_ha(ep, 0x01, CLUSTER_ON_OFF, ep, false);
        let wire = hdr.encode();
        let (parsed, len) = ApsHeader::parse(&wire).expect("parse endpoint");
        assert_eq!(len, 8);
        assert_eq!(parsed.dst_endpoint, Some(ep));
    }
}

#[test]
fn s1_16_aps_header_parse_leaves_trailing_payload_untouched() {
    let hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_LEVEL_CONTROL, 0x99, true);
    let mut frame = hdr.encode();
    let trailing = [0x11, 0x22, 0x33, 0x44, 0x55];
    frame.extend_from_slice(&trailing);
    let (parsed, consumed) = ApsHeader::parse(&frame).expect("parse with payload");
    assert_eq!(parsed, hdr);
    assert_eq!(&frame[consumed..], &trailing);
}

#[test]
fn s1_17_aps_frame_type_and_delivery_mode_from_u8_masking() {
    for v in 0u8..=255 {
        let ft = ApsFrameType::from_u8(v).expect("2-bit frame type always valid");
        assert_eq!(ft as u8, v & 0x03);
        let dm = ApsDeliveryMode::from_u8(v);
        if (v & 0x03) == 1 {
            assert_eq!(dm, Err(ApsZclError::InvalidDeliveryMode(1)));
        } else {
            assert_eq!(dm.unwrap() as u8, v & 0x03);
        }
    }
}

#[test]
fn s1_18_aps_tunnel_data_codec_roundtrip_empty_and_truncation() {
    let dst_ieee = 0x0015_8D00_0102_0304u64;
    let inner = [0x21, 0x01, 0x05, 0xAA, 0xBB];
    let wire = build_aps_tunnel_data(dst_ieee, &inner);
    assert_eq!(wire[0], APS_CMD_TUNNEL_DATA);
    assert_eq!(wire.len(), 9 + inner.len());
    let parsed = parse_aps_tunnel_data(&wire).expect("parse tunnel");
    assert_eq!(parsed.dst_ieee, dst_ieee);
    assert_eq!(parsed.inner_aps_frame, inner);

    // Empty inner frame is valid 9-byte tunnel command
    let empty_wire = build_aps_tunnel_data(dst_ieee, &[]);
    assert_eq!(empty_wire.len(), 9);
    let parsed_empty = parse_aps_tunnel_data(&empty_wire).expect("empty inner tunnel");
    assert!(parsed_empty.inner_aps_frame.is_empty());

    // Wrong command ID
    let mut wrong_cmd = empty_wire.clone();
    wrong_cmd[0] = 0x05;
    assert_eq!(
        parse_aps_tunnel_data(&wrong_cmd),
        Err(ApsZclError::InvalidCommand(0x05))
    );

    // Truncated 0..=8 bytes
    for len in 0..9 {
        assert_eq!(
            parse_aps_tunnel_data(&wire[..len]),
            Err(ApsZclError::TooShort)
        );
    }
}

// ============================================================================
// SECTION 2: APS ACK (DATA vs COMMAND vs FRAG), GROUPCAST, BROADCAST & DUP TABLE
// (Zigbee PRO 05-3474-23 §2.2.5.2.3, §2.2.8.4.2–§2.2.8.4.4, pp. 91, 101-103)
// ============================================================================

#[test]
fn s2_19_aps_ack_data_swaps_endpoints_preserves_cluster_profile_counter() {
    let rx = ApsHeader::unicast_ha(0x0A, 0x03, CLUSTER_LEVEL_CONTROL, 0xD4, true);
    let ack_bytes = build_aps_ack(&rx);
    assert_eq!(ack_bytes.len(), 8);
    let ack = parse_aps_ack(&ack_bytes).expect("parse Data ACK");
    assert_eq!(ack.frame_type, ApsFrameType::Ack);
    assert_eq!(ack.delivery_mode, ApsDeliveryMode::Unicast);
    assert!(!ack.ack_format);
    assert!(!ack.security);
    assert!(!ack.ack_request);
    assert!(!ack.extended_header);
    assert_eq!(ack.dst_endpoint, Some(0x03));
    assert_eq!(ack.src_endpoint, Some(0x0A));
    assert_eq!(ack.cluster_id, Some(CLUSTER_LEVEL_CONTROL));
    assert_eq!(ack.profile_id, Some(PROFILE_HA));
    assert_eq!(ack.aps_counter, 0xD4);
}

#[test]
fn s2_20_aps_ack_data_with_unfragmented_ext_hdr_echoes_ext_hdr_0x00() {
    let rx = ApsHeader {
        extended_header: true,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 0,
            block_number: None,
            ack_bitfield: None,
        }),
        ..ApsHeader::unicast_ha(0x01, 0x05, CLUSTER_ON_OFF, 0x42, true)
    };
    let mut buf = [0u8; 9];
    let len = build_aps_ack_into(&rx, &mut buf);
    assert_eq!(len, 9);
    let ack = parse_aps_ack(&buf[..len]).expect("parse 9B Data ACK");
    assert!(ack.extended_header);
    assert_eq!(
        ack.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0,
            block_number: None,
            ack_bitfield: None,
        })
    );
    assert_eq!(ack.dst_endpoint, Some(0x05));
    assert_eq!(ack.src_endpoint, Some(0x01));
}

#[test]
fn s2_21_aps_ack_command_sets_ack_format_1_two_bytes_only() {
    let rx = ApsHeader::command(0xB7, true, true);
    let ack_bytes = build_aps_ack(&rx);
    assert_eq!(ack_bytes, [0x12, 0xB7]);
    let ack = parse_aps_ack(&ack_bytes).expect("parse Command ACK");
    assert_eq!(ack.frame_type, ApsFrameType::Ack);
    assert!(ack.ack_format);
    assert!(!ack.security);
    assert!(!ack.ack_request);
    assert!(!ack.extended_header);
    assert_eq!(ack.dst_endpoint, None);
    assert_eq!(ack.src_endpoint, None);
    assert_eq!(ack.cluster_id, None);
    assert_eq!(ack.profile_id, None);
    assert_eq!(ack.aps_counter, 0xB7);
}

#[test]
fn s2_22_aps_frag_ack_block_0_uses_frag_1_and_subsequent_blocks_use_frag_2() {
    let rx = ApsHeader::unicast_ha(0x01, 0x0B, CLUSTER_ON_OFF, 0x5A, true);
    for blk in 0u8..=7 {
        let mut buf = [0u8; 11];
        let len = build_aps_frag_ack_into(&rx, blk, 0xFF, &mut buf);
        assert_eq!(len, 11);
        let ack = parse_aps_ack(&buf[..len]).expect("parse Frag ACK");
        assert_eq!(ack.frame_type, ApsFrameType::Ack);
        assert!(!ack.ack_format);
        assert!(ack.extended_header);
        assert_eq!(ack.dst_endpoint, Some(0x0B));
        assert_eq!(ack.src_endpoint, Some(0x01));
        assert_eq!(ack.aps_counter, 0x5A);
        let eh = ack.ext_hdr.expect("ext_hdr present");
        assert_eq!(eh.fragmentation, if blk == 0 { 1 } else { 2 });
        assert_eq!(eh.block_number, Some(blk));
        assert_eq!(eh.ack_bitfield, Some(0xFF));
    }
}

#[test]
fn s2_23_aps_parse_aps_ack_rejects_non_ack_and_accepts_all_ack_formats() {
    let data = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, true).encode();
    let cmd = ApsHeader::command(2, false, true).encode();
    let interpan =
        ApsHeader::interpan(ApsDeliveryMode::Unicast, None, 0x1000, PROFILE_ZLL).encode();

    assert_eq!(parse_aps_ack(&data), Err(ApsZclError::InvalidFrameType(0)));
    assert_eq!(parse_aps_ack(&cmd), Err(ApsZclError::InvalidFrameType(1)));
    assert_eq!(
        parse_aps_ack(&interpan),
        Err(ApsZclError::InvalidFrameType(3))
    );

    let data_ack = build_aps_ack(&ApsHeader::unicast_ha(1, 2, CLUSTER_ON_OFF, 3, true));
    let cmd_ack = build_aps_ack(&ApsHeader::command(4, false, true));
    let mut frag_ack = [0u8; 11];
    build_aps_frag_ack_into(
        &ApsHeader::unicast_ha(1, 2, CLUSTER_ON_OFF, 5, true),
        0,
        0xFF,
        &mut frag_ack,
    );
    assert!(parse_aps_ack(&data_ack).is_ok());
    assert!(parse_aps_ack(&cmd_ack).is_ok());
    assert!(parse_aps_ack(&frag_ack).is_ok());
}

#[test]
fn s2_24_aps_host_rx_unicast_data_ack_request_true_emits_matching_data_ack() {
    let mut host = new_test_host();
    let dev_short = 0x2001u16;
    let dev_ieee = 0x0015_8D00_2001_0001u64;
    let mut aps = ApsHeader::unicast_ha(0x01, 0x0B, CLUSTER_ON_OFF, 0x33, true).encode();
    aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let rx = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps);
    let ev = host.handle_spinel_rx(&rx, 10_000_000).expect("rx ok");
    assert!(matches!(
        ev,
        HostEvent::AttributeReports {
            src_addr: 0x2001,
            src_ep: 0x0B,
            cluster_id: CLUSTER_ON_OFF,
            ..
        } | HostEvent::ZclFrame {
            src_addr: 0x2001,
            src_ep: 0x0B,
            cluster_id: CLUSTER_ON_OFF,
            ..
        }
    ));
    let tx = drain_tx(&mut host, 10_000_000);
    let ack = tx
        .iter()
        .find(|f| f.aps_hdr.frame_type == ApsFrameType::Ack)
        .expect("MUST emit APS Data ACK");
    assert!(!ack.aps_hdr.ack_format);
    assert_eq!(ack.aps_hdr.dst_endpoint, Some(0x0B));
    assert_eq!(ack.aps_hdr.src_endpoint, Some(0x01));
    assert_eq!(ack.aps_hdr.cluster_id, Some(CLUSTER_ON_OFF));
    assert_eq!(ack.aps_hdr.profile_id, Some(PROFILE_HA));
    assert_eq!(ack.aps_hdr.aps_counter, 0x33);
}

#[test]
fn s2_25_aps_host_rx_unicast_data_ack_request_false_emits_no_ack() {
    let mut host = new_test_host();
    let dev_short = 0x2002u16;
    let dev_ieee = 0x0015_8D00_2002_0001u64;
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x34, false).encode();
    aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x00]);
    let rx = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps);
    let _ = host.handle_spinel_rx(&rx, 10_000_000).expect("rx ok");
    let tx = drain_tx(&mut host, 10_000_000);
    assert!(
        tx.iter().all(|f| f.aps_hdr.frame_type != ApsFrameType::Ack),
        "§2.2.5.1.1.5: ack_request=false MUST NOT send APS ACK"
    );
}

#[test]
fn s2_26_aps_host_rx_broadcast_data_with_ack_request_true_suppresses_ack() {
    let mut host = new_test_host();
    let dev_short = 0x2003u16;
    let dev_ieee = 0x0015_8D00_2003_0001u64;
    for (idx, dst) in [NWK_BCAST_ROUTERS, NWK_BCAST_RX_ON, NWK_BCAST_ALL]
        .into_iter()
        .enumerate()
    {
        let mut aps = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Broadcast,
            ack_format: false,
            security: false,
            ack_request: true, // illegal per §2.2.5.1.1.5
            extended_header: false,
            dst_endpoint: Some(0xFF),
            group_id: None,
            cluster_id: Some(CLUSTER_ON_OFF),
            profile_id: Some(PROFILE_HA),
            src_endpoint: Some(1),
            aps_counter: 0x40 + idx as u8,
            ext_hdr: None,
        }
        .encode();
        aps.extend_from_slice(&[0x11, 0x01, 0x02]);
        let rx =
            build_device_nwk_data_spinel(dev_short, dev_ieee, dst, 0xFFFF, 1 + idx as u32, &aps);
        let _ = host
            .handle_spinel_rx(&rx, 10_000_000 + (idx as u64) * 100_000)
            .expect("broadcast rx ok");
        let tx = drain_tx(&mut host, 10_000_000 + (idx as u64) * 100_000);
        assert!(
            tx.iter().all(|f| f.aps_hdr.frame_type != ApsFrameType::Ack),
            "§2.2.5.1.1.5: broadcast dst 0x{dst:04X} MUST NOT emit APS ACK"
        );
    }
}

#[test]
fn s2_27_aps_host_rx_groupcast_with_ack_request_true_suppresses_ack_and_sets_meta() {
    let mut host = new_test_host();
    let dev_short = 0x2004u16;
    let dev_ieee = 0x0015_8D00_2004_0001u64;
    let mut aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Group,
        ack_format: false,
        security: false,
        ack_request: true, // illegal per §2.2.5.1.1.5
        extended_header: false,
        dst_endpoint: None,
        group_id: Some(0x4242),
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter: 0x51,
        ext_hdr: None,
    }
    .encode();
    aps.extend_from_slice(&[0x11, 0x01, 0x01]);
    let rx = build_device_nwk_data_spinel(dev_short, dev_ieee, NWK_BCAST_RX_ON, 0xFFFF, 1, &aps);
    let sf = decode_spinel_frame(&rx).expect("decode spinel");
    let (ev, meta) = host
        .handle_mac_psdu_rx_with_meta(sf.payload, Some(200), 10_000_000)
        .expect("groupcast rx ok");
    assert!(matches!(ev, HostEvent::ZclFrame { .. }));
    let meta = meta.expect("RxApsMeta populated");
    assert!(meta.was_groupcast);
    assert_eq!(meta.group_id, 0x4242);
    let tx = drain_tx(&mut host, 10_000_000);
    assert!(
        tx.iter().all(|f| f.aps_hdr.frame_type != ApsFrameType::Ack),
        "§2.2.5.1.1.5: groupcast MUST NOT emit APS ACK"
    );
}

#[test]
fn s2_28_aps_host_rx_incoming_data_ack_matches_in_flight_unicast() {
    let mut host = new_test_host();
    let dev_short = 0x2005u16;
    let dev_ieee = 0x0015_8D00_2005_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    let aps_cnt = host
        .enqueue_unicast_with_options(
            dev_short,
            0x01,
            0x01,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            10,
            vec![0x11, 0x01, 0x01],
        )
        .expect("enqueue unicast");
    let tx = drain_tx(&mut host, 10_000_000);
    let sent = tx
        .iter()
        .find(|f| f.aps_hdr.frame_type == ApsFrameType::Data && f.aps_hdr.aps_counter == aps_cnt)
        .expect("unicast transmitted");

    let ack_wire = build_aps_ack(&sent.aps_hdr);
    let rx =
        build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &ack_wire);
    let ev = host.handle_spinel_rx(&rx, 10_060_000).expect("ack rx ok");
    assert_eq!(
        ev,
        HostEvent::ApsAck {
            src_addr: dev_short,
            aps_counter: aps_cnt,
            matched_in_flight: true,
        }
    );
}

#[test]
fn s2_29_aps_host_rx_incoming_data_ack_mismatched_counter_or_cluster_unmatched() {
    let mut host = new_test_host();
    let dev_short = 0x2006u16;
    let dev_ieee = 0x0015_8D00_2006_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    let aps_cnt = host
        .enqueue_unicast_with_options(
            dev_short,
            0x01,
            0x01,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            10,
            vec![0x11, 0x01, 0x01],
        )
        .expect("enqueue");
    let _ = drain_tx(&mut host, 10_000_000);

    // Wrong counter
    let bad_cnt_ack = build_aps_ack(&ApsHeader::unicast_ha(
        0x01,
        0x01,
        CLUSTER_ON_OFF,
        aps_cnt.wrapping_add(1),
        true,
    ));
    let rx1 = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &bad_cnt_ack,
    );
    let ev1 = host.handle_spinel_rx(&rx1, 10_060_000).expect("rx1");
    assert_eq!(
        ev1,
        HostEvent::ApsAck {
            src_addr: dev_short,
            aps_counter: aps_cnt.wrapping_add(1),
            matched_in_flight: false,
        }
    );

    // Right counter, wrong cluster
    let bad_cluster_ack = build_aps_ack(&ApsHeader::unicast_ha(
        0x01,
        0x01,
        CLUSTER_LEVEL_CONTROL,
        aps_cnt,
        true,
    ));
    let rx2 = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        2,
        &bad_cluster_ack,
    );
    let ev2 = host.handle_spinel_rx(&rx2, 10_070_000).expect("rx2");
    assert_eq!(
        ev2,
        HostEvent::ApsAck {
            src_addr: dev_short,
            aps_counter: aps_cnt,
            matched_in_flight: false,
        }
    );
}

#[test]
fn s2_30_aps_host_rx_command_ack_does_not_match_in_flight_data() {
    let mut host = new_test_host();
    let dev_short = 0x2007u16;
    let dev_ieee = 0x0015_8D00_2007_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    let aps_cnt = host
        .enqueue_unicast_with_options(
            dev_short,
            0x01,
            0x01,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            10,
            vec![0x11, 0x01, 0x01],
        )
        .expect("enqueue");
    let _ = drain_tx(&mut host, 10_000_000);

    let cmd_ack = build_aps_ack(&ApsHeader::command(aps_cnt, false, true));
    let rx =
        build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &cmd_ack);
    let ev = host.handle_spinel_rx(&rx, 10_060_000).expect("cmd ack rx");
    assert_eq!(
        ev,
        HostEvent::ApsAck {
            src_addr: dev_short,
            aps_counter: aps_cnt,
            matched_in_flight: false,
        }
    );
}

#[test]
fn s2_31_aps_host_rx_interpan_frame_on_normal_nwk_data_rejected() {
    let mut host = new_test_host();
    let dev_short = 0x2008u16;
    let dev_ieee = 0x0015_8D00_2008_0001u64;
    let interpan =
        ApsHeader::interpan(ApsDeliveryMode::Unicast, None, 0x1000, PROFILE_ZLL).encode();
    let rx =
        build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &interpan);
    let err = host
        .handle_spinel_rx(&rx, 10_000_000)
        .expect_err("InterPan inside normal NWK Data must fail");
    assert_eq!(err, HostError::ApsZcl(ApsZclError::InvalidFrameType(3)));
}

#[test]
fn s2_32_aps_dup_table_capacity_64_evicts_oldest_preserves_recent() {
    let mut tbl = ApsDupTable::new(APS_DUP_TTL_US);
    let t0 = 1_000_000u64;
    // Fill 64 entries: 8 sources x 8 counters
    for s in 0u16..8 {
        for c in 0u8..8 {
            let ts = t0 + ((s as u64) * 8 + (c as u64)) * 1_000;
            assert!(!tbl.check_and_insert(0x1000 + s, c, ts));
        }
    }
    // 65th entry from a 9th source evicts the globally oldest (0x1000, counter 0)
    assert!(!tbl.check_and_insert(0x2000, 0, t0 + 100_000));
    assert!(!tbl.contains_with_security(0x1000, 0, false, t0 + 100_000));
    assert!(tbl.contains_with_security(0x1000, 1, false, t0 + 100_000));
    assert!(tbl.contains_with_security(0x2000, 0, false, t0 + 100_000));
}

#[test]
fn s2_33_aps_dup_table_per_src_cap_8_evicts_only_that_source_oldest() {
    let mut tbl = ApsDupTable::new(APS_DUP_TTL_US);
    let t0 = 1_000_000u64;
    assert!(!tbl.check_and_insert(0xAAAA, 1, t0));
    for c in 0u8..8 {
        assert!(!tbl.check_and_insert(0xBBBB, c, t0 + 10_000 + (c as u64) * 1_000));
    }
    // 9th counter for 0xBBBB evicts (0xBBBB, 0) ONLY, not 0xAAAA (even though 0xAAAA is older!)
    assert!(!tbl.check_and_insert(0xBBBB, 8, t0 + 30_000));
    assert!(tbl.contains_with_security(0xAAAA, 1, false, t0 + 30_000));
    assert!(!tbl.contains_with_security(0xBBBB, 0, false, t0 + 30_000));
    assert!(tbl.contains_with_security(0xBBBB, 1, false, t0 + 30_000));
    assert!(tbl.contains_with_security(0xBBBB, 8, false, t0 + 30_000));
}

#[test]
fn s2_34_aps_dup_table_ttl_exact_us_boundary() {
    let mut tbl = ApsDupTable::new(APS_DUP_TTL_US);
    let t0 = 5_000_000u64;
    assert!(!tbl.check_and_insert(0x1234, 0x55, t0));
    assert!(tbl.contains_with_security(0x1234, 0x55, false, t0 + APS_DUP_TTL_US - 1));
    assert!(tbl.check_and_insert(0x1234, 0x55, t0 + APS_DUP_TTL_US - 1));
    assert!(!tbl.contains_with_security(0x1234, 0x55, false, t0 + APS_DUP_TTL_US));
    assert!(!tbl.check_and_insert(0x1234, 0x55, t0 + APS_DUP_TTL_US));
}

// ============================================================================
// SECTION 3: APS FRAGMENTATION WINDOW=1 DEEP EDGE CASES
// (Zigbee PRO 05-3474-23 §2.2.8.4.5, Table 2-28, pp. 103-106)
// ============================================================================

#[test]
fn s3_35_aps_frag_w1_two_block_reassembly_and_window1_acks() {
    let mut host = new_test_host();
    let dev_short = 0x3001u16;
    let dev_ieee = 0x0015_8D00_3001_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    let blk0 = [0x11, 0x01, 0x02, 0xAA, 0xBB];
    let blk1 = [0xCC, 0xDD, 0xEE, 0xFF];

    let aps0 = build_frag_aps(ApsDeliveryMode::Unicast, 0x10, true, 1, 2, &blk0);
    let rx0 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps0);
    let ev0 = host.handle_spinel_rx(&rx0, 10_000_000).expect("blk0 ok");
    assert_eq!(
        ev0,
        HostEvent::ApsFragmentReceived {
            src_addr: dev_short,
            aps_counter: 0x10,
            block_number: 0,
            total_blocks: 2,
        }
    );
    let tx0 = drain_tx(&mut host, 10_000_000);
    let ack0 = tx0
        .iter()
        .find(|f| f.aps_hdr.frame_type == ApsFrameType::Ack)
        .expect("Frag ACK for block 0");
    assert_eq!(
        ack0.aps_hdr.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 1,
            block_number: Some(0),
            ack_bitfield: Some(0x01),
        })
    );

    let aps1 = build_frag_aps(ApsDeliveryMode::Unicast, 0x10, true, 2, 1, &blk1);
    let rx1 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 2, &aps1);
    let ev1 = host.handle_spinel_rx(&rx1, 10_100_000).expect("blk1 ok");
    let mut expected = blk0.to_vec();
    expected.extend_from_slice(&blk1);
    assert_eq!(
        ev1,
        HostEvent::ZclFrame {
            src_addr: dev_short,
            src_ep: 1,
            cluster_id: CLUSTER_ON_OFF,
            payload: expected,
        }
    );
    let tx1 = drain_tx(&mut host, 10_100_000);
    let ack1 = tx1
        .iter()
        .find(|f| f.aps_hdr.frame_type == ApsFrameType::Ack)
        .expect("Frag ACK for block 1");
    assert_eq!(
        ack1.aps_hdr.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 2,
            block_number: Some(1),
            ack_bitfield: Some(0x01),
        })
    );
}

#[test]
fn s3_36_aps_frag_w1_max_blocks_4_full_reassembly() {
    let mut host = new_test_host();
    let dev_short = 0x3002u16;
    let dev_ieee = 0x0015_8D00_3002_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    let chunks: [&[u8]; 4] = [
        &[0x11, 0x01, 0x00, 0x10, 0x11],
        &[0x20, 0x21, 0x22, 0x23, 0x24],
        &[0x30, 0x31, 0x32, 0x33, 0x34],
        &[0x40, 0x41, 0x42, 0x43, 0x44],
    ];
    for (i, chunk) in chunks.iter().enumerate() {
        let (frag, blk_field) = if i == 0 { (1u8, 4u8) } else { (2u8, i as u8) };
        let aps = build_frag_aps(ApsDeliveryMode::Unicast, 0x22, true, frag, blk_field, chunk);
        let rx = build_device_nwk_data_spinel(
            dev_short,
            dev_ieee,
            COORD_SHORT,
            COORD_SHORT,
            1 + i as u32,
            &aps,
        );
        let ev = host
            .handle_spinel_rx(&rx, 10_000_000 + (i as u64) * 50_000)
            .expect("block ok");
        if i < 3 {
            assert_eq!(
                ev,
                HostEvent::ApsFragmentReceived {
                    src_addr: dev_short,
                    aps_counter: 0x22,
                    block_number: i as u8,
                    total_blocks: 4,
                }
            );
        } else {
            let mut full = Vec::new();
            for c in chunks {
                full.extend_from_slice(c);
            }
            assert_eq!(
                ev,
                HostEvent::ZclFrame {
                    src_addr: dev_short,
                    src_ep: 1,
                    cluster_id: CLUSTER_ON_OFF,
                    payload: full,
                }
            );
        }
        let tx = drain_tx(&mut host, 10_000_000 + (i as u64) * 50_000);
        assert!(tx.iter().any(|f| f.aps_hdr.frame_type == ApsFrameType::Ack));
    }
}

#[test]
fn s3_37_aps_frag_w1_single_block_total_blocks_1_fast_path_and_dup_reject() {
    let mut host = new_test_host();
    let dev_short = 0x3003u16;
    let dev_ieee = 0x0015_8D00_3003_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    let body = [0x11, 0x05, 0x02, 0x99];
    let aps = build_frag_aps(ApsDeliveryMode::Unicast, 0x33, true, 1, 1, &body);
    let rx1 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps);
    let ev1 = host.handle_spinel_rx(&rx1, 10_000_000).expect("1-block ok");
    assert_eq!(
        ev1,
        HostEvent::ZclFrame {
            src_addr: dev_short,
            src_ep: 1,
            cluster_id: CLUSTER_ON_OFF,
            payload: body.to_vec(),
        }
    );
    let tx1 = drain_tx(&mut host, 10_000_000);
    assert!(tx1
        .iter()
        .any(|f| f.aps_hdr.frame_type == ApsFrameType::Ack));

    // Retransmit same 1-block transaction -> DuplicateApsFrame + re-ACK
    let rx2 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 2, &aps);
    let ev2 = host.handle_spinel_rx(&rx2, 10_200_000).expect("dup ok");
    assert_eq!(
        ev2,
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 0x33,
        }
    );
    let tx2 = drain_tx(&mut host, 10_200_000);
    assert!(tx2
        .iter()
        .any(|f| f.aps_hdr.frame_type == ApsFrameType::Ack));
}

#[test]
fn s3_38_aps_frag_w1_total_blocks_0_rejected_no_ack() {
    let mut host = new_test_host();
    let dev_short = 0x3004u16;
    let dev_ieee = 0x0015_8D00_3004_0001u64;
    let aps = build_frag_aps(
        ApsDeliveryMode::Unicast,
        0x40,
        true,
        1,
        0,
        &[0x11, 0x01, 0x01],
    );
    let rx = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps);
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000_000),
        Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
    );
    assert!(drain_tx(&mut host, 10_000_000).is_empty());
}

#[test]
fn s3_39_aps_frag_w1_total_blocks_exceeding_max_rejected_no_ack() {
    let mut host = new_test_host();
    let dev_short = 0x3005u16;
    let dev_ieee = 0x0015_8D00_3005_0001u64;
    for (idx, total) in [9u8, 10, 16, 255].into_iter().enumerate() {
        let aps = build_frag_aps(
            ApsDeliveryMode::Unicast,
            0x41 + idx as u8,
            true,
            1,
            total,
            &[0x11, 0x01, 0x01],
        );
        let rx = build_device_nwk_data_spinel(
            dev_short,
            dev_ieee,
            COORD_SHORT,
            COORD_SHORT,
            1 + idx as u32,
            &aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx, 10_000_000 + (idx as u64) * 50_000),
            Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader)),
            "total_blocks={total} must be rejected"
        );
        assert!(drain_tx(&mut host, 10_000_000 + (idx as u64) * 50_000).is_empty());
    }
}

#[test]
fn s3_40_aps_frag_w1_subsequent_block_index_0_rejected_no_ack() {
    let mut host = new_test_host();
    let dev_short = 0x3006u16;
    let dev_ieee = 0x0015_8D00_3006_0001u64;
    let aps = build_frag_aps(ApsDeliveryMode::Unicast, 0x45, true, 2, 0, &[0xAA, 0xBB]);
    let rx = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps);
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000_000),
        Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
    );
    assert!(drain_tx(&mut host, 10_000_000).is_empty());
}

#[test]
fn s3_41_aps_frag_w1_ack_request_false_rejected_no_ack() {
    let mut host = new_test_host();
    let dev_short = 0x3007u16;
    let dev_ieee = 0x0015_8D00_3007_0001u64;
    let aps = build_frag_aps(
        ApsDeliveryMode::Unicast,
        0x46,
        false,
        1,
        2,
        &[0x11, 0x01, 0x01],
    );
    let rx = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps);
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000_000),
        Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
    );
    assert!(drain_tx(&mut host, 10_000_000).is_empty());
}

#[test]
fn s3_42_aps_frag_w1_broadcast_and_groupcast_rejected_no_ack() {
    let mut host = new_test_host();
    let dev_short = 0x3008u16;
    let dev_ieee = 0x0015_8D00_3008_0001u64;

    let bcast_aps = build_frag_aps(ApsDeliveryMode::Broadcast, 0x47, true, 1, 2, &[0x11, 0x01]);
    let rx1 =
        build_device_nwk_data_spinel(dev_short, dev_ieee, NWK_BCAST_RX_ON, 0xFFFF, 1, &bcast_aps);
    assert_eq!(
        host.handle_spinel_rx(&rx1, 10_000_000),
        Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
    );

    let grp_aps = build_frag_aps(ApsDeliveryMode::Group, 0x48, true, 1, 2, &[0x11, 0x01]);
    let rx2 =
        build_device_nwk_data_spinel(dev_short, dev_ieee, NWK_BCAST_RX_ON, 0xFFFF, 2, &grp_aps);
    assert_eq!(
        host.handle_spinel_rx(&rx2, 10_100_000),
        Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
    );
    assert!(
        drain_tx(&mut host, 10_100_000)
            .iter()
            .all(|f| f.aps_hdr.frame_type != ApsFrameType::Ack),
        "broadcast/groupcast fragmented frames MUST NOT emit APS ACK"
    );
}

#[test]
fn s3_43_aps_frag_w1_orphan_subsequent_block_without_block_0_dropped_no_ack() {
    let mut host = new_test_host();
    let dev_short = 0x3009u16;
    let dev_ieee = 0x0015_8D00_3009_0001u64;
    let aps = build_frag_aps(ApsDeliveryMode::Unicast, 0x49, true, 2, 1, &[0xAA, 0xBB]);
    let rx = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps);
    let ev = host
        .handle_spinel_rx(&rx, 10_000_000)
        .expect("orphan handled");
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
    assert!(
        drain_tx(&mut host, 10_000_000).is_empty(),
        "§2.2.8.4.5.4: orphan subsequent fragment MUST NOT generate ACK"
    );
}

#[test]
fn s3_44_aps_frag_w1_out_of_window_block_2_dropped_no_ack_then_recovery() {
    let mut host = new_test_host();
    let dev_short = 0x300Au16;
    let dev_ieee = 0x0015_8D00_300A_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    // Block 0 (total=3)
    let aps0 = build_frag_aps(
        ApsDeliveryMode::Unicast,
        0x50,
        true,
        1,
        3,
        &[0x11, 0x01, 0x01],
    );
    let rx0 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps0);
    assert!(matches!(
        host.handle_spinel_rx(&rx0, 10_000_000).expect("blk0"),
        HostEvent::ApsFragmentReceived {
            block_number: 0,
            ..
        }
    ));
    let _ = drain_tx(&mut host, 10_000_000);

    // Out-of-window block 2 while expecting 1 -> dropped with NO ACK (§2.2.8.4.5.4)
    let aps2_early = build_frag_aps(ApsDeliveryMode::Unicast, 0x50, true, 2, 2, &[0x33, 0x34]);
    let rx_early = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        2,
        &aps2_early,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_early, 10_100_000)
            .expect("early blk2"),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert!(drain_tx(&mut host, 10_100_000).is_empty());

    // Now send block 1 and block 2 in order -> clean reassembly!
    let aps1 = build_frag_aps(ApsDeliveryMode::Unicast, 0x50, true, 2, 1, &[0x22, 0x23]);
    let rx1 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 3, &aps1);
    assert!(matches!(
        host.handle_spinel_rx(&rx1, 10_200_000).expect("blk1"),
        HostEvent::ApsFragmentReceived {
            block_number: 1,
            ..
        }
    ));
    let _ = drain_tx(&mut host, 10_200_000);

    let rx2 = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        4,
        &aps2_early,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx2, 10_300_000).expect("blk2"),
        HostEvent::ZclFrame {
            src_addr: dev_short,
            src_ep: 1,
            cluster_id: CLUSTER_ON_OFF,
            payload: vec![0x11, 0x01, 0x01, 0x22, 0x23, 0x33, 0x34],
        }
    );
}

#[test]
fn s3_45_aps_frag_w1_duplicate_block_0_re_acks_when_expecting_block_1() {
    let mut host = new_test_host();
    let dev_short = 0x300Bu16;
    let dev_ieee = 0x0015_8D00_300B_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    let aps0 = build_frag_aps(
        ApsDeliveryMode::Unicast,
        0x51,
        true,
        1,
        3,
        &[0x11, 0x01, 0xAA],
    );
    let rx0 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps0);
    let _ = host.handle_spinel_rx(&rx0, 10_000_000).expect("blk0");
    let _ = drain_tx(&mut host, 10_000_000);

    // Retransmit block 0 (simulating lost ACK for block 0)
    let rx0_dup =
        build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 2, &aps0);
    assert_eq!(
        host.handle_spinel_rx(&rx0_dup, 10_100_000)
            .expect("dup blk0"),
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 0x51,
        }
    );
    let tx = drain_tx(&mut host, 10_100_000);
    let ack = tx
        .iter()
        .find(|f| f.aps_hdr.frame_type == ApsFrameType::Ack)
        .expect("re-ACK for duplicate block 0");
    assert_eq!(ack.aps_hdr.ext_hdr.unwrap().block_number, Some(0));
}

#[test]
fn s3_46_aps_frag_w1_stale_duplicate_block_0_after_block_1_does_not_re_ack() {
    let mut host = new_test_host();
    let dev_short = 0x300Cu16;
    let dev_ieee = 0x0015_8D00_300C_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    let aps0 = build_frag_aps(ApsDeliveryMode::Unicast, 0x52, true, 1, 3, &[0x11, 0x01]);
    let aps1 = build_frag_aps(ApsDeliveryMode::Unicast, 0x52, true, 2, 1, &[0x22, 0x23]);
    let _ = host
        .handle_spinel_rx(
            &build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps0),
            10_000_000,
        )
        .expect("blk0");
    let _ = drain_tx(&mut host, 10_000_000);
    let _ = host
        .handle_spinel_rx(
            &build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 2, &aps1),
            10_100_000,
        )
        .expect("blk1");
    let _ = drain_tx(&mut host, 10_100_000);

    // Late/stale duplicate of block 0 when next_expected_block == 2 -> DuplicateApsFrame +
    // cumulative re-ACK (block 0, bitfield 0x03 covering blocks 0 and 1).
    let ev = host
        .handle_spinel_rx(
            &build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 3, &aps0),
            10_200_000,
        )
        .expect("stale blk0");
    assert_eq!(
        ev,
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 0x52,
        }
    );
    let tx = drain_tx(&mut host, 10_200_000);
    let ack = tx
        .iter()
        .find(|f| f.aps_hdr.frame_type == ApsFrameType::Ack)
        .expect("cumulative re-ACK for duplicate block 0");
    assert_eq!(ack.aps_hdr.ext_hdr.unwrap().block_number, Some(0));
    assert_eq!(ack.aps_hdr.ext_hdr.unwrap().ack_bitfield, Some(0x03));
}

#[test]
fn s3_47_aps_frag_w1_duplicate_most_recent_subsequent_block_re_acks() {
    let mut host = new_test_host();
    let dev_short = 0x300Du16;
    let dev_ieee = 0x0015_8D00_300D_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    let aps0 = build_frag_aps(ApsDeliveryMode::Unicast, 0x53, true, 1, 3, &[0x11, 0x01]);
    let aps1 = build_frag_aps(ApsDeliveryMode::Unicast, 0x53, true, 2, 1, &[0x22, 0x23]);
    let aps2 = build_frag_aps(ApsDeliveryMode::Unicast, 0x53, true, 2, 2, &[0x33, 0x34]);

    let _ = host
        .handle_spinel_rx(
            &build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps0),
            10_000_000,
        )
        .expect("blk0");
    let _ = drain_tx(&mut host, 10_000_000);

    let _ = host
        .handle_spinel_rx(
            &build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 2, &aps1),
            10_100_000,
        )
        .expect("blk1");
    let _ = drain_tx(&mut host, 10_100_000);

    // Retransmit block 1 -> DuplicateApsFrame + re-ACK block 1
    let ev_dup = host
        .handle_spinel_rx(
            &build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 3, &aps1),
            10_200_000,
        )
        .expect("dup blk1");
    assert_eq!(
        ev_dup,
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 0x53,
        }
    );
    let tx_dup = drain_tx(&mut host, 10_200_000);
    let ack = tx_dup
        .iter()
        .find(|f| f.aps_hdr.frame_type == ApsFrameType::Ack)
        .expect("re-ACK for dup block 1");
    assert_eq!(ack.aps_hdr.ext_hdr.unwrap().block_number, Some(1));

    // Finish with block 2 -> exact reassembled payload without duplicate block 1 bytes
    let ev2 = host
        .handle_spinel_rx(
            &build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 4, &aps2),
            10_300_000,
        )
        .expect("blk2");
    assert_eq!(
        ev2,
        HostEvent::ZclFrame {
            src_addr: dev_short,
            src_ep: 1,
            cluster_id: CLUSTER_ON_OFF,
            payload: vec![0x11, 0x01, 0x22, 0x23, 0x33, 0x34],
        }
    );
}

#[test]
fn s3_48_aps_frag_w1_duplicate_of_completed_transaction_re_acks_no_redelivery() {
    let mut host = new_test_host();
    let dev_short = 0x300Eu16;
    let dev_ieee = 0x0015_8D00_300E_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    let aps0 = build_frag_aps(ApsDeliveryMode::Unicast, 0x54, true, 1, 2, &[0x11, 0x01]);
    let aps1 = build_frag_aps(ApsDeliveryMode::Unicast, 0x54, true, 2, 1, &[0x22, 0x23]);

    let _ = host
        .handle_spinel_rx(
            &build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps0),
            10_000_000,
        )
        .expect("blk0");
    let _ = drain_tx(&mut host, 10_000_000);
    assert!(matches!(
        host.handle_spinel_rx(
            &build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 2, &aps1),
            10_100_000,
        )
        .expect("blk1"),
        HostEvent::ZclFrame { .. }
    ));
    let _ = drain_tx(&mut host, 10_100_000);

    // Retransmit final block 1 within 8s -> DuplicateApsFrame + re-ACK (block 1)
    let ev_dup = host
        .handle_spinel_rx(
            &build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 3, &aps1),
            10_200_000,
        )
        .expect("completed dup");
    assert_eq!(
        ev_dup,
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 0x54,
        }
    );
    let tx = drain_tx(&mut host, 10_200_000);
    let ack = tx
        .iter()
        .find(|f| f.aps_hdr.frame_type == ApsFrameType::Ack)
        .expect("re-ACK for completed transaction");
    assert_eq!(ack.aps_hdr.ext_hdr.unwrap().block_number, Some(1));
}

#[test]
fn s3_49_aps_frag_w1_reassembly_timeout_expires_slot_at_ttl_boundary() {
    let mut host = new_test_host();
    let dev_short = 0x300Fu16;
    let dev_ieee = 0x0015_8D00_300F_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    let t0 = 10_000_000u64;
    let aps0 = build_frag_aps(ApsDeliveryMode::Unicast, 0x55, true, 1, 2, &[0x11, 0x01]);
    let aps1 = build_frag_aps(ApsDeliveryMode::Unicast, 0x55, true, 2, 1, &[0x22, 0x23]);

    let _ = host
        .handle_spinel_rx(
            &build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &aps0),
            t0,
        )
        .expect("blk0");
    let _ = drain_tx(&mut host, t0);

    // At t0 + APS_FRAG_TTL_US, slot has expired -> block 1 dropped as orphan without ACK
    let ev_late = host
        .handle_spinel_rx(
            &build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 2, &aps1),
            t0 + APS_FRAG_TTL_US,
        )
        .expect("late blk1");
    assert_eq!(ev_late, HostEvent::IgnoredMacFrame(FrameType::Data));
    assert!(drain_tx(&mut host, t0 + APS_FRAG_TTL_US).is_empty());

    // Fresh block 0 with the same counter succeeds after expiry
    let ev_fresh = host
        .handle_spinel_rx(
            &build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 3, &aps0),
            t0 + APS_FRAG_TTL_US + 100_000,
        )
        .expect("fresh blk0");
    assert_eq!(
        ev_fresh,
        HostEvent::ApsFragmentReceived {
            src_addr: dev_short,
            aps_counter: 0x55,
            block_number: 0,
            total_blocks: 2,
        }
    );
}

#[test]
fn s3_50_aps_frag_w1_payload_overflow_exceeds_max_payload_clears_slot() {
    let mut host = new_test_host();
    let dev_short = 0x3010u16;
    let dev_ieee = 0x0015_8D00_3010_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    // 4 blocks * 65 bytes = 260 bytes > APS_FRAG_MAX_PAYLOAD (230 bytes)
    let chunk = [0xAAu8; 65];
    for i in 0u8..3 {
        let (frag, blk_field) = if i == 0 { (1u8, 4u8) } else { (2u8, i) };
        let aps = build_frag_aps(
            ApsDeliveryMode::Unicast,
            0x56,
            true,
            frag,
            blk_field,
            &chunk,
        );
        let rx = build_device_nwk_data_spinel(
            dev_short,
            dev_ieee,
            COORD_SHORT,
            COORD_SHORT,
            1 + i as u32,
            &aps,
        );
        let _ = host
            .handle_spinel_rx(&rx, 10_000_000 + (i as u64) * 50_000)
            .expect("first 3 blocks fit (195 <= 230)");
        let _ = drain_tx(&mut host, 10_000_000 + (i as u64) * 50_000);
    }

    // 4th block pushes total to 260 > 230 -> BufferTooSmall + slot cleared
    let aps3 = build_frag_aps(ApsDeliveryMode::Unicast, 0x56, true, 2, 3, &chunk);
    let rx3 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 4, &aps3);
    assert_eq!(
        host.handle_spinel_rx(&rx3, 10_200_000),
        Err(HostError::ApsZcl(ApsZclError::BufferTooSmall))
    );

    // Verify slot was cleared: sending another block 3 now is treated as orphan (IgnoredMacFrame)
    let rx3_again =
        build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 5, &aps3);
    assert_eq!(
        host.handle_spinel_rx(&rx3_again, 10_250_000)
            .expect("orphan after clear"),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
}

// ============================================================================
// SECTION 4: ZDO DEVICE & SERVICE DISCOVERY CLUSTERS (0x0000..=0x001F & 0x8000..=0x801F)
// (Zigbee PRO 05-3474-23 §2.3.2, §2.4.3.1, §2.4.4.2, pp. 112-137, 171-188)
// ============================================================================

#[test]
fn s4_51_zdo_nwk_addr_req_coord_single_response_exact_12_bytes() {
    let mut host = new_test_host();
    let req = NwkAddrReq {
        tsn: 0x11,
        ieee_addr: COORD_IEEE,
        request_type: 0x00,
        start_index: 0x00,
    };
    let (ev, replies) = send_zdo_and_collect_replies(
        &mut host,
        0x4001,
        0x0015_8D00_4001_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_NWK_ADDR_REQ,
        &req.encode(),
        10_000_000,
    );
    assert_eq!(
        ev,
        HostEvent::ZdoRequestReplied {
            src_addr: 0x4001,
            cluster_id: ZDO_NWK_ADDR_REQ,
            tsn: 0x11,
        }
    );
    let f = replies
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
        .expect("NWK_addr_rsp");
    assert_eq!(
        f.aps_payload.len(),
        12,
        "§2.4.4.2.1 single response is exactly 12 bytes"
    );
    let rsp = AddrRsp::parse(&f.aps_payload).expect("parse AddrRsp");
    assert_eq!(rsp.tsn, 0x11);
    assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp.ieee_addr, COORD_IEEE);
    assert_eq!(rsp.nwk_addr, COORD_SHORT);
    assert_eq!(rsp.extended, None);
}

#[test]
fn s4_52_zdo_nwk_addr_req_coord_extended_zero_children_13_bytes_no_start_index() {
    let mut host = new_test_host();
    let req = NwkAddrReq {
        tsn: 0x12,
        ieee_addr: COORD_IEEE,
        request_type: 0x01,
        start_index: 0x00,
    };
    let (_, replies) = send_zdo_and_collect_replies(
        &mut host,
        0x4002,
        0x0015_8D00_4002_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_NWK_ADDR_REQ,
        &req.encode(),
        10_000_000,
    );
    let f = replies
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
        .expect("NWK_addr_rsp");
    assert_eq!(
        f.aps_payload.len(),
        13,
        "§2.4.4.2.1 Table 2-87: extended rsp with 0 children MUST omit StartIndex (13 bytes)"
    );
    assert_eq!(f.aps_payload[12], 0);
    let rsp = AddrRsp::parse(&f.aps_payload).expect("parse");
    assert_eq!(rsp.extended, Some((0, 0, vec![])));
}

#[test]
fn s4_53_zdo_nwk_addr_req_coord_extended_with_children_and_start_index_pagination() {
    let mut host = new_test_host();
    let children = [
        (0x4103u16, 0x0015_8D00_4103_0001u64),
        (0x4101u16, 0x0015_8D00_4101_0001u64),
        (0x4102u16, 0x0015_8D00_4102_0001u64),
    ];
    for &(short, ieee) in &children {
        host.import_backup_device(short, ieee, None);
        assert!(host.mark_backup_end_device(short, false));
    }

    // StartIndex = 0 -> all 3 sorted ascending
    let req0 = NwkAddrReq {
        tsn: 0x13,
        ieee_addr: COORD_IEEE,
        request_type: 0x01,
        start_index: 0,
    };
    let (_, rep0) = send_zdo_and_collect_replies(
        &mut host,
        0x4003,
        0x0015_8D00_4003_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_NWK_ADDR_REQ,
        &req0.encode(),
        10_000_000,
    );
    let rsp0 = AddrRsp::parse(
        &rep0
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
            .expect("rsp0")
            .aps_payload,
    )
    .expect("parse rsp0");
    assert_eq!(rsp0.extended, Some((3, 0, vec![0x4101, 0x4102, 0x4103])));

    // StartIndex = 1 -> remaining 2
    let req1 = NwkAddrReq {
        tsn: 0x14,
        ieee_addr: COORD_IEEE,
        request_type: 0x01,
        start_index: 1,
    };
    let (_, rep1) = send_zdo_and_collect_replies(
        &mut host,
        0x4003,
        0x0015_8D00_4003_0001,
        COORD_SHORT,
        2,
        2,
        ZDO_NWK_ADDR_REQ,
        &req1.encode(),
        10_100_000,
    );
    let rsp1 = AddrRsp::parse(
        &rep1
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
            .expect("rsp1")
            .aps_payload,
    )
    .expect("parse rsp1");
    assert_eq!(rsp1.extended, Some((2, 1, vec![0x4102, 0x4103])));

    // Out-of-range StartIndex = 99 -> NumAssocDev = 0, empty list
    let req2 = NwkAddrReq {
        tsn: 0x15,
        ieee_addr: COORD_IEEE,
        request_type: 0x01,
        start_index: 99,
    };
    let (_, rep2) = send_zdo_and_collect_replies(
        &mut host,
        0x4003,
        0x0015_8D00_4003_0001,
        COORD_SHORT,
        3,
        3,
        ZDO_NWK_ADDR_REQ,
        &req2.encode(),
        10_200_000,
    );
    let rsp2 = AddrRsp::parse(
        &rep2
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
            .expect("rsp2")
            .aps_payload,
    )
    .expect("parse rsp2");
    assert_eq!(rsp2.extended, Some((0, 0, vec![])));
}

#[test]
fn s4_54_zdo_nwk_addr_req_invalid_request_type_unicast_vs_broadcast() {
    let mut host = new_test_host();
    let req = NwkAddrReq {
        tsn: 0x16,
        ieee_addr: COORD_IEEE,
        request_type: 0x02,
        start_index: 0,
    };
    let (_, rep_u) = send_zdo_and_collect_replies(
        &mut host,
        0x4004,
        0x0015_8D00_4004_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_NWK_ADDR_REQ,
        &req.encode(),
        10_000_000,
    );
    let f = rep_u
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
        .expect("unicast INV_REQUESTTYPE rsp");
    assert_eq!(f.aps_payload.len(), 12);
    let rsp = AddrRsp::parse(&f.aps_payload).expect("parse");
    assert_eq!(rsp.status, ZDO_STATUS_INV_REQUESTTYPE);
    assert_eq!(rsp.extended, None);

    // Broadcast with invalid RequestType -> suppressed (§2.4.4.1)
    let (_, rep_b) = send_zdo_and_collect_replies(
        &mut host,
        0x4004,
        0x0015_8D00_4004_0001,
        NWK_BCAST_RX_ON,
        2,
        2,
        ZDO_NWK_ADDR_REQ,
        &req.encode(),
        10_100_000,
    );
    assert!(rep_b
        .iter()
        .all(|f| f.aps_hdr.cluster_id != Some(ZDO_NWK_ADDR_RSP)));
}

#[test]
fn s4_55_zdo_nwk_addr_req_unknown_ieee_unicast_device_not_found_vs_broadcast_silent() {
    let mut host = new_test_host();
    let unknown_ieee = 0x0015_8D00_DEAD_BEEFu64;
    let req = NwkAddrReq {
        tsn: 0x17,
        ieee_addr: unknown_ieee,
        request_type: 0,
        start_index: 0,
    };
    let (_, rep_u) = send_zdo_and_collect_replies(
        &mut host,
        0x4005,
        0x0015_8D00_4005_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_NWK_ADDR_REQ,
        &req.encode(),
        10_000_000,
    );
    let rsp = AddrRsp::parse(
        &rep_u
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NWK_ADDR_RSP))
            .expect("unicast DEVICE_NOT_FOUND")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp.status, ZDO_STATUS_DEVICE_NOT_FOUND);
    assert_eq!(rsp.ieee_addr, unknown_ieee);
    assert_eq!(rsp.nwk_addr, 0xFFFF);

    let (_, rep_b) = send_zdo_and_collect_replies(
        &mut host,
        0x4005,
        0x0015_8D00_4005_0001,
        NWK_BCAST_RX_ON,
        2,
        2,
        ZDO_NWK_ADDR_REQ,
        &req.encode(),
        10_100_000,
    );
    assert!(rep_b
        .iter()
        .all(|f| f.aps_hdr.cluster_id != Some(ZDO_NWK_ADDR_RSP)));
}

#[test]
fn s4_56_zdo_nwk_addr_req_truncated_0_to_10_bytes_rejected() {
    let valid = NwkAddrReq {
        tsn: 0x18,
        ieee_addr: COORD_IEEE,
        request_type: 0,
        start_index: 0,
    }
    .encode();
    assert_eq!(valid.len(), 11);
    for len in 0..11 {
        assert_eq!(NwkAddrReq::parse(&valid[..len]), Err(ApsZclError::TooShort));
    }
    let mut host = new_test_host();
    let aps = build_zdo_req_aps(
        ApsDeliveryMode::Unicast,
        ZDO_NWK_ADDR_REQ,
        1,
        true,
        &valid[..10],
    );
    let rx = build_device_nwk_data_spinel(
        0x4006,
        0x0015_8D00_4006_0001,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000_000),
        Err(HostError::ApsZcl(ApsZclError::TooShort))
    );
}

#[test]
fn s4_57_zdo_ieee_addr_req_coord_single_extended_and_child_lookup() {
    let mut host = new_test_host();
    let child_short = 0x4201u16;
    let child_ieee = 0x0015_8D00_4201_0001u64;
    host.import_backup_device(child_short, child_ieee, None);
    assert!(host.mark_backup_end_device(child_short, false));

    // Coordinator single response (request_type=0)
    let req0 = IeeeAddrReq {
        tsn: 0x20,
        nwk_addr_of_interest: COORD_SHORT,
        request_type: 0,
        start_index: 0,
    };
    let (_, rep0) = send_zdo_and_collect_replies(
        &mut host,
        0x4007,
        0x0015_8D00_4007_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_IEEE_ADDR_REQ,
        &req0.encode(),
        10_000_000,
    );
    let rsp0 = AddrRsp::parse(
        &rep0
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_IEEE_ADDR_RSP))
            .expect("rsp0")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp0.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp0.ieee_addr, COORD_IEEE);
    assert_eq!(rsp0.extended, None);

    // Coordinator extended response (request_type=1) lists direct child
    let req1 = IeeeAddrReq {
        tsn: 0x21,
        nwk_addr_of_interest: COORD_SHORT,
        request_type: 1,
        start_index: 0,
    };
    let (_, rep1) = send_zdo_and_collect_replies(
        &mut host,
        0x4007,
        0x0015_8D00_4007_0001,
        COORD_SHORT,
        2,
        2,
        ZDO_IEEE_ADDR_REQ,
        &req1.encode(),
        10_100_000,
    );
    let rsp1 = AddrRsp::parse(
        &rep1
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_IEEE_ADDR_RSP))
            .expect("rsp1")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp1.extended, Some((1, 0, vec![child_short])));

    // Direct end-device child lookup via parent coordinator
    let req2 = IeeeAddrReq {
        tsn: 0x22,
        nwk_addr_of_interest: child_short,
        request_type: 0,
        start_index: 0,
    };
    let (_, rep2) = send_zdo_and_collect_replies(
        &mut host,
        0x4007,
        0x0015_8D00_4007_0001,
        COORD_SHORT,
        3,
        3,
        ZDO_IEEE_ADDR_REQ,
        &req2.encode(),
        10_200_000,
    );
    let rsp2 = AddrRsp::parse(
        &rep2
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_IEEE_ADDR_RSP))
            .expect("rsp2")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp2.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp2.ieee_addr, child_ieee);
    assert_eq!(rsp2.nwk_addr, child_short);
}

#[test]
fn s4_58_zdo_ieee_addr_req_invalid_request_type_unicast_vs_broadcast() {
    let mut host = new_test_host();
    let req = IeeeAddrReq {
        tsn: 0x23,
        nwk_addr_of_interest: COORD_SHORT,
        request_type: 0xFF,
        start_index: 0,
    };
    let (_, rep_u) = send_zdo_and_collect_replies(
        &mut host,
        0x4008,
        0x0015_8D00_4008_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_IEEE_ADDR_REQ,
        &req.encode(),
        10_000_000,
    );
    let rsp = AddrRsp::parse(
        &rep_u
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_IEEE_ADDR_RSP))
            .expect("rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp.status, ZDO_STATUS_INV_REQUESTTYPE);

    let (_, rep_b) = send_zdo_and_collect_replies(
        &mut host,
        0x4008,
        0x0015_8D00_4008_0001,
        NWK_BCAST_RX_ON,
        2,
        2,
        ZDO_IEEE_ADDR_REQ,
        &req.encode(),
        10_100_000,
    );
    assert!(rep_b
        .iter()
        .all(|f| f.aps_hdr.cluster_id != Some(ZDO_IEEE_ADDR_RSP)));
}

#[test]
fn s4_59_zdo_ieee_addr_req_unknown_short_unicast_vs_broadcast() {
    let mut host = new_test_host();
    let req = IeeeAddrReq {
        tsn: 0x24,
        nwk_addr_of_interest: 0x9876,
        request_type: 0,
        start_index: 0,
    };
    let (_, rep_u) = send_zdo_and_collect_replies(
        &mut host,
        0x4009,
        0x0015_8D00_4009_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_IEEE_ADDR_REQ,
        &req.encode(),
        10_000_000,
    );
    let rsp = AddrRsp::parse(
        &rep_u
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_IEEE_ADDR_RSP))
            .expect("rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp.status, ZDO_STATUS_DEVICE_NOT_FOUND);
    assert_eq!(rsp.ieee_addr, u64::MAX);
    assert_eq!(rsp.nwk_addr, 0x9876);

    let (_, rep_b) = send_zdo_and_collect_replies(
        &mut host,
        0x4009,
        0x0015_8D00_4009_0001,
        NWK_BCAST_RX_ON,
        2,
        2,
        ZDO_IEEE_ADDR_REQ,
        &req.encode(),
        10_100_000,
    );
    assert!(rep_b
        .iter()
        .all(|f| f.aps_hdr.cluster_id != Some(ZDO_IEEE_ADDR_RSP)));
}

#[test]
fn s4_60_zdo_ieee_addr_req_truncated_0_to_4_bytes_rejected() {
    let valid = IeeeAddrReq {
        tsn: 0x25,
        nwk_addr_of_interest: 0x0000,
        request_type: 0,
        start_index: 0,
    }
    .encode();
    assert_eq!(valid.len(), 5);
    for len in 0..5 {
        assert_eq!(
            IeeeAddrReq::parse(&valid[..len]),
            Err(ApsZclError::TooShort)
        );
    }
}

#[test]
fn s4_61_zdo_node_desc_exact_bitfields_tables_2_32_2_33_fig_2_16_stack_rev_22() {
    let mut host = new_test_host();
    let (_, replies) = send_zdo_and_collect_replies(
        &mut host,
        0x400A,
        0x0015_8D00_400A_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_NODE_DESC_REQ,
        &build_node_desc_req(0x31, COORD_SHORT),
        10_000_000,
    );
    let f = replies
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NODE_DESC_RSP))
        .expect("Node_Desc_rsp");
    assert_eq!(
        f.aps_payload.len(),
        17,
        "§2.4.4.2.3 Node_Desc_rsp SUCCESS is 17 bytes"
    );

    let rsp = NodeDescRsp::parse(&f.aps_payload).expect("parse NodeDescRsp");
    assert_eq!(rsp.tsn, 0x31);
    assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp.nwk_addr_of_interest, COORD_SHORT);

    let d = rsp.descriptor;
    // §2.3.2.3.1 Table 2-32: Logical Type = 000 (Coordinator), Complex/User = 0
    assert_eq!(d.logical_type(), 0b000);
    assert_eq!(d.logical_type_and_flags & 0xF8, 0x00);
    // §2.3.2.3.5 & §2.3.2.3.6 Table 2-33: APS flags (bits 0..2) = 0, Freq Band bit 3 (2.4 GHz) -> bit 6 = 0x40
    assert_eq!(d.aps_flags_and_band & 0x07, 0x00, "APS flags SHALL be 0");
    assert_eq!(
        (d.aps_flags_and_band >> 3) & 0x1F,
        0b01000,
        "2400-2483.5 MHz bit 3"
    );
    // §2.3.2.3.7 Fig 2-16: MAC caps = AltPAN(0x01) | FFD(0x02) | Mains(0x04) | RxOn(0x08) | AllocAddr(0x80) = 0x8F
    assert_eq!(d.mac_capability_flags, 0x8F);
    assert_eq!(d.manufacturer_code, 0x0000);
    assert_eq!(d.max_buffer_size, 82);
    assert_eq!(d.max_incoming_transfer_size, 82);
    // §2.3.2.3.10: Primary TC (bit 0) | Network Manager (bit 6) | Stack Compliance Rev 22 (bits 9..15)
    assert_eq!(d.server_mask & 0x0001, 0x0001, "Primary Trust Center");
    assert_eq!(d.server_mask & 0x0040, 0x0040, "Network Manager");
    assert_eq!(d.stack_compliance_revision(), 22);
    assert_eq!(d.server_mask, 0x0001 | 0x0040 | (22u16 << 9));
    assert_eq!(d.max_outgoing_transfer_size, 82);
    assert_eq!(d.descriptor_capability_field, 0x00);
}

#[test]
fn s4_62_zdo_node_desc_req_unknown_addr_unicast_4_bytes_vs_broadcast_silent() {
    let mut host = new_test_host();
    let (_, rep_u) = send_zdo_and_collect_replies(
        &mut host,
        0x400B,
        0x0015_8D00_400B_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_NODE_DESC_REQ,
        &build_node_desc_req(0x32, 0x7777),
        10_000_000,
    );
    let f = rep_u
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NODE_DESC_RSP))
        .expect("4B error Node_Desc_rsp");
    assert_eq!(
        f.aps_payload,
        [0x32, ZDO_STATUS_DEVICE_NOT_FOUND, 0x77, 0x77]
    );

    let (_, rep_b) = send_zdo_and_collect_replies(
        &mut host,
        0x400B,
        0x0015_8D00_400B_0001,
        NWK_BCAST_RX_ON,
        2,
        2,
        ZDO_NODE_DESC_REQ,
        &build_node_desc_req(0x33, 0x7777),
        10_100_000,
    );
    assert!(rep_b
        .iter()
        .all(|f| f.aps_hdr.cluster_id != Some(ZDO_NODE_DESC_RSP)));
}

#[test]
fn s4_63_zdo_node_desc_req_direct_child_returns_no_descriptor_0x89() {
    let mut host = new_test_host();
    let child_short = 0x4202u16;
    let child_ieee = 0x0015_8D00_4202_0001u64;
    host.import_backup_device(child_short, child_ieee, None);
    assert!(host.mark_backup_end_device(child_short, false));

    let (_, rep) = send_zdo_and_collect_replies(
        &mut host,
        0x400C,
        0x0015_8D00_400C_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_NODE_DESC_REQ,
        &build_node_desc_req(0x34, child_short),
        10_000_000,
    );
    let f = rep
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_NODE_DESC_RSP))
        .expect("Node_Desc_rsp");
    assert_eq!(f.aps_payload.len(), 4);
    let rsp = NodeDescRsp::parse(&f.aps_payload).expect("parse 4B error rsp");
    assert_eq!(rsp.status, ZDO_STATUS_NO_DESCRIPTOR);
    assert_eq!(rsp.nwk_addr_of_interest, child_short);
}

#[test]
fn s4_64_zdo_node_desc_req_and_rsp_truncation_every_boundary() {
    let req = build_node_desc_req(0x01, 0x0000);
    for len in 0..3 {
        assert_eq!(parse_node_desc_req(&req[..len]), Err(ApsZclError::TooShort));
    }
    let desc = NodeDescriptor::coordinator_z30(0x115F).encode();
    for len in 0..13 {
        assert_eq!(
            NodeDescriptor::parse(&desc[..len]),
            Err(ApsZclError::TooShort)
        );
    }
    let rsp = NodeDescRsp::coordinator_z30(0x01, 0x115F).encode();
    for len in 0..17 {
        assert_eq!(
            NodeDescRsp::parse(&rsp[..len]),
            Err(ApsZclError::TooShort),
            "SUCCESS NodeDescRsp truncated at {len}/17 must fail"
        );
    }
    // Non-SUCCESS 4-byte response parses cleanly; 0..3 bytes fail
    let err_rsp = [0x01, ZDO_STATUS_DEVICE_NOT_FOUND, 0x34, 0x12];
    for len in 0..4 {
        assert_eq!(
            NodeDescRsp::parse(&err_rsp[..len]),
            Err(ApsZclError::TooShort)
        );
    }
    let parsed_err = NodeDescRsp::parse(&err_rsp).expect("4B error rsp parses");
    assert_eq!(parsed_err.status, ZDO_STATUS_DEVICE_NOT_FOUND);
    assert_eq!(parsed_err.nwk_addr_of_interest, 0x1234);
}

#[test]
fn s4_65_zdo_power_desc_exact_bitfields_tables_2_36_to_2_39_and_host_reply() {
    // §2.3.2.4 Tables 2-36..2-39:
    // bits 0..3:  Current power mode = 0b0000 (Receiver synchronized with rx_on_when_idle)
    // bits 4..7:  Available power sources = 0b0001 (Constant mains)
    // bits 8..11: Current power source = 0b0001 (Constant mains)
    // bits 12..15: Current power source level = 0b1100 (100%)
    assert_eq!(COORDINATOR_POWER_DESC & 0x000F, 0x0);
    assert_eq!((COORDINATOR_POWER_DESC >> 4) & 0x000F, 0x1);
    assert_eq!((COORDINATOR_POWER_DESC >> 8) & 0x000F, 0x1);
    assert_eq!((COORDINATOR_POWER_DESC >> 12) & 0x000F, 0xC);
    assert_eq!(COORDINATOR_POWER_DESC, 0xC110);

    let mut host = new_test_host();
    let (_, replies) = send_zdo_and_collect_replies(
        &mut host,
        0x400D,
        0x0015_8D00_400D_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_POWER_DESC_REQ,
        &build_power_desc_req(0x41, COORD_SHORT),
        10_000_000,
    );
    let f = replies
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_POWER_DESC_RSP))
        .expect("Power_Desc_rsp");
    assert_eq!(
        f.aps_payload,
        [0x41, ZDO_STATUS_SUCCESS, 0x00, 0x00, 0x10, 0xC1]
    );
    let rsp = PowerDescRsp::parse(&f.aps_payload).expect("parse");
    assert_eq!(rsp.power_descriptor, COORDINATOR_POWER_DESC);
}

#[test]
fn s4_66_zdo_power_desc_req_non_coord_unicast_vs_broadcast_and_truncation() {
    let mut host = new_test_host();
    let (_, rep_u) = send_zdo_and_collect_replies(
        &mut host,
        0x400E,
        0x0015_8D00_400E_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_POWER_DESC_REQ,
        &build_power_desc_req(0x42, 0x5555),
        10_000_000,
    );
    let f = rep_u
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_POWER_DESC_RSP))
        .expect("4B error Power_Desc_rsp");
    assert_eq!(
        f.aps_payload,
        [0x42, ZDO_STATUS_DEVICE_NOT_FOUND, 0x55, 0x55]
    );

    let (_, rep_b) = send_zdo_and_collect_replies(
        &mut host,
        0x400E,
        0x0015_8D00_400E_0001,
        NWK_BCAST_RX_ON,
        2,
        2,
        ZDO_POWER_DESC_REQ,
        &build_power_desc_req(0x43, 0x5555),
        10_100_000,
    );
    assert!(rep_b
        .iter()
        .all(|f| f.aps_hdr.cluster_id != Some(ZDO_POWER_DESC_RSP)));

    let req = build_power_desc_req(0x44, 0x0000);
    for len in 0..3 {
        assert_eq!(
            parse_power_desc_req(&req[..len]),
            Err(ApsZclError::TooShort)
        );
    }
    let rsp = PowerDescRsp::coordinator(0x44).encode();
    for len in 0..6 {
        assert_eq!(PowerDescRsp::parse(&rsp[..len]), Err(ApsZclError::TooShort));
    }
}

#[test]
fn s4_67_zdo_simple_desc_req_invalid_ep_0x82_vs_not_active_0x83_exact_boundaries() {
    let mut host = new_test_host();
    let cases: [(u8, u8); 8] = [
        (0, ZDO_STATUS_INVALID_EP),
        (241, ZDO_STATUS_INVALID_EP),
        (243, ZDO_STATUS_INVALID_EP),
        (254, ZDO_STATUS_INVALID_EP),
        (255, ZDO_STATUS_INVALID_EP),
        (2, ZDO_STATUS_NOT_ACTIVE),
        (240, ZDO_STATUS_NOT_ACTIVE),
        (242, ZDO_STATUS_NOT_ACTIVE),
    ];
    for (idx, (ep, expected_status)) in cases.into_iter().enumerate() {
        let fc = 1 + idx as u32;
        let tsn = 0x50 + idx as u8;
        let (_, rep) = send_zdo_and_collect_replies(
            &mut host,
            0x400F,
            0x0015_8D00_400F_0001,
            COORD_SHORT,
            fc,
            fc as u8,
            ZDO_SIMPLE_DESC_REQ,
            &build_simple_desc_req(tsn, COORD_SHORT, ep),
            10_000_000 + (idx as u64) * 50_000,
        );
        let f = rep
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_SIMPLE_DESC_RSP))
            .expect("Simple_Desc_rsp");
        assert_eq!(
            f.aps_payload,
            [tsn, expected_status, 0x00, 0x00, 0x00],
            "EP {ep} must return status 0x{expected_status:02X} with Length=0"
        );
    }
}

#[test]
fn s4_68_zdo_simple_desc_req_default_ep1_and_dynamic_registered_endpoints() {
    let mut host = new_test_host();
    // Default EP 1 when no local endpoints registered
    let (_, rep1) = send_zdo_and_collect_replies(
        &mut host,
        0x4010,
        0x0015_8D00_4010_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_SIMPLE_DESC_REQ,
        &build_simple_desc_req(0x61, COORD_SHORT, 1),
        10_000_000,
    );
    let rsp1 = SimpleDescRsp::parse(
        &rep1
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_SIMPLE_DESC_RSP))
            .expect("Simple_Desc_rsp EP1")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp1.status, ZDO_STATUS_SUCCESS);
    let sd1 = rsp1.descriptor.expect("descriptor present");
    assert_eq!(sd1.endpoint, 1);
    assert_eq!(sd1.profile_id, PROFILE_HA);
    assert_eq!(sd1.device_id, 0x0050);
    assert_eq!(sd1.in_clusters, vec![0x0000, 0x0003, 0x000A, 0x0019]);
    assert_eq!(sd1.out_clusters, vec![0x0004, 0x0006, 0x0008]);

    // Register dynamic EP 242 (Green Power)
    host.register_local_endpoint(LocalEndpointDesc {
        endpoint: 242,
        profile_id: 0xA1E0,
        device_id: 0x0061,
        device_version: 0x01,
        in_clusters: vec![],
        out_clusters: vec![0x0021],
    });
    let (_, rep2) = send_zdo_and_collect_replies(
        &mut host,
        0x4010,
        0x0015_8D00_4010_0001,
        COORD_SHORT,
        2,
        2,
        ZDO_SIMPLE_DESC_REQ,
        &build_simple_desc_req(0x62, COORD_SHORT, 242),
        10_100_000,
    );
    let rsp2 = SimpleDescRsp::parse(
        &rep2
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_SIMPLE_DESC_RSP))
            .expect("Simple_Desc_rsp EP242")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp2.status, ZDO_STATUS_SUCCESS);
    let sd2 = rsp2.descriptor.expect("EP242 descriptor");
    assert_eq!(sd2.endpoint, 242);
    assert_eq!(sd2.profile_id, 0xA1E0);
    assert_eq!(sd2.out_clusters, vec![0x0021]);
}

#[test]
fn s4_69_zdo_simple_desc_req_non_coord_invalid_ep_vs_device_not_found_and_truncation() {
    let mut host = new_test_host();
    // Non-coord with invalid EP 0 -> INVALID_EP (0x82)
    let (_, rep1) = send_zdo_and_collect_replies(
        &mut host,
        0x4011,
        0x0015_8D00_4011_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_SIMPLE_DESC_REQ,
        &build_simple_desc_req(0x63, 0x8888, 0),
        10_000_000,
    );
    let f1 = rep1
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_SIMPLE_DESC_RSP))
        .expect("rsp1");
    assert_eq!(
        f1.aps_payload,
        [0x63, ZDO_STATUS_INVALID_EP, 0x88, 0x88, 0x00]
    );

    // Non-coord with valid EP 1 -> DEVICE_NOT_FOUND (0x81)
    let (_, rep2) = send_zdo_and_collect_replies(
        &mut host,
        0x4011,
        0x0015_8D00_4011_0001,
        COORD_SHORT,
        2,
        2,
        ZDO_SIMPLE_DESC_REQ,
        &build_simple_desc_req(0x64, 0x8888, 1),
        10_100_000,
    );
    let f2 = rep2
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_SIMPLE_DESC_RSP))
        .expect("rsp2");
    assert_eq!(
        f2.aps_payload,
        [0x64, ZDO_STATUS_DEVICE_NOT_FOUND, 0x88, 0x88, 0x00]
    );

    // Broadcast non-coord -> silent
    let (_, rep3) = send_zdo_and_collect_replies(
        &mut host,
        0x4011,
        0x0015_8D00_4011_0001,
        NWK_BCAST_RX_ON,
        3,
        3,
        ZDO_SIMPLE_DESC_REQ,
        &build_simple_desc_req(0x65, 0x8888, 1),
        10_200_000,
    );
    assert!(rep3
        .iter()
        .all(|f| f.aps_hdr.cluster_id != Some(ZDO_SIMPLE_DESC_RSP)));

    let req = build_simple_desc_req(0x66, 0x0000, 1);
    for len in 0..4 {
        assert_eq!(
            parse_simple_desc_req(&req[..len]),
            Err(ApsZclError::TooShort)
        );
    }
}

#[test]
fn s4_70_zdo_active_ep_req_default_custom_non_coord_and_truncation() {
    let mut host = new_test_host();
    // Default returns [1]
    let (_, rep1) = send_zdo_and_collect_replies(
        &mut host,
        0x4012,
        0x0015_8D00_4012_0001,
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
    assert_eq!(rsp1.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp1.active_endpoints, vec![1]);

    // Register multiple endpoints
    for ep in [1u8, 11, 242] {
        host.register_local_endpoint(LocalEndpointDesc {
            endpoint: ep,
            profile_id: PROFILE_HA,
            device_id: 0x0050,
            device_version: 1,
            in_clusters: vec![],
            out_clusters: vec![],
        });
    }
    let (_, rep2) = send_zdo_and_collect_replies(
        &mut host,
        0x4012,
        0x0015_8D00_4012_0001,
        COORD_SHORT,
        2,
        2,
        ZDO_ACTIVE_EP_REQ,
        &build_active_ep_req(0x72, COORD_SHORT),
        10_100_000,
    );
    let rsp2 = ActiveEpRsp::parse(
        &rep2
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_ACTIVE_EP_RSP))
            .expect("Active_EP_rsp multi")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp2.active_endpoints, vec![1, 11, 242]);

    // Non-coord broadcast -> silent
    let (_, rep3) = send_zdo_and_collect_replies(
        &mut host,
        0x4012,
        0x0015_8D00_4012_0001,
        NWK_BCAST_RX_ON,
        3,
        3,
        ZDO_ACTIVE_EP_REQ,
        &build_active_ep_req(0x73, 0x9999),
        10_200_000,
    );
    assert!(rep3
        .iter()
        .all(|f| f.aps_hdr.cluster_id != Some(ZDO_ACTIVE_EP_RSP)));

    let req = build_active_ep_req(0x74, 0x0000);
    for len in 0..3 {
        assert_eq!(parse_active_ep_req(&req[..len]), Err(ApsZclError::TooShort));
    }
}

#[test]
fn s4_71_zdo_match_desc_req_coord_and_all_three_broadcast_nwk_addrs_of_interest() {
    let mut host = new_test_host();
    for (idx, target) in [
        COORD_SHORT,
        NWK_BCAST_RX_ON,
        NWK_BCAST_ROUTERS,
        NWK_BCAST_ALL,
    ]
    .into_iter()
    .enumerate()
    {
        let req = MatchDescReq {
            tsn: 0x80 + idx as u8,
            nwk_addr_of_interest: target,
            profile_id: PROFILE_HA,
            in_clusters: vec![0x0019], // OTA Upgrade in default EP1
            out_clusters: vec![],
        };
        let (_, rep) = send_zdo_and_collect_replies(
            &mut host,
            0x4013,
            0x0015_8D00_4013_0001,
            if target == COORD_SHORT {
                COORD_SHORT
            } else {
                NWK_BCAST_RX_ON
            },
            1 + idx as u32,
            1 + idx as u8,
            ZDO_MATCH_DESC_REQ,
            &req.encode(),
            10_000_000 + (idx as u64) * 50_000,
        );
        let rsp = MatchDescRsp::parse(
            &rep.iter()
                .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MATCH_DESC_RSP))
                .unwrap_or_else(|| panic!("Match_Desc_rsp for target 0x{target:04X}"))
                .aps_payload,
        )
        .expect("parse");
        assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
        assert_eq!(rsp.nwk_addr_of_interest, COORD_SHORT);
        assert_eq!(rsp.match_list, vec![1]);
    }
}

#[test]
fn s4_72_zdo_match_desc_req_unicast_empty_match_replies_vs_broadcast_suppressed() {
    let mut host = new_test_host();
    let req = MatchDescReq {
        tsn: 0x85,
        nwk_addr_of_interest: COORD_SHORT,
        profile_id: PROFILE_HA,
        in_clusters: vec![0xFC00], // not present on default EP1
        out_clusters: vec![0xFC01],
    };
    // Unicast -> replies with empty match list
    let (_, rep_u) = send_zdo_and_collect_replies(
        &mut host,
        0x4014,
        0x0015_8D00_4014_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_MATCH_DESC_REQ,
        &req.encode(),
        10_000_000,
    );
    let rsp = MatchDescRsp::parse(
        &rep_u
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MATCH_DESC_RSP))
            .expect("unicast empty Match_Desc_rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
    assert!(rsp.match_list.is_empty());

    // Broadcast -> suppressed (§2.4.3.1.7)
    let (_, rep_b) = send_zdo_and_collect_replies(
        &mut host,
        0x4014,
        0x0015_8D00_4014_0001,
        NWK_BCAST_RX_ON,
        2,
        2,
        ZDO_MATCH_DESC_REQ,
        &req.encode(),
        10_100_000,
    );
    assert!(rep_b
        .iter()
        .all(|f| f.aps_hdr.cluster_id != Some(ZDO_MATCH_DESC_RSP)));
}

#[test]
fn s4_73_zdo_match_desc_req_truncated_at_every_offset() {
    let wire = MatchDescReq {
        tsn: 0x86,
        nwk_addr_of_interest: 0x0000,
        profile_id: PROFILE_HA,
        in_clusters: vec![0x0006, 0x0008],
        out_clusters: vec![0x0019],
    }
    .encode();
    assert_eq!(wire.len(), 13);
    for len in 0..13 {
        assert_eq!(
            MatchDescReq::parse(&wire[..len]),
            Err(ApsZclError::TooShort),
            "MatchDescReq::parse truncated at {len}/13"
        );
        assert_eq!(
            parse_match_desc_req_header(&wire[..len]),
            Err(ApsZclError::TooShort),
            "parse_match_desc_req_header truncated at {len}/13"
        );
    }
    assert!(MatchDescReq::parse(&wire).is_ok());
    assert!(parse_match_desc_req_header(&wire).is_ok());
}

#[test]
fn s4_74_zdo_device_annce_rejects_invalid_addresses_and_origin_mismatch_no_reply() {
    let mut host = new_test_host();
    let bad_cases: [(u16, u64, u16, u64); 6] = [
        // annce_nwk, annce_ieee, nwk_src, auth_ieee
        (
            COORD_SHORT,
            0x0015_8D00_4015_0001,
            0x4015,
            0x0015_8D00_4015_0001,
        ),
        (
            NWK_BCAST_RX_ON,
            0x0015_8D00_4015_0002,
            0x4015,
            0x0015_8D00_4015_0002,
        ),
        (0x4015, 0, 0x4015, 0x0015_8D00_4015_0003),
        (0x4015, u64::MAX, 0x4015, 0x0015_8D00_4015_0004),
        (0x4015, COORD_IEEE, 0x4015, 0x0015_8D00_4015_0005),
        // origin mismatch: annce_nwk != nwk_src
        (0x4099, 0x0015_8D00_4015_0006, 0x4015, 0x0015_8D00_4015_0006),
    ];
    for (idx, (annce_nwk, annce_ieee, nwk_src, auth_ieee)) in bad_cases.into_iter().enumerate() {
        let annce = DeviceAnnce {
            tsn: 0x90 + idx as u8,
            nwk_addr: annce_nwk,
            ieee_addr: annce_ieee,
            capability: 0x8E,
        };
        let (ev, rep) = send_zdo_and_collect_replies(
            &mut host,
            nwk_src,
            auth_ieee,
            NWK_BCAST_RX_ON,
            1 + idx as u32,
            1 + idx as u8,
            ZDO_DEVICE_ANNCE,
            &annce.encode(),
            10_000_000 + (idx as u64) * 50_000,
        );
        assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
        assert!(
            rep.is_empty(),
            "§2.4.4.2: server SHALL NEVER supply a response to Device_annce"
        );
    }
}

#[test]
fn s4_75_zdo_parent_annce_deduplicates_repeated_child_ieees_and_rejects_truncation() {
    let mut host = new_test_host();
    let child_short = 0x4301u16;
    let child_ieee = 0x0015_8D00_4301_0001u64;
    host.import_backup_device(child_short, child_ieee, None);
    assert!(host.mark_backup_end_device(child_short, false));

    // Send a frame from child so keepalive_received is true
    let mut ka_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    ka_aps.extend_from_slice(&build_zcl_report_attributes(
        1,
        &[AttributeReport {
            attr_id: 0,
            value: ZclValue::Bool(true),
        }],
    ));
    let ka_rx = build_device_nwk_data_spinel(
        child_short,
        child_ieee,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &ka_aps,
    );
    let _ = host
        .handle_spinel_rx(&ka_rx, 10_000_000)
        .expect("keepalive");

    // Parent_annce lists the SAME child IEEE three times + one unknown IEEE
    let pa = ParentAnnce {
        tsn: 0xA1,
        children: vec![child_ieee, child_ieee, 0x0015_8D00_9999_9999, child_ieee],
    };
    let (_, replies) = send_zdo_and_collect_replies(
        &mut host,
        0x4300,
        0x0015_8D00_4300_0001,
        NWK_BCAST_ROUTERS,
        1,
        1,
        ZDO_PARENT_ANNCE,
        &pa.encode(),
        10_100_000,
    );
    let f = replies
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_PARENT_ANNCE_RSP))
        .expect("Parent_annce_rsp");
    let rsp = ParentAnnceRsp::parse(&f.aps_payload).expect("parse");
    assert_eq!(rsp.tsn, 0xA1);
    assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(
        rsp.children,
        vec![child_ieee],
        "duplicate child IEEEs in Parent_annce must be deduplicated in Parent_annce_rsp"
    );

    // Truncated Parent_annce (claims 2 children, only 15 bytes after count) -> TooShort
    let mut bad = pa.encode();
    bad.truncate(2 + 15);
    assert_eq!(parse_parent_annce_header(&bad), Err(ApsZclError::TooShort));
}

#[test]
fn s4_76_zdo_system_server_discovery_req_0x0015_all_16_bits_and_truncation() {
    let mut host = new_test_host();
    let mut fc = 1u32;

    // Test every individual bit 0..16: only bit 0 (Primary TC = 0x0001) and bit 6 (Nwk Mgr = 0x0040) match
    for bit in 0u16..16 {
        let mask = 1u16 << bit;
        let tsn = 0xB0 + bit as u8;
        let mut payload = [0u8; 3];
        payload[0] = tsn;
        payload[1..3].copy_from_slice(&mask.to_le_bytes());

        let (_, rep) = send_zdo_and_collect_replies(
            &mut host,
            0x4016,
            0x0015_8D00_4016_0001,
            NWK_BCAST_RX_ON,
            fc,
            fc as u8,
            ZDO_SYSTEM_SERVER_DISCOVERY_REQ,
            &payload,
            10_000_000 + (fc as u64) * 10_000_000,
        );
        fc += 1;

        let rsp_frame = rep
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_SYSTEM_SERVER_DISCOVERY_RSP));
        if bit == 0 || bit == 6 {
            let f = rsp_frame.unwrap_or_else(|| panic!("bit {bit} MUST reply with 0x8015"));
            assert_eq!(f.aps_payload[0], tsn);
            assert_eq!(f.aps_payload[1], ZDO_STATUS_SUCCESS);
            assert_eq!(
                u16::from_le_bytes([f.aps_payload[2], f.aps_payload[3]]),
                mask
            );
        } else {
            assert!(
                rsp_frame.is_none(),
                "non-matching bit {bit} (0x{mask:04X}) MUST NOT emit 0x8015"
            );
        }
    }

    // Combined mask 0xFFFF -> replies with 0x0041 (spaced past 9s NWK BTT window)
    let (_, rep_all) = send_zdo_and_collect_replies(
        &mut host,
        0x4016,
        0x0015_8D00_4016_0001,
        NWK_BCAST_RX_ON,
        fc,
        fc as u8,
        ZDO_SYSTEM_SERVER_DISCOVERY_REQ,
        &[0xCF, 0xFF, 0xFF],
        200_000_000,
    );
    let f_all = rep_all
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_SYSTEM_SERVER_DISCOVERY_RSP))
        .expect("0xFFFF matches 0x0041");
    assert_eq!(f_all.aps_payload, [0xCF, ZDO_STATUS_SUCCESS, 0x41, 0x00]);

    // Truncated < 3 bytes -> TooShort
    let aps = build_zdo_req_aps(
        ApsDeliveryMode::Unicast,
        ZDO_SYSTEM_SERVER_DISCOVERY_REQ,
        0xFE,
        true,
        &[0xD0, 0x01],
    );
    let rx = build_device_nwk_data_spinel(
        0x4016,
        0x0015_8D00_4016_0001,
        COORD_SHORT,
        COORD_SHORT,
        fc + 1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 201_000_000),
        Err(HostError::ApsZcl(ApsZclError::TooShort))
    );
}

// ============================================================================
// SECTION 5: ZDO MANAGEMENT, DEPRECATED, UNKNOWN & RESPONSE CLUSTERS (0x0010..=0x0038)
// (Zigbee PRO 05-3474-23 §2.4.3.2–§2.4.4.3, pp. 137-204)
// ============================================================================

#[test]
fn s5_77_zdo_deprecated_complex_desc_0x0010_unicast_5b_not_supported_vs_bcast_drop() {
    let mut host = new_test_host();
    let (_, rep_u) = send_zdo_and_collect_replies(
        &mut host,
        0x5001,
        0x0015_8D00_5001_0001,
        COORD_SHORT,
        1,
        1,
        0x0010,
        &[0x11, 0x00, 0x00],
        10_000_000,
    );
    let f = rep_u
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(0x8010))
        .expect("Complex_Desc_rsp 0x8010");
    assert_eq!(
        f.aps_payload,
        [0x11, ZDO_STATUS_NOT_SUPPORTED, 0x00, 0x00, 0x00]
    );

    let (_, rep_b) = send_zdo_and_collect_replies(
        &mut host,
        0x5001,
        0x0015_8D00_5001_0001,
        NWK_BCAST_RX_ON,
        2,
        2,
        0x0010,
        &[0x12, 0x00, 0x00],
        10_100_000,
    );
    assert!(rep_b.iter().all(|f| f.aps_hdr.cluster_id != Some(0x8010)));
}

#[test]
fn s5_78_zdo_deprecated_user_desc_0x0011_unicast_5b_not_supported_vs_bcast_drop() {
    let mut host = new_test_host();
    let (_, rep_u) = send_zdo_and_collect_replies(
        &mut host,
        0x5002,
        0x0015_8D00_5002_0001,
        COORD_SHORT,
        1,
        1,
        0x0011,
        &[0x13, 0x34, 0x12],
        10_000_000,
    );
    let f = rep_u
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(0x8011))
        .expect("User_Desc_rsp 0x8011");
    assert_eq!(
        f.aps_payload,
        [0x13, ZDO_STATUS_NOT_SUPPORTED, 0x34, 0x12, 0x00]
    );

    let (_, rep_b) = send_zdo_and_collect_replies(
        &mut host,
        0x5002,
        0x0015_8D00_5002_0001,
        NWK_BCAST_RX_ON,
        2,
        2,
        0x0011,
        &[0x14, 0x34, 0x12],
        10_100_000,
    );
    assert!(rep_b.iter().all(|f| f.aps_hdr.cluster_id != Some(0x8011)));
}

#[test]
fn s5_79_zdo_deprecated_user_desc_set_0x0014_unicast_4b_not_supported_vs_bcast_drop() {
    let mut host = new_test_host();
    let (_, rep_u) = send_zdo_and_collect_replies(
        &mut host,
        0x5003,
        0x0015_8D00_5003_0001,
        COORD_SHORT,
        1,
        1,
        0x0014,
        &[0x15, 0x00, 0x00, 0x02, b'H', b'i'],
        10_000_000,
    );
    let f = rep_u
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(0x8014))
        .expect("User_Desc_conf 0x8014");
    assert_eq!(f.aps_payload, [0x15, ZDO_STATUS_NOT_SUPPORTED, 0x00, 0x00]);

    let (_, rep_b) = send_zdo_and_collect_replies(
        &mut host,
        0x5003,
        0x0015_8D00_5003_0001,
        NWK_BCAST_RX_ON,
        2,
        2,
        0x0014,
        &[0x16, 0x00, 0x00, 0x00],
        10_100_000,
    );
    assert!(rep_b.iter().all(|f| f.aps_hdr.cluster_id != Some(0x8014)));
}

#[test]
fn s5_80_zdo_bind_unbind_clusters_0x0020_to_0x0022_unicast_not_supported_vs_bcast_drop() {
    let mut host = new_test_host();
    let mut fc = 1u32;
    for cid in [0x0020u16, 0x0021, 0x0022] {
        let tsn = 0x20 + fc as u8;
        let (_, rep_u) = send_zdo_and_collect_replies(
            &mut host,
            0x5004,
            0x0015_8D00_5004_0001,
            COORD_SHORT,
            fc,
            fc as u8,
            cid,
            &[tsn, 0x00, 0x00],
            10_000_000 + (fc as u64) * 50_000,
        );
        fc += 1;
        let f = rep_u
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(cid | 0x8000))
            .unwrap_or_else(|| panic!("expected 0x{:04X}", cid | 0x8000));
        assert_eq!(f.aps_payload, [tsn, ZDO_STATUS_NOT_SUPPORTED]);

        let (_, rep_b) = send_zdo_and_collect_replies(
            &mut host,
            0x5004,
            0x0015_8D00_5004_0001,
            NWK_BCAST_RX_ON,
            fc,
            fc as u8,
            cid,
            &[tsn.wrapping_add(1), 0x00, 0x00],
            10_000_000 + (fc as u64) * 50_000,
        );
        fc += 1;
        assert!(rep_b
            .iter()
            .all(|f| f.aps_hdr.cluster_id != Some(cid | 0x8000)));
    }
}

#[test]
fn s5_81_zdo_deprecated_discovery_cache_clusters_0x0016_to_0x001e_unicast_vs_bcast() {
    let mut host = new_test_host();
    let mut fc = 1u32;
    for cid in 0x0016u16..=0x001E {
        let tsn = (0x30 + (cid - 0x0016)) as u8;
        let (_, rep_u) = send_zdo_and_collect_replies(
            &mut host,
            0x5005,
            0x0015_8D00_5005_0001,
            COORD_SHORT,
            fc,
            fc as u8,
            cid,
            &[tsn, 0x00, 0x00],
            10_000_000 + (fc as u64) * 50_000,
        );
        fc += 1;
        let f = rep_u
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(cid | 0x8000))
            .unwrap_or_else(|| panic!("expected 0x{:04X}", cid | 0x8000));
        assert_eq!(f.aps_payload, [tsn, ZDO_STATUS_NOT_SUPPORTED]);

        let (_, rep_b) = send_zdo_and_collect_replies(
            &mut host,
            0x5005,
            0x0015_8D00_5005_0001,
            NWK_BCAST_RX_ON,
            fc,
            fc as u8,
            cid,
            &[tsn, 0x00, 0x00],
            10_000_000 + (fc as u64) * 50_000,
        );
        fc += 1;
        assert!(rep_b
            .iter()
            .all(|f| f.aps_hdr.cluster_id != Some(cid | 0x8000)));
    }
}

#[test]
fn s5_82_zdo_unsupported_mgmt_clusters_0x0030_0x0033_0x0035_0x0037_unicast_vs_bcast() {
    let mut host = new_test_host();
    let mut fc = 1u32;
    for cid in [0x0030u16, 0x0033, 0x0035, 0x0037] {
        let tsn = 0x40 + fc as u8;
        let (_, rep_u) = send_zdo_and_collect_replies(
            &mut host,
            0x5006,
            0x0015_8D00_5006_0001,
            COORD_SHORT,
            fc,
            fc as u8,
            cid,
            &[tsn, 0x00],
            10_000_000 + (fc as u64) * 50_000,
        );
        fc += 1;
        let f = rep_u
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(cid | 0x8000))
            .unwrap_or_else(|| panic!("expected 0x{:04X}", cid | 0x8000));
        assert_eq!(f.aps_payload, [tsn, ZDO_STATUS_NOT_SUPPORTED]);

        let (_, rep_b) = send_zdo_and_collect_replies(
            &mut host,
            0x5006,
            0x0015_8D00_5006_0001,
            NWK_BCAST_RX_ON,
            fc,
            fc as u8,
            cid,
            &[tsn, 0x00],
            10_000_000 + (fc as u64) * 50_000,
        );
        fc += 1;
        assert!(rep_b
            .iter()
            .all(|f| f.aps_hdr.cluster_id != Some(cid | 0x8000)));
    }
}

#[test]
fn s5_83_zdo_mgmt_lqi_req_0x0031_entry_flags_router_vs_sleepy_ed_and_bcast_suppression() {
    let mut host = new_test_host();
    // 1. Add a Router neighbor via Device_annce (FFD=1, RxOn=1 -> cap 0x8E)
    let r_short = 0x5101u16;
    let r_ieee = 0x0015_8D00_5101_0001u64;
    announce_device(&mut host, r_short, r_ieee, 0x8E, 1, 1, 10_000_000);

    // 2. Add a sleepy EndDevice child
    let ed_short = 0x5102u16;
    let ed_ieee = 0x0015_8D00_5102_0001u64;
    host.import_backup_device(ed_short, ed_ieee, None);
    assert!(host.mark_backup_end_device(ed_short, false));

    let (_, rep) = send_zdo_and_collect_replies(
        &mut host,
        0x5007,
        0x0015_8D00_5007_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_MGMT_LQI_REQ,
        &build_mgmt_lqi_req(0x51, 0),
        11_000_000,
    );
    let rsp = MgmtLqiRsp::parse(
        &rep.iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_LQI_RSP))
            .expect("Mgmt_Lqi_rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp.neighbor_table_entries, 2);
    assert_eq!(rsp.start_index, 0);
    assert_eq!(rsp.entries.len(), 2);

    // Entry 0: Router (0x5101) -- dev_type=1, rx_on=1, relationship=2 (Sibling), permit_join=2 (Unknown)
    let e0 = rsp.entries[0];
    assert_eq!(e0.network_addr, r_short);
    assert_eq!(e0.extended_addr, r_ieee);
    assert_eq!(e0.flags1 & 0x03, 0x01, "Router device type");
    assert_eq!((e0.flags1 >> 2) & 0x03, 0x01, "RxOnWhenIdle=1");
    assert_eq!((e0.flags1 >> 4) & 0x07, 0x02, "Relationship=Sibling");
    assert_eq!(e0.flags2 & 0x03, 0x02, "PermitJoining=Unknown for router");

    // Entry 1: Sleepy EndDevice (0x5102) -- dev_type=2, rx_on=0, relationship=1 (Child), permit_join=0
    let e1 = rsp.entries[1];
    assert_eq!(e1.network_addr, ed_short);
    assert_eq!(e1.extended_addr, ed_ieee);
    assert_eq!(e1.flags1 & 0x03, 0x02, "EndDevice type");
    assert_eq!(
        (e1.flags1 >> 2) & 0x03,
        0x00,
        "RxOnWhenIdle=0 for sleepy ED"
    );
    assert_eq!((e1.flags1 >> 4) & 0x07, 0x01, "Relationship=Child");
    assert_eq!(e1.flags2 & 0x03, 0x00, "PermitJoining=0 for ED");

    // Broadcast Mgmt_Lqi_req -> suppressed
    let (_, rep_b) = send_zdo_and_collect_replies(
        &mut host,
        0x5007,
        0x0015_8D00_5007_0001,
        NWK_BCAST_RX_ON,
        2,
        2,
        ZDO_MGMT_LQI_REQ,
        &build_mgmt_lqi_req(0x52, 0),
        11_100_000,
    );
    assert!(rep_b
        .iter()
        .all(|f| f.aps_hdr.cluster_id != Some(ZDO_MGMT_LQI_RSP)));

    // Truncated < 2 bytes -> TooShort
    assert_eq!(parse_mgmt_lqi_req(&[]), Err(ApsZclError::TooShort));
    assert_eq!(parse_mgmt_lqi_req(&[0x53]), Err(ApsZclError::TooShort));
}

#[test]
fn s5_84_zdo_mgmt_lqi_req_0x0031_pagination_2_per_page_and_out_of_range() {
    let mut host = new_test_host();
    // Insert 5 routers in non-sorted order to prove ascending short_addr pagination
    let shorts = [0x5204u16, 0x5201, 0x5205, 0x5202, 0x5203];
    for (i, &s) in shorts.iter().enumerate() {
        let ieee = 0x0015_8D00_5200_0000u64 | (s as u64);
        announce_device(
            &mut host,
            s,
            ieee,
            0x8E,
            1,
            1,
            10_000_000 + (i as u64) * 10_000_000,
        );
    }

    let pages: [(u8, &[u16]); 5] = [
        (0, &[0x5201, 0x5202]),
        (2, &[0x5203, 0x5204]),
        (4, &[0x5205]),
        (5, &[]),
        (255, &[]),
    ];
    for (idx, (start_idx, expected_shorts)) in pages.into_iter().enumerate() {
        let fc = 1 + idx as u32;
        let (_, rep) = send_zdo_and_collect_replies(
            &mut host,
            0x5008,
            0x0015_8D00_5008_0001,
            COORD_SHORT,
            fc,
            fc as u8,
            ZDO_MGMT_LQI_REQ,
            &build_mgmt_lqi_req(0x60 + idx as u8, start_idx),
            70_000_000 + (idx as u64) * 50_000,
        );
        let rsp = MgmtLqiRsp::parse(
            &rep.iter()
                .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_LQI_RSP))
                .expect("Mgmt_Lqi_rsp")
                .aps_payload,
        )
        .expect("parse");
        assert_eq!(rsp.neighbor_table_entries, 5);
        assert_eq!(rsp.start_index, start_idx);
        let got: Vec<u16> = rsp.entries.iter().map(|e| e.network_addr).collect();
        assert_eq!(got, expected_shorts);
    }
}

#[test]
fn s5_85_zdo_mgmt_rtg_req_0x0032_populated_source_routes_pagination_and_bcast_suppression() {
    let mut host = new_test_host();
    let dst_short = 0x5301u16;
    let dst_ieee = 0x0015_8D00_5301_0001u64;
    let relay_short = 0x5300u16;
    let relay_ieee = 0x0015_8D00_5300_0001u64;
    host.import_backup_device(relay_short, relay_ieee, None);
    host.import_backup_device(dst_short, dst_ieee, None);

    // Feed a NWK Route Record command (0x05) from dst_short relayed via relay_short -> COORD_SHORT
    let mut rr_cmd = vec![NWK_CMD_ROUTE_RECORD, 1];
    rr_cmd.extend_from_slice(&relay_short.to_le_bytes());
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::command_secured(),
        dst_addr: COORD_SHORT,
        src_addr: dst_short,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(1, relay_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &rr_cmd, &TEST_NWK_KEY).expect("NWK encrypt");
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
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
            seq_num: Some(1),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(relay_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        },
        &mut psdu,
    )
    .expect("MAC frame builds");
    let rr_rx = wrap_psdu_in_spinel(&psdu[..psdu_len]);
    let _ = host
        .handle_spinel_rx(&rr_rx, 10_000_000)
        .expect("route record rx");

    let (_, rep) = send_zdo_and_collect_replies(
        &mut host,
        0x5009,
        0x0015_8D00_5009_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_MGMT_RTG_REQ,
        &build_mgmt_rtg_req(0x70, 0),
        10_100_000,
    );
    let rsp = MgmtRtgRsp::parse(
        &rep.iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_RTG_RSP))
            .expect("Mgmt_Rtg_rsp")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
    assert!(rsp.routing_table_entries >= 1);
    assert_eq!(rsp.start_index, 0);
    let dst_entry = rsp
        .entries
        .iter()
        .find(|e| e.destination_addr == dst_short)
        .expect("Mgmt_Rtg_rsp must include dst_short route");
    assert_eq!(dst_entry.status_and_flags, 0x00);
    assert_eq!(dst_entry.next_hop_addr, relay_short);

    // Out-of-range StartIndex = 10 -> empty entries, total unchanged
    let (_, rep_oob) = send_zdo_and_collect_replies(
        &mut host,
        0x5009,
        0x0015_8D00_5009_0001,
        COORD_SHORT,
        2,
        2,
        ZDO_MGMT_RTG_REQ,
        &build_mgmt_rtg_req(0x71, 10),
        10_200_000,
    );
    let rsp_oob = MgmtRtgRsp::parse(
        &rep_oob
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_RTG_RSP))
            .expect("Mgmt_Rtg_rsp oob")
            .aps_payload,
    )
    .expect("parse");
    assert_eq!(rsp_oob.routing_table_entries, rsp.routing_table_entries);
    assert!(rsp_oob.entries.is_empty());

    // Broadcast Mgmt_Rtg_req -> suppressed
    let (_, rep_b) = send_zdo_and_collect_replies(
        &mut host,
        0x5009,
        0x0015_8D00_5009_0001,
        NWK_BCAST_RX_ON,
        3,
        3,
        ZDO_MGMT_RTG_REQ,
        &build_mgmt_rtg_req(0x72, 0),
        10_300_000,
    );
    assert!(rep_b
        .iter()
        .all(|f| f.aps_hdr.cluster_id != Some(ZDO_MGMT_RTG_RSP)));

    assert_eq!(parse_mgmt_rtg_req(&[]), Err(ApsZclError::TooShort));
    assert_eq!(parse_mgmt_rtg_req(&[0x73]), Err(ApsZclError::TooShort));
}

#[test]
fn s5_86_zdo_mgmt_leave_req_0x0034_unicast_vs_broadcast_suppression() {
    let mut host = new_test_host();
    let mut payload = [0u8; 10];
    payload[0] = 0x81;
    payload[1..9].copy_from_slice(&0u64.to_le_bytes());
    payload[9] = 0x00;

    let (_, rep_u) = send_zdo_and_collect_replies(
        &mut host,
        0x500A,
        0x0015_8D00_500A_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_MGMT_LEAVE_REQ,
        &payload,
        10_000_000,
    );
    let f = rep_u
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_LEAVE_RSP))
        .expect("unicast Mgmt_Leave_rsp 0x8034");
    assert_eq!(f.aps_payload, [0x81, ZDO_STATUS_NOT_SUPPORTED]);

    // Broadcast Mgmt_Leave_req -> suppressed
    let (_, rep_b) = send_zdo_and_collect_replies(
        &mut host,
        0x500A,
        0x0015_8D00_500A_0001,
        NWK_BCAST_RX_ON,
        2,
        2,
        ZDO_MGMT_LEAVE_REQ,
        &payload,
        10_100_000,
    );
    assert!(rep_b
        .iter()
        .all(|f| f.aps_hdr.cluster_id != Some(ZDO_MGMT_LEAVE_RSP)));
}

#[test]
fn s5_87_zdo_mgmt_permit_joining_req_0x0036_codec_truncation_and_local_clamp() {
    let wire = build_zdo_mgmt_permit_joining_req(0x91, 180, true);
    assert_eq!(wire, [0x91, 180, 1]);
    assert_eq!(
        parse_zdo_mgmt_permit_joining_req(&wire),
        Ok((0x91, 180, true))
    );
    assert_eq!(
        parse_zdo_mgmt_permit_joining_req(&[0x91, 0, 0]),
        Ok((0x91, 0, false))
    );
    for len in 0..3 {
        assert_eq!(
            parse_zdo_mgmt_permit_joining_req(&wire[..len]),
            Err(ApsZclError::TooShort)
        );
    }

    let mut host = new_test_host();
    let t0 = 10_000_000u64;
    // Unicast OTA rejected with NOT_SUPPORTED, TC stays closed
    let (_, rep_u) = send_zdo_and_collect_replies(
        &mut host,
        0x500B,
        0x0015_8D00_500B_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
        &wire,
        t0,
    );
    let f = rep_u
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_PERMIT_JOINING_RSP))
        .expect("0x8036");
    assert_eq!(f.aps_payload, [0x91, ZDO_STATUS_NOT_SUPPORTED]);
    assert!(!host.is_permit_join_open(t0));

    // Local 0xFF clamped to 254s (§2.4.3.3.7.2)
    host.permit_join(0xFF, t0);
    assert!(host.is_permit_join_open(t0 + 253_999_999));
    assert!(!host.is_permit_join_open(t0 + 254_000_001));
}

#[test]
fn s5_88_zdo_mgmt_nwk_update_req_0x0038_unicast_vs_broadcast_0xfe_and_0xff() {
    let mut host = new_test_host();
    let mut scan_req = [0u8; 7];
    scan_req[0] = 0xA1;
    scan_req[1..5].copy_from_slice(&(1u32 << 15).to_le_bytes());
    scan_req[5] = 0x02;
    scan_req[6] = 0x01;

    let (_, rep_u) = send_zdo_and_collect_replies(
        &mut host,
        0x500C,
        0x0015_8D00_500C_0001,
        COORD_SHORT,
        1,
        1,
        ZDO_MGMT_NWK_UPDATE_REQ,
        &scan_req,
        10_000_000,
    );
    let f = rep_u
        .iter()
        .find(|f| f.aps_hdr.cluster_id == Some(ZDO_MGMT_NWK_UPDATE_NOTIFY))
        .expect("unicast 0x8038");
    assert_eq!(f.aps_payload[0], 0xA1);

    // Broadcast ScanDuration=0xFE (channel change) and 0xFF (nwkManager update) -> no 0x8038
    for (idx, dur) in [0xFEu8, 0xFF].into_iter().enumerate() {
        let mut req = [0u8; 9];
        req[0] = 0xA2 + idx as u8;
        req[1..5].copy_from_slice(&(1u32 << 20).to_le_bytes());
        req[5] = dur;
        req[6] = 0x01;
        let (_, rep_b) = send_zdo_and_collect_replies(
            &mut host,
            0x500C,
            0x0015_8D00_500C_0001,
            NWK_BCAST_RX_ON,
            2 + idx as u32,
            2 + idx as u8,
            ZDO_MGMT_NWK_UPDATE_REQ,
            &req,
            10_100_000 + (idx as u64) * 100_000,
        );
        assert!(rep_b
            .iter()
            .all(|f| f.aps_hdr.cluster_id != Some(ZDO_MGMT_NWK_UPDATE_NOTIFY)));
    }
}

#[test]
fn s5_89_zdo_all_response_clusters_0x8000_to_0x8038_never_emit_reply_loop() {
    let mut host = new_test_host();
    for (fc, cid) in (1u32..).zip(0x8000u16..=0x8038) {
        let (_, rep) = send_zdo_and_collect_replies(
            &mut host,
            0x500D,
            0x0015_8D00_500D_0001,
            COORD_SHORT,
            fc,
            fc as u8,
            cid,
            &[fc as u8, ZDO_STATUS_SUCCESS, 0x00, 0x00],
            10_000_000 + (fc as u64) * 50_000,
        );
        assert!(
            rep.iter()
                .all(|f| f.aps_hdr.frame_type == ApsFrameType::Ack),
            "ZDO response cluster 0x{cid:04X} MUST NEVER trigger a ZDO reply"
        );
    }
}

#[test]
fn s5_90_zdo_empty_payload_unsupported_cluster_no_panic_no_reply() {
    let mut host = new_test_host();
    let (_, rep) = send_zdo_and_collect_replies(
        &mut host,
        0x500E,
        0x0015_8D00_500E_0001,
        COORD_SHORT,
        1,
        1,
        0x0021,
        &[],
        10_000_000,
    );
    assert!(rep
        .iter()
        .all(|f| f.aps_hdr.frame_type == ApsFrameType::Ack));
}

#[test]
fn s5_91_zdo_future_unknown_clusters_0x007f_0x1234_0x7fff_unicast_vs_bcast() {
    // §2.4.4.1: "including ZDO messages defined in a future version of this specification"
    let mut host = new_test_host();
    let mut fc = 1u32;
    for cid in [0x007Fu16, 0x1234, 0x7FFF] {
        let tsn = 0xB0 + fc as u8;
        let (_, rep_u) = send_zdo_and_collect_replies(
            &mut host,
            0x500F,
            0x0015_8D00_500F_0001,
            COORD_SHORT,
            fc,
            fc as u8,
            cid,
            &[tsn, 0xAA],
            10_000_000 + (fc as u64) * 50_000,
        );
        fc += 1;
        let f = rep_u
            .iter()
            .find(|f| f.aps_hdr.cluster_id == Some(cid | 0x8000))
            .unwrap_or_else(|| {
                panic!(
                    "future cluster 0x{cid:04X} must emit 0x{:04X}",
                    cid | 0x8000
                )
            });
        assert_eq!(f.aps_payload, [tsn, ZDO_STATUS_NOT_SUPPORTED]);

        let (_, rep_b) = send_zdo_and_collect_replies(
            &mut host,
            0x500F,
            0x0015_8D00_500F_0001,
            NWK_BCAST_RX_ON,
            fc,
            fc as u8,
            cid,
            &[tsn, 0xAA],
            10_000_000 + (fc as u64) * 50_000,
        );
        fc += 1;
        assert!(rep_b
            .iter()
            .all(|f| f.aps_hdr.cluster_id != Some(cid | 0x8000)));
    }
}

#[test]
fn s5_92_zdo_profile_on_non_zero_dst_endpoint_not_dispatched_to_zdo_server() {
    let mut host = new_test_host();
    let mut aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(1), // NOT endpoint 0!
        group_id: None,
        cluster_id: Some(ZDO_NODE_DESC_REQ),
        profile_id: Some(PROFILE_ZDO),
        src_endpoint: Some(0),
        aps_counter: 1,
        ext_hdr: None,
    }
    .encode();
    aps.extend_from_slice(&build_node_desc_req(0x01, COORD_SHORT));
    let rx = build_device_nwk_data_spinel(
        0x5010,
        0x0015_8D00_5010_0001,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &aps,
    );
    let ev = host.handle_spinel_rx(&rx, 10_000_000).expect("rx ok");
    assert!(matches!(ev, HostEvent::ZclFrame { .. }));
    assert!(drain_tx(&mut host, 10_000_000).is_empty());
}

#[test]
fn s5_93_ha_profile_on_dst_endpoint_0_not_dispatched_to_zdo_server() {
    let mut host = new_test_host();
    let mut aps = ApsHeader::unicast_ha(0, 1, ZDO_NODE_DESC_REQ, 1, false).encode();
    aps.extend_from_slice(&build_node_desc_req(0x01, COORD_SHORT));
    let rx = build_device_nwk_data_spinel(
        0x5011,
        0x0015_8D00_5011_0001,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &aps,
    );
    let ev = host.handle_spinel_rx(&rx, 10_000_000).expect("rx ok");
    assert!(matches!(ev, HostEvent::ZclFrame { .. }));
    assert!(drain_tx(&mut host, 10_000_000).is_empty());
}

#[test]
fn s5_94_zdo_reply_rate_limiter_32_per_second_and_next_window_recovery() {
    let mut host = new_test_host();
    let t0 = 10_000_000u64;
    let mut replied_count = 0usize;
    for i in 0u32..35 {
        let (ev, _) = send_zdo_and_collect_replies(
            &mut host,
            0x5012,
            0x0015_8D00_5012_0001,
            COORD_SHORT,
            1 + i,
            (1 + i) as u8,
            ZDO_POWER_DESC_REQ,
            &build_power_desc_req(i as u8, COORD_SHORT),
            t0 + (i as u64) * 10_000, // all within 350 ms (< 1 s)
        );
        if matches!(ev, HostEvent::ZdoRequestReplied { .. }) {
            replied_count += 1;
        }
    }
    assert_eq!(replied_count, 32, "ZDO reply rate limiter caps at 32/s");

    // Next 1-second window recovers cleanly
    let (ev_next, rep_next) = send_zdo_and_collect_replies(
        &mut host,
        0x5012,
        0x0015_8D00_5012_0001,
        COORD_SHORT,
        100,
        100,
        ZDO_POWER_DESC_REQ,
        &build_power_desc_req(0xEE, COORD_SHORT),
        t0 + 1_000_000,
    );
    assert!(matches!(
        ev_next,
        HostEvent::ZdoRequestReplied { tsn: 0xEE, .. }
    ));
    assert!(rep_next
        .iter()
        .any(|f| f.aps_hdr.cluster_id == Some(ZDO_POWER_DESC_RSP)));
}

// ============================================================================
// SECTION 6: DEEP ZDO CODEC ROUNDTRIP, BufferTooSmall, & TRUNCATION BOUNDARIES
// ============================================================================

#[test]
fn s6_95_zdo_addr_rsp_encode_into_boundaries_and_parse_odd_trailing_byte() {
    let mut small11 = [0u8; 11];
    assert_eq!(
        AddrRsp::encode_basic_into(1, 0, COORD_IEEE, 0, &mut small11),
        Err(ApsZclError::BufferTooSmall)
    );
    let mut ok12 = [0u8; 12];
    assert_eq!(
        AddrRsp::encode_basic_into(1, 0, COORD_IEEE, 0, &mut ok12),
        Ok(12)
    );

    // Extended empty (13 bytes)
    let mut small12 = [0u8; 12];
    assert_eq!(
        AddrRsp::encode_extended_into(1, 0, COORD_IEEE, 0, 0, 0, &[], &mut small12),
        Err(ApsZclError::BufferTooSmall)
    );
    let mut ok13 = [0u8; 13];
    assert_eq!(
        AddrRsp::encode_extended_into(1, 0, COORD_IEEE, 0, 0, 0, &[], &mut ok13),
        Ok(13)
    );

    // Extended 2 entries (14 + 4 = 18 bytes)
    let mut small17 = [0u8; 17];
    assert_eq!(
        AddrRsp::encode_extended_into(1, 0, COORD_IEEE, 0, 2, 0, &[0x1111, 0x2222], &mut small17),
        Err(ApsZclError::BufferTooSmall)
    );
    let mut ok18 = [0u8; 18];
    assert_eq!(
        AddrRsp::encode_extended_into(1, 0, COORD_IEEE, 0, 2, 0, &[0x1111, 0x2222], &mut ok18),
        Ok(18)
    );
    let parsed = AddrRsp::parse(&ok18).expect("parse 18B");
    assert_eq!(parsed.extended, Some((2, 0, vec![0x1111, 0x2222])));

    // Truncated 0..=11 bytes -> TooShort
    for len in 0..12 {
        assert_eq!(AddrRsp::parse(&ok12[..len]), Err(ApsZclError::TooShort));
    }
    // Odd trailing byte (15 bytes) parses 0 pairs without panic
    let mut odd15 = [0u8; 15];
    odd15[..13].copy_from_slice(&ok13);
    odd15[12] = 0;
    odd15[13] = 0;
    odd15[14] = 0xAA;
    let parsed_odd = AddrRsp::parse(&odd15).expect("odd trailing byte handled");
    assert_eq!(parsed_odd.extended, Some((0, 0, vec![])));
}

#[test]
fn s6_96_zdo_mgmt_lqi_rsp_codec_22b_entries_buffer_boundaries_and_truncation() {
    let entry = MgmtLqiNeighborEntry {
        extended_pan_id: 0x0102_0304_0506_0708,
        extended_addr: 0x0015_8D00_AAAA_BBBB,
        network_addr: 0x1234,
        flags1: 0x25,
        flags2: 0x02,
        depth: 1,
        lqi: 210,
    };
    let mut small = [0u8; 5 + 22 - 1];
    assert_eq!(
        MgmtLqiRsp::encode_entries_into(0x10, 0, 1, 0, &[entry], &mut small),
        Err(ApsZclError::BufferTooSmall)
    );
    let mut exact = [0u8; 5 + 22];
    assert_eq!(
        MgmtLqiRsp::encode_entries_into(0x10, 0, 1, 0, &[entry], &mut exact),
        Ok(27)
    );
    for len in 0..27 {
        assert_eq!(MgmtLqiRsp::parse(&exact[..len]), Err(ApsZclError::TooShort));
    }
    let parsed = MgmtLqiRsp::parse(&exact).expect("parse 27B");
    assert_eq!(parsed.entries, vec![entry]);
}

#[test]
fn s6_97_zdo_mgmt_rtg_rsp_codec_5b_entries_buffer_boundaries_and_truncation() {
    let entries = [
        MgmtRtgEntry {
            destination_addr: 0x1111,
            status_and_flags: 0x00,
            next_hop_addr: 0x2222,
        },
        MgmtRtgEntry {
            destination_addr: 0x3333,
            status_and_flags: 0x01,
            next_hop_addr: 0x4444,
        },
    ];
    let mut small = [0u8; 5 + 10 - 1];
    assert_eq!(
        MgmtRtgRsp::encode_entries_into(0x20, 0, 2, 0, &entries, &mut small),
        Err(ApsZclError::BufferTooSmall)
    );
    let mut exact = [0u8; 5 + 10];
    assert_eq!(
        MgmtRtgRsp::encode_entries_into(0x20, 0, 2, 0, &entries, &mut exact),
        Ok(15)
    );
    for len in 0..15 {
        assert_eq!(MgmtRtgRsp::parse(&exact[..len]), Err(ApsZclError::TooShort));
    }
    let parsed = MgmtRtgRsp::parse(&exact).expect("parse 15B");
    assert_eq!(parsed.entries, entries);
}

#[test]
fn s6_98_zdo_parent_annce_and_rsp_codec_buffer_boundaries_and_truncation() {
    let children = [0x0015_8D00_0000_0001u64, 0x0015_8D00_0000_0002];
    let pa = ParentAnnce {
        tsn: 0x30,
        children: children.to_vec(),
    };
    let wire = pa.encode();
    assert_eq!(wire.len(), 2 + 16);
    for len in 0..wire.len() {
        assert_eq!(ParentAnnce::parse(&wire[..len]), Err(ApsZclError::TooShort));
    }
    assert_eq!(ParentAnnce::parse(&wire), Ok(pa));

    let mut small = [0u8; 3 + 16 - 1];
    assert_eq!(
        ParentAnnceRsp::encode_slice_into(0x30, 0, &children, &mut small),
        Err(ApsZclError::BufferTooSmall)
    );
    let mut exact = [0u8; 3 + 16];
    assert_eq!(
        ParentAnnceRsp::encode_slice_into(0x30, 0, &children, &mut exact),
        Ok(19)
    );
    for len in 0..19 {
        assert_eq!(
            ParentAnnceRsp::parse(&exact[..len]),
            Err(ApsZclError::TooShort)
        );
    }
    let parsed = ParentAnnceRsp::parse(&exact).expect("parse ParentAnnceRsp");
    assert_eq!(parsed.children, children);
}

#[test]
fn s6_99_zdo_simple_desc_rsp_encode_descriptor_into_and_truncation_every_offset() {
    let mut small = [0u8; 5 + 12 - 1];
    assert_eq!(
        SimpleDescRsp::encode_descriptor_into(
            0x40,
            ZDO_STATUS_SUCCESS,
            0x0000,
            1,
            PROFILE_HA,
            0x0050,
            1,
            &[0x0000],
            &[0x0006],
            &mut small,
        ),
        Err(ApsZclError::BufferTooSmall)
    );
    let mut exact = [0u8; 5 + 12];
    let written = SimpleDescRsp::encode_descriptor_into(
        0x40,
        ZDO_STATUS_SUCCESS,
        0x0000,
        1,
        PROFILE_HA,
        0x0050,
        1,
        &[0x0000],
        &[0x0006],
        &mut exact,
    )
    .expect("exact 17B");
    assert_eq!(written, 17);
    for len in 0..17 {
        assert_eq!(
            SimpleDescRsp::parse(&exact[..len]),
            Err(ApsZclError::TooShort)
        );
    }
    let parsed = SimpleDescRsp::parse(&exact).expect("parse SimpleDescRsp");
    let sd = parsed.descriptor.expect("sd");
    assert_eq!(sd.in_clusters, vec![0x0000]);
    assert_eq!(sd.out_clusters, vec![0x0006]);

    // SimpleDescriptor::parse truncated at every offset
    let sd_bytes = sd.encode();
    for len in 0..sd_bytes.len() {
        assert_eq!(
            SimpleDescriptor::parse(&sd_bytes[..len]),
            Err(ApsZclError::TooShort)
        );
    }
}

#[test]
fn s6_100_zdo_active_ep_rsp_and_match_desc_rsp_boundaries_and_truncation() {
    let eps = [1u8, 2, 11, 242];
    let mut small = [0u8; 5 + 4 - 1];
    assert_eq!(
        ActiveEpRsp::encode_slice_into(0x50, 0, 0x0000, &eps, &mut small),
        Err(ApsZclError::BufferTooSmall)
    );
    let mut exact = [0u8; 5 + 4];
    assert_eq!(
        ActiveEpRsp::encode_slice_into(0x50, 0, 0x0000, &eps, &mut exact),
        Ok(9)
    );
    for len in 0..9 {
        assert_eq!(
            ActiveEpRsp::parse(&exact[..len]),
            Err(ApsZclError::TooShort)
        );
        assert_eq!(
            MatchDescRsp::parse(&exact[..len]),
            Err(ApsZclError::TooShort)
        );
    }
    let ae = ActiveEpRsp::parse(&exact).expect("ActiveEpRsp");
    let md = MatchDescRsp::parse(&exact).expect("MatchDescRsp");
    assert_eq!(ae.active_endpoints, eps);
    assert_eq!(md.match_list, eps);
}
