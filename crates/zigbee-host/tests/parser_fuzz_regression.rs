// SPDX-License-Identifier: MIT OR Apache-2.0

//! R3-6: Property-Based & Adversarial Fuzz-Style Parser Regression Suite (`zigbee-host`).
//!
//! Uses a deterministic, zero-dependency `xorshift64` PRNG so CI is 100% reproducible and fast
//! (`< 2 s` total). Throws 10,000+ randomized, truncated, bit-flipped, length-mutated, and
//! boundary-value inputs at every public wire parser, codec, and bounded state table in
//! `zigbee-host`, asserting:
//! - Zero panics, zero integer overflows, zero OOB slices, zero infinite loops.
//! - Encode-decode roundtrip invariants on valid randomized inputs.

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    aps_zcl::{
        parse_active_ep_req, parse_aps_ack, parse_remove_device_aps, parse_simple_desc_req,
        parse_transport_key_aps, parse_zcl_add_group, parse_zcl_configure_reporting,
        parse_zcl_move_to_level_with_on_off, parse_zcl_on_off, parse_zcl_report_attributes,
        ApsExtendedHeader,
    },
    decode_snapshot, decrypt_aps_command_payload, decrypt_nwk_frame, encode_gp_frame_into,
    encode_snapshot, encode_snapshot_into, encrypt_nwk_frame,
    nwk::parse_route_record_cmd,
    parse_aps_tunnel_data, parse_end_device_timeout_req_cmd, parse_end_device_timeout_rsp_cmd,
    parse_gp_frame, parse_leave_cmd, parse_link_status_cmd, parse_match_desc_req_header,
    parse_mgmt_lqi_req, parse_mgmt_rtg_req, parse_network_status_cmd, parse_node_desc_req,
    parse_parent_annce_header, parse_power_desc_req, parse_rejoin_request_cmd,
    parse_rejoin_response_cmd, parse_route_reply_cmd, parse_route_request_cmd,
    parse_zcl_read_attributes, parse_zcl_read_attributes_response,
    parse_zdo_mgmt_permit_joining_req, parse_zigbee_beacon_payload, scan_zcl_read_attr_rsp_on_off,
    scan_zcl_report_on_off, snapshot_encoded_len, ActiveEpRsp, AddrRsp, ApsDeliveryMode,
    ApsDupTable, ApsFrameType, ApsHeader, BroadcastTx, ConfirmKeyCommand, CoordinatorSnapshot,
    DeviceAnnce, DeviceSnapshotEntry, GpAppId, GpDirection, GpFrame, GpFrameType,
    GpKeySnapshotEntry, GpReplaySnapshotEntry, GpSecurityLevel, HostEvent, MatchDescReq,
    MatchDescRsp, MgmtLqiRsp, MgmtRtgRsp, NodeDescRsp, NwkAuxSecHeader, NwkDiscoverRoute,
    NwkFrameControl, NwkFrameType, NwkHeader, ParentAnnce, ParentAnnceRsp, PowerDescRsp,
    RequestKeyCommand, SimpleDescRsp, SourceRouteCache, SourceRouteSubframe, StormShaper,
    StormShaperConfig, TransportKeyCommand, TransportLinkKeyCommand, UpdateDeviceCommand,
    VerifyKeyCommand, ZclDirection, ZclFrameType, ZclHeader, ZigbeeHost, ZigbeeHostConfig,
    APS_DUP_TTL_US, BTT_MAX_ACTIVE, BTT_WINDOW_US, GP_NWK_FCF_AUTO_COMM_BIT, GP_NWK_FCF_EXT_BIT,
    GP_NWK_FCF_PROTO_VER_GP, MAX_SOURCE_ROUTES_PER_DEST, MAX_SOURCE_ROUTE_DESTS,
    MAX_SOURCE_ROUTE_HOPS, NWK_INTERPAN_FCF, PROFILE_ZLL, SNAPSHOT_MAGIC, SNAPSHOT_VERSION,
    ZIGBEE_ALLIANCE_09_KEY,
};

const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_PAN_ID: u16 = 0x1A62;

/// Deterministic zero-dependency xorshift64 PRNG.
#[derive(Clone, Copy)]
struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    #[inline]
    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    #[inline]
    fn next_u16(&mut self) -> u16 {
        self.next_u64() as u16
    }

    #[inline]
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    #[inline]
    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }

    #[inline]
    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = self.next_u8();
        }
    }

    fn rand_vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.gen_range(max_len + 1);
        let mut v = vec![0u8; len];
        self.fill_bytes(&mut v);
        v
    }
}

fn mutate_bytes(rng: &mut XorShift64, src: &[u8]) -> Vec<u8> {
    let mut out = src.to_vec();
    match rng.gen_range(5) {
        0 => {
            // Single bit flip
            if !out.is_empty() {
                let idx = rng.gen_range(out.len());
                out[idx] ^= 1u8 << rng.gen_range(8);
            }
        }
        1 => {
            // Truncate to random length
            if !out.is_empty() {
                let new_len = rng.gen_range(out.len());
                out.truncate(new_len);
            }
        }
        2 => {
            // Append random trailing bytes
            let extra = 1 + rng.gen_range(16);
            for _ in 0..extra {
                out.push(rng.next_u8());
            }
        }
        3 => {
            // Multi-byte overwrite with boundary bytes (0x00 / 0xFF / random)
            if !out.is_empty() {
                let flips = 1 + rng.gen_range(4);
                for _ in 0..flips {
                    let idx = rng.gen_range(out.len());
                    out[idx] = match rng.gen_range(3) {
                        0 => 0x00,
                        1 => 0xFF,
                        _ => rng.next_u8(),
                    };
                }
            }
        }
        _ => {
            // Splice / delete middle byte
            if out.len() >= 2 {
                let idx = rng.gen_range(out.len());
                out.remove(idx);
            }
        }
    }
    out
}

fn wrap_mac_in_spinel(mac_psdu: &[u8]) -> Vec<u8> {
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: mac_psdu,
    };
    let mut raw = vec![0u8; mac_psdu.len() + 32];
    let n = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(n);
    raw
}

fn build_mac_data_frame(
    pan_id: u16,
    src_short: u16,
    dst_short: u16,
    seq: u8,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let fb = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: dst_short != 0xFFFF,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Short,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(dst_short),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&fb, &mut psdu).ok()?;
    Some(psdu[..len].to_vec())
}

#[test]
fn fuzz_nwk_header_and_commands_roundtrip_and_adversarial() {
    let mut rng = XorShift64::new(0x5A47_4245_0001_0001);

    // 1. Boundary & pure random byte slices into NwkHeader::parse, NwkAuxSecHeader::parse, and all NWK command parsers.
    let boundary_inputs: &[&[u8]] = &[
        &[],
        &[0x00],
        &[0xFF],
        &[0x08, 0x02],
        &[0x08, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        &[0xFF; 16],
        &[0x00; 32],
        &[0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0xFF, 0x00], // source_route relay_count=255
        &[0x08, 0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
    ];
    for &inp in boundary_inputs {
        let _ = NwkHeader::parse(inp);
        let _ = NwkAuxSecHeader::parse(inp);
        let _ = decrypt_nwk_frame(inp, &TEST_NWK_KEY, Some(COORD_IEEE));
        let _ = parse_zigbee_beacon_payload(inp);
        let _ = parse_link_status_cmd(inp);
        let _ = parse_route_record_cmd(inp);
        let _ = parse_route_request_cmd(inp);
        let _ = parse_route_reply_cmd(inp);
        let _ = parse_network_status_cmd(inp);
        let _ = parse_leave_cmd(inp);
        let _ = parse_rejoin_request_cmd(inp);
        let _ = parse_rejoin_response_cmd(inp);
        let _ = parse_end_device_timeout_req_cmd(inp);
        let _ = parse_end_device_timeout_rsp_cmd(inp);
        let _ = zigbee_host::nwk_layer::parse_network_report_cmd(inp);
        let _ = zigbee_host::nwk_layer::parse_network_update_cmd(inp);
    }

    // 2. 2,500 random byte slices across all NWK parsers
    for _ in 0..2_500 {
        let mut raw = rng.rand_vec(140);
        // Bias ~25% of inputs to have valid Zigbee PRO protocol version (2) in FCF bits 2..5
        if raw.len() >= 2 && rng.gen_range(4) == 0 {
            raw[0] = (raw[0] & !0x3C) | (2 << 2);
        }
        let _ = NwkHeader::parse(&raw);
        let _ = NwkAuxSecHeader::parse(&raw);
        let _ = decrypt_nwk_frame(&raw, &TEST_NWK_KEY, Some(COORD_IEEE));
        let _ = parse_zigbee_beacon_payload(&raw);
        let _ = parse_link_status_cmd(&raw);
        let _ = parse_route_record_cmd(&raw);
        let _ = parse_route_request_cmd(&raw);
        let _ = parse_route_reply_cmd(&raw);
        let _ = parse_network_status_cmd(&raw);
        let _ = parse_leave_cmd(&raw);
        let _ = parse_rejoin_request_cmd(&raw);
        let _ = parse_rejoin_response_cmd(&raw);
        let _ = parse_end_device_timeout_req_cmd(&raw);
        let _ = parse_end_device_timeout_rsp_cmd(&raw);
        let _ = zigbee_host::nwk_layer::parse_network_report_cmd(&raw);
        let _ = zigbee_host::nwk_layer::parse_network_update_cmd(&raw);
    }

    // 3. 1,000 valid random NwkHeader encode -> parse roundtrips + truncation + bit-flip mutations
    for iter in 0..1_000 {
        let frame_type = if rng.next_bool() {
            NwkFrameType::Data
        } else {
            NwkFrameType::Command
        };
        let discover_route = if rng.next_bool() {
            NwkDiscoverRoute::Enable
        } else {
            NwkDiscoverRoute::Suppress
        };
        let multicast = rng.next_bool();
        let security = rng.next_bool();
        let has_dst_ieee = rng.next_bool();
        let has_src_ieee = rng.next_bool();
        let has_sr = rng.next_bool();
        let end_device_initiator = rng.next_bool();

        let source_route = if has_sr {
            let count = rng.gen_range(MAX_SOURCE_ROUTE_HOPS + 1);
            let mut relays = Vec::with_capacity(count);
            for _ in 0..count {
                relays.push(rng.next_u16());
            }
            let relay_index = if count == 0 {
                0
            } else {
                rng.gen_range(count) as u8
            };
            Some(SourceRouteSubframe {
                relay_index,
                relays,
            })
        } else {
            None
        };

        let hdr = NwkHeader {
            frame_ctrl: NwkFrameControl {
                frame_type,
                protocol_version: 2,
                discover_route,
                multicast,
                security,
                source_route: has_sr,
                dst_ieee: has_dst_ieee,
                src_ieee: has_src_ieee,
                end_device_initiator,
            },
            dst_addr: rng.next_u16(),
            src_addr: rng.next_u16(),
            radius: rng.next_u8(),
            seq_num: rng.next_u8(),
            dst_ieee: has_dst_ieee.then(|| rng.next_u64()),
            src_ieee: has_src_ieee.then(|| rng.next_u64()),
            multicast_ctrl: multicast.then(|| rng.next_u8()),
            source_route,
        };

        let encoded = hdr.encode();
        assert_eq!(
            encoded.len(),
            hdr.encoded_len(),
            "iter={iter} encoded_len mismatch"
        );
        let (parsed, consumed) = NwkHeader::parse(&encoded)
            .unwrap_or_else(|e| panic!("iter={iter} NwkHeader roundtrip failed: {e:?}"));
        assert_eq!(consumed, encoded.len(), "iter={iter} consumed len mismatch");
        assert_eq!(parsed, hdr, "iter={iter} NwkHeader roundtrip mismatch");

        // Every strict prefix must fail cleanly without panicking.
        for trunc in 0..encoded.len() {
            assert!(
                NwkHeader::parse(&encoded[..trunc]).is_err(),
                "iter={iter} truncated NwkHeader ({trunc}/{}) unexpectedly parsed",
                encoded.len()
            );
        }

        // Mutated encoded header must never panic.
        let mutated = mutate_bytes(&mut rng, &encoded);
        let _ = NwkHeader::parse(&mutated);
    }
}

#[test]
fn fuzz_aps_zcl_zdo_gp_parsers_roundtrip_and_adversarial() {
    let mut rng = XorShift64::new(0x5A47_4245_0002_0002);

    // 1. 2,500 random byte slices across APS, ZCL, ZDO, APS-Security, and Green Power parsers
    for _ in 0..2_500 {
        let raw = rng.rand_vec(140);
        let _ = ApsHeader::parse(&raw);
        let _ = parse_aps_ack(&raw);
        let _ = parse_aps_tunnel_data(&raw);
        let _ = ZclHeader::parse(&raw);
        let _ = parse_zcl_on_off(&raw);
        let _ = parse_zcl_move_to_level_with_on_off(&raw);
        let _ = parse_zcl_add_group(&raw);
        let _ = parse_zcl_configure_reporting(&raw);
        let _ = parse_zcl_report_attributes(&raw);
        let _ = parse_zcl_read_attributes(&raw);
        let _ = parse_zcl_read_attributes_response(&raw);
        scan_zcl_read_attr_rsp_on_off(&raw, |_| {});
        scan_zcl_report_on_off(&raw, |_| {});

        // ZDO
        let _ = DeviceAnnce::parse(&raw);
        let _ = NodeDescRsp::parse(&raw);
        let _ = PowerDescRsp::parse(&raw);
        let _ = SimpleDescRsp::parse(&raw);
        let _ = ActiveEpRsp::parse(&raw);
        let _ = AddrRsp::parse(&raw);
        let _ = MatchDescReq::parse(&raw);
        let _ = MatchDescRsp::parse(&raw);
        let _ = MgmtLqiRsp::parse(&raw);
        let _ = MgmtRtgRsp::parse(&raw);
        let _ = ParentAnnce::parse(&raw);
        let _ = ParentAnnceRsp::parse(&raw);
        let _ = parse_active_ep_req(&raw);
        let _ = parse_simple_desc_req(&raw);
        let _ = parse_zdo_mgmt_permit_joining_req(&raw);
        let _ = parse_mgmt_lqi_req(&raw);
        let _ = parse_mgmt_rtg_req(&raw);
        let _ = parse_node_desc_req(&raw);
        let _ = parse_power_desc_req(&raw);
        let _ = parse_match_desc_req_header(&raw);
        let _ = parse_parent_annce_header(&raw);

        // APS Security
        let _ = TransportKeyCommand::parse(&raw);
        let _ = TransportLinkKeyCommand::parse(&raw);
        let _ = UpdateDeviceCommand::parse(&raw);
        let _ = RequestKeyCommand::parse(&raw);
        let _ = VerifyKeyCommand::parse(&raw);
        let _ = ConfirmKeyCommand::parse(&raw);
        let _ = parse_transport_key_aps(&raw, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE));
        let _ = parse_remove_device_aps(&raw, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE));
        let hdr_len = rng.gen_range(raw.len() + 1);
        let _ =
            decrypt_aps_command_payload(&raw, hdr_len, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE));

        // Green Power
        let mac_ieee = rng.next_bool().then(|| rng.next_u64());
        let _ = parse_gp_frame(&raw, mac_ieee);
    }

    // 2. 1,000 valid random ApsHeader encode -> parse roundtrips + truncation + mutation
    for iter in 0..1_000 {
        let frame_type = match rng.gen_range(4) {
            0 => ApsFrameType::Data,
            1 => ApsFrameType::Command,
            2 => ApsFrameType::Ack,
            _ => ApsFrameType::InterPan,
        };
        let delivery_mode = match frame_type {
            ApsFrameType::Data => match rng.gen_range(3) {
                0 => ApsDeliveryMode::Unicast,
                1 => ApsDeliveryMode::Broadcast,
                _ => ApsDeliveryMode::Group,
            },
            ApsFrameType::InterPan => match rng.gen_range(3) {
                0 => ApsDeliveryMode::Unicast,
                1 => ApsDeliveryMode::Broadcast,
                _ => ApsDeliveryMode::Group,
            },
            ApsFrameType::Command | ApsFrameType::Ack => ApsDeliveryMode::Unicast,
        };
        let ack_format = match frame_type {
            ApsFrameType::Ack => rng.next_bool(),
            _ => false,
        };
        let security = if frame_type == ApsFrameType::InterPan {
            false
        } else {
            rng.next_bool()
        };
        let ack_request = match frame_type {
            ApsFrameType::Data if delivery_mode == ApsDeliveryMode::Unicast => rng.next_bool(),
            ApsFrameType::Command => rng.next_bool(),
            _ => false,
        };
        let extended_header = if matches!(frame_type, ApsFrameType::Data | ApsFrameType::Ack) {
            rng.next_bool()
        } else {
            false
        };
        let ext_hdr = if extended_header {
            let frag = rng.gen_range(3) as u8; // 0, 1, 2
            let block_number = (frag == 1 || frag == 2).then(|| rng.next_u8());
            let ack_bitfield = ((frag == 1 || frag == 2) && frame_type == ApsFrameType::Ack)
                .then(|| rng.next_u8());
            Some(ApsExtendedHeader {
                fragmentation: frag,
                block_number,
                ack_bitfield,
            })
        } else {
            None
        };

        let hdr = match frame_type {
            ApsFrameType::Data => {
                if delivery_mode == ApsDeliveryMode::Group {
                    ApsHeader {
                        frame_type,
                        delivery_mode,
                        ack_format,
                        security,
                        ack_request,
                        extended_header,
                        dst_endpoint: None,
                        group_id: Some(rng.next_u16()),
                        cluster_id: Some(rng.next_u16()),
                        profile_id: Some(rng.next_u16()),
                        src_endpoint: Some(rng.next_u8()),
                        aps_counter: rng.next_u8(),
                        ext_hdr,
                    }
                } else {
                    ApsHeader {
                        frame_type,
                        delivery_mode,
                        ack_format,
                        security,
                        ack_request,
                        extended_header,
                        dst_endpoint: Some(rng.next_u8()),
                        group_id: None,
                        cluster_id: Some(rng.next_u16()),
                        profile_id: Some(rng.next_u16()),
                        src_endpoint: Some(rng.next_u8()),
                        aps_counter: rng.next_u8(),
                        ext_hdr,
                    }
                }
            }
            ApsFrameType::Ack => {
                if ack_format {
                    ApsHeader {
                        frame_type,
                        delivery_mode,
                        ack_format: true,
                        security,
                        ack_request: false,
                        extended_header: false,
                        dst_endpoint: None,
                        group_id: None,
                        cluster_id: None,
                        profile_id: None,
                        src_endpoint: None,
                        aps_counter: rng.next_u8(),
                        ext_hdr: None,
                    }
                } else {
                    ApsHeader {
                        frame_type,
                        delivery_mode,
                        ack_format: false,
                        security,
                        ack_request: false,
                        extended_header,
                        dst_endpoint: Some(rng.next_u8()),
                        group_id: None,
                        cluster_id: Some(rng.next_u16()),
                        profile_id: Some(rng.next_u16()),
                        src_endpoint: Some(rng.next_u8()),
                        aps_counter: rng.next_u8(),
                        ext_hdr,
                    }
                }
            }
            ApsFrameType::Command => ApsHeader {
                frame_type,
                delivery_mode,
                ack_format: false,
                security,
                ack_request,
                extended_header: false,
                dst_endpoint: None,
                group_id: None,
                cluster_id: None,
                profile_id: None,
                src_endpoint: None,
                aps_counter: rng.next_u8(),
                ext_hdr: None,
            },
            ApsFrameType::InterPan => ApsHeader {
                frame_type,
                delivery_mode,
                ack_format: false,
                security: false,
                ack_request: false,
                extended_header: false,
                dst_endpoint: None,
                group_id: (delivery_mode == ApsDeliveryMode::Group).then(|| rng.next_u16()),
                cluster_id: Some(rng.next_u16()),
                profile_id: Some(rng.next_u16()),
                src_endpoint: None,
                aps_counter: 0,
                ext_hdr: None,
            },
        };

        let encoded = hdr.encode();
        assert_eq!(encoded.len(), hdr.encoded_len(), "iter={iter}");
        let (parsed, consumed) = ApsHeader::parse(&encoded).unwrap_or_else(|e| {
            panic!("iter={iter} ApsHeader roundtrip failed: {e:?} hdr={hdr:?}")
        });
        assert_eq!(consumed, encoded.len(), "iter={iter}");
        assert_eq!(parsed, hdr, "iter={iter} ApsHeader roundtrip mismatch");

        for trunc in 0..encoded.len() {
            assert!(
                ApsHeader::parse(&encoded[..trunc]).is_err(),
                "iter={iter} truncated ApsHeader ({trunc}/{}) parsed",
                encoded.len()
            );
        }
        let mutated = mutate_bytes(&mut rng, &encoded);
        let _ = ApsHeader::parse(&mutated);
    }

    // 3. 300 valid random ZclHeader + Green Power frame roundtrips
    for iter in 0..300 {
        let zcl = ZclHeader {
            frame_type: if rng.next_bool() {
                ZclFrameType::Global
            } else {
                ZclFrameType::ClusterSpecific
            },
            manufacturer_code: rng.next_bool().then(|| rng.next_u16()),
            direction: if rng.next_bool() {
                ZclDirection::ClientToServer
            } else {
                ZclDirection::ServerToClient
            },
            disable_default_response: rng.next_bool(),
            tsn: rng.next_u8(),
            cmd_id: rng.next_u8(),
        };
        let enc = zcl.encode();
        let (dec, consumed) = ZclHeader::parse(&enc).unwrap();
        assert_eq!(consumed, enc.len(), "iter={iter}");
        assert_eq!(dec, zcl, "iter={iter}");

        // Green Power SrcId frame roundtrip
        let auto_comm = rng.next_bool();
        let sec_level = match rng.gen_range(3) {
            0 => GpSecurityLevel::NoSecurity,
            1 => GpSecurityLevel::Full4ByteFc4ByteMic,
            _ => GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        };
        let ext_present = sec_level != GpSecurityLevel::NoSecurity || rng.next_bool();
        let mut nwk_fcf = GP_NWK_FCF_PROTO_VER_GP;
        if auto_comm {
            nwk_fcf |= GP_NWK_FCF_AUTO_COMM_BIT;
        }
        if ext_present {
            nwk_fcf |= GP_NWK_FCF_EXT_BIT;
        }
        let cmd_pl = rng.rand_vec(24);
        let rx_after_tx = ext_present && !auto_comm && rng.next_bool();
        let mut gp = GpFrame {
            nwk_fcf,
            frame_type: GpFrameType::Data,
            auto_commissioning: auto_comm,
            ext_nwk_fcf_present: ext_present,
            app_id: GpAppId::SrcId,
            security_level: sec_level,
            security_key: ext_present && rng.next_bool(),
            rx_after_tx,
            direction: GpDirection::FromZgpd,
            src_id: Some(rng.next_u32()),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: (sec_level != GpSecurityLevel::NoSecurity).then(|| rng.next_u32()),
            command_id: rng.next_u8(),
            command_payload: &cmd_pl,
            mic: (sec_level != GpSecurityLevel::NoSecurity)
                .then(|| [rng.next_u8(), rng.next_u8(), rng.next_u8(), rng.next_u8()]),
            payload_offset: 0,
        };
        let mut out = [0u8; 128];
        let written = encode_gp_frame_into(&gp, &mut out)
            .unwrap_or_else(|e| panic!("iter={iter} GP encode failed: {e:?}"));
        let parsed = parse_gp_frame(&out[..written], None)
            .unwrap_or_else(|e| panic!("iter={iter} GP parse failed: {e:?}"));
        gp.payload_offset = parsed.payload_offset;
        assert_eq!(parsed, gp, "iter={iter} GP roundtrip mismatch");
    }
}

#[test]
fn fuzz_zigbee_host_handle_spinel_rx_all_layers_and_incoming_btt() {
    let mut rng = XorShift64::new(0x5A47_4245_0003_0003);
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, 15);
    let mut host = ZigbeeHost::new(cfg);

    // Pre-register a few trusted devices so both trusted & untrusted RX/BTT paths are exercised.
    let trusted_addrs: [(u16, u64); 4] = [
        (0x1001, 0x0015_8D00_0000_1001),
        (0x1002, 0x0015_8D00_0000_1002),
        (0x1003, 0x0015_8D00_0000_1003),
        (0x1004, 0x0015_8D00_0000_1004),
    ];
    for &(short, ieee) in &trusted_addrs {
        host.import_backup_device(short, ieee, None);
    }

    let mut now_us: u64 = 1_000_000;
    let mut fc: u32 = 10;

    // 1. 1,000 raw random / mutated Spinel frames
    for _ in 0..1_000 {
        let raw = rng.rand_vec(180);
        let _ = host.handle_spinel_rx(&raw, now_us);
        now_us = now_us.saturating_add(rng.gen_range(50_000) as u64);
    }

    // 2. 1,500 structured Spinel -> MAC -> encrypted NWK -> APS/ZDP/ZCL/NWK-Cmd/GP/InterPAN frames
    for iter in 0..1_500 {
        let mode = iter % 6;
        let (src_short, src_ieee) = if rng.next_bool() {
            trusted_addrs[rng.gen_range(trusted_addrs.len())]
        } else {
            (
                0x2000u16.wrapping_add(rng.gen_range(32) as u16),
                0x0015_8D00_FFFF_0000 | (rng.next_u16() as u64),
            )
        };

        let raw_spinel = match mode {
            0 => {
                // Random MAC PSDU wrapped in valid Spinel StreamRaw
                let psdu = rng.rand_vec(MAX_PSDU_LEN);
                wrap_mac_in_spinel(&psdu)
            }
            1 => {
                // Valid MAC Data -> encrypted NWK Data -> random/structured APS + ZCL/ZDO payload
                fc = fc.wrapping_add(1);
                let nwk_dst = match rng.gen_range(4) {
                    0 => 0x0000,
                    1 => 0xFFFC,
                    2 => 0xFFFD,
                    _ => 0xFFFF,
                };
                let nwk_hdr = NwkHeader {
                    frame_ctrl: NwkFrameControl::data_secured(),
                    dst_addr: nwk_dst,
                    src_addr: src_short,
                    radius: (rng.gen_range(31)) as u8,
                    seq_num: rng.next_u8(),
                    dst_ieee: None,
                    src_ieee: None,
                    multicast_ctrl: None,
                    source_route: None,
                };
                let aux = NwkAuxSecHeader::network_key(fc, src_ieee, 0);
                let mut payload = Vec::new();
                match rng.gen_range(4) {
                    0 => {
                        // Valid ZDO APS header + random ZDO payload
                        let cluster = match rng.gen_range(10) {
                            0 => 0x0000, // NWK_addr_req
                            1 => 0x0001, // IEEE_addr_req
                            2 => 0x0002, // Node_Desc_req
                            3 => 0x0003, // Power_Desc_req
                            4 => 0x0004, // Simple_Desc_req
                            5 => 0x0005, // Active_EP_req
                            6 => 0x0006, // Match_Desc_req
                            7 => 0x0013, // Device_annce
                            8 => 0x0031, // Mgmt_Lqi_req
                            _ => rng.next_u16(),
                        };
                        let aps = ApsHeader::zdo(
                            ApsDeliveryMode::Unicast,
                            cluster,
                            rng.next_u8(),
                            rng.next_bool(),
                        );
                        payload.extend_from_slice(&aps.encode());
                        payload.extend_from_slice(&rng.rand_vec(40));
                    }
                    1 => {
                        // Valid HA APS header + random ZCL payload
                        let aps = ApsHeader::unicast_ha(
                            1,
                            1,
                            rng.next_u16(),
                            rng.next_u8(),
                            rng.next_bool(),
                        );
                        payload.extend_from_slice(&aps.encode());
                        payload.extend_from_slice(&rng.rand_vec(40));
                    }
                    2 => {
                        // APS Command frame + random payload
                        let aps =
                            ApsHeader::command(rng.next_u8(), rng.next_bool(), rng.next_bool());
                        payload.extend_from_slice(&aps.encode());
                        payload.extend_from_slice(&rng.rand_vec(40));
                    }
                    _ => {
                        // Pure random APS bytes inside valid encrypted NWK
                        payload = rng.rand_vec(56);
                    }
                }
                let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &payload, &TEST_NWK_KEY).unwrap();
                let mac_dst = if nwk_dst >= 0xFFF8 { 0xFFFF } else { 0x0000 };
                match build_mac_data_frame(TEST_PAN_ID, src_short, mac_dst, rng.next_u8(), &enc_nwk)
                {
                    Some(mac) => wrap_mac_in_spinel(&mac),
                    None => continue,
                }
            }
            2 => {
                // Valid MAC Data -> encrypted NWK Command -> random command ID & body
                fc = fc.wrapping_add(1);
                let nwk_dst = if rng.next_bool() { 0x0000 } else { 0xFFFC };
                let nwk_hdr = NwkHeader {
                    frame_ctrl: NwkFrameControl::command_secured(),
                    dst_addr: nwk_dst,
                    src_addr: src_short,
                    radius: (rng.gen_range(10)) as u8,
                    seq_num: rng.next_u8(),
                    dst_ieee: None,
                    src_ieee: None,
                    multicast_ctrl: None,
                    source_route: None,
                };
                let aux = NwkAuxSecHeader::network_key(fc, src_ieee, 0);
                let mut cmd_body = vec![(rng.gen_range(16)) as u8];
                cmd_body.extend_from_slice(&rng.rand_vec(40));
                let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &cmd_body, &TEST_NWK_KEY).unwrap();
                let mac_dst = if nwk_dst >= 0xFFF8 { 0xFFFF } else { 0x0000 };
                match build_mac_data_frame(TEST_PAN_ID, src_short, mac_dst, rng.next_u8(), &enc_nwk)
                {
                    Some(mac) => wrap_mac_in_spinel(&mac),
                    None => continue,
                }
            }
            3 => {
                // Inter-PAN frame (NWK_INTERPAN_FCF + random Inter-PAN APS + ZCL Touchlink)
                let mut payload = NWK_INTERPAN_FCF.to_vec();
                let aps = ApsHeader {
                    frame_type: ApsFrameType::InterPan,
                    delivery_mode: ApsDeliveryMode::Broadcast,
                    ack_format: false,
                    security: false,
                    ack_request: false,
                    extended_header: false,
                    dst_endpoint: None,
                    group_id: None,
                    cluster_id: Some(0x1000),
                    profile_id: Some(PROFILE_ZLL),
                    src_endpoint: None,
                    aps_counter: 0,
                    ext_hdr: None,
                };
                payload.extend_from_slice(&aps.encode());
                payload.extend_from_slice(&rng.rand_vec(32));
                match build_mac_data_frame(0xFFFF, src_short, 0xFFFF, rng.next_u8(), &payload) {
                    Some(mac) => wrap_mac_in_spinel(&mac),
                    None => continue,
                }
            }
            4 => {
                // Green Power stub NWK frame (GP proto version 3)
                let mut payload = vec![GP_NWK_FCF_PROTO_VER_GP | (rng.next_u8() & 0xC3)];
                payload.extend_from_slice(&rng.rand_vec(48));
                match build_mac_data_frame(0xFFFF, src_short, 0xFFFF, rng.next_u8(), &payload) {
                    Some(mac) => wrap_mac_in_spinel(&mac),
                    None => continue,
                }
            }
            _ => {
                // Valid MAC Data with random unencrypted / malformed NWK bytes
                let nwk_bytes = rng.rand_vec(80);
                match build_mac_data_frame(
                    TEST_PAN_ID,
                    src_short,
                    0x0000,
                    rng.next_u8(),
                    &nwk_bytes,
                ) {
                    Some(mac) => wrap_mac_in_spinel(&mac),
                    None => continue,
                }
            }
        };

        let _ = host.handle_spinel_rx(&raw_spinel, now_us);
        if iter % 64 == 0 {
            let _ = host.tick(now_us);
        }
        now_us = now_us.saturating_add(rng.gen_range(250_000) as u64);
    }

    // 3. Focused IncomingBtt adversarial stress via ZigbeeHost::handle_spinel_rx:
    //    Verify duplicate suppression within BTT_WINDOW_US (9 s) and re-acceptance after expiry,
    //    plus 1,000+ randomized broadcast storms across trusted & untrusted senders.
    let mut btt_t: u64 = now_us.saturating_add(20_000_000);
    let make_bcast_spinel = |src_short: u16, src_ieee: u64, seq: u8, fc_val: u32, radius: u8| {
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0xFFFD,
            src_addr: src_short,
            radius,
            seq_num: seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(fc_val, src_ieee, 0);
        let aps = ApsHeader::unicast_ha(1, 1, 0x0006, seq, false).encode();
        let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &aps, &TEST_NWK_KEY).unwrap();
        let mac = build_mac_data_frame(TEST_PAN_ID, src_short, 0xFFFF, seq, &enc_nwk).unwrap();
        wrap_mac_in_spinel(&mac)
    };

    // Exact duplicate within 9 s window must be suppressed; same (src, seq) after 9 s must be accepted.
    fc += 1;
    let first_bcast = make_bcast_spinel(0x1001, 0x0015_8D00_0000_1001, 0x77, fc, 5);
    let ev1 = host.handle_spinel_rx(&first_bcast, btt_t).unwrap();
    assert!(
        matches!(ev1, HostEvent::ZclFrame { .. }),
        "fresh broadcast must be accepted, got {ev1:?}"
    );
    fc += 1;
    let dup_bcast = make_bcast_spinel(0x1001, 0x0015_8D00_0000_1001, 0x77, fc, 5);
    let ev2 = host
        .handle_spinel_rx(&dup_bcast, btt_t + 1_000_000)
        .unwrap();
    assert!(
        matches!(
            ev2,
            HostEvent::IgnoredMacFrame(_) | HostEvent::DuplicateApsFrame { .. }
        ),
        "duplicate within 9 s must be suppressed, got {ev2:?}"
    );
    fc += 1;
    let after_expiry = make_bcast_spinel(0x1001, 0x0015_8D00_0000_1001, 0x77, fc, 5);
    let ev3 = host
        .handle_spinel_rx(&after_expiry, btt_t + BTT_WINDOW_US + 1)
        .unwrap();
    assert!(
        matches!(ev3, HostEvent::ZclFrame { .. }),
        "same (src, seq) after 9 s BTT expiry must be accepted again, got {ev3:?}"
    );

    btt_t += BTT_WINDOW_US + 10_000;
    for _ in 0..1_000 {
        fc = fc.wrapping_add(1);
        let (src_short, src_ieee) = if rng.next_bool() {
            trusted_addrs[rng.gen_range(trusted_addrs.len())]
        } else {
            let id = rng.gen_range(16) as u16;
            (0x3000 + id, 0x0015_8D00_AAAA_0000 | (id as u64))
        };
        let seq = rng.next_u8();
        let radius = rng.gen_range(8) as u8;
        let frame = make_bcast_spinel(src_short, src_ieee, seq, fc, radius);
        let _ = host.handle_spinel_rx(&frame, btt_t);
        btt_t = btt_t.saturating_add(rng.gen_range(400_000) as u64);
    }
}

#[test]
fn fuzz_coordinator_snapshot_roundtrip_and_adversarial() {
    let mut rng = XorShift64::new(0x5A47_4245_0004_0004);

    // 1. 1,500 pure random & magic-prefixed adversarial blobs
    for i in 0..1_500 {
        let mut raw = rng.rand_vec(256);
        if i % 3 == 0 && raw.len() >= 6 {
            raw[0..4].copy_from_slice(&SNAPSHOT_MAGIC);
            let ver = if i % 6 == 0 {
                SNAPSHOT_VERSION
            } else {
                rng.next_u16()
            };
            raw[4..6].copy_from_slice(&ver.to_le_bytes());
        }
        let _ = decode_snapshot(&raw);
    }

    // 2. 500 valid random CoordinatorSnapshot encode -> decode roundtrips + truncations + mutations
    for iter in 0..500 {
        let mut network_key = [0u8; 16];
        let mut tc_link_key = [0u8; 16];
        rng.fill_bytes(&mut network_key);
        rng.fill_bytes(&mut tc_link_key);

        let dev_count = rng.gen_range(8);
        let mut devices = Vec::with_capacity(dev_count);
        for d in 0..dev_count {
            let link_key = if rng.next_bool() {
                let mut k = [0u8; 16];
                rng.fill_bytes(&mut k);
                Some(k)
            } else {
                None
            };
            devices.push(DeviceSnapshotEntry {
                ieee_addr: 0x0015_8D00_0000_0001u64
                    .wrapping_add((d as u64) << 16 | rng.next_u16() as u64),
                short_addr: rng.next_u16(),
                incoming_nwk_fc: rng.next_u32(),
                incoming_aps_fc: rng.next_u32(),
                link_key,
                has_nwk_fc: rng.next_bool(),
                has_aps_fc: rng.next_bool(),
                is_end_device: rng.next_bool(),
                rx_on_when_idle: rng.next_bool(),
                end_device_timeout_idx: rng.next_bool().then(|| (rng.gen_range(15)) as u8),
            });
        }

        let gp_key_count = rng.gen_range(5);
        let mut gp_keys = Vec::with_capacity(gp_key_count);
        for _ in 0..gp_key_count {
            let mut key = [0u8; 16];
            rng.fill_bytes(&mut key);
            gp_keys.push(GpKeySnapshotEntry {
                app_id: if rng.next_bool() { 0 } else { 2 },
                device_id: rng.next_u64(),
                endpoint: rng.next_u8(),
                key,
                last_fc: rng.next_bool().then(|| rng.next_u32()),
                sec_key_type: rng.next_u8(),
            });
        }

        let gp_rep_count = rng.gen_range(5);
        let mut gp_replay = Vec::with_capacity(gp_rep_count);
        for _ in 0..gp_rep_count {
            gp_replay.push(GpReplaySnapshotEntry {
                app_id: if rng.next_bool() { 0 } else { 2 },
                device_id: rng.next_u64(),
                endpoint: rng.next_u8(),
                last_fc: rng.next_u32(),
            });
        }

        let snap = CoordinatorSnapshot {
            pan_id: rng.next_u16(),
            extended_pan_id: rng.next_u64(),
            ext_addr: rng.next_u64(),
            channel: 11 + (rng.gen_range(16) as u8),
            nwk_update_id: rng.next_u8(),
            network_key,
            network_key_seq_num: rng.next_u8(),
            outgoing_nwk_fc: rng.next_u32(),
            tc_link_key,
            outgoing_aps_fc: rng.next_u32(),
            devices,
            gp_keys,
            gp_replay,
            source_routes: Vec::new(),
        };

        let expected_len = snapshot_encoded_len(&snap);
        let encoded = encode_snapshot(&snap);
        assert_eq!(encoded.len(), expected_len, "iter={iter} len mismatch");

        let mut buf = vec![0u8; expected_len];
        let written = encode_snapshot_into(&snap, &mut buf).unwrap();
        assert_eq!(written, expected_len);
        assert_eq!(buf, encoded);

        // Undersized buffer must fail cleanly with Err, never panic.
        if expected_len > 0 {
            let mut small = vec![0u8; expected_len - 1];
            assert!(encode_snapshot_into(&snap, &mut small).is_err());
        }

        let decoded = decode_snapshot(&encoded)
            .unwrap_or_else(|e| panic!("iter={iter} decode_snapshot roundtrip failed: {e:?}"));
        assert_eq!(decoded, snap, "iter={iter} snapshot roundtrip mismatch");

        // Truncate at random offsets & flip random bits: must never panic.
        for _ in 0..4 {
            let trunc = rng.gen_range(encoded.len());
            assert!(
                decode_snapshot(&encoded[..trunc]).is_err(),
                "iter={iter} truncated snapshot ({trunc}/{}) unexpectedly decoded",
                encoded.len()
            );
            let mutated = mutate_bytes(&mut rng, &encoded);
            let _ = decode_snapshot(&mutated);
        }
    }
}

#[test]
fn fuzz_source_route_cache_aps_dup_table_and_shaper_btt_invariants() {
    let mut rng = XorShift64::new(0x5A47_4245_0005_0005);

    // 1. SourceRouteCache: 2,500 random operations across >256 destinations & boundary hop counts
    let mut cache = SourceRouteCache::new();
    let mut now_us: u64 = 1_000;
    for op in 0..2_500 {
        let dst = (rng.gen_range(320) as u16).wrapping_add(0x1000);
        match rng.gen_range(12) {
            0..=2 => {
                // insert_slice with 0..=16 hops (tests > MAX_SOURCE_ROUTE_HOPS rejection too)
                let hops = rng.gen_range(17);
                let mut relays = Vec::with_capacity(hops);
                for _ in 0..hops {
                    relays.push((rng.gen_range(64) as u16) + 0x2000);
                }
                cache.insert_slice(dst, &relays, now_us);
            }
            3 => {
                let hops = rng.gen_range(15);
                let mut relays = Vec::with_capacity(hops);
                for _ in 0..hops {
                    relays.push((rng.gen_range(64) as u16) + 0x2000);
                }
                cache.insert_slice_backup_only(dst, &relays, now_us);
            }
            4 => {
                let _ = cache.failover(dst);
            }
            5 => {
                let _ = cache.failover_non_empty(dst);
            }
            6 => {
                let _ = cache.failover_if_backup(dst);
            }
            7 => {
                let _ = cache.failover_or_drop_dead_sole(dst, rng.next_bool());
            }
            8 => {
                let keep_len = rng.gen_range(5);
                cache.retain_backups(dst, |r| r.len() <= keep_len);
            }
            9 => {
                let _ = cache.remove(dst);
            }
            10 => {
                let relay_to_kill = (rng.gen_range(64) as u16) + 0x2000;
                cache.invalidate_addr(relay_to_kill);
            }
            _ => {
                cache.expire_stale(now_us, rng.next_u32() as u64);
            }
        }

        if let Some(sub) = cache.build_subframe(dst) {
            assert!(!sub.relays.is_empty());
            assert!(sub.relays.len() <= MAX_SOURCE_ROUTE_HOPS);
            assert_eq!(sub.relay_index as usize, sub.relays.len() - 1);
        }
        assert!(cache.get_all(dst).len() <= MAX_SOURCE_ROUTES_PER_DEST);

        if op % 100 == 0 {
            assert!(
                cache.iter_primary().count() <= MAX_SOURCE_ROUTE_DESTS,
                "op={op} exceeded MAX_SOURCE_ROUTE_DESTS"
            );
        }
        now_us = now_us.saturating_add(rng.gen_range(100_000) as u64);
    }

    // 2. ApsDupTable: 2,500 random operations including boundary timestamps & TTLs
    for &ttl in &[0u64, 1, 50_000, APS_DUP_TTL_US] {
        let mut dup = ApsDupTable::new(ttl);
        let mut t: u64 = 0;
        for _ in 0..650 {
            let src = (rng.gen_range(24) as u16) + 0x0001;
            let cnt = rng.next_u8();
            let sec = rng.next_bool();
            match rng.gen_range(4) {
                0 | 1 => {
                    let was_dup = dup.check_and_insert_with_security(src, cnt, sec, t);
                    if !was_dup && ttl > 0 {
                        assert!(
                            dup.contains_with_security(src, cnt, sec, t),
                            "just-inserted entry must be present at same timestamp"
                        );
                        assert!(
                            dup.check_and_insert_with_security(src, cnt, sec, t),
                            "immediate repeat must be detected as duplicate"
                        );
                    }
                }
                2 => {
                    let _ = dup.contains_with_security(src, cnt, sec, t);
                }
                _ => {
                    dup.remove_src(src);
                    assert!(!dup.contains_with_security(src, cnt, sec, t));
                }
            }
            if rng.gen_range(50) == 0 {
                t = u64::MAX - rng.gen_range(10_000) as u64;
            } else {
                t = t.saturating_add(rng.gen_range(200_000) as u64);
            }
        }
    }

    // 3. StormShaper BTT governor random ops: active_btt_count must never exceed BTT_MAX_ACTIVE
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let mut st: u64 = 0;
    for _ in 0..1_000 {
        if rng.next_bool() {
            let dst = match rng.gen_range(3) {
                0 => 0xFFFC,
                1 => 0xFFFD,
                _ => 0xFFFF,
            };
            let _ = shaper.enqueue_broadcast_at(
                BroadcastTx {
                    dst_addr: dst,
                    is_nwk_command: rng.next_bool(),
                    radius: rng.gen_range(31) as u8,
                    payload: rng.rand_vec(24),
                },
                st,
            );
        }
        let _ = shaper.tick(st);
        let _ = shaper.next_wakeup_us(st);
        assert!(
            shaper.active_btt_count(st) <= BTT_MAX_ACTIVE,
            "BTT active count exceeded BTT_MAX_ACTIVE"
        );
        st = st.saturating_add(rng.gen_range(500_000) as u64);
    }
}
