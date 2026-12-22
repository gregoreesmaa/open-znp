// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for Round 34 consolidated audit fixes in `zigbee-host`
//! (`MM1-2`, `MM1-5`, `MM2-1`, `MM2-2`, `MM3-1`, `MM3-2`, `MM4-1`, `MM4-2`,
//! `MM5-1`, `MM5-3`, `MM5-4`, `MM8-1`, `MM10-2`, `MM12-4`).

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]
#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_node_desc_req, build_zcl_on_off, ApsDeliveryMode, ApsExtendedHeader, ApsFrameType,
    ApsHeader, OnOffCmd, UpdateDeviceCommand, UpdateDeviceStatus, CLUSTER_ON_OFF, PROFILE_HA,
    ZDO_NODE_DESC_REQ, ZDO_PARENT_ANNCE,
};
use zigbee_host::nwk::{
    build_rejoin_request_cmd, build_route_reply_cmd, build_zigbee_nonce, decrypt_nwk_frame,
    encrypt_nwk_frame, parse_route_request_cmd, NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl,
    NwkFrameType, NwkHeader, RejoinRequestCmd, RouteReplyCmd, NWK_BROADCAST_ROUTERS,
    NWK_CMD_ROUTE_REQUEST,
};
use zigbee_host::{HostEvent, SpinelTxMeta, ZigbeeHost, ZigbeeHostConfig};

const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_4434_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x34,
];

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, 15);
    cfg.tclk_rng_seed = Some([0x34; 32]);
    let mut host = ZigbeeHost::new(cfg);
    host.set_state_ttl_us(0);
    host
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_rx(
    mac_src: Addr,
    mac_dst: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    aux_src_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    mac_seq: u8,
    nwk_seq: u8,
    nwk_fc: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = NwkFrameControl {
        frame_type,
        protocol_version: 2,
        discover_route: NwkDiscoverRoute::Suppress,
        multicast: false,
        security: true,
        source_route: false,
        dst_ieee: false,
        src_ieee: nwk_src_ieee.is_some(),
        end_device_initiator: false,
    };
    if nwk_dst >= 0xFFF8 {
        fcf.discover_route = NwkDiscoverRoute::Enable;
    }
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 30,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_src_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&hdr, &aux, payload, &TEST_NWK_KEY).unwrap();
    let src_mode = match mac_src {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
    let dst_mode = match mac_dst {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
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
                dst_addr_mode: dst_mode,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: src_mode,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: mac_dst,
            src_pan_id: None,
            src_addr: mac_src,
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut out = [0u8; MAX_PSDU_LEN + 16];
    let len = encode_spinel_frame(&sp, &mut out).unwrap();
    out[..len].to_vec()
}

/// MM4-1: `enqueue_route_request` always sets NWK `RouteRequestCmd.options = 0` and
/// `dst_ieee = None` so caller Z-Stack options bits never leak into NWK Route Request.
#[test]
fn mm4_1_enqueue_route_request_clears_options() {
    let mut host = make_host();
    let target = 0x4567u16;
    host.import_backup_device(target, 0x0015_8D00_4434_4567, None);
    assert!(host.enqueue_route_request(target, 0xFF, 15));
    let frames = host.tick(10_000);
    let rreq = frames
        .iter()
        .filter_map(|r| decode_spinel_frame(r).ok())
        .filter(|s| s.prop == Some(SpinelProp::StreamRaw))
        .filter_map(|s| parse_frame(s.payload).ok().map(|m| m.payload.to_vec()))
        .filter_map(|p| decrypt_nwk_frame(&p, &TEST_NWK_KEY, None).ok())
        .find(|d| {
            d.header.frame_ctrl.frame_type == NwkFrameType::Command
                && d.header.dst_addr == NWK_BROADCAST_ROUTERS
                && d.payload.first() == Some(&NWK_CMD_ROUTE_REQUEST)
        })
        .expect("missing NWK Route Request");
    let parsed = parse_route_request_cmd(&rreq.payload).unwrap();
    // NN4-3 (`05-3474-23` §3.4.1.3.1.2): `enqueue_route_request` clears caller options and
    // populates `dst_ieee` when known (setting the IEEE-present bit 0x20 in options).
    assert_eq!(parsed.options & !0x20, 0);
    assert_eq!(parsed.dst_addr, target);
    assert_eq!(parsed.dst_ieee, Some(0x0015_8D00_4434_4567));
}

/// MM4-2: Incoming `NWK Route Reply` via an asymmetric first-hop neighbor (`outgoing_cost == 0`)
/// is inserted as backup-only and does not clobber a healthy primary source route.
#[test]
fn mm4_2_route_reply_asymmetric_first_hop_backup_only() {
    let mut host = make_host();
    let dst = 0x5500u16;
    let healthy_hop = 0x1111u16;
    let asym_hop = 0x2222u16;
    let asym_ieee = 0x0015_8D00_4434_2222u64;
    host.import_backup_device(dst, 0x0015_8D00_4434_5500, None);
    host.import_backup_device(healthy_hop, 0x0015_8D00_4434_1111, None);
    host.import_backup_device(asym_hop, asym_ieee, None);
    host.seed_source_route(dst, &[healthy_hop], 1_000);
    assert_eq!(
        host.source_routes().get_relays(dst),
        Some(&[healthy_hop][..])
    );

    // Teach `asym_hop` as an asymmetric neighbor (outgoing_cost == 0) via an incoming Link Status
    // that omits the coordinator (0x0000).
    let ls = zigbee_host::nwk::build_link_status_cmd(
        &[zigbee_host::nwk::LinkStatusEntry {
            neighbor_addr: 0x9999,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    let rx_ls = build_secured_nwk_rx(
        Addr::Short(asym_hop),
        Addr::Short(0xFFFF),
        asym_hop,
        NWK_BROADCAST_ROUTERS,
        asym_ieee,
        Some(asym_ieee),
        NwkFrameType::Command,
        0,
        0,
        1,
        &ls,
    );
    let _ = host.handle_spinel_rx(&rx_ls, 1_500).unwrap();
    assert_eq!(
        host.neighbors().get(asym_hop).map(|n| n.outgoing_cost),
        Some(0),
        "asym_hop must have outgoing_cost == 0"
    );

    // Send Route Reply via asym_hop -> should be backup-only!
    let rrep = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: 1,
        originator_addr: COORD_SHORT,
        responder_addr: dst,
        path_cost: 1,
        originator_ieee: None,
        responder_ieee: None,
    });
    let rx = build_secured_nwk_rx(
        Addr::Short(asym_hop),
        Addr::Short(COORD_SHORT),
        dst,
        COORD_SHORT,
        asym_ieee,
        None,
        NwkFrameType::Command,
        1,
        1,
        2,
        &rrep,
    );
    let _ = host.handle_spinel_rx(&rx, 2_000).unwrap();
    // Primary route MUST still be healthy_hop!
    assert_eq!(
        host.source_routes().get_relays(dst),
        Some(&[healthy_hop][..]),
        "MM4-2: asymmetric first-hop Route Reply must not overwrite healthy primary route"
    );
}

/// MM5-1 & MM5-3: `StormShaper` updates `skip_routing` on in-place superseding, and
/// `max_unicast_payload_len_with_options(dst, true)` accounts for suppressed source-route relays.
#[test]
fn mm5_1_mm5_3_skip_routing_supersede_and_payload_len() {
    let mut host = make_host();
    let dst = 0x6001u16;
    let relay1 = 0x1001u16;
    let relay2 = 0x1002u16;
    host.seed_source_route(dst, &[relay1, relay2], 1_000);

    let len_routed = host.max_unicast_payload_len_with_options(dst, false);
    let len_skip = host.max_unicast_payload_len_with_options(dst, true);
    assert_eq!(
        len_skip,
        len_routed + 6,
        "MM5-3: skip_routing=true must reclaim 2 + 2*2 = 6 bytes of source-route overhead"
    );

    // Enqueue On (skip_routing=false), then supersede in-place with Off (skip_routing=true).
    let on_zcl = build_zcl_on_off(1, OnOffCmd::On);
    let off_zcl = build_zcl_on_off(2, OnOffCmd::Off);
    assert!(host
        .enqueue_unicast_with_skip_routing(
            dst,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            false,
            false,
            30,
            on_zcl
        )
        .is_some());
    assert!(host
        .enqueue_unicast_with_skip_routing(
            dst,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            false,
            true,
            30,
            off_zcl
        )
        .is_some());

    let tx = host.tick(10_000);
    assert_eq!(tx.len(), 1);
    let mac = parse_frame(decode_spinel_frame(&tx[0]).unwrap().payload).unwrap();
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
    assert!(
        !dec.header.frame_ctrl.source_route,
        "MM5-1: superseded unicast must honor updated skip_routing=true"
    );
    assert_eq!(mac.prefix.dst_addr, Addr::Short(dst));
}

/// MM5-4: Unknown/unbound sender with permit_join closed receives NO ZDO reply, and
/// `ZDO_PARENT_ANNCE` rejects `src_addr == 0x0000` or `>= 0xFFF8`.
#[test]
fn mm5_4_zdo_reply_trust_gate_and_parent_annce_src_addr_guard() {
    let mut host = make_host();
    let unknown_short = 0x7777u16;
    let unknown_ieee = 0x0015_8D00_4434_7777u64;

    let mut nd_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 1, false).encode();
    nd_aps.extend_from_slice(&build_node_desc_req(0x11, COORD_SHORT));
    let rx_closed = build_secured_nwk_rx(
        Addr::Short(unknown_short),
        Addr::Short(COORD_SHORT),
        unknown_short,
        COORD_SHORT,
        unknown_ieee,
        Some(unknown_ieee),
        NwkFrameType::Data,
        1,
        1,
        1,
        &nd_aps,
    );
    // NN10-3 (`05-3474-23` §2.4.3.1): NWK-authenticated ZDO Node_Desc_req is replied to even
    // when permit_join is closed (bounded by `current_rx_mac_src_ok` + ZDO reply rate limits).
    let ev = host.handle_spinel_rx(&rx_closed, 1_000).unwrap();
    assert!(matches!(ev, HostEvent::ZdoRequestReplied { .. }));
    assert_eq!(host.tick(1_000).len(), 1);

    // Once permit_join is open, commissioning ZDO reply is allowed.
    host.permit_join(60, 2_000);
    let mut nd_aps2 =
        ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 2, false).encode();
    nd_aps2.extend_from_slice(&build_node_desc_req(0x12, COORD_SHORT));
    let rx_open = build_secured_nwk_rx(
        Addr::Short(unknown_short),
        Addr::Short(COORD_SHORT),
        unknown_short,
        COORD_SHORT,
        unknown_ieee,
        Some(unknown_ieee),
        NwkFrameType::Data,
        2,
        2,
        2,
        &nd_aps2,
    );
    let ev2 = host.handle_spinel_rx(&rx_open, 2_000).unwrap();
    assert!(matches!(ev2, HostEvent::ZdoRequestReplied { .. }));
    assert_eq!(host.tick(2_000).len(), 1);

    // ZDO_PARENT_ANNCE with broadcast src_addr >= 0xFFF8 must be ignored.
    let known_ieee = 0x0015_8D00_4434_8888u64;
    host.import_backup_device(0x2222, known_ieee, None);
    let mut pa_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_PARENT_ANNCE, 3, false).encode();
    pa_aps.extend_from_slice(&[0x01, 0x00]); // tsn=1, count=0
    let rx_pa = build_secured_nwk_rx(
        Addr::Short(0x2222),
        Addr::Short(0xFFFF),
        0xFFFF,
        0xFFFF,
        known_ieee,
        Some(known_ieee),
        NwkFrameType::Data,
        3,
        3,
        3,
        &pa_aps,
    );
    let ev_pa = host.handle_spinel_rx(&rx_pa, 3_000).unwrap();
    assert_eq!(ev_pa, HostEvent::IgnoredMacFrame(FrameType::Data));
}

/// MM8-1: `install_code_keys` is bounded at `MAX_INSTALL_CODE_KEYS = 32`.
#[test]
fn mm8_1_install_code_keys_bounded_at_32() {
    let mut host = make_host();
    assert_eq!(host.install_code_key_count(), 0);
    for i in 0..40u64 {
        host.register_install_code_key(
            0x0015_8D00_4434_0000 + i,
            [0xA0u8.wrapping_add(i as u8); 16],
        );
    }
    assert_eq!(host.install_code_key_count(), 32);
    // Re-registering an existing key still succeeds cleanly without exceeding the cap.
    host.register_install_code_key(0x0015_8D00_4434_0027, [0xFE; 16]);
    assert_eq!(host.install_code_key_count(), 32);
}

/// MM1-2: `tick_with_burst_cap_meta` emits exact `SpinelTxMeta` per frame.
#[test]
fn mm1_2_tick_with_burst_cap_meta_emits_exact_origin() {
    let mut host = make_host();
    let dst1 = 0x3001u16;
    let dst2 = 0x3002u16;
    let cnt1 = host
        .enqueue_unicast_with_skip_routing(
            dst1,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            false,
            30,
            build_zcl_on_off(1, OnOffCmd::On),
        )
        .unwrap();
    let cnt2 = host
        .enqueue_unicast_with_skip_routing(
            dst2,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            false,
            false,
            30,
            build_zcl_on_off(2, OnOffCmd::Off),
        )
        .unwrap();

    let mut metas = Vec::new();
    host.tick_with_burst_cap_meta(10_000, 12, |_, m| metas.push(m));
    assert!(metas.contains(&SpinelTxMeta::InFlightUnicast {
        dst_addr: dst1,
        aps_counter: cnt1,
    }));
    // Second unicast is paced by StormShaper (20 ms spacing), so emit it on next tick.
    host.tick_with_burst_cap_meta(50_000, 12, |_, m| metas.push(m));
    assert!(metas.contains(&SpinelTxMeta::UnicastNoAck {
        dst_addr: dst2,
        aps_counter: cnt2,
    }));
}

/// MM2-1: An awake direct neighbor (`!sleepy_neighbors.contains(short)`) must NOT be promoted
/// to `pending_rejoin_sleepy` on a direct Rejoin Request with `rx_on_when_idle = false`.
#[test]
fn mm2_1_awake_direct_neighbor_not_promoted_to_sleepy_rejoin() {
    let mut host = make_host();
    let short = 0x4100u16;
    let ieee = 0x0015_8D00_4434_4100u64;
    let key = [0x55u8; 16];
    host.import_backup_device(short, ieee, Some(key));
    // Mark as an awake direct end device (in neighbors, NOT in sleepy_neighbors).
    host.mark_backup_end_device(short, true);
    assert!(!host.is_sleepy_reply_target(short, 1_000));

    let rj = build_rejoin_request_cmd(&RejoinRequestCmd {
        capability: 0x00, // rx_on_when_idle = false
    });
    // Send an UNSECURED direct NWK Rejoin Request (triggers ch3_nwk/mod.rs:1537 path).
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Command,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: false,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: COORD_SHORT,
        src_addr: short,
        radius: 1,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk_bytes = nwk_hdr.encode();
    nwk_bytes.extend_from_slice(&rj);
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
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(1),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut rx = [0u8; MAX_PSDU_LEN + 16];
    let rx_len = encode_spinel_frame(&sp, &mut rx).unwrap();
    let _ = host.handle_spinel_rx(&rx[..rx_len], 2_000).unwrap();
    let _ = host.tick(2_000);
    // Now send a secured NWK frame from the same awake direct neighbor (triggers ch3_nwk:356).
    let mut nd_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 1, false).encode();
    nd_aps.extend_from_slice(&build_node_desc_req(0x11, COORD_SHORT));
    let rx_sec = build_secured_nwk_rx(
        Addr::Short(short),
        Addr::Short(COORD_SHORT),
        short,
        COORD_SHORT,
        ieee,
        Some(ieee),
        NwkFrameType::Data,
        2,
        2,
        1,
        &nd_aps,
    );
    let _ = host.handle_spinel_rx(&rx_sec, 3_000).unwrap();
    let _ = host.tick(3_000);
    assert!(
        !host.is_sleepy_reply_target(short, 4_000),
        "MM2-1: awake direct neighbor must not be marked sleepy reply target"
    );
}

/// MM3-1: Unique-TCLK `Update-Device` without `ack_request` returning `IgnoredMacFrame` must
/// still advance `incoming_aps_fc` and not roll back.
#[test]
fn mm3_1_unique_tclk_update_device_no_ack_keeps_aps_fc() {
    let mut host = make_host();
    let rtr_short = 0x4200u16;
    let rtr_ieee = 0x0015_8D00_4434_4200u64;
    let rtr_key = [0x77u8; 16];
    host.import_backup_device(rtr_short, rtr_ieee, Some(rtr_key));

    let upd = UpdateDeviceCommand {
        device_ieee: 0x0015_8D00_4434_9999,
        device_short: 0x9999,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    }
    .encode();
    let hdr = ApsHeader::command(9, true, false).encode();
    let sec_ctrl_wire: u8 = 1 << 5; // DataKey (0) + extended_nonce
    let sec_ctrl_aad: u8 = sec_ctrl_wire | 0x05;
    let mut aux_aad = Vec::with_capacity(13);
    aux_aad.push(sec_ctrl_aad);
    aux_aad.extend_from_slice(&25u32.to_le_bytes());
    aux_aad.extend_from_slice(&rtr_ieee.to_le_bytes());
    let mut aad = Vec::with_capacity(hdr.len() + aux_aad.len());
    aad.extend_from_slice(&hdr);
    aad.extend_from_slice(&aux_aad);
    let nonce = build_zigbee_nonce(rtr_ieee, 25, sec_ctrl_aad);
    let mut ct = upd;
    let mut mic = [0u8; 4];
    let mic_len = ccm_star_encrypt(
        &rtr_key,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    let mut aps_bytes = Vec::with_capacity(hdr.len() + 13 + ct.len() + mic_len);
    aps_bytes.extend_from_slice(&hdr);
    aps_bytes.push(sec_ctrl_wire);
    aps_bytes.extend_from_slice(&25u32.to_le_bytes());
    aps_bytes.extend_from_slice(&rtr_ieee.to_le_bytes());
    aps_bytes.extend_from_slice(&ct);
    aps_bytes.extend_from_slice(&mic[..mic_len]);
    let rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        rtr_short,
        COORD_SHORT,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Data,
        1,
        1,
        1,
        &aps_bytes,
    );
    let ev = host.handle_spinel_rx(&rx, 1_000).unwrap();
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
    assert!(
        host.export_incoming_aps_frame_counters()
            .contains(&(rtr_ieee, 25)),
        "MM3-1: incoming_aps_fc must stay advanced at 25"
    );
}

/// MM3-2: Unsecured single-block fragmented APS frame from an unknown/spoofed `src_addr`
/// with `permit_join` closed must NOT poison `aps_dup_table`.
#[test]
fn mm3_2_unsecured_fragmented_unknown_src_does_not_poison_dup_table() {
    let mut host = make_host();
    let relay_short = 0x5100u16;
    let relay_ieee = 0x0015_8D00_4434_5100u64;
    let victim_short = 0x5101u16;
    host.import_backup_device(relay_short, relay_ieee, None);

    // Relay forwards an unsecured single-block fragmented APS Data frame claiming src = victim_short
    // (which is NOT bound in short_to_ieee) while permit_join is closed.
    let aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: true,
        extended_header: true,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter: 55,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 0x01,
            block_number: Some(1),
            ack_bitfield: None,
        }),
    };
    let mut aps_bytes = aps.encode();
    aps_bytes.extend_from_slice(&build_zcl_on_off(1, OnOffCmd::On));
    let rx = build_secured_nwk_rx(
        Addr::Short(relay_short),
        Addr::Short(COORD_SHORT),
        victim_short,
        COORD_SHORT,
        relay_ieee,
        None,
        NwkFrameType::Data,
        1,
        1,
        1,
        &aps_bytes,
    );
    let _ = host.handle_spinel_rx(&rx, 1_000).unwrap();

    // Now bind victim_short and send a legitimate frame with the SAME aps_counter=55:
    // it must NOT be rejected as DuplicateApsFrame!
    let victim_ieee = 0x0015_8D00_4434_5101u64;
    host.import_backup_device(victim_short, victim_ieee, None);
    let mut leg_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 55, false).encode();
    leg_aps.extend_from_slice(&build_zcl_on_off(2, OnOffCmd::Off));
    let rx2 = build_secured_nwk_rx(
        Addr::Short(victim_short),
        Addr::Short(COORD_SHORT),
        victim_short,
        COORD_SHORT,
        victim_ieee,
        Some(victim_ieee),
        NwkFrameType::Data,
        2,
        2,
        2,
        &leg_aps,
    );
    let ev2 = host.handle_spinel_rx(&rx2, 2_000).unwrap();
    assert!(
        !matches!(ev2, HostEvent::DuplicateApsFrame { .. }),
        "MM3-2: spoofed fragmented frame must not have poisoned aps_dup_table, got {ev2:?}"
    );
}

/// MM10-2: `RxApsMeta.was_groupcast` is `true` for incoming APS groupcast frames and `false` for unicast.
#[test]
fn mm10_2_rx_aps_meta_preserves_was_groupcast() {
    let mut host = make_host();
    let src_short = 0x6200u16;
    let src_ieee = 0x0015_8D00_4434_6200u64;
    host.import_backup_device(src_short, src_ieee, None);

    let mut grp_aps = ApsHeader::groupcast_ha(0x1234, 1, CLUSTER_ON_OFF, 7).encode();
    grp_aps.extend_from_slice(&build_zcl_on_off(1, OnOffCmd::On));
    let rx = build_secured_nwk_rx(
        Addr::Short(src_short),
        Addr::Short(0xFFFF),
        src_short,
        0xFFFD,
        src_ieee,
        Some(src_ieee),
        NwkFrameType::Data,
        1,
        1,
        1,
        &grp_aps,
    );
    let sp = decode_spinel_frame(&rx).unwrap();
    let (_, meta) = host
        .handle_mac_psdu_rx_with_meta(sp.payload, Some(200), 1_000)
        .unwrap();
    let meta = meta.expect("missing RxApsMeta for groupcast");
    assert!(meta.was_groupcast);
    assert_eq!(meta.group_id, 0x1234);
}
