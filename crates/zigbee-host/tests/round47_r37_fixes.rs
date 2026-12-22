// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for Round 37 consolidated fixes in `zigbee-host`
//! (`PP3-1`, `PP4-1`, `PP4-2`, `PP7-2`, `PP7-3`, `PP7-4`, `PP2-1`, `PP9-1`, `PP9-4`, `PP5-1`).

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
    build_zcl_on_off, ApsDeliveryMode, ApsFrameType, ApsHeader, ConfirmKeyCommand, OnOffCmd,
    UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand, APS_STATUS_ILLEGAL_REQUEST,
    APS_STATUS_NOT_SUPPORTED, APS_STATUS_SECURITY_FAIL, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF,
    PROFILE_HA, REQUEST_KEY_TYPE_TC_LINK_KEY, STANDARD_KEY_TYPE_APP_LINK_KEY, ZDO_IEEE_ADDR_REQ,
    ZDO_MGMT_LQI_REQ, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_link_status_cmd, build_rejoin_request_cmd,
    build_route_reply_cmd, build_zigbee_nonce, decrypt_nwk_frame, encrypt_nwk_frame,
    EndDeviceTimeoutReqCmd, LinkStatusEntry, NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl,
    NwkFrameType, NwkHeader, RejoinRequestCmd, RouteReplyCmd, SourceRouteSubframe,
    NWK_BROADCAST_ROUTERS, NWK_CMD_REJOIN_REQUEST, NWK_CMD_ROUTE_RECORD,
};
use zigbee_host::{
    CoalescedZclCmd, HostEvent, StormShaper, StormShaperConfig, ZigbeeHost, ZigbeeHostConfig,
    MAC_CMD_DISASSOCIATION_NOTIFICATION, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
};

const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_4737_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x47,
];

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, 15);
    cfg.tclk_rng_seed = Some([0x47; 32]);
    let mut host = ZigbeeHost::new(cfg);
    host.set_state_ttl_us(0);
    host.set_periodic_link_status(false);
    host
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_rx_ex(
    mac_src: Addr,
    mac_dst: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    aux_src_ieee: u64,
    nwk_src_ieee: Option<u64>,
    source_route: Option<SourceRouteSubframe>,
    multicast: bool,
    frame_type: NwkFrameType,
    mac_seq: u8,
    nwk_seq: u8,
    nwk_fc: u32,
    payload: &[u8],
) -> Vec<u8> {
    let fcf = NwkFrameControl {
        frame_type,
        protocol_version: 2,
        discover_route: NwkDiscoverRoute::Suppress,
        multicast,
        security: true,
        source_route: source_route.is_some(),
        dst_ieee: false,
        src_ieee: nwk_src_ieee.is_some(),
        end_device_initiator: false,
    };
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 5,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: multicast.then_some(0x00),
        source_route,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_src_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&nwk_hdr, &aux, payload, &TEST_NWK_KEY).unwrap();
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
                src_addr_mode: match mac_src {
                    Addr::Short(_) => AddrMode::Short,
                    Addr::Extended(_) => AddrMode::Extended,
                    Addr::None => AddrMode::None,
                },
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
    let mut out = vec![0u8; 3 + psdu_len];
    let n = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        },
        &mut out,
    )
    .unwrap();
    out.truncate(n);
    out
}

fn encrypt_aps_cmd(
    aps_cnt: u8,
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    plain_cmd: &[u8],
) -> Vec<u8> {
    let aps_hdr = ApsHeader::command(aps_cnt, true, false).encode();
    let mut aux_wire = Vec::with_capacity(14);
    aux_wire.push(0x20);
    aux_wire.extend_from_slice(&aps_fc.to_le_bytes());
    aux_wire.extend_from_slice(&src_ieee.to_le_bytes());
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux_wire.len());
    aad.extend_from_slice(&aps_hdr);
    aad.push(0x25);
    aad.extend_from_slice(&aux_wire[1..]);
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, 0x25);
    let mut out = Vec::with_capacity(aps_hdr.len() + aux_wire.len() + plain_cmd.len() + 4);
    out.extend_from_slice(&aps_hdr);
    out.extend_from_slice(&aux_wire);
    let mut ct = plain_cmd.to_vec();
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        key,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    out
}

fn decode_outgoing_aps(spinel: &[u8]) -> (ApsHeader, usize, Vec<u8>) {
    let sp = decode_spinel_frame(spinel).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
    let (aps, hdr_len) = ApsHeader::parse(&dec.payload).unwrap();
    (aps, hdr_len, dec.payload)
}

fn seed_route_record(
    host: &mut ZigbeeHost,
    dst_short: u16,
    dst_ieee: u64,
    relay: u16,
    relay_ieee: u64,
    fc: u32,
    now_us: u64,
) {
    let mut rr = vec![NWK_CMD_ROUTE_RECORD, 1];
    rr.extend_from_slice(&relay.to_le_bytes());
    let rx = build_secured_nwk_rx_ex(
        Addr::Short(relay),
        Addr::Short(COORD_SHORT),
        dst_short,
        COORD_SHORT,
        relay_ieee,
        Some(dst_ieee),
        None,
        false,
        NwkFrameType::Command,
        fc as u8,
        fc as u8,
        fc,
        &rr,
    );
    host.handle_spinel_rx(&rx, now_us).unwrap();
}

fn seed_router_neighbor(
    host: &mut ZigbeeHost,
    router_short: u16,
    router_ieee: u64,
    outgoing_cost_to_coord: Option<u8>,
    fc: u32,
    now_us: u64,
) {
    let entries = match outgoing_cost_to_coord {
        Some(c) => vec![LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: c,
            outgoing_cost: 1,
        }],
        None => vec![],
    };
    let ls = build_link_status_cmd(&entries, true, true);
    let rx = build_secured_nwk_rx_ex(
        Addr::Short(router_short),
        Addr::Short(0xFFFF),
        router_short,
        NWK_BROADCAST_ROUTERS,
        router_ieee,
        Some(router_ieee),
        None,
        false,
        NwkFrameType::Command,
        fc as u8,
        fc as u8,
        fc,
        &ls,
    );
    host.handle_spinel_rx(&rx, now_us).unwrap();
}

/// PP3-1: A replayed NWK-only `Verify-Key` after the TCLK was already verified (`!promote_pending && !aps_secured`)
/// must NOT mutate topology/short-address/child-table state, while still emitting `Confirm-Key(SUCCESS)`.
#[test]
fn pp3_1_replayed_nwk_only_verify_key_does_not_mutate_topology() {
    let mut host = make_host();
    let dev_short = 0x2101u16;
    let new_short = 0x2102u16;
    let router_short = 0x1001u16;
    let router_ieee = 0x0015_8D00_1001_0001u64;
    let dev_ieee = 0x0015_8D00_2101_0001u64;
    let dev_tclk = [0x5Au8; 16];

    host.import_backup_device(router_short, router_ieee, Some([0x22u8; 16]));
    host.import_backup_device(dev_short, dev_ieee, Some(dev_tclk));

    let upd = UpdateDeviceCommand {
        device_ieee: dev_ieee,
        device_short: new_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    host.handle_update_device(router_short, upd, 100_000)
        .unwrap();
    let _ = host.tick(100_000);
    assert_eq!(host.ieee_to_short(dev_ieee), Some(dev_short));

    let vk = VerifyKeyCommand::for_tclk(dev_ieee, &dev_tclk);
    let mut vk_aps = ApsHeader::command(1, false, false).encode();
    vk_aps.extend_from_slice(&vk.encode());
    let rx = build_secured_nwk_rx_ex(
        Addr::Short(new_short),
        Addr::Short(COORD_SHORT),
        new_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        None,
        false,
        NwkFrameType::Data,
        1,
        1,
        1,
        &vk_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 200_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: dev_ieee,
        }
    );
    assert_eq!(
        host.ieee_to_short(dev_ieee),
        Some(dev_short),
        "PP3-1: NWK-only Verify-Key replay must not promote pending TC rejoin short"
    );
    let frames = host.tick(200_000);
    assert_eq!(
        frames.len(),
        1,
        "PP3-1: Confirm-Key(SUCCESS) must still be emitted on valid hash"
    );
}

/// PP4-1 & PP4-2:
/// - Malformed or asymmetric Route Reply must NOT poison `route_discovery.best_path_cost`.
/// - Direct 0-hop Route Reply (`source_route.is_none()`, `mac_hop == responder_addr`) promotes `&[]`.
#[test]
fn pp4_1_and_pp4_2_route_reply_validation_and_direct_zero_hop() {
    let mut host = make_host();
    let dst_short = 0x3401u16;
    let dst_ieee = 0x0015_8D00_3401_0001u64;
    let asym_short = 0x3402u16;
    let asym_ieee = 0x0015_8D00_3402_0001u64;
    let good_relay = 0x3403u16;
    let good_relay_ieee = 0x0015_8D00_3403_0001u64;

    host.import_backup_device(dst_short, dst_ieee, None);
    host.import_backup_device(asym_short, asym_ieee, None);
    host.import_backup_device(good_relay, good_relay_ieee, None);

    // Seed initial multi-hop route to dst_short via good_relay.
    seed_route_record(
        &mut host,
        dst_short,
        dst_ieee,
        good_relay,
        good_relay_ieee,
        1,
        10_000,
    );
    assert_eq!(
        host.source_routes().get_relays(dst_short),
        Some(&[good_relay][..])
    );

    // Mark asym_short as asymmetric (`outgoing_cost == 0` because coord omitted from Link Status).
    seed_router_neighbor(&mut host, asym_short, asym_ieee, None, 1, 10_000);
    assert_eq!(host.neighbors().get(asym_short).unwrap().outgoing_cost, 0);

    // Originate unicast Route Request to dst_short.
    assert!(host.enqueue_route_request(dst_short, 0x00, 30));
    let rreq_frames = host.tick(20_000);
    assert_eq!(rreq_frames.len(), 1);
    let sp = decode_spinel_frame(&rreq_frames[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
    let rreq_id = dec.payload[2];

    // 1. PP4-1a: Malformed source-route Route Reply with cost 1 (loop containing dst_short)
    //    must NOT lower `best_path_cost`.
    let rrep_low = build_route_reply_cmd(&RouteReplyCmd {
        options: 0x00,
        route_req_id: rreq_id,
        originator_addr: COORD_SHORT,
        responder_addr: dst_short,
        path_cost: 1,
        originator_ieee: None,
        responder_ieee: None,
    });
    let rx_malformed = build_secured_nwk_rx_ex(
        Addr::Short(good_relay),
        Addr::Short(COORD_SHORT),
        dst_short,
        COORD_SHORT,
        good_relay_ieee,
        None,
        Some(SourceRouteSubframe {
            relay_index: 0,
            relays: vec![dst_short],
        }),
        false,
        NwkFrameType::Command,
        2,
        2,
        2,
        &rrep_low,
    );
    host.handle_spinel_rx(&rx_malformed, 30_000).unwrap();

    // 2. PP4-1b: Asymmetric first-hop Route Reply with cost 1 must insert backup-only
    //    WITHOUT lowering `best_path_cost`.
    let rx_asym = build_secured_nwk_rx_ex(
        Addr::Short(asym_short),
        Addr::Short(COORD_SHORT),
        dst_short,
        COORD_SHORT,
        asym_ieee,
        None,
        None,
        false,
        NwkFrameType::Command,
        3,
        3,
        2,
        &rrep_low,
    );
    host.handle_spinel_rx(&rx_asym, 40_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(dst_short),
        Some(&[good_relay][..])
    );

    // 3. PP4-2: Direct 0-hop Route Reply (`source_route.is_none()`, `mac_hop == dst_short`)
    //    with higher cost (5) must STILL be accepted and promote `&[]` direct route.
    let rrep_direct = build_route_reply_cmd(&RouteReplyCmd {
        options: 0x00,
        route_req_id: rreq_id,
        originator_addr: COORD_SHORT,
        responder_addr: dst_short,
        path_cost: 5,
        originator_ieee: None,
        responder_ieee: None,
    });
    let rx_direct = build_secured_nwk_rx_ex(
        Addr::Short(dst_short),
        Addr::Short(COORD_SHORT),
        dst_short,
        COORD_SHORT,
        dst_ieee,
        None,
        None,
        false,
        NwkFrameType::Command,
        4,
        4,
        2,
        &rrep_direct,
    );
    host.handle_spinel_rx(&rx_direct, 50_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(dst_short),
        None,
        "PP4-1/PP4-2: valid direct 0-hop Route Reply must promote &[] primary route (get_relays == None)"
    );
}

/// PP7-2: NWK-only `Verify-Key` emits mandated `Confirm-Key` for AppLinkKey (`0xA3`),
/// unsupported key type (`0xAA`), and unknown device hash mismatch (`0xAD`) with ZERO
/// `aps_frame_counter` burn when no `apsDeviceKeyPairSet` entry exists.
#[test]
fn pp7_2_nwk_only_verify_key_confirm_key_statuses_and_zero_fc_burn() {
    let mut host = make_host();
    let dev_short = 0x4101u16;
    let dev_ieee = 0x0015_8D00_4101_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    let cases = [
        (STANDARD_KEY_TYPE_APP_LINK_KEY, APS_STATUS_ILLEGAL_REQUEST),
        (0x05u8, APS_STATUS_NOT_SUPPORTED),
        (REQUEST_KEY_TYPE_TC_LINK_KEY, APS_STATUS_SECURITY_FAIL),
    ];

    for (idx, (key_type, expected_status)) in cases.iter().enumerate() {
        let fc_before = host.aps_frame_counter();
        let vk = VerifyKeyCommand {
            key_type: *key_type,
            src_ieee: dev_ieee,
            initiator_hash: [0x11; 16],
        };
        let mut aps = ApsHeader::command((idx as u8) + 1, false, false).encode();
        aps.extend_from_slice(&vk.encode());
        let now = ((idx as u64) + 1) * 10_000_000;
        let rx = build_secured_nwk_rx_ex(
            Addr::Short(dev_short),
            Addr::Short(COORD_SHORT),
            dev_short,
            COORD_SHORT,
            dev_ieee,
            None,
            None,
            false,
            NwkFrameType::Data,
            (idx as u8) + 1,
            (idx as u8) + 1,
            (idx as u32) + 1,
            &aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx, now).unwrap(),
            HostEvent::TclkVerifyFailed {
                device_ieee: dev_ieee,
            }
        );
        assert_eq!(
            host.aps_frame_counter(),
            fc_before,
            "PP7-2: Confirm-Key without key entry / non-TCLK must burn zero aps_frame_counter"
        );
        let tx = host.tick(now);
        assert_eq!(tx.len(), 1);
        let (aps_hdr, hdr_len, aps_bytes) = decode_outgoing_aps(&tx[0]);
        assert_eq!(aps_hdr.frame_type, ApsFrameType::Command);
        assert!(!aps_hdr.security);
        let confirm = ConfirmKeyCommand::parse(&aps_bytes[hdr_len..]).unwrap();
        assert_eq!(confirm.status, *expected_status);
        assert_eq!(confirm.key_type, *key_type);
        assert_eq!(confirm.dst_ieee, dev_ieee);
    }
}

/// PP7-3 & PP7-4:
/// - Global Link Key (HA 1.2) router's `Update-Device` for a Z3.0 child is accepted while
///   preserving the child's verified TCLK/FCs.
/// - `Update-Device(StandardSecuredRejoin)` for a router still in `neighbors` is accepted.
#[test]
fn pp7_3_and_pp7_4_ha12_router_update_device_and_router_secured_rejoin() {
    let mut host = make_host();
    let ha_router_short = 0x5101u16;
    let ha_router_ieee = 0x0015_8D00_5101_0001u64;
    let child_short = 0x5102u16;
    let child_ieee = 0x0015_8D00_5102_0001u64;
    let child_tclk = [0x99u8; 16];
    let rtr_short = 0x5103u16;
    let rtr_new_short = 0x5104u16;
    let rtr_ieee = 0x0015_8D00_5103_0001u64;

    host.import_backup_device(ha_router_short, ha_router_ieee, None);
    host.import_backup_device(child_short, child_ieee, Some(child_tclk));
    host.import_backup_device(rtr_short, rtr_ieee, None);
    seed_router_neighbor(&mut host, rtr_short, rtr_ieee, Some(1), 1, 10_000);
    assert!(host.neighbors().get(rtr_short).is_some());

    // PP7-3: HA 1.2 router sends APS-encrypted (ZigBeeAlliance09) Update-Device(DeviceLeft) for Z3.0 child.
    let upd_left = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: child_short,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let aps_left = encrypt_aps_cmd(
        1,
        1,
        ha_router_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &upd_left.encode(),
    );
    let rx_left = build_secured_nwk_rx_ex(
        Addr::Short(ha_router_short),
        Addr::Short(COORD_SHORT),
        ha_router_short,
        COORD_SHORT,
        ha_router_ieee,
        Some(ha_router_ieee),
        None,
        false,
        NwkFrameType::Data,
        1,
        1,
        1,
        &aps_left,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_left, 100_000).unwrap(),
        HostEvent::DeviceLeft {
            short_addr: child_short,
            ieee: child_ieee,
            rejoin: false,
        }
    );
    assert_eq!(host.device_link_key(child_ieee), child_tclk);

    // PP7-4: Update-Device(StandardSecuredRejoin) for router still in `neighbors` succeeds.
    let upd_rejoin = UpdateDeviceCommand {
        device_ieee: rtr_ieee,
        device_short: rtr_new_short,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    };
    let aps_rejoin = encrypt_aps_cmd(
        2,
        2,
        ha_router_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &upd_rejoin.encode(),
    );
    let rx_rejoin = build_secured_nwk_rx_ex(
        Addr::Short(ha_router_short),
        Addr::Short(COORD_SHORT),
        ha_router_short,
        COORD_SHORT,
        ha_router_ieee,
        Some(ha_router_ieee),
        None,
        false,
        NwkFrameType::Data,
        2,
        2,
        2,
        &aps_rejoin,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_rejoin, 200_000).unwrap(),
        HostEvent::UpdateDevice {
            parent_short: ha_router_short,
            cmd: upd_rejoin,
        }
    );
    assert_eq!(host.ieee_to_short(rtr_ieee), Some(rtr_new_short));
}

/// PP2-1: `NWK Rejoin Request` and `NWK End_Device_Timeout_Req` must require
/// `nwk_header.dst_addr == COORDINATOR_SHORT_ADDR && !nwk_header.frame_ctrl.multicast`.
#[test]
fn pp2_1_rejoin_and_end_device_timeout_reject_non_coord_or_multicast_dst() {
    let mut host = make_host();
    let ed_short = 0x6101u16;
    let ed_ieee = 0x0015_8D00_6101_0001u64;
    host.import_backup_device(ed_short, ed_ieee, None);

    let rejoin_cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 });
    let rx_rejoin_bcast = build_secured_nwk_rx_ex(
        Addr::Short(ed_short),
        Addr::Short(COORD_SHORT),
        ed_short,
        0xFFFD,
        ed_ieee,
        Some(ed_ieee),
        None,
        false,
        NwkFrameType::Command,
        1,
        1,
        1,
        &rejoin_cmd,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_rejoin_bcast, 100_000).unwrap(),
        HostEvent::NwkCommand {
            src_addr: ed_short,
            cmd_id: NWK_CMD_REJOIN_REQUEST,
        }
    );
    assert!(
        host.tick(100_000).is_empty(),
        "PP2-1: non-coordinator-dst secured Rejoin Request must not emit Rejoin Response"
    );

    let rx_rejoin_mcast = build_secured_nwk_rx_ex(
        Addr::Short(ed_short),
        Addr::Short(COORD_SHORT),
        ed_short,
        COORD_SHORT,
        ed_ieee,
        Some(ed_ieee),
        None,
        true,
        NwkFrameType::Command,
        2,
        2,
        2,
        &rejoin_cmd,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_rejoin_mcast, 200_000).unwrap(),
        HostEvent::NwkCommand {
            src_addr: ed_short,
            cmd_id: NWK_CMD_REJOIN_REQUEST,
        }
    );
    let mcast_tx = host.tick(200_000);
    for frame in &mcast_tx {
        let sp = decode_spinel_frame(frame).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        assert_ne!(
            dec.payload.first().copied(),
            Some(zigbee_host::nwk::NWK_CMD_REJOIN_RESPONSE),
            "PP2-1: multicast secured Rejoin Request must not emit Rejoin Response"
        );
    }

    let ed_to_cmd = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 8,
        end_device_config: 0,
    });
    let rx_to_mcast = build_secured_nwk_rx_ex(
        Addr::Short(ed_short),
        Addr::Short(COORD_SHORT),
        ed_short,
        COORD_SHORT,
        ed_ieee,
        Some(ed_ieee),
        None,
        true,
        NwkFrameType::Command,
        3,
        3,
        3,
        &ed_to_cmd,
    );
    host.handle_spinel_rx(&rx_to_mcast, 300_000).unwrap();
    let to_tx = host.tick(300_000);
    for frame in &to_tx {
        let sp = decode_spinel_frame(frame).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        assert_ne!(
            dec.payload.first().copied(),
            Some(zigbee_host::nwk::NWK_CMD_END_DEVICE_TIMEOUT_RSP),
            "PP2-1: multicast End_Device_Timeout_Req must not emit End_Device_Timeout_Rsp"
        );
    }
}

/// PP9-1 (`StormShaper::purge_device_queues_keep_groups`) & PP9-4:
/// - `purge_device_queues_keep_groups` clears queues/in-flight while keeping group membership.
/// - `set_verification_sweep(false, ..)` removes orphaned verification probes from `in_flight`.
/// - Pruning `pending_zcl` clears `coalesce_window_start_us` (`next_wakeup_us` becomes `None`).
/// - `MAC_CMD_DISASSOCIATION_NOTIFICATION` purges shaper and invalidates source routes.
#[test]
fn pp9_1_and_pp9_4_shaper_invariants_and_mac_disassoc_cleanup() {
    // 1. PP9-1: purge_device_queues_keep_groups keeps group membership intact.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x0010, [0x1111, 0x2222]);
    assert!(shaper.enqueue_unicast(
        0x1111,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On)
    ));
    assert_eq!(shaper.queued_unicast_count(), 1);
    shaper.purge_device_queues_keep_groups(0x1111);
    assert_eq!(shaper.queued_unicast_count(), 0);
    shaper.enqueue_light_on_off(0x1111, true, 100_000);
    shaper.enqueue_light_on_off(0x2222, true, 100_000);
    let out = shaper.tick(300_000);
    assert!(out.iter().any(|tx| matches!(
        tx,
        zigbee_host::ScheduledTx::GroupcastOnOff {
            group_id: 0x0010,
            on: true
        }
    )));

    // 2. PP9-4a: Pruning `pending_zcl` clears `coalesce_window_start_us` when both pending queues empty.
    let mut shaper2 = StormShaper::new(StormShaperConfig {
        coalesce_window_us: 100_000,
        ..StormShaperConfig::default()
    });
    shaper2.register_group(0x0020, [0x3333, 0x4444]);
    let cmd = CoalescedZclCmd {
        cluster_id: CLUSTER_LEVEL_CONTROL,
        cmd_id: ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        payload: [0, 0, 0, 0, 0, 0, 0, 0],
        payload_len: 3,
    };
    assert!(shaper2.enqueue_light_zcl(0x3333, 1, cmd, 1_000_000));
    assert!(shaper2.next_wakeup_us(1_000_000).is_some());
    // Unregister group so 0x3333 takes the non-group-covered Off bypass path which prunes `pending_zcl`.
    shaper2.register_group(0x0020, []);
    shaper2.enqueue_light_on_off(0x3333, false, 1_001_000);
    // Clear only queues (NOT pending_on_off/pending_zcl/coalesce_window -- already empty if PP9-4 worked).
    let _ = shaper2.tick(1_001_000);
    // Next wakeup should be the APS ACK retry timeout (~1.5 s), NOT the stale 100 ms coalesce window!
    let next_wu = shaper2.next_wakeup_us(1_001_000).unwrap();
    assert!(
        next_wu > 1_200_000,
        "PP9-4: stale 100 ms coalesce_window_start_us must have been cleared (got wakeup {next_wu})"
    );

    // 3. PP9-4b: `set_verification_sweep(false, ..)` removes orphaned verification probes from `in_flight`.
    let mut shaper3 = StormShaper::new(StormShaperConfig::default());
    shaper3.register_group(0x0030, [0x5555, 0x6666]);
    shaper3.set_verification_sweep(true, 150_000, 25_000);
    shaper3.enqueue_light_on_off(0x5555, true, 1_000_000);
    shaper3.enqueue_light_on_off(0x6666, true, 1_000_000);
    let _ = shaper3.tick(1_200_000);
    let _ = shaper3.tick(1_400_000);
    assert!(shaper3.in_flight_count() >= 1);
    shaper3.set_verification_sweep(false, 150_000, 25_000);
    assert_eq!(
        shaper3.in_flight_count(),
        0,
        "PP9-4: disabling verification sweep must remove orphaned verification probes from in_flight"
    );

    // 4. PP9-4c: `MAC_CMD_DISASSOCIATION_NOTIFICATION` purges shaper & invalidates source routes.
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, 15);
    cfg.allow_unauthenticated_mac_disassoc = true;
    let mut host = ZigbeeHost::new(cfg);
    let dev_short = 0x7101u16;
    let dev_ieee = 0x0015_8D00_7101_0001u64;
    let leaf_short = 0x7102u16;
    let leaf_ieee = 0x0015_8D00_7102_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);
    host.import_backup_device(leaf_short, leaf_ieee, None);
    seed_route_record(
        &mut host, leaf_short, leaf_ieee, dev_short, dev_ieee, 1, 10_000,
    );
    assert_eq!(
        host.source_routes().get_relays(leaf_short),
        Some(&[dev_short][..])
    );
    assert!(host.enqueue_unicast(
        dev_short,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On)
    ));
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(1),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Extended(dev_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_DISASSOCIATION_NOTIFICATION, 0x02],
        },
        &mut psdu,
    )
    .unwrap();
    let mut rx = vec![0u8; 3 + psdu_len];
    let n = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        },
        &mut rx,
    )
    .unwrap();
    rx.truncate(n);
    assert_eq!(
        host.handle_spinel_rx(&rx, 20_000).unwrap(),
        HostEvent::Disassociated {
            device_ieee: dev_ieee,
            short_addr: Some(dev_short),
            reason: 0x02,
        }
    );
    assert_eq!(
        host.source_routes().get_relays(leaf_short),
        None,
        "PP9-4: Disassociation must invalidate routes through the disassociated device"
    );
    assert!(
        host.tick(50_000).is_empty(),
        "PP9-4: Disassociation must purge StormShaper queues for the disassociated device"
    );
}

/// PP5-1: `Mgmt_Lqi_req` and `IEEE_addr_req` pagination sort neighbors in strictly ascending
/// `short_addr` order despite `NeighborTable`'s `FxHashMap` backing.
#[test]
fn pp5_1_zdo_mgmt_lqi_and_ieee_addr_pagination_sorted_ascending() {
    let mut host = make_host();
    let querier_short = 0x1000u16;
    let querier_ieee = 0x0015_8D00_1000_0001u64;
    host.import_backup_device(querier_short, querier_ieee, None);

    // Insert 6 EndDevice neighbors in intentionally unsorted order.
    let unsorted = [0x4400u16, 0x1200, 0x8800, 0x0500, 0x3300, 0x2100];
    for &s in &unsorted {
        let ieee = 0x0015_8D00_9900_0000u64 | u64::from(s);
        host.import_backup_device(s, ieee, None);
        assert!(host.mark_backup_end_device(s, false));
    }

    let mut expected_sorted = unsorted.to_vec();
    expected_sorted.sort_unstable();

    // Paginate Mgmt_Lqi_req across start_index = 0, 2, 4 (MGMT_LQI_MAX_ENTRIES_PER_RSP = 2).
    // Wire format: [tsn(1), status(1), total(1), start_index(1), count(1), entries(count * 22)]
    let mut seen_lqi = Vec::new();
    for (page_idx, start_index) in [0u8, 2u8, 4u8].iter().enumerate() {
        let mut aps = ApsHeader::zdo(
            ApsDeliveryMode::Unicast,
            ZDO_MGMT_LQI_REQ,
            (page_idx as u8) + 1,
            false,
        )
        .encode();
        aps.push((page_idx as u8) + 10);
        aps.push(*start_index);
        let rx = build_secured_nwk_rx_ex(
            Addr::Short(querier_short),
            Addr::Short(COORD_SHORT),
            querier_short,
            COORD_SHORT,
            querier_ieee,
            None,
            None,
            false,
            NwkFrameType::Data,
            (page_idx as u8) + 1,
            (page_idx as u8) + 1,
            (page_idx as u32) + 1,
            &aps,
        );
        host.handle_spinel_rx(&rx, 100_000 + (page_idx as u64) * 10_000)
            .unwrap();
        let tx = host.tick(100_000 + (page_idx as u64) * 10_000);
        assert_eq!(tx.len(), 1);
        let (_hdr, hdr_len, aps_bytes) = decode_outgoing_aps(&tx[0]);
        let body = &aps_bytes[hdr_len..];
        assert_eq!(body[1], 0x00); // ZDO_STATUS_SUCCESS
        assert_eq!(body[2], 6); // total_entries
        assert_eq!(body[3], *start_index);
        let cnt = usize::from(body[4]);
        assert_eq!(cnt, 2);
        for i in 0..cnt {
            let off = 5 + i * 22 + 16;
            seen_lqi.push(u16::from_le_bytes([body[off], body[off + 1]]));
        }
    }
    assert_eq!(
        seen_lqi, expected_sorted,
        "PP5-1: Mgmt_Lqi_rsp pages must yield all neighbors in strictly ascending short_addr order"
    );

    // Query IEEE_addr_req(extended, start_index = 0) for coordinator -> associated devices sorted ascending.
    let mut aps_ieee =
        ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_IEEE_ADDR_REQ, 10, false).encode();
    aps_ieee.push(20);
    aps_ieee.extend_from_slice(&COORD_SHORT.to_le_bytes());
    aps_ieee.push(0x01);
    aps_ieee.push(0x00);
    let rx_ieee = build_secured_nwk_rx_ex(
        Addr::Short(querier_short),
        Addr::Short(COORD_SHORT),
        querier_short,
        COORD_SHORT,
        querier_ieee,
        None,
        None,
        false,
        NwkFrameType::Data,
        10,
        10,
        10,
        &aps_ieee,
    );
    host.handle_spinel_rx(&rx_ieee, 200_000).unwrap();
    let tx_ieee = host.tick(200_000);
    assert_eq!(tx_ieee.len(), 1);
    let (_hdr, hdr_len, aps_bytes) = decode_outgoing_aps(&tx_ieee[0]);
    let body = &aps_bytes[hdr_len..];
    assert_eq!(body[1], 0x00);
    let num_assoc = usize::from(body[12]);
    assert_eq!(num_assoc, 6);
    let mut seen_assoc = Vec::with_capacity(num_assoc);
    for i in 0..num_assoc {
        let off = 14 + i * 2;
        seen_assoc.push(u16::from_le_bytes([body[off], body[off + 1]]));
    }
    assert_eq!(
        seen_assoc, expected_sorted,
        "PP5-1: IEEE_addr_rsp associated device list must be sorted strictly ascending"
    );
}
