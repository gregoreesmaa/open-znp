// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression tests for core mesh reliability and routing performance.

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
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
use zigbee_host::aps_zcl::{build_zcl_on_off, ApsHeader, OnOffCmd, CLUSTER_ON_OFF};
use zigbee_host::nwk::{
    build_link_status_cmd, build_route_request_cmd, decrypt_nwk_frame, encrypt_nwk_frame,
    DeviceType, LinkStatusEntry, NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl, NwkFrameType,
    NwkHeader, RouteRequestCmd, NWK_BROADCAST_ALL, NWK_BROADCAST_ROUTERS, NWK_CMD_LINK_STATUS,
    NWK_CMD_ROUTE_REPLY, NWK_CMD_ROUTE_REQUEST, NWK_MAX_BROADCAST_RETRIES,
    NWK_PASSIVE_ACK_TIMEOUT_US,
};
use zigbee_host::{ZigbeeHost, ZigbeeHostConfig};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const NWK_KEY: [u8; 16] = [0x42; 16];

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.extended_pan_id = COORD_IEEE;
    ZigbeeHost::new(cfg)
}

fn wrap_stream_raw_rx(psdu: &[u8]) -> Vec<u8> {
    let mut out = [0u8; 3 + MAX_PSDU_LEN];
    let len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        },
        &mut out,
    )
    .unwrap();
    out[..len].to_vec()
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_rx(
    mac_src: u16,
    mac_dst: u16,
    nwk_src: u16,
    nwk_dst: u16,
    src_ieee: u64,
    frame_type: NwkFrameType,
    nwk_seq: u8,
    nwk_fc: u32,
    radius: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fcf.discover_route = NwkDiscoverRoute::Suppress;
    fcf.src_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&hdr, &aux, payload, &NWK_KEY).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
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
            seq_num: Some(nwk_seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_stream_raw_rx(&psdu[..len])
}

#[test]
fn one_hop_rx_seeds_direct_zero_hop_route_and_neighbor() {
    let mut host = make_host();
    let router_short = 0x2101u16;
    let router_ieee = 0x0015_8D00_2101_0001u64;
    host.import_backup_device(router_short, router_ieee, None);
    assert!(host.source_routes().get(router_short).is_none());
    assert!(host.neighbors().get(router_short).is_none());

    // Receive an authenticated 1-hop ZCL application Data frame from router_short.
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&build_zcl_on_off(1, OnOffCmd::On));
    let rx = build_secured_nwk_rx(
        router_short,
        COORD_SHORT,
        router_short,
        COORD_SHORT,
        router_ieee,
        NwkFrameType::Data,
        1,
        10,
        30,
        &aps,
    );
    host.handle_spinel_rx(&rx, 100_000).unwrap();

    // Must immediately seed a 0-hop direct source route and a Router neighbor entry.
    let sr = host
        .source_routes()
        .get(router_short)
        .expect("1-hop RX must seed 0-hop direct source route");
    assert!(sr.relays.is_empty(), "direct route must have 0 relays");
    let nb = host
        .neighbors()
        .get(router_short)
        .expect("1-hop RX must seed neighbor entry");
    assert_eq!(nb.device_type, DeviceType::Router);
    assert!(nb.incoming_cost >= 1);
    assert_eq!(nb.outgoing_cost, nb.incoming_cost.max(1));
}

#[test]
fn symmetric_link_status_promotes_direct_1hop_over_stale_multihop() {
    let mut host = make_host();
    let router_short = 0x2201u16;
    let router_ieee = 0x0015_8D00_2201_0001u64;
    host.import_backup_device(router_short, router_ieee, None);

    // Seed a stale multi-hop primary source route for router_short via 0x3001.
    host.seed_source_route(router_short, &[0x3001], 10_000);
    assert_eq!(
        host.source_routes().get_relays(router_short),
        Some(&[0x3001][..])
    );

    // Receive a 1-hop Link Status from router_short confirming strong symmetric link (cost 2).
    let ls = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 2,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    let rx = build_secured_nwk_rx(
        router_short,
        0xFFFF,
        router_short,
        NWK_BROADCAST_ROUTERS,
        router_ieee,
        NwkFrameType::Command,
        1,
        20,
        1,
        &ls,
    );
    host.handle_spinel_rx(&rx, 50_000).unwrap();

    // Direct 1-hop (&[]) must now be primary, with [0x3001] preserved as backup!
    assert_eq!(
        host.source_routes().get_relays(router_short),
        None,
        "symmetric 1-hop Link Status must promote direct 0-hop route to primary"
    );
    let all = host.source_routes().get_all(router_short);
    assert_eq!(all.len(), 2);
    assert!(all[0].relays.is_empty());
    assert_eq!(all[1].relays.as_slice(), &[0x3001]);
}

#[test]
fn passive_ack_cancels_at_quorum_3_of_10_routers() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.extended_pan_id = COORD_IEEE;
    cfg.passive_ack_retries = NWK_MAX_BROADCAST_RETRIES;
    let mut host = ZigbeeHost::new(cfg);

    // Register 10 symmetric router neighbors via incoming Link Status.
    for i in 0..10u16 {
        let short = 0x2300 + i;
        let ieee = 0x0015_8D00_2300_0000 + u64::from(i);
        host.import_backup_device(short, ieee, None);
        let ls = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: COORD_SHORT,
                incoming_cost: 1,
                outgoing_cost: 1,
            }],
            true,
            true,
        );
        let rx = build_secured_nwk_rx(
            short,
            0xFFFF,
            short,
            NWK_BROADCAST_ROUTERS,
            ieee,
            NwkFrameType::Command,
            1,
            1,
            1,
            &ls,
        );
        host.handle_spinel_rx(&rx, 10_000 + u64::from(i)).unwrap();
    }

    // Originate a multi-hop APS groupcast broadcast (radius 30) from coordinator.
    let mut aps = ApsHeader::groupcast_ha(0x1001, 1, CLUSTER_ON_OFF, 1).encode();
    aps.extend_from_slice(&build_zcl_on_off(1, OnOffCmd::On));
    assert!(host.enqueue_aps_broadcast(NWK_BROADCAST_ALL, 30, aps.clone()));
    let emitted = host.tick(100_000);
    assert_eq!(emitted.len(), 1);
    let sp = decode_spinel_frame(&emitted[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
    let bcast_seq = nwk.header.seq_num;

    // Overhear 2 of 10 routers rebroadcast: still below quorum of 3 -> retry still armed.
    for i in 0..2u16 {
        let relayer = 0x2300 + i;
        let relayer_ieee = 0x0015_8D00_2300_0000 + u64::from(i);
        let rebcast = build_secured_nwk_rx(
            relayer,
            0xFFFF,
            COORD_SHORT,
            NWK_BROADCAST_ALL,
            relayer_ieee,
            NwkFrameType::Data,
            bcast_seq,
            10,
            29,
            &aps,
        );
        host.handle_spinel_rx(&rebcast, 120_000 + u64::from(i) * 1_000)
            .unwrap();
    }

    // Overhear 3rd distinct router rebroadcast -> quorum (3 of 10) met, passive-ACK cancelled!
    let r3 = 0x2302u16;
    let r3_ieee = 0x0015_8D00_2300_0002u64;
    let rebcast3 = build_secured_nwk_rx(
        r3,
        0xFFFF,
        COORD_SHORT,
        NWK_BROADCAST_ALL,
        r3_ieee,
        NwkFrameType::Data,
        bcast_seq,
        10,
        29,
        &aps,
    );
    host.handle_spinel_rx(&rebcast3, 125_000).unwrap();

    // Advance past passive-ACK timeout (500 ms): NO passive-ACK retry should be emitted!
    let after_timeout = host.tick(100_000 + NWK_PASSIVE_ACK_TIMEOUT_US + 10_000);
    assert!(
        after_timeout.is_empty(),
        "passive-ACK must cancel once quorum of 3/10 routers rebroadcast, got {} retries",
        after_timeout.len()
    );
}

#[test]
fn cold_start_link_status_warmup_and_rreq_asymmetry_grace() {
    let mut host = make_host();
    host.set_periodic_link_status(true);

    // Boot at t = 0 with 0 neighbors -> initial Link Status emitted.
    let tx0 = host.tick(0);
    assert_eq!(tx0.len(), 1);

    // Router checks in with Link Status that does NOT yet list 0x0000 (outgoing_cost == 0).
    let r1 = 0x2401u16;
    let r1_ieee = 0x0015_8D00_2401_0001u64;
    host.import_backup_device(r1, r1_ieee, None);
    let ls_no_coord = build_link_status_cmd(&[], true, true);
    let rx_ls = build_secured_nwk_rx(
        r1,
        0xFFFF,
        r1,
        NWK_BROADCAST_ROUTERS,
        r1_ieee,
        NwkFrameType::Command,
        1,
        1,
        1,
        &ls_no_coord,
    );
    host.handle_spinel_rx(&rx_ls, 500_000).unwrap();
    assert_eq!(host.neighbors().get(r1).unwrap().outgoing_cost, 0);

    // During first 30 s post-boot, RREQ from known bound router with incoming_cost <= 3 and
    // outgoing_cost == 0 MUST receive a Route Reply instead of being silently dropped!
    let rreq = build_route_request_cmd(&RouteRequestCmd {
        options: 0,
        route_req_id: 7,
        dst_addr: COORD_SHORT,
        path_cost: 0,
        dst_ieee: None,
    });
    let rx_rreq = build_secured_nwk_rx(
        r1,
        0xFFFF,
        r1,
        NWK_BROADCAST_ROUTERS,
        r1_ieee,
        NwkFrameType::Command,
        2,
        2,
        30,
        &rreq,
    );
    host.handle_spinel_rx(&rx_rreq, 1_000_000).unwrap();
    let rrep_frames = host.tick(1_000_000);
    assert!(
        rrep_frames.iter().any(|f| {
            let sp = decode_spinel_frame(f).unwrap();
            let mac = parse_frame(sp.payload).unwrap();
            let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
            nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
                && nwk.payload.first() == Some(&NWK_CMD_ROUTE_REPLY)
        }),
        "cold-start RREQ from bound router with good LQI must receive Route Reply"
    );

    // Early follow-up Link Status fires at t = 2.5 s (well before 15 s periodic cadence).
    let tx_warmup1 = host.tick(2_500_000);
    assert!(
        tx_warmup1.iter().any(|f| {
            let sp = decode_spinel_frame(f).unwrap();
            let mac = parse_frame(sp.payload).unwrap();
            let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
            nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
                && nwk.payload.first() == Some(&NWK_CMD_LINK_STATUS)
        }),
        "cold-start warmup Link Status must fire at t = 2.5 s"
    );

    // Learn a second router before t = 6.0 s -> second warmup Link Status fires at t = 6.0 s.
    let r2 = 0x2402u16;
    let r2_ieee = 0x0015_8D00_2402_0002u64;
    host.import_backup_device(r2, r2_ieee, None);
    let rx_ls2 = build_secured_nwk_rx(
        r2,
        0xFFFF,
        r2,
        NWK_BROADCAST_ROUTERS,
        r2_ieee,
        NwkFrameType::Command,
        1,
        1,
        1,
        &ls_no_coord,
    );
    host.handle_spinel_rx(&rx_ls2, 3_500_000).unwrap();
    let tx_warmup2 = host.tick(6_000_000);
    assert!(
        tx_warmup2.iter().any(|f| {
            let sp = decode_spinel_frame(f).unwrap();
            let mac = parse_frame(sp.payload).unwrap();
            let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
            nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
                && nwk.payload.first() == Some(&NWK_CMD_LINK_STATUS)
        }),
        "second cold-start warmup Link Status must fire at t = 6.0 s when new neighbors were learned"
    );
}

#[test]
fn first_transient_no_ack_preserves_sole_route_and_suppresses_mtorr() {
    let mut host = make_host();
    let dst = 0x2501u16;
    let dst_ieee = 0x0015_8D00_2501_0001u64;
    let relay = 0x2500u16;
    let relay_ieee = 0x0015_8D00_2500_0001u64;
    host.import_backup_device(dst, dst_ieee, None);
    host.import_backup_device(relay, relay_ieee, None);

    // Register relay as healthy symmetric neighbor.
    let ls = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    let rx_ls = build_secured_nwk_rx(
        relay,
        0xFFFF,
        relay,
        NWK_BROADCAST_ROUTERS,
        relay_ieee,
        NwkFrameType::Command,
        1,
        1,
        1,
        &ls,
    );
    host.handle_spinel_rx(&rx_ls, 10_000).unwrap();
    host.seed_source_route(dst, &[relay], 20_000);

    // 1st transient NO_ACK: must NOT drop sole route and must NOT fire MTORR.
    host.handle_mac_no_ack_for_dst(dst, 1_000_000);
    assert_eq!(host.source_routes().get_relays(dst), Some(&[relay][..]));
    let tx1 = host.tick(1_050_000);
    assert!(
        !tx1.iter().any(|f| {
            let sp = decode_spinel_frame(f).unwrap();
            let mac = parse_frame(sp.payload).unwrap();
            let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
            nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
                && nwk.payload.first() == Some(&NWK_CMD_ROUTE_REQUEST)
        }),
        "1st transient NO_ACK must not trigger network-wide MTORR"
    );

    // 2nd consecutive NO_ACK: drops dead sole route and fires failover MTORR.
    host.handle_mac_no_ack_for_dst(dst, 1_500_000);
    assert_eq!(host.source_routes().get_relays(dst), None);
    let tx2 = host.tick(1_550_000);
    assert!(
        tx2.iter().any(|f| {
            let sp = decode_spinel_frame(f).unwrap();
            let mac = parse_frame(sp.payload).unwrap();
            let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
            nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
                && nwk.payload.first() == Some(&NWK_CMD_ROUTE_REQUEST)
        }),
        "2nd consecutive NO_ACK must trigger failover MTORR"
    );
}
