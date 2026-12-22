// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for Round 36 + Unknown-Unknowns consolidated fixes in `zigbee-host`
//! (`OO3-1`, `OO3-2`, `OO4-1`, `OO4-2`, `OO9-1`/`UU3-2`/`OO12-2`, `OO10-2`, `OO11-1`,
//! `OO12-1`, `UU1-1`, `UU3-4`).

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
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_zcl_on_off, ApsDeliveryMode, ApsHeader, OnOffCmd, UpdateDeviceCommand,
    UpdateDeviceStatus, CLUSTER_ON_OFF, PROFILE_HA, REQUEST_KEY_TYPE_TC_LINK_KEY,
    ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_link_status_cmd, build_network_status_cmd, build_route_reply_cmd, build_zigbee_nonce,
    encrypt_nwk_frame, LinkStatusEntry, NetworkStatusCmd, NwkAuxSecHeader, NwkDiscoverRoute,
    NwkFrameControl, NwkFrameType, NwkHeader, RouteReplyCmd, SourceRouteSubframe,
    NWK_BROADCAST_ALL, NWK_BROADCAST_ROUTERS, NWK_CMD_ROUTE_RECORD,
    NWK_STATUS_SOURCE_ROUTE_FAILURE,
};
use zigbee_host::{HostEvent, ZigbeeHost, ZigbeeHostConfig};

const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_4636_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x46,
];

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, 15);
    cfg.tclk_rng_seed = Some([0x46; 32]);
    let mut host = ZigbeeHost::new(cfg);
    host.set_state_ttl_us(0);
    host.set_periodic_link_status(false);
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
    source_route: Option<SourceRouteSubframe>,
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
        multicast: false,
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
        multicast_ctrl: None,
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
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut out = vec![0u8; 256];
    let len = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(len);
    out
}

fn build_aps_secured_cmd(
    aps_counter: u8,
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    cmd_payload: &[u8],
) -> Vec<u8> {
    let aps_hdr = ApsHeader::command(aps_counter, true, false).encode();
    let mut aux_wire = Vec::with_capacity(14);
    aux_wire.push(0x20); // KeyId = DataKey (0x00), ExtNonce = 1 (0x20), SecLvl = 0x00 on wire
    aux_wire.extend_from_slice(&aps_fc.to_le_bytes());
    aux_wire.extend_from_slice(&src_ieee.to_le_bytes());
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux_wire.len());
    aad.extend_from_slice(&aps_hdr);
    aad.push(0x25); // CCM* AAD uses effective SecurityLevel = EncMic32 (5)
    aad.extend_from_slice(&aux_wire[1..]);
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, 0x25);
    let mut out = Vec::with_capacity(aps_hdr.len() + aux_wire.len() + cmd_payload.len() + 4);
    out.extend_from_slice(&aps_hdr);
    out.extend_from_slice(&aux_wire);
    let mut ct = cmd_payload.to_vec();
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

fn build_device_annce_aps(
    aps_cnt: u8,
    tsn: u8,
    short_addr: u16,
    ieee_addr: u64,
    cap: u8,
) -> Vec<u8> {
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, 0x0013, aps_cnt, false).encode();
    aps.push(tsn);
    aps.extend_from_slice(&short_addr.to_le_bytes());
    aps.extend_from_slice(&ieee_addr.to_le_bytes());
    aps.push(cap);
    aps
}

// =========================================================================
// OO9-1 / UU3-2 / OO12-2: Dropped sleepy UnicastNoAck resolves with is_superseded = false
// =========================================================================

#[test]
fn oo9_1_uu3_2_sleepy_no_ack_overflow_resolves_failure() {
    let mut host = make_host();
    // Fill MAX_INDIRECT_TX_DEVICES (32) with verified sleepy children so a 33rd sleepy child's
    // indirect enqueue fails (`enqueue_indirect_tx_inner` returns `false`).
    for i in 0u16..32 {
        let short = 0x3000 + i;
        let ieee = 0x0015_8D00_3000_0000 + u64::from(i);
        host.import_backup_device(short, ieee, Some([0x11; 16]));
        assert!(host.mark_backup_end_device(short, false));
        host.enqueue_indirect_tx_at(ieee, vec![0xAA; 10], 10_000);
    }
    let victim_short = 0x30FFu16;
    let victim_ieee = 0x0015_8D00_3000_00FFu64;
    host.import_backup_device(victim_short, victim_ieee, None);
    assert!(host.mark_backup_end_device(victim_short, false));

    let zcl = build_zcl_on_off(1, OnOffCmd::On);
    let aps_cnt = host
        .enqueue_unicast_with_options(
            victim_short,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            false,
            30,
            zcl,
        )
        .expect("enqueue unicast no-ack");
    let _ = host.tick(20_000);
    let canceled = host.take_canceled_tx_confirms();
    let entry = canceled
        .iter()
        .find(|c| c.dst_addr == victim_short && c.aps_counter == aps_cnt)
        .expect("OO9-1/UU3-2: dropped sleepy UnicastNoAck must emit CanceledTxConfirm");
    assert!(
        !entry.is_superseded,
        "OO9-1/UU3-2: failed indirect enqueue must set is_superseded=false (ZnpStatus::Failure)"
    );
}

// =========================================================================
// OO11-1: Relayed Device_annce from a direct EndDevice child evicts stale
// direct-child state and seeds fallback source route via mac_hop.
// =========================================================================

#[test]
fn oo11_1_relayed_device_annce_evicts_roamed_direct_end_device() {
    let mut host = make_host();
    let router_short = 0x2200u16;
    let router_ieee = 0x0015_8D00_2200_0001u64;
    let sed_short = 0x2201u16;
    let sed_ieee = 0x0015_8D00_2201_0002u64;

    host.import_backup_device(router_short, router_ieee, None);
    host.import_backup_device(sed_short, sed_ieee, None);
    assert!(host.mark_backup_end_device(sed_short, false));
    assert!(host.neighbors().get(sed_short).is_some());

    // Seed a healthy bidirectional neighbor entry (outgoing_cost > 0) for `router_short`
    // via a NWK Link Status command reporting a healthy link to the coordinator.
    let ls_cmd = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    let ls_rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(0xFFFF),
        router_short,
        NWK_BROADCAST_ROUTERS,
        router_ieee,
        None,
        None,
        NwkFrameType::Command,
        0,
        0,
        5,
        &ls_cmd,
    );
    let _ = host.handle_spinel_rx(&ls_rx, 150_000).expect("link_status");
    assert!(
        host.neighbors()
            .get(router_short)
            .is_some_and(|n| n.outgoing_cost > 0),
        "router_short must have a healthy neighbor entry (outgoing_cost > 0)"
    );

    let aps = build_device_annce_aps(1, 1, sed_short, sed_ieee, 0x80);
    let rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(0xFFFF),
        sed_short,
        NWK_BROADCAST_ALL,
        router_ieee,
        Some(sed_ieee),
        None,
        NwkFrameType::Data,
        1,
        1,
        10,
        &aps,
    );
    let ev = host.handle_spinel_rx(&rx, 200_000).expect("device_annce");
    assert!(matches!(ev, HostEvent::DeviceAnnounced(_)));
    assert!(
        host.neighbors().get(sed_short).is_none(),
        "OO11-1: roamed direct end device must be evicted from 1-hop neighbors"
    );
    assert_eq!(
        host.source_routes().get_relays(sed_short),
        Some(&[router_short][..]),
        "OO11-1: fallback source route via relaying parent router must be seeded"
    );
}

// =========================================================================
// OO3-1, OO3-2 & OO10-2: Multi-hop TC rejoin with new short colliding with
// an unverified short owner, deferred `tc_rejoin_new_short` from legacy router,
// and gating promotion on verified custom link key (not initial join key).
// =========================================================================

#[test]
fn oo3_1_oo3_2_oo10_2_multihop_tc_rejoin_collision_and_key_gating() {
    let mut host = make_host();
    let router_short = 0x4100u16;
    let router_ieee = 0x0015_8D00_4100_0001u64;
    let child_old_short = 0x4101u16;
    let child_new_short = 0x4102u16;
    let child_ieee = 0x0015_8D00_4100_0002u64;
    let child_tclk = [0xA5u8; 16];
    let stale_unverified_ieee = 0x0015_8D00_4100_0099u64;

    // Router has NO custom TCLK (legacy HA 1.2 router -> originator_has_unique_key == false).
    host.import_backup_device(router_short, router_ieee, None);
    // Child has a verified custom TCLK on `child_old_short`.
    host.import_backup_device(child_old_short, child_ieee, Some(child_tclk));
    // `child_new_short` is currently held by a stale unverified device (no TCLK).
    host.import_backup_device(child_new_short, stale_unverified_ieee, None);

    // 1. Legacy router sends Update-Device(TrustCenterRejoin) for `child_ieee` on `child_new_short`.
    let upd = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: child_new_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    }
    .encode();
    let upd_aps = build_aps_secured_cmd(1, 1, router_ieee, &ZIGBEE_ALLIANCE_09_KEY, &upd);
    let upd_rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        router_short,
        COORD_SHORT,
        router_ieee,
        Some(router_ieee),
        None,
        NwkFrameType::Data,
        1,
        1,
        10,
        &upd_aps,
    );
    let _ = host
        .handle_spinel_rx(&upd_rx, 100_000)
        .expect("update_device");
    // OO10-2: No speculative pre-proof source route seeded when router lacks unique TCLK.
    assert!(
        host.source_routes().get_relays(child_new_short).is_none(),
        "OO10-2: legacy router must not seed speculative pre-proof source route"
    );

    // 2. OO3-2: An attacker sending Request-Key encrypted with the well-known initial join key
    // (claiming `child_ieee` on `child_new_short`) must NOT promote `child_new_short`.
    let req_key_cmd = [0x08u8, REQUEST_KEY_TYPE_TC_LINK_KEY];
    let fake_req_aps =
        build_aps_secured_cmd(2, 1, child_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_key_cmd);
    let fake_rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        child_new_short,
        COORD_SHORT,
        router_ieee,
        Some(child_ieee),
        None,
        NwkFrameType::Data,
        2,
        2,
        11,
        &fake_req_aps,
    );
    let _ = host.handle_spinel_rx(&fake_rx, 110_000);
    assert_eq!(
        host.short_to_ieee(child_new_short),
        Some(stale_unverified_ieee),
        "OO3-2: well-known initial join key must NOT promote tc_rejoin_new_short"
    );

    // 3. OO3-1 + OO10-2: Real child proves possession of its verified `child_tclk` with
    // `nwk_header.src_ieee == Some(child_ieee)` on colliding `child_new_short` -> accepted
    // despite `short_to_ieee[child_new_short] == stale_unverified_ieee` and promoted!
    let real_req_aps = build_aps_secured_cmd(3, 5, child_ieee, &child_tclk, &req_key_cmd);
    let real_rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        child_new_short,
        COORD_SHORT,
        router_ieee,
        Some(child_ieee),
        None,
        NwkFrameType::Data,
        3,
        3,
        12,
        &real_req_aps,
    );
    let ev = host
        .handle_spinel_rx(&real_rx, 120_000)
        .expect("OO3-1: verified TCLK frame on colliding tc_rejoin_new_short must succeed");
    assert!(matches!(ev, HostEvent::TclkRequested { .. }));
    assert_eq!(
        host.short_to_ieee(child_new_short),
        Some(child_ieee),
        "OO3-1/OO10-2: verified TCLK proof must promote child_new_short"
    );
}

// =========================================================================
// OO4-1 & OO4-2: NWK Network Status strips empty `[]` backup for non-symmetric
// destination and triggers failover MTORR; Route Reply path_cost not double-counted.
// =========================================================================

#[test]
fn oo4_1_and_oo4_2_network_status_mtorr_and_route_reply_cost() {
    let mut host = make_host();
    let router_a = 0x5100u16;
    let router_a_ieee = 0x0015_8D00_5100_0001u64;
    let router_b = 0x5200u16;
    let router_b_ieee = 0x0015_8D00_5200_0002u64;
    let target = 0x5300u16;
    let target_ieee = 0x0015_8D00_5300_0003u64;

    host.import_backup_device(router_a, router_a_ieee, None);
    host.import_backup_device(router_b, router_b_ieee, None);
    host.import_backup_device(target, target_ieee, None);

    // Seed an empty `[]` backup route (0 relays) followed by primary route `[router_a]` via OTA
    // Route Record commands for `target` which is NOT a symmetric neighbor (`outgoing_cost == 0`).
    let rr_empty = [NWK_CMD_ROUTE_RECORD, 0u8];
    let rr_empty_rx = build_secured_nwk_rx(
        Addr::Short(target),
        Addr::Short(COORD_SHORT),
        target,
        COORD_SHORT,
        target_ieee,
        Some(target_ieee),
        None,
        NwkFrameType::Command,
        1,
        1,
        5,
        &rr_empty,
    );
    let _ = host
        .handle_spinel_rx(&rr_empty_rx, 10_000)
        .expect("rr_empty");
    let mut rr_via_a = vec![NWK_CMD_ROUTE_RECORD, 1u8];
    rr_via_a.extend_from_slice(&router_a.to_le_bytes());
    let rr_via_a_rx = build_secured_nwk_rx(
        Addr::Short(router_a),
        Addr::Short(COORD_SHORT),
        target,
        COORD_SHORT,
        router_a_ieee,
        Some(target_ieee),
        None,
        NwkFrameType::Command,
        2,
        2,
        6,
        &rr_via_a,
    );
    let _ = host
        .handle_spinel_rx(&rr_via_a_rx, 11_000)
        .expect("rr_via_a");
    assert_eq!(
        host.source_routes().get_relays(target),
        Some(&[router_a][..])
    );

    let status_cmd = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_SOURCE_ROUTE_FAILURE,
        target_addr: Some(target),
    });
    let status_rx = build_secured_nwk_rx(
        Addr::Short(router_a),
        Addr::Short(COORD_SHORT),
        router_a,
        COORD_SHORT,
        router_a_ieee,
        Some(router_a_ieee),
        None,
        NwkFrameType::Command,
        1,
        1,
        10,
        &status_cmd,
    );
    let _ = host
        .handle_spinel_rx(&status_rx, 200_000)
        .expect("network_status");
    assert!(
        host.source_routes().get_relays(target).is_none(),
        "OO4-1: empty [] backup must be stripped on failover for non-symmetric target"
    );
    let tx = host.tick(210_000);
    assert!(
        !tx.is_empty(),
        "OO4-1: failover MTORR must fire immediately when no non-empty backup remains"
    );

    // OO4-2 + UU1-1: Originate Route Request with explicit `now_us` via `enqueue_route_request_at`,
    // then receive two Route Replies with path_cost 4 (via router_a) and path_cost 3 (via router_b).
    // Even if `router_b` has a higher local link cost, `reply.path_cost = 3 < 4` must win without
    // double-counting `hop_link_cost`.
    host.sync_clock(500_000);
    assert!(host.enqueue_route_request_at(target, 0, 30, 500_000));
    let _ = host.tick(505_000);
    // Capture the route_req_id (first originated RREQ after failover MTORR):
    // Failover MTORR used req_id 1 (initial route_req_id = 1), so enqueue_route_request_at used 2.
    let rreq_id = 2u8;

    let reply_a = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: rreq_id,
        originator_addr: COORD_SHORT,
        responder_addr: target,
        path_cost: 4,
        originator_ieee: None,
        responder_ieee: None,
    });
    let rx_a = build_secured_nwk_rx(
        Addr::Short(router_a),
        Addr::Short(COORD_SHORT),
        target,
        COORD_SHORT,
        router_a_ieee,
        Some(router_a_ieee),
        Some(SourceRouteSubframe {
            relay_index: 0,
            relays: vec![router_a],
        }),
        NwkFrameType::Command,
        2,
        2,
        20,
        &reply_a,
    );
    let _ = host.handle_spinel_rx(&rx_a, 510_000).expect("reply_a");
    assert_eq!(
        host.source_routes().get_relays(target),
        Some(&[router_a][..])
    );

    // Second reply arrives with strictly lower cumulative `path_cost = 3` (even with low LQI / high local hop cost).
    let reply_b = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: rreq_id,
        originator_addr: COORD_SHORT,
        responder_addr: target,
        path_cost: 3,
        originator_ieee: None,
        responder_ieee: None,
    });
    let rx_b = build_secured_nwk_rx(
        Addr::Short(router_b),
        Addr::Short(COORD_SHORT),
        target,
        COORD_SHORT,
        router_b_ieee,
        Some(router_b_ieee),
        Some(SourceRouteSubframe {
            relay_index: 0,
            relays: vec![router_b],
        }),
        NwkFrameType::Command,
        3,
        3,
        21,
        &reply_b,
    );
    let _ = host.handle_spinel_rx(&rx_b, 520_000).expect("reply_b");
    assert_eq!(
        host.source_routes().get_relays(target),
        Some(&[router_b][..]),
        "OO4-2: strictly lower reply.path_cost must win without double-counting hop_link_cost"
    );
}

// =========================================================================
// OO12-1 & UU3-4: rollback_aps_fc preserves non-empty records; prepare_tclk
// only stages pending TCLK after frame build succeeds.
// =========================================================================

#[test]
fn oo12_1_and_uu3_4_rollback_preserves_state_and_tclk_atomic_stage() {
    let mut host = make_host();
    let dev_short = 0x6100u16;
    let dev_ieee = 0x0015_8D00_6100_0001u64;

    // Set outgoing NWK FC to u32::MAX so `build_encrypted_nwk_data_spinel_with_relays` fails
    // with `FrameCounterExhausted` during `prepare_tclk_transport_key`.
    host.import_backup_device(dev_short, dev_ieee, None);
    host.raise_nwk_frame_counter(u32::MAX);
    let req_key_cmd = [0x08u8, REQUEST_KEY_TYPE_TC_LINK_KEY];
    let aps = build_aps_secured_cmd(1, 1, dev_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_key_cmd);
    let rx = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        None,
        NwkFrameType::Data,
        1,
        1,
        10,
        &aps,
    );
    let res = host.handle_spinel_rx(&rx, 100_000);
    assert!(
        res.is_err(),
        "UU3-4: Request-Key must fail when outgoing NWK FC is exhausted"
    );
    // `dev_ieee` must still be bound in `short_to_ieee` (not wiped) and must have no staged pending TCLK.
    assert_eq!(host.short_to_ieee(dev_short), Some(dev_ieee));
    assert_eq!(
        host.device_link_key(dev_ieee),
        ZIGBEE_ALLIANCE_09_KEY,
        "UU3-4: failed TCLK frame build must not stage/commit a new key"
    );
}
