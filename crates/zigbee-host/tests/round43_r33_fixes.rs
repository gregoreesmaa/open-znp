// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for Round 33 consolidated audit fixes in `zigbee-host`
//! (`LL1-1`, `LL1-2`, `LL11-3`, `LL2-1`, `LL2-2`, `LL7-1`, `LL7-2`, `LL7-3`, `LL7-4`,
//! `LL3-1`, `LL3-2`, `LL11-1`, `LL11-2`, `LL6-1`).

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
    ApsDeliveryMode, ApsDupTable, ApsFrameType, DeviceAnnce, ParentAnnce, UpdateDeviceCommand,
    UpdateDeviceStatus, APS_DUP_TTL_US, CLUSTER_ON_OFF, MAX_APS_DUP_PER_SRC, PROFILE_HA,
    ZDO_DEVICE_ANNCE, ZDO_PARENT_ANNCE,
};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_link_status_cmd, build_network_status_cmd,
    build_rejoin_request_cmd, build_route_request_cmd, build_zigbee_nonce, decrypt_nwk_frame,
    DeviceType, EndDeviceTimeoutReqCmd, LinkStatusEntry, NeighborEntry, NeighborTable,
    NetworkStatusCmd, NwkDiscoverRoute, NwkFrameType, RejoinRequestCmd, RouteRequestCmd,
    LINK_STATUS_MAX_ENTRIES, LINK_STATUS_PERIOD_US, NWK_BROADCAST_ROUTERS, NWK_CMD_ROUTE_RECORD,
    NWK_CMD_ROUTE_REPLY, NWK_STATUS_LINK_FAILURE,
};
use zigbee_host::{
    encrypt_nwk_frame, ApsHeader, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
    ZigbeeHost, ZigbeeHostConfig,
};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_1122_3344;
const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 32;
    let mut host = ZigbeeHost::new(cfg);
    host.set_tclk_rng_seed([0x33; 32]);
    host
}

fn wrap_psdu_spinel(psdu: &[u8]) -> Vec<u8> {
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: psdu,
    };
    let mut out = vec![0u8; psdu.len() + 16];
    let n = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(n);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_rx(
    mac_src: Addr,
    mac_dst: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    aux_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    radius: u8,
    nwk_fc: u32,
    nwk_seq: u8,
    nwk_payload: &[u8],
) -> Vec<u8> {
    let mut fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fcf.discover_route = NwkDiscoverRoute::Suppress;
    fcf.src_ieee = nwk_src_ieee.is_some();
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&hdr, &aux, nwk_payload, &NWK_KEY).unwrap();
    let src_addr_mode = match mac_src {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
    let dst_addr_mode = match mac_dst {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: mac_dst != Addr::Short(0xFFFF),
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode,
            },
            seq_num: Some(nwk_seq),
            dst_pan_id: Some(PAN_ID),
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
    wrap_psdu_spinel(&psdu[..n])
}

fn build_unsecured_rejoin_rx(src_short: u16, src_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    let mut fcf = NwkFrameControl::command_secured();
    fcf.security = false;
    fcf.src_ieee = true;
    fcf.discover_route = NwkDiscoverRoute::Suppress;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: src_short,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk = hdr.encode();
    nwk.extend_from_slice(&build_rejoin_request_cmd(&RejoinRequestCmd { capability }));
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(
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
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..n])
}

fn build_aps_secured_cmd(
    aps_counter: u8,
    ack_request: bool,
    aps_fc: u32,
    src_ieee: u64,
    link_key: &[u8; 16],
    cmd_payload: &[u8],
) -> Vec<u8> {
    let aps_hdr = ApsHeader {
        frame_type: ApsFrameType::Command,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: true,
        ack_request,
        extended_header: false,
        dst_endpoint: None,
        group_id: None,
        cluster_id: None,
        profile_id: None,
        src_endpoint: None,
        aps_counter,
        ext_hdr: None,
    };
    let hdr_bytes = aps_hdr.encode();
    let mut aux_bytes = [0u8; 5];
    aux_bytes[0] = 0x05; // AAD uses security level EncMic32 (5); wire strips level bits to 0x00
    aux_bytes[1..5].copy_from_slice(&aps_fc.to_le_bytes());
    let mut aad = Vec::with_capacity(hdr_bytes.len() + aux_bytes.len());
    aad.extend_from_slice(&hdr_bytes);
    aad.extend_from_slice(&aux_bytes);
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, 0x05);
    let mut payload_mut = cmd_payload.to_vec();
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        link_key,
        &nonce,
        &aad,
        &mut payload_mut,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    aad[hdr_bytes.len()] = 0x00; // strip security level bits on wire per Zigbee PRO §4.5.1.1
    aad.extend_from_slice(&payload_mut);
    aad.extend_from_slice(&mic);
    aad
}

fn seed_router_neighbor(
    host: &mut ZigbeeHost,
    short: u16,
    ieee: u64,
    include_coord: bool,
    nwk_fc: u32,
    now_us: u64,
) {
    host.import_backup_device(short, ieee, Some([0x77; 16]));
    let entries = if include_coord {
        vec![LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 1,
            outgoing_cost: 1,
        }]
    } else {
        vec![]
    };
    let ls = build_link_status_cmd(&entries, true, true);
    let rx = build_secured_nwk_rx(
        Addr::Short(short),
        Addr::Short(0xFFFF),
        short,
        NWK_BROADCAST_ROUTERS,
        ieee,
        Some(ieee),
        NwkFrameType::Command,
        1,
        nwk_fc,
        nwk_fc as u8,
        &ls,
    );
    host.handle_spinel_rx(&rx, now_us).unwrap();
}

/// LL1-1: Open-PJ unsecured rejoin retry for a known sleepy SED evicts stale `is_denied`
/// entries so `[RejoinRsp, Transport-Key]` is neither dropped nor reordered.
#[test]
fn ll1_1_open_pj_known_sed_rejoin_retry_evicts_stale_denied_entries() {
    let mut host = make_host();
    let sed_short = 0x3301u16;
    let sed_ieee = 0x0015_8D00_3301_0001u64;
    host.import_backup_device(sed_short, sed_ieee, Some([0x31; 16]));
    host.permit_join(60, 100_000);

    let r1 = build_unsecured_rejoin_rx(sed_short, sed_ieee, 0x80, 1);
    let _ = host.handle_spinel_rx(&r1, 200_000).unwrap();
    assert_eq!(host.indirect_tx_len(sed_ieee), 2);

    // Retry > 5s later (past open-PJ cooldown, still < 7.68s indirect TTL):
    let r2 = build_unsecured_rejoin_rx(sed_short, sed_ieee, 0x80, 2);
    let _ = host.handle_spinel_rx(&r2, 5_500_000).unwrap();
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        2,
        "LL1-1: retry must replace stale denied pair with fresh [RejoinRsp, Transport-Key]"
    );
}

/// LL11-3: Known battery SED roaming from a powered-off router parent to the coordinator via
/// direct Unsecured TC Rejoin while Permit-Join is closed succeeds end-to-end: authenticated
/// `End_Device_Timeout_Req` + `Device_annce` clear stale `source_routes` and promote sleepy child.
#[test]
fn ll11_3_closed_pj_direct_sed_roam_clears_stale_source_route_and_promotes_child() {
    let mut host = make_host();
    let sed_short = 0x3310u16;
    let sed_ieee = 0x0015_8D00_3310_0001u64;
    let dead_parent = 0x2210u16;
    host.import_backup_device(sed_short, sed_ieee, Some([0x41; 16]));
    host.seed_source_route(sed_short, &[dead_parent], 1_000);
    assert_eq!(
        host.source_routes().get_relays(sed_short),
        Some(&[dead_parent][..])
    );

    // 1. Permit-Join is CLOSED. SED sends direct Unsecured TC Rejoin (sleepy RFD 0x80).
    let rejoin = build_unsecured_rejoin_rx(sed_short, sed_ieee, 0x80, 1);
    let _ = host.handle_spinel_rx(&rejoin, 1_000_000).unwrap();
    // S11-1 spoofing protection: unauthenticated rejoin alone does NOT poison is_sleepy_reply_target.
    assert!(!host.is_sleepy_reply_target(sed_short, 1_000_000));

    // 2. SED sends authenticated direct End_Device_Timeout_Req (0x0B):
    let edt_cmd = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 8,
        end_device_config: 0,
    });
    let rx_edt = build_secured_nwk_rx(
        Addr::Short(sed_short),
        Addr::Short(COORD_SHORT),
        sed_short,
        COORD_SHORT,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Command,
        1,
        10,
        2,
        &edt_cmd,
    );
    host.handle_spinel_rx(&rx_edt, 1_200_000).unwrap();

    // Stale source route from dead parent MUST be cleared and SED promoted to sleepy direct child!
    assert_eq!(
        host.source_routes().get_relays(sed_short),
        None,
        "LL11-3: authenticated direct End_Device_Timeout_Req after direct TC rejoin must clear stale source route"
    );
    assert!(
        host.is_sleepy_reply_target(sed_short, 1_200_000),
        "LL11-3: roaming SED must be promoted to sleepy direct child"
    );

    // 3. Subsequent direct Device_annce also succeeds cleanly.
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    annce_aps.extend_from_slice(
        &DeviceAnnce {
            tsn: 1,
            nwk_addr: sed_short,
            ieee_addr: sed_ieee,
            capability: 0x80,
        }
        .encode(),
    );
    let rx_annce = build_secured_nwk_rx(
        Addr::Short(sed_short),
        Addr::Short(0xFFFF),
        sed_short,
        0xFFFD,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Data,
        1,
        11,
        3,
        &annce_aps,
    );
    let ev = host.handle_spinel_rx(&rx_annce, 1_300_000).unwrap();
    assert!(matches!(ev, HostEvent::DeviceAnnounced(_)));
    assert_eq!(host.source_routes().get_relays(sed_short), None);
}

/// LL2-1 + LL7-3: `ApsDupTable` separates `security=false` vs `security=true`, enforces
/// `MAX_APS_DUP_PER_SRC = 8`, and does NOT suppress unique-key APS-secured frames with
/// strictly increasing `aps_fc`.
#[test]
fn ll2_1_and_ll7_3_aps_dup_security_isolation_per_src_cap_and_fresh_aps_fc() {
    let mut dup = ApsDupTable::new(APS_DUP_TTL_US);
    assert!(!dup.check_and_insert_with_security(0x1234, 7, false, 1_000));
    assert!(
        !dup.check_and_insert_with_security(0x1234, 7, true, 1_001),
        "LL2-1: security=true must not collide with security=false in ApsDupTable"
    );
    assert!(dup.contains_with_security(0x1234, 7, false, 1_002));
    assert!(dup.contains_with_security(0x1234, 7, true, 1_002));

    // Per-src cap = 8: flooding from 0x9999 must not evict 0x1234's entries.
    for c in 0..32u8 {
        assert!(!dup.check_and_insert_with_security(0x9999, c, false, 2_000 + u64::from(c)));
    }
    assert_eq!(
        dup.len(),
        2 + MAX_APS_DUP_PER_SRC,
        "LL7-3: single src_addr must be capped at MAX_APS_DUP_PER_SRC = 8"
    );
    assert!(
        dup.contains_with_security(0x1234, 7, true, 3_000),
        "LL7-3: victim entry must survive single-source flood"
    );

    // Unique-key APS-secured command with strictly increasing aps_fc (2 -> 3) and same aps_counter
    // must NOT be suppressed as DuplicateApsFrame.
    let mut host = make_host();
    let rtr_short = 0x3320u16;
    let rtr_ieee = 0x0015_8D00_3320_0001u64;
    let rtr_key = [0x66; 16];
    let child_ieee = 0x0015_8D00_3320_0099u64;
    host.import_backup_device(rtr_short, rtr_ieee, Some(rtr_key));
    host.permit_join(60, 10_000);

    let upd = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: 0x4455,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    }
    .encode();
    let aps1 = build_aps_secured_cmd(5, true, 2, rtr_ieee, &rtr_key, &upd);
    let rx1 = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        rtr_short,
        COORD_SHORT,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Data,
        1,
        10,
        1,
        &aps1,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx1, 20_000).unwrap(),
        HostEvent::UpdateDevice { .. }
    ));

    // Strictly increasing aps_fc = 3 with same aps_counter = 5 -> fresh, not duplicate!
    let aps2 = build_aps_secured_cmd(5, true, 3, rtr_ieee, &rtr_key, &upd);
    let rx2 = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        rtr_short,
        COORD_SHORT,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Data,
        1,
        11,
        2,
        &aps2,
    );
    assert!(
        !matches!(
            host.handle_spinel_rx(&rx2, 30_000).unwrap(),
            HostEvent::DuplicateApsFrame { .. }
        ),
        "LL2-1: strictly increasing aps_fc under unique key must not be suppressed as duplicate"
    );
}

/// LL2-2: APS-secured Update-Device with `ack_request == true` from a unique-TCLK router that
/// returns `IgnoredMacFrame` (closed PJ) keeps `incoming_aps_fc` advanced and inserts into `aps_dup_table`.
#[test]
fn ll2_2_ackd_ignored_update_device_preserves_aps_fc_and_dup_entry() {
    let mut host = make_host();
    let rtr_short = 0x3330u16;
    let rtr_ieee = 0x0015_8D00_3330_0001u64;
    let rtr_key = [0x71; 16];
    host.import_backup_device(rtr_short, rtr_ieee, Some(rtr_key));

    let upd = UpdateDeviceCommand {
        device_ieee: 0x0015_8D00_3330_0099,
        device_short: 0x4466,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    }
    .encode();
    let aps1 = build_aps_secured_cmd(9, true, 15, rtr_ieee, &rtr_key, &upd);
    let rx1 = build_secured_nwk_rx(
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
        &aps1,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx1, 10_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert!(
        host.export_incoming_aps_frame_counters()
            .contains(&(rtr_ieee, 15)),
        "LL2-2: ACKed Update-Device must NOT roll back incoming_aps_fc"
    );

    // Same aps_fc=15, same aps_counter=9 retry must hit DuplicateApsFrame.
    let rx2 = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        rtr_short,
        COORD_SHORT,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Data,
        1,
        2,
        2,
        &aps1,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx2, 20_000).unwrap(),
        HostEvent::DuplicateApsFrame {
            src_addr: rtr_short,
            aps_counter: 9,
        }
    );
}

/// LL7-1 & LL7-2: Unbound/unknown senders cannot trigger `NWK_CMD_NETWORK_STATUS` route
/// failover or `ZDO_PARENT_ANNCE` child eviction.
#[test]
fn ll7_1_and_ll7_2_unbound_sender_blocked_from_network_status_and_parent_annce() {
    let mut host = make_host();
    let target = 0x5510u16;
    host.seed_source_route(target, &[0x2001], 1_000);
    host.seed_source_route(target, &[0x2002], 2_000);

    // Unbound attacker sends Network Status(LINK_FAILURE) for target.
    let ns = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_LINK_FAILURE,
        target_addr: Some(target),
    });
    let rx_ns = build_secured_nwk_rx(
        Addr::Short(0x7777),
        Addr::Short(COORD_SHORT),
        0x7777,
        COORD_SHORT,
        0x0015_8D00_7777_0001,
        None,
        NwkFrameType::Command,
        1,
        1,
        1,
        &ns,
    );
    let _ = host.handle_spinel_rx(&rx_ns, 10_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(target),
        Some(&[0x2002][..]),
        "LL7-1: unbound sender must NOT fail over source routes via Network Status"
    );

    // Unbound attacker sends ZDO_PARENT_ANNCE -> must be IgnoredMacFrame.
    let mut pa_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_PARENT_ANNCE, 1, false).encode();
    pa_aps.extend_from_slice(
        &ParentAnnce {
            tsn: 1,
            children: vec![0x0015_8D00_9999_0001],
        }
        .encode(),
    );
    let rx_pa = build_secured_nwk_rx(
        Addr::Short(0x7778),
        Addr::Short(COORD_SHORT),
        0x7778,
        COORD_SHORT,
        0x0015_8D00_7778_0001,
        None,
        NwkFrameType::Data,
        1,
        1,
        2,
        &pa_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_pa, 20_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "LL7-2: unbound sender must be rejected on ZDO_PARENT_ANNCE"
    );
}

/// LL3-1, LL3-2 & LL7-4: Multicast Route Request (0x40) rejected, mismatched `dst_ieee`
/// rejected, and per-`src_addr` Route Reply rate-limited to 4/s.
#[test]
fn ll3_1_ll3_2_ll7_4_route_request_multicast_ieee_and_per_src_rate_limit() {
    let mut host = make_host();
    let rtr = 0x3340u16;
    let rtr_ieee = 0x0015_8D00_3340_0001u64;
    seed_router_neighbor(&mut host, rtr, rtr_ieee, true, 1, 1_000);
    let _ = host.tick(1_000);

    let count_route_replies = |frames: &[Vec<u8>]| -> usize {
        frames
            .iter()
            .filter(|raw| {
                decode_spinel_frame(raw)
                    .ok()
                    .filter(|sp| sp.prop == Some(SpinelProp::StreamRaw))
                    .and_then(|sp| parse_frame(sp.payload).ok())
                    .and_then(|mac| decrypt_nwk_frame(mac.payload, &NWK_KEY, None).ok())
                    .is_some_and(|dec| {
                        dec.header.frame_ctrl.frame_type == NwkFrameType::Command
                            && dec.payload.first() == Some(&NWK_CMD_ROUTE_REPLY)
                    })
            })
            .count()
    };

    // LL3-1: Multicast Route Request (options bit 6 = 0x40) -> 0 replies.
    let mcast_req = build_route_request_cmd(&RouteRequestCmd {
        options: 0x40,
        route_req_id: 1,
        dst_addr: COORD_SHORT,
        path_cost: 1,
        dst_ieee: None,
    });
    let rx_mcast = build_secured_nwk_rx(
        Addr::Short(rtr),
        Addr::Short(0xFFFF),
        rtr,
        NWK_BROADCAST_ROUTERS,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Command,
        5,
        2,
        2,
        &mcast_req,
    );
    host.handle_spinel_rx(&rx_mcast, 10_000).unwrap();
    assert_eq!(
        count_route_replies(&host.tick(10_000)),
        0,
        "LL3-1: multicast RREQ must be ignored"
    );

    // LL3-2: Mismatched dst_ieee -> 0 replies.
    let bad_ieee_req = build_route_request_cmd(&RouteRequestCmd {
        options: 0x20,
        route_req_id: 2,
        dst_addr: COORD_SHORT,
        path_cost: 1,
        dst_ieee: Some(0xDEAD_BEEF_CAFE_BABE),
    });
    let rx_bad = build_secured_nwk_rx(
        Addr::Short(rtr),
        Addr::Short(0xFFFF),
        rtr,
        NWK_BROADCAST_ROUTERS,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Command,
        5,
        3,
        3,
        &bad_ieee_req,
    );
    host.handle_spinel_rx(&rx_bad, 20_000).unwrap();
    assert_eq!(
        count_route_replies(&host.tick(20_000)),
        0,
        "LL3-2: mismatched dst_ieee RREQ must be ignored"
    );

    // LL7-4: 8 valid RREQs from same src_addr within 1s -> capped at 4 replies!
    let mut replies = 0usize;
    for i in 0..8u8 {
        let req = build_route_request_cmd(&RouteRequestCmd {
            options: 0,
            route_req_id: 10 + i,
            dst_addr: COORD_SHORT,
            path_cost: 1,
            dst_ieee: None,
        });
        let rx = build_secured_nwk_rx(
            Addr::Short(rtr),
            Addr::Short(0xFFFF),
            rtr,
            NWK_BROADCAST_ROUTERS,
            rtr_ieee,
            Some(rtr_ieee),
            NwkFrameType::Command,
            5,
            10 + u32::from(i),
            10 + i,
            &req,
        );
        host.handle_spinel_rx(&rx, 100_000 + u64::from(i) * 1_000)
            .unwrap();
        replies += count_route_replies(&host.tick(100_000 + u64::from(i) * 1_000));
    }
    assert_eq!(
        replies, 4,
        "LL7-4: single src_addr must be capped at 4 Route Replies/s"
    );
}

/// LL11-1 & LL11-2: Dead router eviction in `tick_link_status` invalidates its source routes;
/// asymmetric Route Record (`outgoing_cost == 0`) does NOT overwrite working primary route;
/// `fill_link_status_entries` ranks bidirectional routers ahead of asymmetric routers.
#[test]
fn ll11_1_and_ll11_2_dead_router_eviction_and_asymmetric_link_protection() {
    let mut host = make_host();
    let good_rtr = 0x3350u16;
    let good_ieee = 0x0015_8D00_3350_0001u64;
    let asym_rtr = 0x3351u16;
    let asym_ieee = 0x0015_8D00_3351_0001u64;
    let leaf = 0x5550u16;
    let leaf_ieee = 0x0015_8D00_5550_0001u64;

    host.import_backup_device(leaf, leaf_ieee, None);
    seed_router_neighbor(&mut host, good_rtr, good_ieee, true, 1, 1_000);
    seed_router_neighbor(&mut host, asym_rtr, asym_ieee, false, 1, 1_000);
    assert_eq!(host.neighbors().get(asym_rtr).unwrap().outgoing_cost, 0);

    // Seed working primary route via good_rtr.
    host.seed_source_route(leaf, &[good_rtr], 2_000);
    // LL11-2: Route Record arriving via asymmetric router (outgoing_cost == 0) must NOT overwrite primary!
    let mut rr = vec![NWK_CMD_ROUTE_RECORD, 1];
    rr.extend_from_slice(&asym_rtr.to_le_bytes());
    let rx_rr = build_secured_nwk_rx(
        Addr::Short(asym_rtr),
        Addr::Short(COORD_SHORT),
        leaf,
        COORD_SHORT,
        asym_ieee,
        Some(leaf_ieee),
        NwkFrameType::Command,
        2,
        2,
        2,
        &rr,
    );
    host.handle_spinel_rx(&rx_rr, 3_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(leaf),
        Some(&[good_rtr][..]),
        "LL11-2: asymmetric first-hop Route Record must not overwrite working primary route"
    );

    // LL11-1: Evict good_rtr via missed Link Status ticks -> routes relaying through it are invalidated!
    let mut t = 1_000u64;
    for _ in 0..8 {
        t += LINK_STATUS_PERIOD_US + 2_000_000;
        host.tick_link_status(t);
    }
    assert!(host.neighbors().get(good_rtr).is_none());
    assert!(
        host.source_routes()
            .get_relays(leaf)
            .is_none_or(|r| !r.contains(&good_rtr)),
        "LL11-1: evicting dead router must invalidate source routes relaying through it"
    );

    // LL11-2: NeighborTable::fill_link_status_entries ranks bidirectional routers ahead of outgoing_cost==0.
    let mut nt = NeighborTable::new();
    // Insert 20 bidirectional routers (cost 5, lqi 100) + 2 asymmetric routers (cost 1, lqi 255).
    for i in 0..20u16 {
        nt.upsert(NeighborEntry {
            short_addr: 0x1000 + i,
            ext_addr: None,
            device_type: DeviceType::Router,
            incoming_cost: 5,
            outgoing_cost: 1,
            age: 0,
            lqi: 100,
            last_seen_us: 1_000,
        });
    }
    for i in 0..2u16 {
        nt.upsert(NeighborEntry {
            short_addr: 0x0100 + i,
            ext_addr: None,
            device_type: DeviceType::Router,
            incoming_cost: 1,
            outgoing_cost: 0,
            age: 0,
            lqi: 255,
            last_seen_us: 1_000,
        });
    }
    let mut out = [LinkStatusEntry {
        neighbor_addr: 0,
        incoming_cost: 0,
        outgoing_cost: 0,
    }; LINK_STATUS_MAX_ENTRIES];
    let n = nt.fill_link_status_entries(&mut out);
    assert_eq!(n, LINK_STATUS_MAX_ENTRIES);
    assert!(
        out[..n].iter().all(|e| e.outgoing_cost > 0),
        "LL11-2: bidirectional routers must rank ahead of asymmetric (outgoing_cost == 0) routers"
    );
}

/// LL9-2 / LL10-1: `enqueue_unicast_with_skip_routing` bypasses `source_routes` for direct 1-hop TX.
#[test]
fn ll9_2_skip_routing_bypasses_source_routes() {
    let mut host = make_host();
    let dst = 0x4400u16;
    host.seed_source_route(dst, &[0x2001], 1_000);
    assert!(host
        .enqueue_unicast_with_skip_routing(
            dst,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            false,
            true,
            1,
            vec![0x11, 1, 0x01],
        )
        .is_some());
    let frames = host.tick(10_000);
    assert_eq!(frames.len(), 1);
    let sp = decode_spinel_frame(&frames[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    assert_eq!(
        mac.prefix.dst_addr,
        Addr::Short(dst),
        "LL9-2: skip_routing must transmit directly to dst_addr, bypassing relay 0x2001"
    );
    let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, None).unwrap();
    assert!(!dec.header.frame_ctrl.source_route);
}
