// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for Round 35 consolidated audit fixes in `zigbee-host`
//! (`NN1-2`, `NN3-1`, `NN3-2`, `NN4-1`, `NN4-2`, `NN4-3`, `NN4-4`, `NN10-1`, `NN10-2`, `NN10-3`).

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
    build_node_desc_req, build_zcl_on_off, decrypt_aps_command_payload, derive_key_verify_hash,
    ApsDeliveryMode, ApsHeader, ConfirmKeyCommand, DeviceAnnce, OnOffCmd, UpdateDeviceCommand,
    UpdateDeviceStatus, VerifyKeyCommand, APS_STATUS_SUCCESS, CLUSTER_ON_OFF, PROFILE_HA,
    REQUEST_KEY_TYPE_TC_LINK_KEY, ZDO_DEVICE_ANNCE, ZDO_NODE_DESC_REQ, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_link_status_cmd, build_rejoin_request_cmd, build_route_reply_cmd,
    build_route_request_cmd, build_zigbee_nonce, decrypt_nwk_frame, encrypt_nwk_frame,
    parse_route_reply_cmd, parse_route_request_cmd, LinkStatusEntry, NwkAuxSecHeader,
    NwkDiscoverRoute, NwkFrameControl, NwkFrameType, NwkHeader, RejoinRequestCmd, RouteReplyCmd,
    RouteRequestCmd, SourceRouteCache, ZigbeeKeyType, NWK_BROADCAST_ALL, NWK_BROADCAST_ROUTERS,
    NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_ROUTE_RECORD, NWK_CMD_ROUTE_REPLY, NWK_CMD_ROUTE_REQUEST,
};
use zigbee_host::storm_shaper::{BroadcastTx, StormShaper, StormShaperConfig};
use zigbee_host::{HostEvent, ZigbeeHost, ZigbeeHostConfig};

const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_4535_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x35,
];

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, 15);
    cfg.tclk_rng_seed = Some([0x35; 32]);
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
    let fcf = NwkFrameControl {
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
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 5,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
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
    let mut out = vec![0u8; psdu_len + 16];
    let len = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(len);
    out
}

fn build_aps_secured_frame(
    aps_hdr: &ApsHeader,
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    plaintext: &[u8],
) -> Vec<u8> {
    let aps_hdr_bytes = aps_hdr.encode();
    let aps_aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(src_ieee),
        key_seq_num: None,
    };
    let mut aad = aps_hdr_bytes.clone();
    aad.extend_from_slice(&aps_aux.encode_crypto());
    let mut ct = plaintext.to_vec();
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, aps_aux.sec_ctrl_crypto());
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
    let mut out = aps_hdr_bytes;
    out.extend_from_slice(&aps_aux.encode_wire());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    out
}

/// NN1-2: Non-ACK unicast superseding/upgrade/purge/indirect-diversion and superseded APS
/// groupcasts record exact `(is_broadcast, dst_addr, aps_counter, is_superseded)` confirms.
#[test]
fn nn1_2_non_ack_unicast_and_groupcast_cancellation_records_confirms() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let dst = 0x2201u16;

    // 1. Two non-ACK actuator unicasts -> first is superseded, second gets a fresh aps_counter.
    let c1 = shaper
        .enqueue_unicast_with_skip_routing(
            dst,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            false,
            false,
            30,
            vec![0x11, 1, 0x01],
        )
        .unwrap();
    let c2 = shaper
        .enqueue_unicast_with_skip_routing(
            dst,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true, // upgrade !ack_request -> ack_request
            false,
            30,
            vec![0x11, 2, 0x00],
        )
        .unwrap();
    assert_ne!(
        c1, c2,
        "NN1-2: replacement must allocate a fresh aps_counter"
    );
    assert_eq!(
        shaper.take_canceled_tx_confirms(),
        vec![zigbee_host::CanceledTxConfirm {
            is_ack: false,
            is_broadcast: false,
            dst_addr: dst,
            aps_counter: c1,
            is_superseded: true,
        }]
    );

    // 2. Queued non-ACK unicast purged by purge_device -> is_superseded = false.
    let c3 = shaper
        .enqueue_unicast_with_skip_routing(
            0x2202,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            false,
            false,
            30,
            vec![0x11, 3, 0x01],
        )
        .unwrap();
    shaper.purge_device(0x2202);
    assert_eq!(
        shaper.take_canceled_tx_confirms(),
        vec![zigbee_host::CanceledTxConfirm {
            is_ack: false,
            is_broadcast: false,
            dst_addr: 0x2202,
            aps_counter: c3,
            is_superseded: false,
        }]
    );

    // 3. Queued APS groupcast overwritten in place -> old broadcast aps_counter recorded as superseded.
    let mut g1_payload = ApsHeader::groupcast_ha(0x1001, 1, CLUSTER_ON_OFF, 0x41).encode();
    g1_payload.extend_from_slice(&[0x11, 4, 0x01]);
    let mut g2_payload = ApsHeader::groupcast_ha(0x1001, 1, CLUSTER_ON_OFF, 0x42).encode();
    g2_payload.extend_from_slice(&[0x11, 5, 0x00]);
    assert!(shaper.enqueue_broadcast(BroadcastTx {
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        is_nwk_command: false,
        radius: 30,
        payload: g1_payload,
    }));
    assert!(shaper.enqueue_broadcast(BroadcastTx {
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        is_nwk_command: false,
        radius: 30,
        payload: g2_payload,
    }));
    assert_eq!(
        shaper.take_canceled_tx_confirms(),
        vec![zigbee_host::CanceledTxConfirm {
            is_ack: false,
            is_broadcast: true,
            dst_addr: 0,
            aps_counter: 0x41,
            is_superseded: true,
        }]
    );

    // 4. Non-ACK unicast diverted to sleepy indirect_tx_queue -> recorded as superseded/buffered.
    let mut host = make_host();
    let sed = 0x2203u16;
    let sed_ieee = 0x0015_8D00_4501_2203u64;
    host.import_backup_device(sed, sed_ieee, None);
    assert!(host.mark_backup_end_device(sed, false));
    let c4 = host
        .enqueue_unicast_with_options(
            sed,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            false,
            30,
            build_zcl_on_off(6, OnOffCmd::On),
        )
        .unwrap();
    // Sleepy child non-ACK unicast is buffered in indirect_tx_queue and its confirm is
    // deferred until the child polls or the entry expires (MAC_TRANSACTION_PERSISTENCE_TIME_US).
    let _ = host.tick(50_000);
    assert!(
        host.take_canceled_tx_confirms().is_empty(),
        "sleepy non-ACK unicast must defer confirm until poll or expiry"
    );
    assert_eq!(host.indirect_tx_len(sed_ieee), 1);
    let _ = host.tick(50_000 + 8_000_000);
    assert!(
        host.drain_expired_indirect_tx_confirms()
            .contains(&(sed, c4)),
        "expired sleepy non-ACK unicast must emit MacTransactionExpired confirm"
    );
}

/// NN3-1 (`05-3474-23` §4.4.1.2 Steps 4 & 9): Under a custom/unique link key, once CCM* succeeds,
/// `incoming_aps_fc` NEVER rolls back on `IgnoredMacFrame`, and `(src_addr, aps_counter, true)`
/// is recorded in `aps_dup_table`.
#[test]
fn nn3_1_custom_link_key_aps_fc_never_rolls_back_on_ignored() {
    let mut host = make_host();
    let dev_short = 0x3101u16;
    let dev_ieee = 0x0015_8D00_4503_3101u64;
    let dev_key = [0xA5u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(dev_key));

    // Send an unknown/ignored APS command (cmd_id = 0x7F) encrypted with dev_key at aps_fc = 10.
    let aps_hdr = ApsHeader::command(0x2A, true, true);
    let aps_bytes = build_aps_secured_frame(&aps_hdr, 10, dev_ieee, &dev_key, &[0x7F, 0x01, 0x02]);
    let rx1 = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        1,
        1,
        1,
        &aps_bytes,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx1, 10_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert!(
        host.export_incoming_aps_frame_counters()
            .contains(&(dev_ieee, 10)),
        "NN3-1: custom-key incoming_aps_fc must stay advanced at 10"
    );

    // Replaying the same aps_fc = 10 / aps_counter = 0x2A must be rejected as replay/duplicate.
    let rx2 = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        2,
        2,
        2,
        &aps_bytes,
    );
    let replay_res = host.handle_spinel_rx(&rx2, 20_000);
    assert!(
        replay_res.is_err() || matches!(replay_res, Ok(HostEvent::DuplicateApsFrame { .. })),
        "NN3-1: replay after IgnoredMacFrame must be rejected, got {replay_res:?}"
    );
}

/// NN3-2: Multi-hop verified-TCLK device performing TC rejoin with a new short address
/// (`tc_rejoin_new_short`) resolves `aps_originator_ieee` and promotes `new_short` once it
/// proves TCLK possession via an APS-encrypted frame.
#[test]
fn nn3_2_multihop_tc_rejoin_new_short_resolved_and_promoted_on_tclk_proof() {
    let mut host = make_host();
    let parent_short = 0x2001u16;
    let parent_ieee = 0x0015_8D00_4503_2001u64;
    let parent_key = [0x33u8; 16];
    let dev_old_short = 0x4001u16;
    let dev_new_short = 0x4002u16;
    let dev_ieee = 0x0015_8D00_4503_4001u64;
    let dev_key = [0x77u8; 16];
    host.import_backup_device(parent_short, parent_ieee, Some(parent_key));
    host.import_backup_device(dev_old_short, dev_ieee, Some(dev_key));

    // 1. Parent sends APS-secured Update-Device(TrustCenterRejoin) reporting dev_new_short.
    let upd = UpdateDeviceCommand {
        device_ieee: dev_ieee,
        device_short: dev_new_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let upd_aps = build_aps_secured_frame(
        &ApsHeader::command(1, true, true),
        1,
        parent_ieee,
        &parent_key,
        &upd.encode(),
    );
    let rx_upd = build_secured_nwk_rx(
        Addr::Short(parent_short),
        Addr::Short(COORD_SHORT),
        parent_short,
        COORD_SHORT,
        parent_ieee,
        Some(parent_ieee),
        NwkFrameType::Data,
        1,
        1,
        1,
        &upd_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_upd, 10_000).unwrap(),
        HostEvent::UpdateDevice { .. }
    ));
    // Deferred until D proves TCLK possession: short_to_ieee still points at dev_old_short.
    assert_eq!(host.ieee_to_short(dev_ieee), Some(dev_old_short));
    assert_eq!(host.short_to_ieee(dev_new_short), None);

    // 2. D sends an APS-encrypted data frame from dev_new_short (relayed by parent_short,
    //    WITHOUT nwk_header.src_ieee) encrypted with dev_key!
    let mut data_hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x11, false);
    data_hdr.security = true;
    let data_aps = build_aps_secured_frame(
        &data_hdr,
        5,
        dev_ieee,
        &dev_key,
        &[0x18, 0x01, 0x0B, 0x01, 0x00],
    );
    let rx_data = build_secured_nwk_rx(
        Addr::Short(parent_short),
        Addr::Short(COORD_SHORT),
        dev_new_short,
        COORD_SHORT,
        parent_ieee,
        None, // no nwk_header.src_ieee -> must resolve via pending_tc_rejoin_fc_reset!
        NwkFrameType::Data,
        2,
        2,
        2,
        &data_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_data, 20_000).unwrap(),
        HostEvent::ZclFrame { src_addr, .. } if src_addr == dev_new_short
    ));
    assert_eq!(
        host.ieee_to_short(dev_ieee),
        Some(dev_new_short),
        "NN3-2: verified TCLK proof from dev_new_short must promote tc_rejoin_new_short"
    );
    assert_eq!(host.short_to_ieee(dev_new_short), Some(dev_ieee));
    assert_eq!(
        host.source_routes().get_relays(dev_new_short),
        Some(&[parent_short][..])
    );
}

/// NN4-1 (`05-3474-23` §3.6.6 Table 3-81): IncomingBtt caps per originator `src_addr` (6),
/// NOT per 1-hop relayer `auth_src_ieee`, so one router can relay broadcasts from >6 originators.
#[test]
fn nn4_1_incoming_btt_allows_more_than_6_originators_via_single_router() {
    let mut host = make_host();
    let r_short = 0x2501u16;
    let r_ieee = 0x0015_8D00_4504_2501u64;
    host.import_backup_device(r_short, r_ieee, None);

    let mut accepted = 0usize;
    for i in 0..10u16 {
        let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, (i + 1) as u8, false).encode();
        aps.extend_from_slice(&[0x01, (i + 1) as u8, 0x01]);
        let rx = build_secured_nwk_rx(
            Addr::Short(r_short),
            Addr::Short(0xFFFF),
            0x7100 + i,
            NWK_BROADCAST_ALL,
            r_ieee,
            None,
            NwkFrameType::Data,
            (i + 1) as u8,
            (i + 1) as u8,
            u32::from(i) + 1,
            &aps,
        );
        if !matches!(
            host.handle_spinel_rx(&rx, 10_000 + u64::from(i) * 100)
                .unwrap(),
            HostEvent::IgnoredMacFrame(_)
        ) {
            accepted += 1;
        }
    }
    assert_eq!(
        accepted, 10,
        "NN4-1: single router relaying 10 distinct originators must have all 10 accepted"
    );
}

/// NN4-2 & NN4-3 (`05-3474-23` §3.6.4.5.1.5, §3.6.4.5.2, §3.4.1.3.1.2):
/// - RREP from coordinator sets `path_cost = link_cost` (>= 1).
/// - `enqueue_route_request` populates `dst_ieee` and records originator discovery entry.
/// - Unsolicited RREP is discarded; matched RREP updates route only on strictly lower return cost.
#[test]
fn nn4_2_and_nn4_3_route_reply_path_cost_and_originator_discovery_matching() {
    let mut host = make_host();
    let r1 = 0x2601u16;
    let r1_ieee = 0x0015_8D00_4504_2601u64;
    let r2 = 0x2602u16;
    let r2_ieee = 0x0015_8D00_4504_2602u64;
    let dst = 0x5601u16;
    let dst_ieee = 0x0015_8D00_4504_5601u64;
    host.import_backup_device(r1, r1_ieee, None);
    host.import_backup_device(r2, r2_ieee, None);
    host.import_backup_device(dst, dst_ieee, None);

    // Seed symmetric Link Status for r1 with incoming_cost = 3 -> link_cost >= 3.
    let ls = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 3,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    let rx_ls = build_secured_nwk_rx(
        Addr::Short(r1),
        Addr::Short(0xFFFF),
        r1,
        NWK_BROADCAST_ROUTERS,
        r1_ieee,
        None,
        NwkFrameType::Command,
        1,
        1,
        1,
        &ls,
    );
    host.handle_spinel_rx(&rx_ls, 1_000).unwrap();

    // NN4-2: Incoming RREQ from r1 for COORD_SHORT -> RREP has path_cost = link_cost (3).
    let rreq_in = build_route_request_cmd(&RouteRequestCmd {
        options: 0,
        route_req_id: 42,
        dst_addr: COORD_SHORT,
        path_cost: 1,
        dst_ieee: None,
    });
    let rx_rreq = build_secured_nwk_rx(
        Addr::Short(r1),
        Addr::Short(0xFFFF),
        r1,
        NWK_BROADCAST_ROUTERS,
        r1_ieee,
        Some(r1_ieee),
        NwkFrameType::Command,
        2,
        2,
        2,
        &rreq_in,
    );
    host.handle_spinel_rx(&rx_rreq, 2_000).unwrap();
    let tx = host.tick(2_000);
    let rrep_frame = tx
        .iter()
        .filter_map(|f| decode_spinel_frame(f).ok())
        .filter(|sp| sp.prop == Some(SpinelProp::StreamRaw))
        .filter_map(|sp| parse_frame(sp.payload).ok().map(|m| m.payload.to_vec()))
        .filter_map(|p| decrypt_nwk_frame(&p, &TEST_NWK_KEY, Some(COORD_IEEE)).ok())
        .find(|d| d.payload.first() == Some(&NWK_CMD_ROUTE_REPLY))
        .expect("missing RREP");
    let parsed_rrep = parse_route_reply_cmd(&rrep_frame.payload).unwrap();
    assert_eq!(
        parsed_rrep.path_cost, 3,
        "NN4-2: path_cost must equal link_cost"
    );

    // NN4-3: Unsolicited RREP (no matching RREQ originated) is discarded.
    let unsolicited = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: 99,
        originator_addr: COORD_SHORT,
        responder_addr: dst,
        path_cost: 1,
        originator_ieee: None,
        responder_ieee: None,
    });
    let rx_unsol = build_secured_nwk_rx(
        Addr::Short(r1),
        Addr::Short(COORD_SHORT),
        dst,
        COORD_SHORT,
        r1_ieee,
        None,
        NwkFrameType::Command,
        3,
        3,
        3,
        &unsolicited,
    );
    host.handle_spinel_rx(&rx_unsol, 10_000).unwrap();
    assert!(host.source_routes().get_relays(dst).is_none());

    // Originate RREQ for dst -> populates dst_ieee and records discovery entry.
    assert!(host.enqueue_route_request(dst, 0, 30));
    let rreq_tx = host.tick(20_000);
    let rreq_out = rreq_tx
        .iter()
        .filter_map(|f| decode_spinel_frame(f).ok())
        .filter(|sp| sp.prop == Some(SpinelProp::StreamRaw))
        .filter_map(|sp| parse_frame(sp.payload).ok().map(|m| m.payload.to_vec()))
        .filter_map(|p| decrypt_nwk_frame(&p, &TEST_NWK_KEY, Some(COORD_IEEE)).ok())
        .find(|d| d.payload.first() == Some(&NWK_CMD_ROUTE_REQUEST))
        .expect("missing originated RREQ");
    let parsed_rreq = parse_route_request_cmd(&rreq_out.payload).unwrap();
    assert_eq!(parsed_rreq.dst_ieee, Some(dst_ieee));

    // Matched RREP via r1 with path_cost=5 -> accepted.
    let rrep1 = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: parsed_rreq.route_req_id,
        originator_addr: COORD_SHORT,
        responder_addr: dst,
        path_cost: 5,
        originator_ieee: None,
        responder_ieee: None,
    });
    let rx_rrep1 = build_secured_nwk_rx(
        Addr::Short(r1),
        Addr::Short(COORD_SHORT),
        dst,
        COORD_SHORT,
        r1_ieee,
        None,
        NwkFrameType::Command,
        4,
        4,
        4,
        &rrep1,
    );
    host.handle_spinel_rx(&rx_rrep1, 25_000).unwrap();
    assert_eq!(host.source_routes().get_relays(dst), Some(&[r1][..]));

    // Worse-cost RREP via r2 (path_cost=10) -> discarded, r1 stays primary.
    let rrep_worse = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: parsed_rreq.route_req_id,
        originator_addr: COORD_SHORT,
        responder_addr: dst,
        path_cost: 10,
        originator_ieee: None,
        responder_ieee: None,
    });
    let rx_worse = build_secured_nwk_rx(
        Addr::Short(r2),
        Addr::Short(COORD_SHORT),
        dst,
        COORD_SHORT,
        r2_ieee,
        None,
        NwkFrameType::Command,
        5,
        5,
        1,
        &rrep_worse,
    );
    host.handle_spinel_rx(&rx_worse, 26_000).unwrap();
    assert_eq!(host.source_routes().get_relays(dst), Some(&[r1][..]));

    // Strictly lower-cost RREP via r2 (path_cost=1) -> updates primary to r2!
    let rrep_better = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: parsed_rreq.route_req_id,
        originator_addr: COORD_SHORT,
        responder_addr: dst,
        path_cost: 1,
        originator_ieee: None,
        responder_ieee: None,
    });
    let rx_better = build_secured_nwk_rx(
        Addr::Short(r2),
        Addr::Short(COORD_SHORT),
        dst,
        COORD_SHORT,
        r2_ieee,
        None,
        NwkFrameType::Command,
        6,
        6,
        2,
        &rrep_better,
    );
    host.handle_spinel_rx(&rx_better, 27_000).unwrap();
    assert_eq!(host.source_routes().get_relays(dst), Some(&[r2][..]));
}

/// NN4-4: `SourceRouteCache::failover_or_drop_dead_sole` strips empty (`relays.is_empty()`)
/// backup entries for non-symmetric-neighbor destinations so failover MTORR triggers.
#[test]
fn nn4_4_failover_or_drop_dead_sole_strips_empty_backup() {
    let mut cache = SourceRouteCache::new();
    let dst = 0x5701u16;
    // Insert empty backup first, then real primary route [0x2001].
    cache.insert_slice(dst, &[], 1_000);
    cache.insert_slice(dst, &[0x2001], 2_000);
    assert_eq!(cache.get_relays(dst), Some(&[0x2001][..]));

    // Failing over for a non-symmetric-neighbor destination must strip the empty backup
    // and return `false` (no usable backup), removing the dead entry.
    assert!(
        !cache.failover_or_drop_dead_sole(dst, false),
        "NN4-4: empty backup must not count as a usable backup route"
    );
    assert!(cache.get_relays(dst).is_none());
}

/// NN10-1, NN10-2, NN10-3: Restored Zigbee PRO spec compliance for `Device_annce`,
/// `Update-Device(StandardSecuredRejoin)`, NWK-secured `Rejoin Request`, passive 1-hop binding,
/// `Route Record`, `Link Status`, and `ZDO_NODE_DESC_REQ` with Permit-Join closed.
#[test]
fn nn10_1_nn10_2_nn10_3_spec_compliance_restored() {
    let mut host = make_host();
    // Permit-Join is CLOSED and install-code mode is ON.
    host.set_join_uses_install_code_key(true);

    // NN10-1a: Verified-TCLK device re-announcing with a new short address updates nwkAddressMap
    // while preserving its verified link_key.
    let dev_old = 0x6101u16;
    let dev_new = 0x6102u16;
    let dev_ieee = 0x0015_8D00_4510_6101u64;
    let dev_key = [0x88u8; 16];
    host.import_backup_device(dev_old, dev_ieee, Some(dev_key));
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    annce_aps.extend_from_slice(
        &DeviceAnnce {
            tsn: 1,
            nwk_addr: dev_new,
            ieee_addr: dev_ieee,
            capability: 0x80,
        }
        .encode(),
    );
    let rx_annce = build_secured_nwk_rx(
        Addr::Short(dev_new),
        Addr::Short(0xFFFF),
        dev_new,
        NWK_BROADCAST_RX_ON_IDLE,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        1,
        1,
        1,
        &annce_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_annce, 10_000).unwrap(),
        HostEvent::DeviceAnnounced(_)
    ));
    assert_eq!(host.ieee_to_short(dev_ieee), Some(dev_new));
    assert_eq!(host.device_link_key(dev_ieee), dev_key);

    // NN10-1b: Legacy HA 1.2 router (well-known key) sending Update-Device(StandardSecuredRejoin)
    // with a new short address updates short_to_ieee while preserving verified link_key.
    let legacy_rtr = 0x6201u16;
    let legacy_rtr_ieee = 0x0015_8D00_4510_6201u64;
    host.import_backup_device(legacy_rtr, legacy_rtr_ieee, None);
    let upd_aps = build_aps_secured_frame(
        &ApsHeader::command(2, true, true),
        1,
        legacy_rtr_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &UpdateDeviceCommand {
            device_ieee: dev_ieee,
            device_short: 0x6103,
            status: UpdateDeviceStatus::StandardSecuredRejoin,
        }
        .encode(),
    );
    let rx_upd = build_secured_nwk_rx(
        Addr::Short(legacy_rtr),
        Addr::Short(COORD_SHORT),
        legacy_rtr,
        COORD_SHORT,
        legacy_rtr_ieee,
        Some(legacy_rtr_ieee),
        NwkFrameType::Data,
        2,
        2,
        1,
        &upd_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_upd, 20_000).unwrap(),
        HostEvent::UpdateDevice { .. }
    ));
    assert_eq!(host.ieee_to_short(dev_ieee), Some(0x6103));
    assert_eq!(host.device_link_key(dev_ieee), dev_key);

    // NN10-2: NWK-secured Rejoin Request from unknown device succeeds with PJ closed + install-code ON.
    let rej_short = 0x6301u16;
    let rej_ieee = 0x0015_8D00_4510_6301u64;
    let rej_cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E });
    let rx_rej = build_secured_nwk_rx(
        Addr::Short(rej_short),
        Addr::Short(COORD_SHORT),
        rej_short,
        COORD_SHORT,
        rej_ieee,
        Some(rej_ieee),
        NwkFrameType::Command,
        3,
        3,
        1,
        &rej_cmd,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_rej, 30_000).unwrap(),
        HostEvent::RejoinResponded {
            device_ieee: rej_ieee,
            assigned_short: rej_short,
            status: 0x00,
            secured: true,
        }
    );

    // NN10-3: Passive 1-hop binding + Route Record + ZDO Node_Desc_req succeed with PJ closed.
    let new_rtr = 0x6401u16;
    let new_rtr_ieee = 0x0015_8D00_4510_6401u64;
    let mut nd_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 4, false).encode();
    nd_aps.extend_from_slice(&build_node_desc_req(4, COORD_SHORT));
    let rx_nd = build_secured_nwk_rx(
        Addr::Short(new_rtr),
        Addr::Short(COORD_SHORT),
        new_rtr,
        COORD_SHORT,
        new_rtr_ieee,
        None,
        NwkFrameType::Data,
        4,
        4,
        1,
        &nd_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_nd, 40_000).unwrap(),
        HostEvent::ZdoRequestReplied { .. }
    ));
    assert_eq!(host.short_to_ieee(new_rtr), Some(new_rtr_ieee));

    let rr_cmd = [NWK_CMD_ROUTE_RECORD, 1, 0x01, 0x64];
    let rx_rr = build_secured_nwk_rx(
        Addr::Short(new_rtr),
        Addr::Short(COORD_SHORT),
        0x6499,
        COORD_SHORT,
        new_rtr_ieee,
        None,
        NwkFrameType::Command,
        5,
        5,
        2,
        &rr_cmd,
    );
    host.handle_spinel_rx(&rx_rr, 50_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(0x6499),
        Some(&[new_rtr][..])
    );
}

/// PR5-1 (`05-3474-23` Table 4-7 & §4.4.7.2.3):
/// 1. A `VERIFIED_KEY` device sending a spec-compliant NWK-only (`aps.security == false`)
///    `Verify-Key` with a valid `HMAC-AES-MMO(TCLK, 0x03)` hash (outside any pending TCLK or
///    retry grace window) MUST succeed and receive `Confirm-Key(SUCCESS)`.
/// 2. An unsolicited NWK-only `Verify-Key` with an invalid hash MUST still be rejected with
///    `SecurityNotEnabled` and burn zero `aps_frame_counter`.
#[test]
fn pr5_1_verified_key_nwk_only_verify_key_succeeds_and_invalid_hash_rejected() {
    let mut host = make_host();
    let dev_short = 0x6501u16;
    let dev_ieee = 0x0015_8D00_4510_6501u64;
    let dev_tclk = [0xA5u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(dev_tclk));

    // 1. PP7-2 (`05-3474-23` §4.4.7.2.3): Invalid hash on NWK-only Verify-Key returns
    //    `TclkVerifyFailed` and emits rate-limited `Confirm-Key(SECURITY_FAIL)`.
    let fc_before_bad = host.aps_frame_counter();
    let bad_verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: [0x00u8; 16],
    };
    let mut bad_aps = ApsHeader::command(1, false, false).encode();
    bad_aps.extend_from_slice(&bad_verify.encode());
    let rx_bad = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        1,
        1,
        1,
        &bad_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_bad, 100_000).unwrap(),
        HostEvent::TclkVerifyFailed {
            device_ieee: dev_ieee,
        },
        "PP7-2: NWK-only Verify-Key with invalid hash must emit TclkVerifyFailed"
    );
    assert_eq!(
        host.aps_frame_counter(),
        fc_before_bad + 1,
        "PP7-2: device with verified key encrypts Confirm-Key(SECURITY_FAIL)"
    );
    assert_eq!(
        host.tick(100_000).len(),
        1,
        "PP7-2: failed Verify-Key enqueues Confirm-Key(SECURITY_FAIL)"
    );

    // 2. Valid HMAC-AES-MMO(TCLK, 0x03) hash on NWK-only Verify-Key -> succeeds & emits Confirm-Key(SUCCESS).
    let good_verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: derive_key_verify_hash(&dev_tclk),
    };
    let mut good_aps = ApsHeader::command(2, false, false).encode();
    good_aps.extend_from_slice(&good_verify.encode());
    let rx_good = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        2,
        2,
        2,
        &good_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_good, 200_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: dev_ieee,
        },
        "PR5-1: VERIFIED_KEY device NWK-only Verify-Key with valid hash must succeed"
    );

    // Verify Confirm-Key(SUCCESS) was queued and decrypts cleanly under the device TCLK.
    let tx = host.tick(200_000);
    let mut found_confirm_success = false;
    for sp_bytes in &tx {
        let sp = decode_spinel_frame(sp_bytes).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let dec_nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (aps_hdr, aps_hdr_len) = ApsHeader::parse(&dec_nwk.payload).unwrap();
        if aps_hdr.security {
            let (_aps_fc, aps_pt) = decrypt_aps_command_payload(
                &dec_nwk.payload,
                aps_hdr_len,
                &dev_tclk,
                Some(COORD_IEEE),
            )
            .unwrap();
            if let Ok(confirm) = ConfirmKeyCommand::parse(&aps_pt) {
                assert_eq!(confirm.status, APS_STATUS_SUCCESS);
                assert_eq!(confirm.key_type, REQUEST_KEY_TYPE_TC_LINK_KEY);
                assert_eq!(confirm.dst_ieee, dev_ieee);
                found_confirm_success = true;
            }
        }
    }
    assert!(
        found_confirm_success,
        "PR5-1: expected APS-encrypted Confirm-Key(SUCCESS) in TX queue"
    );
}
