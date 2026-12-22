// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for Audit Wave fixes:
//! - `ZH-01`: Multi-frame Link Status (>20 routers, sorted ascending, `first_frame`/`last_frame`)
//! - `ZH-03`: Direct FFD `Transport-Key(NWK)` 60 ms delay + bounded 2× retry cleared on first NWK RX
//! - `ZH-04`: Multi-hop TC Rejoin `incoming_nwk_fc` one-shot reset for verified-TCLK devices on relayed `Device_annce`
//! - `W4-05`: `NWK_STATUS` `0x07`/`0x08`/`0x09` target-address parsing & route failover
//! - `W5-08`: `cancel_in_flight_unicast` clears RCP `MacSrcMatch` when indirect queue empties
//! - `W5-09`: `init_spinel_frames` clears `MacSrcMatchShortEntries`/`MacSrcMatchExtEntries` before enabling
//! - `W5-10`: `Simple_Desc_rsp` truncates cluster lists to fit `max_unicast_payload_len(src).min(88)`
//! - `W6-01`: `send_aps_encrypted_unicast` ACK tracking, bounded 2× retry, `on_aps_enc_ack`, and `aps_tx_failures`

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    ApsDeliveryMode, ApsFrameType, ApsHeader, DeviceAnnce, SimpleDescRsp, UpdateDeviceCommand,
    UpdateDeviceStatus, CLUSTER_ON_OFF, ZDO_DEVICE_ANNCE, ZDO_SIMPLE_DESC_REQ, ZDO_SIMPLE_DESC_RSP,
    ZDO_STATUS_SUCCESS,
};
use zigbee_host::host::{
    HostEvent, LocalEndpointDesc, ZigbeeHost, ZigbeeHostConfig, COORDINATOR_SHORT_ADDR,
    MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST, MAC_CMD_ASSOCIATION_RESPONSE,
    MAC_CMD_DATA_REQUEST,
};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_link_status_cmd, build_network_status_cmd,
    decrypt_nwk_frame, encrypt_nwk_frame, network_status_has_target_addr, parse_link_status_cmd,
    parse_network_status_cmd, EndDeviceTimeoutReqCmd, LinkStatusEntry, NetworkStatusCmd,
    NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl, NwkFrameType, NwkHeader, NWK_BROADCAST_ALL,
    NWK_BROADCAST_ROUTERS, NWK_CMD_LINK_STATUS, NWK_STATUS_ADDRESS_CONFLICT,
    NWK_STATUS_NETWORK_ADDRESS_UPDATE, NWK_STATUS_PAN_ID_CONFLICT_REPORT, NWK_STATUS_PAN_ID_UPDATE,
    NWK_STATUS_PARENT_LINK_FAILURE, NWK_STATUS_TARGET_ADDRESS_UNALLOCATED,
    NWK_STATUS_TARGET_DEVICE_UNAVAILABLE, NWK_STATUS_UNKNOWN_COMMAND,
};
use zigbee_host::ZIGBEE_ALLIANCE_09_KEY;

const PAN_ID: u16 = 0x1A62;
const COORD_IEEE: u64 = 0x0012_4B00_0000_0001;
const PROFILE_HA: u16 = 0x0104;
const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

fn make_host() -> ZigbeeHost {
    ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, 15))
}

fn wrap_stream_raw(psdu: &[u8]) -> Vec<u8> {
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: psdu,
    };
    let mut out = vec![0u8; psdu.len() + 16];
    let len = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(len);
    out
}

fn extract_stream_raw(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|raw| {
            let sp = decode_spinel_frame(raw).ok()?;
            (sp.prop == Some(SpinelProp::StreamRaw)).then(|| sp.payload.to_vec())
        })
        .collect()
}

fn build_mac_cmd_rx(src_addr: Addr, dst_addr: Addr, payload: &[u8], seq: u8) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let src_mode = match src_addr {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let dst_mode = match dst_addr {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let pan_comp = matches!(src_addr, Addr::Short(_));
    let len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: pan_comp,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: dst_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: src_mode,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr,
            src_pan_id: if pan_comp { None } else { Some(0xFFFF) },
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_stream_raw(&psdu[..len])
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
    nwk_fc: u32,
    nwk_seq: u8,
    mac_seq: u8,
    payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: nwk_src_ieee.is_some(),
            end_device_initiator: false,
        },
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 10,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_ieee, 0);
    let secured = encrypt_nwk_frame(&nwk_hdr, &aux, payload, &NWK_KEY).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let src_mode = match mac_src {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let dst_mode = match mac_dst {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: mac_dst != Addr::Short(0xFFFF),
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: dst_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: src_mode,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: mac_dst,
            src_pan_id: None,
            src_addr: mac_src,
            aux_security: None,
            header_ies: &[],
            payload: &secured,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_stream_raw(&psdu[..len])
}

fn register_symmetric_router_via_link_status(
    host: &mut ZigbeeHost,
    short_addr: u16,
    ieee: u64,
    seq: u8,
    now_us: u64,
) {
    host.import_backup_device(short_addr, ieee, None);
    let ls_payload = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORDINATOR_SHORT_ADDR,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    let rx = build_secured_nwk_rx(
        Addr::Short(short_addr),
        Addr::Short(0xFFFF),
        short_addr,
        NWK_BROADCAST_ROUTERS,
        ieee,
        Some(ieee),
        NwkFrameType::Command,
        1,
        seq,
        seq,
        &ls_payload,
    );
    host.handle_spinel_rx(&rx, now_us).unwrap();
}

#[test]
fn zh01_multiframe_link_status_splits_over_20_routers_sorted_with_first_last_flags() {
    let mut host = make_host();
    host.permit_join(120, 1_000);

    // Register 25 active symmetric routers in reverse order via Link Status RX.
    for i in (1u16..=25).rev() {
        let short_addr = 0x1000 + i * 0x10;
        let ieee = 0x0015_8D00_0000_0000 + u64::from(i);
        register_symmetric_router_via_link_status(
            &mut host,
            short_addr,
            ieee,
            i as u8,
            10_000 + u64::from(i) * 100,
        );
    }
    // Also associate 2 EndDevices (RFDs) -- they must NOT appear in Link Status.
    for i in 1u16..=2 {
        let ed_ieee = 0x0015_8D00_0001_0000 + u64::from(i);
        let assoc = build_mac_cmd_rx(
            Addr::Extended(ed_ieee),
            Addr::Short(COORDINATOR_SHORT_ADDR),
            &[MAC_CMD_ASSOCIATION_REQUEST, 0x80],
            100 + i as u8,
        );
        host.handle_spinel_rx(&assoc, 20_000 + u64::from(i) * 100)
            .unwrap();
    }
    let _ = host.tick(25_000);

    assert!(host.enqueue_link_status());

    // Drain the 2 broadcast frames (paced by broadcast jitter/spacing).
    let mut ls_frames = Vec::new();
    for step in 1..=12u64 {
        for psdu in extract_stream_raw(&host.tick(step * 600_000)) {
            let mac = parse_frame(&psdu).unwrap();
            if let Ok(dec) = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)) {
                if dec.payload.first() == Some(&NWK_CMD_LINK_STATUS) {
                    assert_eq!(dec.header.radius, 1);
                    ls_frames.push(parse_link_status_cmd(&dec.payload).unwrap());
                }
            }
        }
    }

    assert_eq!(
        ls_frames.len(),
        2,
        "25 active routers must emit 2 Link Status frames (20 + 5)"
    );
    let (first0, last0, entries0) = &ls_frames[0];
    let (first1, last1, entries1) = &ls_frames[1];
    assert!(
        *first0 && !*last0,
        "chunk 0 must have first=true, last=false"
    );
    assert!(
        !*first1 && *last1,
        "chunk 1 must have first=false, last=true"
    );
    assert_eq!(entries0.len(), 20);
    assert_eq!(entries1.len(), 5);

    let all_addrs: Vec<u16> = entries0
        .iter()
        .chain(entries1.iter())
        .map(|e| e.neighbor_addr)
        .collect();
    let expected: Vec<u16> = (1u16..=25).map(|i| 0x1000 + i * 0x10).collect();
    assert_eq!(
        all_addrs, expected,
        "all 25 routers must appear strictly sorted ascending by short_addr with no RFDs"
    );
}

#[test]
fn zh03_direct_ffd_transport_key_delayed_60ms_retries_twice_and_clears_on_first_nwk_frame() {
    let mut host = make_host();
    host.permit_join(120, 1_000);

    // Part A: Exhaust bounded 2× retries when FFD never responds.
    let ffd1_ieee = 0x0015_8D00_AA01_0001u64;
    let assoc1 = build_mac_cmd_rx(
        Addr::Extended(ffd1_ieee),
        Addr::Short(COORDINATOR_SHORT_ADDR),
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E], // FFD + rx_on_when_idle
        1,
    );
    let ffd1_short = match host.handle_spinel_rx(&assoc1, 10_000).unwrap() {
        HostEvent::AssociationResponded {
            device_ieee,
            assigned_short,
            status,
        } => {
            assert_eq!(device_ieee, ffd1_ieee);
            assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
            assigned_short
        }
        other => panic!("unexpected event: {other:?}"),
    };
    let aps_fc = host.next_aps_frame_counter().unwrap();
    let tk_spinel = host
        .build_transport_key_spinel(ffd1_short, ffd1_ieee, aps_fc, &ZIGBEE_ALLIANCE_09_KEY)
        .unwrap();
    host.enqueue_indirect_or_immediate_for_ieee(ffd1_ieee, ffd1_short, tk_spinel, 10_100);
    let _ = host.tick(10_100);

    // FFD polls at t = 20_000 -> ONLY Association Response emitted at 0 ms.
    let poll1 = build_mac_cmd_rx(
        Addr::Extended(ffd1_ieee),
        Addr::Short(COORDINATOR_SHORT_ADDR),
        &[MAC_CMD_DATA_REQUEST],
        2,
    );
    host.handle_spinel_rx(&poll1, 20_000).unwrap();
    let at_0ms = extract_stream_raw(&host.tick(20_000));
    assert_eq!(
        at_0ms.len(),
        1,
        "only Association Response should be sent at 0 ms"
    );
    let mac_assoc = parse_frame(&at_0ms[0]).unwrap();
    assert_eq!(mac_assoc.payload[0], MAC_CMD_ASSOCIATION_RESPONSE);
    assert!(!mac_assoc.prefix.fcf.frame_pending);

    // At +59 ms: still delayed.
    assert!(extract_stream_raw(&host.tick(79_000)).is_empty());

    // At +60 ms (t = 80_000): initial delayed Transport-Key(NWK) emitted!
    let at_60ms = extract_stream_raw(&host.tick(80_000));
    assert_eq!(at_60ms.len(), 1);
    let dsn0 = parse_frame(&at_60ms[0]).unwrap().prefix.seq_num;

    // Retry #1 at +500 ms (t = 580_000) with fresh MAC DSN.
    assert!(extract_stream_raw(&host.tick(579_000)).is_empty());
    let retry1 = extract_stream_raw(&host.tick(580_000));
    assert_eq!(retry1.len(), 1);
    let dsn1 = parse_frame(&retry1[0]).unwrap().prefix.seq_num;
    assert_ne!(dsn0, dsn1, "retry #1 should bump MAC DSN");

    // Retry #2 at +1000 ms (t = 1_080_000).
    let retry2 = extract_stream_raw(&host.tick(1_080_000));
    assert_eq!(retry2.len(), 1);

    // Bounded at 2× retries: no 4th TX at +1500 ms or later.
    assert!(extract_stream_raw(&host.tick(1_580_000)).is_empty());
    assert!(extract_stream_raw(&host.tick(3_000_000)).is_empty());

    // Part B: First authenticated NWK frame from FFD clears pending retries immediately.
    let ffd2_ieee = 0x0015_8D00_AA01_0002u64;
    let assoc2 = build_mac_cmd_rx(
        Addr::Extended(ffd2_ieee),
        Addr::Short(COORDINATOR_SHORT_ADDR),
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
        3,
    );
    let ffd2_short = match host.handle_spinel_rx(&assoc2, 4_000_000).unwrap() {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("unexpected event: {other:?}"),
    };
    let aps_fc2 = host.next_aps_frame_counter().unwrap();
    let tk2 = host
        .build_transport_key_spinel(ffd2_short, ffd2_ieee, aps_fc2, &ZIGBEE_ALLIANCE_09_KEY)
        .unwrap();
    host.enqueue_indirect_or_immediate_for_ieee(ffd2_ieee, ffd2_short, tk2, 4_000_100);
    let _ = host.tick(4_000_100);

    let poll2 = build_mac_cmd_rx(
        Addr::Extended(ffd2_ieee),
        Addr::Short(COORDINATOR_SHORT_ADDR),
        &[MAC_CMD_DATA_REQUEST],
        4,
    );
    host.handle_spinel_rx(&poll2, 4_010_000).unwrap();
    let _ = host.tick(4_010_000); // Association Response
    assert_eq!(extract_stream_raw(&host.tick(4_070_000)).len(), 1); // Initial delayed TK

    // FFD2 emits its first authenticated NWK frame (Device_annce).
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: ffd2_short,
        ieee_addr: ffd2_ieee,
        capability: 0x8E,
    };
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    aps.extend_from_slice(&annce.encode());
    let annce_rx = build_secured_nwk_rx(
        Addr::Short(ffd2_short),
        Addr::Short(0xFFFF),
        ffd2_short,
        NWK_BROADCAST_ALL,
        ffd2_ieee,
        Some(ffd2_ieee),
        NwkFrameType::Data,
        1,
        1,
        5,
        &aps,
    );
    host.handle_spinel_rx(&annce_rx, 4_100_000).unwrap();

    // Advance past retry interval -> NO Transport-Key retries to ffd2_ieee emitted!
    for ts in [4_300_000u64, 4_700_000, 5_500_000] {
        for psdu in extract_stream_raw(&host.tick(ts)) {
            let mac = parse_frame(&psdu).unwrap();
            assert_ne!(
                mac.prefix.dst_addr,
                Addr::Extended(ffd2_ieee),
                "first NWK frame from FFD2 must cancel pending Transport-Key retries"
            );
        }
    }
}

#[test]
fn zh04_multihop_tc_rejoin_verified_tclk_resets_incoming_nwk_fc_on_relayed_device_annce() {
    let mut host = make_host();
    let router_short = 0x2001u16;
    let router_ieee = 0x0015_8D00_2001_0001u64;
    let router_tclk = [0xAAu8; 16];
    let child_old_short = 0x4001u16;
    let child_new_short = 0x4002u16;
    let child_ieee = 0x0015_8D00_4001_0001u64;
    let child_tclk = [0xBBu8; 16];

    host.import_backup_device(router_short, router_ieee, Some(router_tclk));
    host.import_backup_device(child_old_short, child_ieee, Some(child_tclk));

    // Advance child's incoming_nwk_fc to 50_000 via a direct NWK frame before TC Rejoin.
    let pre_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    let pre_rx = build_secured_nwk_rx(
        Addr::Short(child_old_short),
        Addr::Short(COORDINATOR_SHORT_ADDR),
        child_old_short,
        COORDINATOR_SHORT_ADDR,
        child_ieee,
        Some(child_ieee),
        NwkFrameType::Data,
        50_000,
        1,
        1,
        &pre_aps,
    );
    host.handle_spinel_rx(&pre_rx, 100_000).unwrap();
    assert_eq!(host.device_incoming_nwk_fc(child_old_short), 50_000);

    // Authenticated router sends Update-Device(TrustCenterRejoin) for verified-TCLK child.
    let upd = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: child_new_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    host.handle_update_device(router_short, upd, 200_000)
        .unwrap();
    // Before Device_annce, child's incoming_nwk_fc is still preserved (X11-1).
    assert_eq!(host.device_incoming_nwk_fc(child_old_short), 50_000);

    // Router relays child's Device_annce (is_direct_hop == false).
    let annce = DeviceAnnce {
        tsn: 2,
        nwk_addr: child_new_short,
        ieee_addr: child_ieee,
        capability: 0x8E,
    };
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 2, false).encode();
    aps.extend_from_slice(&annce.encode());
    let relayed_annce = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(0xFFFF),
        child_new_short,
        NWK_BROADCAST_ALL,
        router_ieee,
        Some(child_ieee),
        NwkFrameType::Data,
        10,
        2,
        2,
        &aps,
    );
    host.handle_spinel_rx(&relayed_annce, 300_000).unwrap();

    // ZH-04: Child's incoming_nwk_fc was reset to 0 (one-shot) on the valid relayed Device_annce.
    assert_eq!(host.device_incoming_nwk_fc(child_new_short), 0);

    // Later (even >30s after TTL), a direct 1-hop NWK frame from child with low FC=1 succeeds!
    let post_rx = build_secured_nwk_rx(
        Addr::Short(child_new_short),
        Addr::Short(COORDINATOR_SHORT_ADDR),
        child_new_short,
        COORDINATOR_SHORT_ADDR,
        child_ieee,
        Some(child_ieee),
        NwkFrameType::Data,
        1,
        3,
        3,
        &pre_aps,
    );
    host.handle_spinel_rx(&post_rx, 60_000_000).unwrap();
    assert_eq!(host.device_incoming_nwk_fc(child_new_short), 1);

    // One-shot guarantee: replaying FC=1 is rejected as ReplayDetected!
    let replay_rx = build_secured_nwk_rx(
        Addr::Short(child_new_short),
        Addr::Short(COORDINATOR_SHORT_ADDR),
        child_new_short,
        COORDINATOR_SHORT_ADDR,
        child_ieee,
        Some(child_ieee),
        NwkFrameType::Data,
        1,
        4,
        4,
        &pre_aps,
    );
    assert!(
        host.handle_spinel_rx(&replay_rx, 60_100_000).is_err(),
        "replaying FC=1 after one-shot ZH-04 reset must be rejected"
    );
}

#[test]
fn w4_05_nwk_status_0x07_0x08_0x09_carry_target_addr_and_trigger_route_failover() {
    for code in 0x00u8..=NWK_STATUS_ADDRESS_CONFLICT {
        assert!(
            network_status_has_target_addr(code),
            "NWK_STATUS 0x{code:02X} must carry target_addr"
        );
    }
    for code in [
        NWK_STATUS_PAN_ID_UPDATE,
        NWK_STATUS_NETWORK_ADDRESS_UPDATE,
        NWK_STATUS_UNKNOWN_COMMAND,
        NWK_STATUS_PAN_ID_CONFLICT_REPORT,
    ] {
        assert!(
            !network_status_has_target_addr(code),
            "NWK_STATUS 0x{code:02X} must not carry target_addr"
        );
    }

    for (idx, status_code) in [
        NWK_STATUS_TARGET_DEVICE_UNAVAILABLE,
        NWK_STATUS_TARGET_ADDRESS_UNALLOCATED,
        NWK_STATUS_PARENT_LINK_FAILURE,
    ]
    .into_iter()
    .enumerate()
    {
        let mut host = make_host();
        let router_short = 0x2100 + idx as u16;
        let router_ieee = 0x0015_8D00_2100_0000 + idx as u64;
        let target_short = 0x5100 + idx as u16;
        let relay_primary = 0x2200 + idx as u16;
        let relay_primary_ieee = 0x0015_8D00_2200_0000 + idx as u64;
        let relay_backup = 0x2300 + idx as u16;
        let relay_backup_ieee = 0x0015_8D00_2300_0000 + idx as u64;

        host.import_backup_device(router_short, router_ieee, None);
        // Seed symmetric neighbors so failover does not prune the backup.
        register_symmetric_router_via_link_status(
            &mut host,
            relay_primary,
            relay_primary_ieee,
            1,
            1_000,
        );
        register_symmetric_router_via_link_status(
            &mut host,
            relay_backup,
            relay_backup_ieee,
            2,
            1_100,
        );

        // Insert backup first, then primary (most recent becomes primary).
        host.seed_source_route(target_short, &[relay_backup], 2_000);
        host.seed_source_route(target_short, &[relay_primary], 3_000);
        assert_eq!(
            host.source_routes().get_relays(target_short),
            Some(&[relay_primary][..])
        );

        let payload = build_network_status_cmd(&NetworkStatusCmd {
            status_code,
            target_addr: Some(target_short),
        });
        assert_eq!(
            parse_network_status_cmd(&payload).unwrap(),
            NetworkStatusCmd {
                status_code,
                target_addr: Some(target_short),
            }
        );

        let rx = build_secured_nwk_rx(
            Addr::Short(relay_primary),
            Addr::Short(COORDINATOR_SHORT_ADDR),
            relay_primary,
            COORDINATOR_SHORT_ADDR,
            relay_primary_ieee,
            Some(relay_primary_ieee),
            NwkFrameType::Command,
            10,
            3,
            10,
            &payload,
        );
        host.handle_spinel_rx(&rx, 10_000).unwrap();

        assert_eq!(
            host.source_routes().get_relays(target_short),
            Some(&[relay_backup][..]),
            "NWK_STATUS 0x{status_code:02X} must trigger source-route failover to backup"
        );
    }
}

#[test]
fn w5_08_cancel_in_flight_unicast_syncs_mac_src_match_when_indirect_queue_empties() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, 15);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(120, 1_000);

    // Associate a sleepy direct End Device (capability = 0x80 -> !FFD, !rx_on_when_idle).
    let sed_ieee = 0x0015_8D00_3333_0001u64;
    let assoc = build_mac_cmd_rx(
        Addr::Extended(sed_ieee),
        Addr::Short(COORDINATOR_SHORT_ADDR),
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x80],
        1,
    );
    let sed_short = match host.handle_spinel_rx(&assoc, 5_000).unwrap() {
        HostEvent::AssociationResponded {
            assigned_short,
            status,
            ..
        } => {
            assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
            assigned_short
        }
        other => panic!("unexpected event: {other:?}"),
    };
    // Drain Association Response via poll so indirect_tx_queue starts empty.
    let poll = build_mac_cmd_rx(
        Addr::Extended(sed_ieee),
        Addr::Short(COORDINATOR_SHORT_ADDR),
        &[MAC_CMD_DATA_REQUEST],
        2,
    );
    host.handle_spinel_rx(&poll, 6_000).unwrap();
    let _ = host.tick(6_000);
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);

    // SED sends End Device Timeout Request (0x0B) with radius=1 & end_device_initiator=true
    // so coordinator registers it as a direct sleepy child.
    let ed_req_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Command,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: true,
        },
        dst_addr: COORDINATOR_SHORT_ADDR,
        src_addr: sed_short,
        radius: 1,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(sed_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 8,
        end_device_config: 0,
    });
    let ed_aux = NwkAuxSecHeader::network_key(1, sed_ieee, 0);
    let ed_secured = encrypt_nwk_frame(&ed_req_hdr, &ed_aux, &ed_req, &NWK_KEY).unwrap();
    let mut ed_psdu = [0u8; MAX_PSDU_LEN];
    let ed_len = build_frame(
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
            seq_num: Some(3),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(sed_short),
            aux_security: None,
            header_ies: &[],
            payload: &ed_secured,
        },
        &mut ed_psdu,
    )
    .unwrap();
    let ed_req_rx = wrap_stream_raw(&ed_psdu[..ed_len]);
    host.handle_spinel_rx(&ed_req_rx, 7_000).unwrap();
    let _ = host.tick(7_000);
    let poll2 = build_mac_cmd_rx(
        Addr::Short(sed_short),
        Addr::Short(COORDINATOR_SHORT_ADDR),
        &[MAC_CMD_DATA_REQUEST],
        4,
    );
    host.handle_spinel_rx(&poll2, 8_000).unwrap();
    let _ = host.tick(8_000);
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);
    assert!(
        host.is_sleepy_reply_target(sed_short, 9_000),
        "SED must be registered as a direct sleepy child"
    );

    // Enqueue a normal ZCL unicast to the sleepy direct child and tick so the shaper queues it
    // in `indirect_tx_queue` + inserts RCP `MacSrcMatch`.
    let aps_counter = host
        .enqueue_unicast_with_options(
            sed_short,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            &[0x01, 0x01, 0x01][..],
        )
        .unwrap();
    let _ = host.tick(200_000); // Drain MacSrcMatch inserts
    assert_eq!(host.indirect_tx_len(sed_ieee), 1);

    // Cancel the in-flight unicast -> must empty indirect_tx_queue AND emit MacSrcMatch removes!
    host.cancel_in_flight_unicast(sed_short, aps_counter);
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);

    let tx = host.tick(210_000);
    let mut removed_short = false;
    let mut removed_ext = false;
    for raw in &tx {
        let sp = decode_spinel_frame(raw).unwrap();
        if sp.cmd == SpinelCmd::PropValueRemove {
            if sp.prop == Some(SpinelProp::MacSrcMatchShortEntries)
                && sp.payload == sed_short.to_le_bytes()
            {
                removed_short = true;
            }
            if sp.prop == Some(SpinelProp::MacSrcMatchExtEntries)
                && sp.payload == sed_ieee.to_be_bytes()
            {
                removed_ext = true;
            }
        }
    }
    assert!(
        removed_short && removed_ext,
        "cancel_in_flight_unicast must emit MacSrcMatch short & ext remove when indirect queue empties"
    );
}

#[test]
fn w5_09_init_spinel_frames_clears_mac_src_match_tables_before_enabling() {
    let mut host = make_host();
    let frames = host.init_spinel_frames();
    assert_eq!(frames.len(), 8);

    let decoded: Vec<(SpinelCmd, Option<SpinelProp>, Vec<u8>)> = frames
        .iter()
        .map(|raw| {
            let sp = decode_spinel_frame(raw).unwrap();
            assert_eq!(sp.header.iid, Iid::Zigbee);
            (sp.cmd, sp.prop, sp.payload.to_vec())
        })
        .collect();

    assert_eq!(
        decoded[5],
        (
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchShortEntries),
            Vec::new()
        )
    );
    assert_eq!(
        decoded[6],
        (
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchExtEntries),
            Vec::new()
        )
    );
    assert_eq!(
        decoded[7],
        (
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacSrcMatchEnabled),
            vec![1u8]
        )
    );
}

#[test]
fn w5_10_simple_desc_rsp_truncates_cluster_lists_to_fit_unicast_mtu_instead_of_dropping() {
    let mut host = make_host();
    let src_short = 0x4444u16;
    let src_ieee = 0x0015_8D00_4444_0001u64;
    host.import_backup_device(src_short, src_ieee, None);

    // Register local EP 1 with 30 in_clusters + 30 out_clusters (13 + 120 = 133 B > 88 B).
    let in_clusters: Vec<u16> = (0..30).collect();
    let out_clusters: Vec<u16> = (0..30).map(|i| 0x0100 + i).collect();
    host.register_local_endpoint(LocalEndpointDesc {
        endpoint: 1,
        profile_id: PROFILE_HA,
        device_id: 0x0005,
        device_version: 1,
        in_clusters,
        out_clusters,
    });

    // Attach a 4-hop source route to tighten MTU below 88 B.
    host.seed_source_route(src_short, &[0x2001, 0x2002, 0x2003, 0x2004], 1_000);
    let mtu = host.max_unicast_payload_len(src_short).min(88);
    assert!(mtu < 88, "4-hop source route should tighten MTU below 88 B");

    // Simple_Desc_req payload: [tsn, nwk_lo, nwk_hi, endpoint]
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_SIMPLE_DESC_REQ, 1, false).encode();
    aps.extend_from_slice(&[0x55, 0x00, 0x00, 1]);
    let rx = build_secured_nwk_rx(
        Addr::Short(0x2004),
        Addr::Short(COORDINATOR_SHORT_ADDR),
        src_short,
        COORDINATOR_SHORT_ADDR,
        src_ieee,
        Some(src_ieee),
        NwkFrameType::Data,
        1,
        1,
        1,
        &aps,
    );
    host.handle_spinel_rx(&rx, 10_000).unwrap();

    let tx_psdus = extract_stream_raw(&host.tick(10_000));
    assert_eq!(
        tx_psdus.len(),
        1,
        "oversized Simple_Desc_rsp must be truncated to MTU, not silently dropped"
    );
    let mac = parse_frame(&tx_psdus[0]).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
    let (aps_hdr, body_off) = ApsHeader::parse(&nwk.payload).unwrap();
    let body = &nwk.payload[body_off..];
    assert_eq!(aps_hdr.frame_type, ApsFrameType::Data);
    assert_eq!(aps_hdr.cluster_id, Some(ZDO_SIMPLE_DESC_RSP));
    assert!(
        body.len() <= mtu,
        "encoded Simple_Desc_rsp body ({} B) must fit within MTU ({mtu} B)",
        body.len()
    );

    let rsp = SimpleDescRsp::parse(body).unwrap();
    assert_eq!(rsp.tsn, 0x55);
    assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
    let desc = rsp
        .descriptor
        .expect("Simple_Desc_rsp must include descriptor");
    let expected_max_clusters = mtu.saturating_sub(13) / 2;
    assert_eq!(
        desc.in_clusters.len() + desc.out_clusters.len(),
        expected_max_clusters
    );
}

#[test]
fn w6_01_aps_encrypted_unicast_tracks_ack_retries_twice_and_reports_failure_or_clears_on_ack() {
    let mut host = make_host();
    let dst_short = 0x5555u16;
    let dst_ieee = 0x0015_8D00_5555_0001u64;
    let tclk = [0xCCu8; 16];
    host.import_backup_device(dst_short, dst_ieee, Some(tclk));

    // Part A: ACK clears pending retry cleanly.
    let cnt1 = host
        .send_aps_encrypted_unicast(
            dst_short,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            false,
            30,
            &[0x01, 0x01, 0x01],
            1_000,
        )
        .unwrap();
    assert_eq!(host.pending_aps_enc_ack_count(), 1);
    assert_eq!(extract_stream_raw(&host.tick(1_000)).len(), 1);

    assert!(host.on_aps_enc_ack(dst_short, cnt1));
    assert!(!host.on_aps_enc_ack(dst_short, cnt1));
    assert_eq!(host.pending_aps_enc_ack_count(), 0);
    // Advance well past retry intervals -> no retries and no failures.
    assert!(extract_stream_raw(&host.tick(6_000_000)).is_empty());
    assert!(host.drain_aps_tx_failures().is_empty());

    // Part B: Missing ACK -> 2 bounded retries at +1.6s and +3.2s, then ZApsNoAck at +4.8s.
    let t0 = 10_000_000u64;
    let cnt2 = host
        .send_aps_encrypted_unicast(
            dst_short,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            false,
            30,
            &[0x01, 0x02, 0x00],
            t0,
        )
        .unwrap();
    assert_eq!(host.pending_aps_enc_ack_count(), 1);
    assert_eq!(extract_stream_raw(&host.tick(t0)).len(), 1); // Initial TX

    // Retry #1 at +1.6s
    assert!(extract_stream_raw(&host.tick(t0 + 1_599_000)).is_empty());
    assert_eq!(extract_stream_raw(&host.tick(t0 + 1_600_000)).len(), 1);
    assert!(host.drain_aps_tx_failures().is_empty());

    // Retry #2 at +3.2s
    assert_eq!(extract_stream_raw(&host.tick(t0 + 3_200_000)).len(), 1);
    assert!(host.drain_aps_tx_failures().is_empty());

    // Exhausted at +4.8s -> no 3rd retry, failure recorded!
    assert!(extract_stream_raw(&host.tick(t0 + 4_800_000)).is_empty());
    assert_eq!(host.pending_aps_enc_ack_count(), 0);
    assert_eq!(host.drain_aps_tx_failures(), vec![(dst_short, cnt2)]);
}
