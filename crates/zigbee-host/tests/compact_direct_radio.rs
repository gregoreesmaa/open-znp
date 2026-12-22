// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests for `tables-128`, lean `TxPacer` (`not(feature = "multipan-shaper")`),
//! `radio-direct` raw MAC TX draining, and disabled `green-power`/`touchlink` feature gates.

#[cfg(feature = "radio-direct")]
use ieee802154_core::frame::parse_frame;
#[cfg(any(
    feature = "radio-direct",
    all(not(feature = "green-power"), not(feature = "touchlink"))
))]
use ieee802154_core::frame::Addr;
#[cfg(any(
    all(feature = "radio-direct", not(feature = "multipan-shaper")),
    all(not(feature = "green-power"), not(feature = "touchlink"))
))]
use ieee802154_core::frame::{
    build_frame, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
#[cfg(feature = "radio-direct")]
use zigbee_host::aps_zcl::ApsHeader;
use zigbee_host::aps_zcl::APS_DUP_CAP;
#[cfg(any(feature = "radio-direct", not(feature = "multipan-shaper")))]
use zigbee_host::aps_zcl::{CLUSTER_ON_OFF, PROFILE_HA};
#[cfg(any(
    all(feature = "radio-direct", not(feature = "multipan-shaper")),
    all(not(feature = "green-power"), not(feature = "touchlink"))
))]
use zigbee_host::host::HostEvent;
#[cfg(any(
    feature = "radio-direct",
    not(feature = "multipan-shaper"),
    all(not(feature = "green-power"), not(feature = "touchlink"))
))]
use zigbee_host::host::{ZigbeeHost, ZigbeeHostConfig};
use zigbee_host::host::{
    DEFAULT_MAX_END_DEVICE_CHILDREN, MAX_DEVICES, MAX_IMMEDIATE_TX, MAX_INDIRECT_TX_DEVICES,
    MAX_INDIRECT_TX_PER_DEVICE, MAX_PENDING_TCLK,
};
#[cfg(all(feature = "radio-direct", not(feature = "multipan-shaper")))]
use zigbee_host::host::{
    MAC_ASSOC_STATUS_PAN_AT_CAPACITY, MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST,
    MAC_CMD_BEACON_REQUEST, MAC_CMD_DATA_REQUEST,
};
#[cfg(feature = "radio-direct")]
use zigbee_host::nwk::decrypt_nwk_frame;
#[cfg(all(not(feature = "green-power"), not(feature = "touchlink")))]
use zigbee_host::nwk::NWK_INTERPAN_FCF;
use zigbee_host::nwk::{
    SourceRouteCache, MAX_NEIGHBORS, MAX_SOURCE_ROUTES_PER_DEST, MAX_SOURCE_ROUTE_DESTS,
    MAX_SOURCE_ROUTE_HOPS,
};

#[cfg(any(
    feature = "radio-direct",
    not(feature = "multipan-shaper"),
    all(not(feature = "green-power"), not(feature = "touchlink"))
))]
const TEST_KEY: [u8; 16] = [0x42u8; 16];
#[cfg(any(
    feature = "radio-direct",
    not(feature = "multipan-shaper"),
    all(not(feature = "green-power"), not(feature = "touchlink"))
))]
const COORD_IEEE: u64 = 0x0012_4B00_1122_3344;

#[test]
fn table_capacities_match_active_feature_profile() {
    #[cfg(all(feature = "tables-128", not(feature = "tables-256")))]
    {
        assert_eq!(MAX_DEVICES, 128);
        assert_eq!(MAX_NEIGHBORS, 64);
        assert_eq!(MAX_SOURCE_ROUTE_DESTS, 128);
        assert_eq!(MAX_SOURCE_ROUTES_PER_DEST, 1);
        assert_eq!(MAX_SOURCE_ROUTE_HOPS, 6);
        assert_eq!(MAX_INDIRECT_TX_DEVICES, 16);
        assert_eq!(MAX_INDIRECT_TX_PER_DEVICE, 4);
        assert_eq!(MAX_IMMEDIATE_TX, 16);
        assert_eq!(MAX_PENDING_TCLK, 16);
        assert_eq!(APS_DUP_CAP, 32);

        // SourceRouteCache must enforce the tables-128 destination cap (128).
        let mut cache = SourceRouteCache::new();
        for i in 0..140u16 {
            cache.insert_slice(0x1000 + i, &[0x2001, 0x2002], (i as u64 + 1) * 1_000);
        }
        assert_eq!(cache.iter_primary().count(), MAX_SOURCE_ROUTE_DESTS);
        // Routes > 6 hops are rejected in tables-128 mode.
        cache.insert_slice(0x5555, &[1, 2, 3, 4, 5, 6, 7], 1_000_000);
        assert!(cache.get(0x5555).is_none());
        // Routes == 6 hops are accepted.
        cache.insert_slice(0x5556, &[1, 2, 3, 4, 5, 6], 1_000_000);
        assert_eq!(cache.get_relays(0x5556), Some(&[1, 2, 3, 4, 5, 6][..]));
    }

    #[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
    {
        assert_eq!(MAX_DEVICES, 256);
        assert_eq!(MAX_NEIGHBORS, 256);
        assert_eq!(MAX_SOURCE_ROUTE_DESTS, 256);
        assert_eq!(MAX_SOURCE_ROUTES_PER_DEST, 3);
        assert_eq!(MAX_SOURCE_ROUTE_HOPS, 12);
        assert_eq!(MAX_INDIRECT_TX_DEVICES, 32);
        assert_eq!(MAX_INDIRECT_TX_PER_DEVICE, 16);
        assert_eq!(MAX_IMMEDIATE_TX, 64);
        assert_eq!(MAX_PENDING_TCLK, 64);
        assert_eq!(APS_DUP_CAP, 64);
        let _ = SourceRouteCache::new();
    }

    #[cfg(all(feature = "radio-direct", not(feature = "multipan-shaper")))]
    assert_eq!(DEFAULT_MAX_END_DEVICE_CHILDREN, 32);
    #[cfg(not(all(feature = "radio-direct", not(feature = "multipan-shaper"))))]
    assert_eq!(DEFAULT_MAX_END_DEVICE_CHILDREN, 0);
}

#[cfg(not(feature = "multipan-shaper"))]
#[test]
fn lean_tx_pacer_caps_unicast_queue_at_16_and_retries_up_to_3_times() {
    use zigbee_host::{
        BroadcastTx, StormShaperConfig, TxPacer, TX_PACER_MAX_APS_RETRIES,
        TX_PACER_MAX_UNICAST_QUEUE,
    };

    assert_eq!(TX_PACER_MAX_UNICAST_QUEUE, 16);
    assert_eq!(TX_PACER_MAX_APS_RETRIES, 3);

    // Even if config requests 64, TxPacer caps the unicast queue at 16.
    let mut pacer = TxPacer::new(StormShaperConfig::default());
    for i in 0..16u16 {
        assert!(
            pacer.enqueue_unicast(
                0x2000 + i,
                1,
                1,
                CLUSTER_ON_OFF,
                PROFILE_HA,
                vec![0x11, i as u8, 0x01],
            ),
            "entry {i} must fit"
        );
    }
    assert!(
        !pacer.enqueue_unicast(
            0x2099,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            vec![0x11, 0x99, 0x01]
        ),
        "17th unicast must backpressure"
    );
    assert_eq!(pacer.queued_unicast_count(), 16);

    // Verify broadcast pacing & queue.
    assert!(pacer.enqueue_broadcast(BroadcastTx {
        dst_addr: 0xFFFC,
        is_nwk_command: false,
        radius: 30,
        payload: vec![0xAA, 0xBB],
    }));
    assert_eq!(pacer.queued_broadcast_count(), 1);

    // Verify APS ACK retry lifecycle through ZigbeeHost with TxPacer.
    let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_KEY, 15);
    let mut host = ZigbeeHost::new(cfg);
    let cnt = host
        .enqueue_unicast_with_options(
            0x3001,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x11, 1, 0x01],
        )
        .expect("unicast enqueued");
    // Initial TX at t = 0.
    let frames0 = host.tick(0);
    assert_eq!(frames0.len(), 1);
    assert_eq!(host.in_flight_count(), 1);

    // 3 retries at 1.5 s intervals (1.5 s, 3.0 s, 4.5 s).
    // Early failover on retry #2 also triggers a failover MTORR broadcast when no backup route exists.
    assert_eq!(host.tick(1_500_000).len(), 1);
    assert!(!host.tick(3_000_000).is_empty());
    assert!(!host.tick(4_500_000).is_empty());
    assert_eq!(host.shaper_stats().aps_retries_sent, 3);
    assert_eq!(host.in_flight_count(), 1);

    // 4th timeout at 6.0 s exhausts retries and records APS TX failure.
    assert!(host.tick(6_000_000).is_empty());
    assert_eq!(host.in_flight_count(), 0);
    assert_eq!(host.shaper_stats().aps_tx_failures, 1);
    assert_eq!(host.drain_aps_tx_failures(), vec![(0x3001, cnt)]);
}

#[cfg(feature = "radio-direct")]
#[test]
fn direct_radio_drain_raw_mac_tx_strips_spinel_and_sets_channel_and_ack_req() {
    let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_KEY, 20);
    let mut host = ZigbeeHost::new(cfg);

    // Enqueue a unicast (ack_req = true) and a broadcast (ack_req = false).
    let _cnt = host
        .enqueue_unicast_with_options(
            0x4001,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x11, 0x01, 0x01],
        )
        .expect("unicast enqueued");
    let bcast_aps = ApsHeader::groupcast_ha(0x1001, 1, CLUSTER_ON_OFF, 1).encode();
    assert!(host.enqueue_aps_broadcast(0xFFFD, 30, bcast_aps));

    let raw_frames = host.drain_raw_mac_tx(0, 16);
    assert_eq!(raw_frames.len(), 2);

    let mut saw_unicast = false;
    let mut saw_broadcast = false;
    for tx in &raw_frames {
        assert_eq!(tx.channel, 20);
        let mac =
            parse_frame(&tx.psdu).expect("raw PSDU must parse directly without Spinel header");
        let nwk = decrypt_nwk_frame(mac.payload, &TEST_KEY, None).expect("NWK decrypt");
        let (aps, _) = ApsHeader::parse(&nwk.payload).expect("APS header");
        if mac.prefix.dst_addr == Addr::Short(0x4001) {
            assert!(tx.ack_req, "unicast MAC frame must have ack_req = true");
            assert_eq!(aps.cluster_id, Some(CLUSTER_ON_OFF));
            saw_unicast = true;
        } else if mac.prefix.dst_addr == Addr::Short(0xFFFF) {
            assert!(!tx.ack_req, "broadcast MAC frame must have ack_req = false");
            saw_broadcast = true;
        }
    }
    assert!(saw_unicast && saw_broadcast);
}

#[cfg(all(not(feature = "green-power"), not(feature = "touchlink")))]
#[test]
fn disabled_green_power_and_touchlink_ignore_frames_cleanly() {
    let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_KEY, 15);
    let mut host = ZigbeeHost::new(cfg);

    // Build a raw IEEE 802.15.4 Inter-PAN frame.
    let interpan_payload = [NWK_INTERPAN_FCF[0], NWK_INTERPAN_FCF[1], 0x03, 0x00, 0x10];
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Extended,
        },
        seq_num: Some(1),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: Some(0x1234),
        src_addr: Addr::Extended(0x0015_8D00_9999_8888),
        aux_security: None,
        header_ies: &[],
        payload: &interpan_payload,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    let (ev, _) = host
        .handle_mac_psdu_rx_raw(&psdu[..len], Some(200), 1_000)
        .unwrap();
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));

    // Build a raw IEEE 802.15.4 Green Power frame (NWK FCF = 0x0C: protocol version 3, Data).
    let gp_payload = [0x0C, 0x01, 0x02, 0x03, 0x04, 0x20];
    let gp_builder = FrameBuilder {
        payload: &gp_payload,
        ..builder
    };
    let gp_len = build_frame(&gp_builder, &mut psdu).unwrap();
    let (gp_ev, _) = host
        .handle_mac_psdu_rx_raw(&psdu[..gp_len], Some(200), 2_000)
        .unwrap();
    assert_eq!(gp_ev, HostEvent::IgnoredMacFrame(FrameType::Data));
}

#[cfg(all(feature = "radio-direct", not(feature = "multipan-shaper")))]
#[test]
fn standalone_direct_radio_advertises_end_device_capacity_and_accepts_32_sleepy_children() {
    const PAN_ID: u16 = 0x1A62;

    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, TEST_KEY, 15);
    assert_eq!(cfg.max_end_device_children, 32);
    // Disable TCLK join timeout gating so this test exercises direct sleepy child capacity up to 32.
    cfg.tc_require_key_exchange = false;
    let mut host = ZigbeeHost::new(cfg);

    let mut now_us = 1_000_000u64;
    host.permit_join(254, now_us);

    let build_beacon_req = |seq: u8| -> Vec<u8> {
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let payload = [MAC_CMD_BEACON_REQUEST];
        let len = build_frame(
            &FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: false,
                    pan_id_compression: false,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::None,
                },
                seq_num: Some(seq),
                dst_pan_id: Some(0xFFFF),
                dst_addr: Addr::Short(0xFFFF),
                src_pan_id: None,
                src_addr: Addr::None,
                aux_security: None,
                header_ies: &[],
                payload: &payload,
            },
            &mut psdu,
        )
        .unwrap();
        psdu[..len].to_vec()
    };

    let build_assoc_req = |sed_ieee: u64, seq: u8| -> Vec<u8> {
        let mut psdu = [0u8; MAX_PSDU_LEN];
        // Capability info 0x80: RFD (is_ffd = 0), rx_on_when_idle = 0, allocate_address = 1.
        let payload = [MAC_CMD_ASSOCIATION_REQUEST, 0x80];
        let len = build_frame(
            &FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: false,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(seq),
                dst_pan_id: Some(PAN_ID),
                dst_addr: Addr::Short(0x0000),
                src_pan_id: Some(0xFFFF),
                src_addr: Addr::Extended(sed_ieee),
                aux_security: None,
                header_ies: &[],
                payload: &payload,
            },
            &mut psdu,
        )
        .unwrap();
        psdu[..len].to_vec()
    };

    let build_data_req = |sed_ieee: u64, seq: u8| -> Vec<u8> {
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let payload = [MAC_CMD_DATA_REQUEST];
        let len = build_frame(
            &FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(seq),
                dst_pan_id: Some(PAN_ID),
                dst_addr: Addr::Short(0x0000),
                src_pan_id: None,
                src_addr: Addr::Extended(sed_ieee),
                aux_security: None,
                header_ies: &[],
                payload: &payload,
            },
            &mut psdu,
        )
        .unwrap();
        psdu[..len].to_vec()
    };

    // 1. Standalone radio-direct coordinator must advertise end_device_capacity = true in beacons.
    match host
        .handle_mac_psdu_rx_raw(&build_beacon_req(1), Some(200), now_us)
        .unwrap()
        .0
    {
        HostEvent::BeaconRequestReplied { beacon } => {
            assert!(
                beacon.end_device_capacity,
                "standalone radio-direct beacon must advertise end_device_capacity = true"
            );
        }
        other => panic!("expected BeaconRequestReplied, got {other:?}"),
    }

    // 2. Accept 32 direct sleepy end-device children.
    for i in 0..32u64 {
        now_us += 200_000;
        let sed_ieee = 0x0015_8D00_CAFE_0001 + i;
        match host
            .handle_mac_psdu_rx_raw(
                &build_assoc_req(sed_ieee, (10 + i) as u8),
                Some(200),
                now_us,
            )
            .unwrap()
            .0
        {
            HostEvent::AssociationResponded {
                device_ieee,
                status,
                ..
            } => {
                assert_eq!(device_ieee, sed_ieee);
                assert_eq!(
                    status, MAC_ASSOC_STATUS_SUCCESS,
                    "sleepy child #{i} must be accepted"
                );
            }
            other => panic!("expected AssociationResponded for SED #{i}, got {other:?}"),
        }

        // Poll out Association Response + Transport-Key so indirect_tx_queue slots are freed.
        for poll_idx in 0..2u8 {
            now_us += 20_000;
            let _ = host
                .handle_mac_psdu_rx_raw(
                    &build_data_req(sed_ieee, (100 + i * 2 + poll_idx as u64) as u8),
                    Some(200),
                    now_us,
                )
                .unwrap();
        }
        let _ = host.drain_raw_mac_tx(now_us, 16);

        // Every 8 direct joins, advance past the 15 s BDB pending-join window so
        // MAX_DIRECT_MAC_PENDING_JOINS (8) clears cleanly while SEDs remain active children.
        if (i + 1) % 8 == 0 {
            now_us += 16_000_000;
            let _ = host.drain_raw_mac_tx(now_us, 16);
        }
    }

    // 3. After 32 direct sleepy children, beacon flips end_device_capacity = false...
    now_us += 200_000;
    match host
        .handle_mac_psdu_rx_raw(&build_beacon_req(200), Some(200), now_us)
        .unwrap()
        .0
    {
        HostEvent::BeaconRequestReplied { beacon } => {
            assert!(
                !beacon.end_device_capacity,
                "beacon must report end_device_capacity = false once 32/32 SED slots are full"
            );
        }
        other => panic!("expected BeaconRequestReplied, got {other:?}"),
    }

    // ...and the 33rd sleepy child is rejected with PAN_AT_CAPACITY.
    now_us += 200_000;
    let sed_33 = 0x0015_8D00_CAFE_0099;
    match host
        .handle_mac_psdu_rx_raw(&build_assoc_req(sed_33, 201), Some(200), now_us)
        .unwrap()
        .0
    {
        HostEvent::AssociationResponded {
            device_ieee,
            status,
            ..
        } => {
            assert_eq!(device_ieee, sed_33);
            assert_eq!(status, MAC_ASSOC_STATUS_PAN_AT_CAPACITY);
        }
        other => {
            panic!("expected AssociationResponded(PAN_AT_CAPACITY) for 33rd SED, got {other:?}")
        }
    }
}
