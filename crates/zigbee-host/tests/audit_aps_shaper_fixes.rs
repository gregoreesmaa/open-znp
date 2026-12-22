// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for APS Fragmentation, StormShaper, and Coalescer audit fixes:
//! - `W4-06`: RX 8 s TTL sweep must not clear active TX fragmentation sessions.
//! - `ZH-06` + `W4-07`: RX cap (`APS_FRAG_RX_MAX_SLOTS = 4`), per-`src_addr` cap = 1, and
//!   transient TX slot-busy must not permanently abort `in_flight` unicasts.
//! - `W5-05`: Priority group barrier must not jump ahead of an earlier queued groupcast for the
//!   same group ID.
//! - `W5-06`: Non-coalesceable (DDR=0) `Level { with_on_off: false }` and `Color` groupcasts
//!   must not trigger `group_state_mutation` On/Off state/pending-queue wipes.
//! - `W5-07`: Non-coalesceable (DDR=0) group `Off` (`expected_on == Some(false)`) must cancel
//!   stale queued and in-flight `OnOff`/`LevelControl`/`ColorControl` unicasts.
//! - `ZH-12`: Coalescer fallback must retain unflushed `pending_on_off`/`pending_zcl` targets
//!   for a subsequent tick when `unicast_queue` is full instead of silently dropping them.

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
    build_aps_frag_ack_into, ApsExtendedHeader, CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL,
    CLUSTER_ON_OFF,
};
use zigbee_host::storm_shaper::{
    BroadcastTx, CoalescedZclCmd, ScheduledTx, StormShaper, StormShaperConfig,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType, ApsHeader, HostEvent,
    NwkAuxSecHeader, NwkFrameControl, NwkHeader, ZigbeeHost, ZigbeeHostConfig, PROFILE_HA,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const CLUSTER_OTA: u16 = 0x0019;

fn new_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.extended_pan_id = COORD_IEEE;
    cfg.mtorr_period_us = None;
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);
    host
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
    .expect("encode spinel");
    sp_buf[..sp_len].to_vec()
}

fn build_device_nwk_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    nwk_payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: COORD_SHORT,
        src_addr: src_short,
        radius: 10,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, nwk_payload, &TEST_NWK_KEY).unwrap();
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
            seq_num: Some((nwk_fc & 0xFF) as u8),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

fn build_device_aps_frag_data(
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    aps_counter: u8,
    fragmentation: u8,
    block_number: u8,
    payload: &[u8],
) -> Vec<u8> {
    let aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: true,
        extended_header: true,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_OTA),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation,
            block_number: Some(block_number),
            ack_bitfield: None,
        }),
    };
    let mut nwk_payload = Vec::new();
    let mut hdr_buf = [0u8; 32];
    let hdr_len = aps.encode_into(&mut hdr_buf);
    nwk_payload.extend_from_slice(&hdr_buf[..hdr_len]);
    nwk_payload.extend_from_slice(payload);
    build_device_nwk_spinel(src_short, src_ieee, nwk_fc, &nwk_payload)
}

fn build_device_aps_frag_ack(
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    aps_counter: u8,
    block_number: u8,
    ack_bitfield: u8,
) -> Vec<u8> {
    let orig = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: true,
        extended_header: true,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_OTA),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: if block_number == 0 { 0x01 } else { 0x02 },
            block_number: Some(block_number),
            ack_bitfield: None,
        }),
    };
    let mut ack_buf = [0u8; 32];
    let ack_len = build_aps_frag_ack_into(&orig, block_number, ack_bitfield, &mut ack_buf);
    build_device_nwk_spinel(src_short, src_ieee, nwk_fc, &ack_buf[..ack_len])
}

fn decode_tx_aps(spinel_frame: &[u8]) -> (NwkHeader, ApsHeader, Vec<u8>) {
    let sp = decode_spinel_frame(spinel_frame).expect("valid Spinel frame");
    let mac = parse_frame(sp.payload).expect("valid MAC frame");
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
        .expect("NWK decrypt must succeed");
    let (aps_hdr, aps_len) = ApsHeader::parse(&dec.payload).expect("valid APS header");
    (dec.header, aps_hdr, dec.payload[aps_len..].to_vec())
}

fn make_groupcast_broadcast(
    group_id: u16,
    cluster_id: u16,
    aps_counter: u8,
    zcl_payload: &[u8],
) -> BroadcastTx {
    let aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Group,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: None,
        group_id: Some(group_id),
        cluster_id: Some(cluster_id),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter,
        ext_hdr: None,
    };
    let mut payload = Vec::new();
    let mut hdr_buf = [0u8; 32];
    let hdr_len = aps.encode_into(&mut hdr_buf);
    payload.extend_from_slice(&hdr_buf[..hdr_len]);
    payload.extend_from_slice(zcl_payload);
    BroadcastTx {
        dst_addr: 0xFFFD,
        radius: 30,
        payload,
        is_nwk_command: false,
    }
}

#[test]
fn w4_06_rx_ttl_sweep_does_not_clobber_active_tx_frag_session() {
    let mut host = new_host();
    let dst_short = 0x2001;
    let dst_ieee = 0x0015_8D00_0000_2001;
    let peer_short = 0x2002;
    let peer_ieee = 0x0015_8D00_0000_2002;
    host.import_backup_device(dst_short, dst_ieee, None);
    host.import_backup_device(peer_short, peer_ieee, None);

    // Enqueue a 180-byte fragmented unicast (3 blocks).
    let payload: Vec<u8> = (0..180u8).collect();
    let aps_counter = host
        .enqueue_unicast_with_options(dst_short, 1, 1, CLUSTER_OTA, PROFILE_HA, true, 10, payload)
        .expect("enqueue fragmented unicast");

    // Emit block 0 at t = 1s.
    let mut frames = Vec::new();
    host.tick_with(1_000_000, |f| frames.push(f.to_vec()));
    assert_eq!(frames.len(), 1);
    let (_, aps0, _) = decode_tx_aps(&frames[0]);
    assert_eq!(aps0.aps_counter, aps_counter);
    assert_eq!(aps0.ext_hdr.unwrap().fragmentation, 0x01);

    // Advance past 8s APS_FRAG_TTL_US (t = 10s) and feed an inbound fragmented RX frame.
    // Before W4-06, the RX TTL sweep cleared the TX session slot!
    let rx_frag = build_device_aps_frag_data(peer_short, peer_ieee, 1, 0x55, 0x01, 2, b"hello-rx");
    let ev = host
        .handle_spinel_rx(&rx_frag, 10_000_000)
        .expect("rx frag");
    assert!(matches!(
        ev,
        HostEvent::ApsFragmentReceived {
            src_addr: 0x2002,
            aps_counter: 0x55,
            block_number: 0,
            total_blocks: 2,
        }
    ));

    // Now ACK block 0 of the TX session at t = 10.01s; it must advance to block 1 (frag == 0x02,
    // block_number == 1), proving the TX session survived the RX 8s TTL sweep!
    let tx_ack = build_device_aps_frag_ack(dst_short, dst_ieee, 1, aps_counter, 0, 0x01);
    let ack_ev = host
        .handle_spinel_rx(&tx_ack, 10_010_000)
        .expect("tx frag ack");
    assert_eq!(
        ack_ev,
        HostEvent::ApsAck {
            src_addr: dst_short,
            aps_counter,
            matched_in_flight: false,
        },
        "intermediate block 0 ACK must match surviving TX session"
    );

    frames.clear();
    host.tick_with(10_050_000, |f| frames.push(f.to_vec()));
    let block1 = frames
        .iter()
        .map(|f| decode_tx_aps(f))
        .find(|(nwk, aps, _)| {
            nwk.dst_addr == dst_short
                && aps.frame_type == ApsFrameType::Data
                && aps.aps_counter == aps_counter
        })
        .expect("block 1 must be emitted after ACK 0");
    let eh1 = block1.1.ext_hdr.expect("ext hdr on block 1");
    assert_eq!(eh1.fragmentation, 0x02);
    assert_eq!(eh1.block_number, Some(1));
}

#[test]
fn zh06_w4_07_rx_cap_per_src_cap_and_non_fatal_tx_slot_busy() {
    let mut host = new_host();
    let rx1 = (0x3001u16, 0x0015_8D00_0000_3001u64);
    let rx2 = (0x3002u16, 0x0015_8D00_0000_3002u64);
    let rx3 = (0x3003u16, 0x0015_8D00_0000_3003u64);
    let rx4 = (0x3004u16, 0x0015_8D00_0000_3004u64);
    let rx5 = (0x3005u16, 0x0015_8D00_0000_3005u64);
    let tx1 = (0x4001u16, 0x0015_8D00_0000_4001u64);
    let tx2 = (0x4002u16, 0x0015_8D00_0000_4002u64);
    let tx3 = (0x4003u16, 0x0015_8D00_0000_4003u64);
    for &(s, i) in &[rx1, rx2, rx3, rx4, rx5, tx1, tx2, tx3] {
        host.import_backup_device(s, i, None);
    }

    // 1. Per-src_addr cap = 1: rx1 starts aps_counter=0x10 then aps_counter=0x11.
    //    The second transaction from rx1 must replace rx1's first slot rather than consuming
    //    a second slot.
    let f_rx1_a = build_device_aps_frag_data(rx1.0, rx1.1, 1, 0x10, 0x01, 2, b"rx1-a-0");
    let f_rx1_b = build_device_aps_frag_data(rx1.0, rx1.1, 2, 0x11, 0x01, 2, b"rx1-b-0");
    host.handle_spinel_rx(&f_rx1_a, 1_000_000).unwrap();
    host.handle_spinel_rx(&f_rx1_b, 1_010_000).unwrap();
    // Completing evicted aps_counter=0x10 must be ignored (slot replaced by 0x11).
    let f_rx1_a_end = build_device_aps_frag_data(rx1.0, rx1.1, 3, 0x10, 0x02, 1, b"rx1-a-1");
    let ev = host.handle_spinel_rx(&f_rx1_a_end, 1_020_000).unwrap();
    assert!(matches!(ev, HostEvent::IgnoredMacFrame(FrameType::Data)));

    // 2. Fill RX cap (4 slots) with rx1(0x11), rx2(0x20), rx3(0x30), rx4(0x40), then rx5(0x50)
    //    evicts oldest RX (rx1).
    let f_rx2 = build_device_aps_frag_data(rx2.0, rx2.1, 1, 0x20, 0x01, 2, b"rx2-0");
    let f_rx3 = build_device_aps_frag_data(rx3.0, rx3.1, 1, 0x30, 0x01, 2, b"rx3-0");
    let f_rx4 = build_device_aps_frag_data(rx4.0, rx4.1, 1, 0x40, 0x01, 2, b"rx4-0");
    let f_rx5 = build_device_aps_frag_data(rx5.0, rx5.1, 1, 0x50, 0x01, 2, b"rx5-0");
    host.handle_spinel_rx(&f_rx2, 1_030_000).unwrap();
    host.handle_spinel_rx(&f_rx3, 1_040_000).unwrap();
    host.handle_spinel_rx(&f_rx4, 1_045_000).unwrap();
    host.handle_spinel_rx(&f_rx5, 1_048_000).unwrap();
    // rx1(0x11) was evicted because APS_FRAG_RX_MAX_SLOTS == 4!
    let f_rx1_b_end = build_device_aps_frag_data(rx1.0, rx1.1, 4, 0x11, 0x02, 1, b"rx1-b-1");
    let ev = host.handle_spinel_rx(&f_rx1_b_end, 1_050_000).unwrap();
    assert!(matches!(ev, HostEvent::IgnoredMacFrame(FrameType::Data)));

    // 3. Even with 4 active RX slots (rx2..rx5), 2 outbound TX fragmented sessions (tx1 & tx2)
    //    must both start immediately without starvation!
    let payload: Vec<u8> = (0..130u8).collect();
    let c1 = host
        .enqueue_unicast_with_options(
            tx1.0,
            1,
            1,
            CLUSTER_OTA,
            PROFILE_HA,
            true,
            10,
            payload.clone(),
        )
        .unwrap();
    let c2 = host
        .enqueue_unicast_with_options(
            tx2.0,
            1,
            1,
            CLUSTER_OTA,
            PROFILE_HA,
            true,
            10,
            payload.clone(),
        )
        .unwrap();
    let c3 = host
        .enqueue_unicast_with_options(tx3.0, 1, 1, CLUSTER_OTA, PROFILE_HA, true, 10, payload)
        .unwrap();

    let mut emitted_tx = Vec::new();
    // Tick across 3 unicast pacing windows (20ms each).
    for step in 0..3u64 {
        let now = 2_000_000 + step * 30_000;
        host.tick_with(now, |f| {
            let (nwk, aps, _) = decode_tx_aps(f);
            if aps.frame_type == ApsFrameType::Data {
                emitted_tx.push((nwk.dst_addr, aps.aps_counter));
            }
        });
    }
    assert!(
        emitted_tx.contains(&(tx1.0, c1)),
        "tx1 must start despite 2 active RX slots"
    );
    assert!(
        emitted_tx.contains(&(tx2.0, c2)),
        "tx2 must start despite 2 active RX slots"
    );
    assert!(
        !emitted_tx.contains(&(tx3.0, c3)),
        "tx3 must wait while both TX slots are busy"
    );

    // 4. Crucial ZH-06 check: tx3 must NOT have been permanently aborted when TX slots were busy!
    assert_eq!(host.shaper_stats().aps_tx_failures, 0);

    // Complete tx1 (2 blocks: ACK block 0, emit block 1, ACK block 1) so a TX slot frees up.
    let ack1_0 = build_device_aps_frag_ack(tx1.0, tx1.1, 1, c1, 0, 0x01);
    host.handle_spinel_rx(&ack1_0, 2_100_000).unwrap();
    host.tick_with(2_130_000, |_| {});
    let ack1_1 = build_device_aps_frag_ack(tx1.0, tx1.1, 2, c1, 1, 0x01);
    host.handle_spinel_rx(&ack1_1, 2_160_000).unwrap();

    // Advance past APS ACK timeout (1.5s) so tx3 retries and now claims the freed TX slot!
    let mut tx3_emitted = false;
    for step in 0..4u64 {
        let now = 3_700_000 + step * 30_000;
        host.tick_with(now, |f| {
            let (nwk, aps, _) = decode_tx_aps(f);
            if aps.frame_type == ApsFrameType::Data
                && nwk.dst_addr == tx3.0
                && aps.aps_counter == c3
            {
                tx3_emitted = true;
            }
        });
    }
    assert!(
        tx3_emitted,
        "tx3 must succeed once tx1 frees a TX frag slot"
    );
}

#[test]
fn w5_05_priority_group_barrier_does_not_jump_ahead_of_earlier_interactive_groupcast() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let gid = 0x1001u16;

    // 1. Enqueue a coalesceable Interactive groupcast (DDR=1, frame_ctrl=0x11, MoveToLevel cmd=0x00).
    let level_bcast = make_groupcast_broadcast(
        gid,
        CLUSTER_LEVEL_CONTROL,
        0x10,
        &[0x11, 0x01, 0x00, 128, 0x0A, 0x00],
    );
    assert!(shaper.enqueue_broadcast(level_bcast));

    // 2. Enqueue a non-coalesceable Priority groupcast barrier (DDR=0, frame_ctrl=0x01, OnOff::Off cmd=0x00)
    //    for the SAME group_id.
    let off_barrier = make_groupcast_broadcast(gid, CLUSTER_ON_OFF, 0x11, &[0x01, 0x02, 0x00]);
    assert!(shaper.enqueue_broadcast(off_barrier));

    // Advance ticks and record emission order of APS counters.
    let mut emitted_counters = Vec::new();
    for step in 0..10u64 {
        let now = step * 1_000_000;
        let scheduled = shaper.tick(now);
        for item in scheduled {
            if let ScheduledTx::Broadcast(b) = item {
                let (aps, _) = ApsHeader::parse(&b.payload).unwrap();
                emitted_counters.push(aps.aps_counter);
            }
        }
    }
    assert_eq!(
        emitted_counters,
        vec![0x10, 0x11],
        "Priority group barrier (0x11) must NOT jump ahead of earlier Interactive groupcast (0x10) for same group"
    );
}

#[test]
fn w5_06_ddr0_level_without_on_off_and_color_do_not_wipe_pending_on_off() {
    let mut shaper = StormShaper::new(StormShaperConfig {
        coalesce_window_us: 100_000,
        ..StormShaperConfig::default()
    });
    let gid = 0x2001u16;
    shaper.register_group(gid, [0x1111, 0x2222]);

    // Queue a pending OnOff::On for 0x1111 inside the coalescing window.
    assert!(shaper.enqueue_light_on_off(0x1111, true, 1_000_000));
    let deduped_before = shaper.stats().deduped_commands;

    // Enqueue DDR=0 MoveToLevel (with_on_off: false, cmd=0x00) and DDR=0 MoveToColorTemperature (cmd=0x0A).
    // Neither mutates On/Off state, so neither may wipe pending_on_off!
    let ddr0_level = make_groupcast_broadcast(
        gid,
        CLUSTER_LEVEL_CONTROL,
        0x20,
        &[0x01, 0x01, 0x00, 200, 0x05, 0x00],
    );
    let ddr0_color = make_groupcast_broadcast(
        gid,
        CLUSTER_COLOR_CONTROL,
        0x21,
        &[0x01, 0x02, 0x0A, 0x5E, 0x01, 0x05, 0x00],
    );
    assert!(shaper.enqueue_broadcast(ddr0_level));
    assert!(shaper.enqueue_broadcast(ddr0_color));
    assert_eq!(
        shaper.stats().deduped_commands,
        deduped_before,
        "DDR=0 Level(with_on_off=false) and Color must not wipe pending_on_off"
    );

    // Flush the coalescing window and drain; the OnOff::On unicast for 0x1111 must still be emitted!
    let mut saw_on_off = false;
    for step in 0..20u64 {
        let now = 1_100_000 + step * 600_000;
        for item in shaper.tick(now) {
            if let ScheduledTx::Unicast(u) = item {
                if u.dst_addr == 0x1111 && u.cluster_id == CLUSTER_ON_OFF {
                    saw_on_off = true;
                }
            }
        }
    }
    assert!(
        saw_on_off,
        "pending OnOff command for 0x1111 must survive DDR=0 Level/Color groupcasts"
    );
}

#[test]
fn w5_07_ddr0_group_off_cancels_stale_queued_and_in_flight_actuator_unicasts() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let gid = 0x3001u16;
    let member = 0x3333u16;
    shaper.register_group(gid, [member]);

    // 1. Put a coalesceable OnOff::On unicast into in_flight for `member`.
    let _c_in_flight = shaper
        .enqueue_unicast_with_options(
            member,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            [0x11, 0x01, 0x01], // DDR=1 On
        )
        .unwrap();
    let emitted = shaper.tick(1_000_000);
    assert_eq!(emitted.len(), 1);
    assert_eq!(shaper.in_flight_count(), 1);

    // 2. Also queue a coalesceable LevelControl and ColorControl unicast in unicast_queue.
    assert!(shaper.enqueue_unicast(
        member,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        [0x11, 0x02, 0x04, 254, 0x05, 0x00],
    ));
    assert!(shaper.enqueue_unicast(
        member,
        1,
        1,
        CLUSTER_COLOR_CONTROL,
        PROFILE_HA,
        [0x11, 0x03, 0x0A, 0x5E, 0x01, 0x05, 0x00],
    ));
    assert_eq!(shaper.queued_unicast_count(), 2);

    // 3. Enqueue a non-coalesceable DDR=0 group Off (frame_ctrl=0x01, cmd=0x00).
    let ddr0_off = make_groupcast_broadcast(gid, CLUSTER_ON_OFF, 0x30, &[0x01, 0x04, 0x00]);
    assert!(shaper.enqueue_broadcast(ddr0_off));

    // Both the in-flight OnOff and the queued LevelControl/ColorControl unicasts must be canceled!
    assert_eq!(
        shaper.in_flight_count(),
        0,
        "DDR=0 group Off must cancel stale in-flight actuator unicast"
    );
    assert_eq!(
        shaper.queued_unicast_count(),
        0,
        "DDR=0 group Off must cancel stale queued Level/Color actuator unicasts"
    );
}

#[test]
fn zh12_coalescer_retains_unflushed_targets_on_unicast_queue_backpressure() {
    // Test 1: pending_on_off retention under max_unicast_queue = 2.
    {
        let mut shaper = StormShaper::new(StormShaperConfig {
            max_unicast_queue: 2,
            coalesce_window_us: 100_000,
            unicast_pacing_us: 20_000,
            ..StormShaperConfig::default()
        });
        // Register each target in a distinct 2-member group so it enters pending_on_off
        // but falls back to unicast_queue on flush (no full group match).
        let addrs = [0x5001u16, 0x5002, 0x5003, 0x5004];
        for (i, &addr) in addrs.iter().enumerate() {
            shaper.register_group(0x4100 + i as u16, [addr, addr + 0x0100]);
            assert!(shaper.enqueue_light_on_off(addr, true, 1_000_000));
        }

        let mut delivered = Vec::new();
        // Tick forward across multiple pacing & coalesce windows.
        for step in 0..25u64 {
            let now = 1_100_000 + step * 50_000;
            for item in shaper.tick(now) {
                if let ScheduledTx::Unicast(u) = item {
                    delivered.push(u.dst_addr);
                    shaper.on_aps_ack(u.dst_addr, u.aps_counter);
                }
            }
        }
        delivered.sort();
        assert_eq!(
            delivered,
            addrs.to_vec(),
            "all 4 OnOff targets must be delivered across retries when unicast_queue is full"
        );
    }

    // Test 2: pending_zcl retention under max_unicast_queue = 2.
    {
        let mut shaper = StormShaper::new(StormShaperConfig {
            max_unicast_queue: 2,
            coalesce_window_us: 100_000,
            unicast_pacing_us: 20_000,
            ..StormShaperConfig::default()
        });
        let addrs = [0x6001u16, 0x6002, 0x6003, 0x6004];
        let cmd = CoalescedZclCmd {
            cluster_id: CLUSTER_LEVEL_CONTROL,
            cmd_id: 0x04,
            payload: [200, 0x05, 0x00, 0, 0, 0, 0, 0],
            payload_len: 3,
        };
        for (i, &addr) in addrs.iter().enumerate() {
            shaper.register_group(0x4200 + i as u16, [addr, addr + 0x0100]);
            assert!(shaper.enqueue_light_zcl(addr, 1, cmd, 1_000_000));
        }

        let mut delivered = Vec::new();
        for step in 0..25u64 {
            let now = 1_100_000 + step * 50_000;
            for item in shaper.tick(now) {
                if let ScheduledTx::Unicast(u) = item {
                    delivered.push(u.dst_addr);
                    shaper.on_aps_ack(u.dst_addr, u.aps_counter);
                }
            }
        }
        delivered.sort();
        assert_eq!(
            delivered,
            addrs.to_vec(),
            "all 4 ZCL targets must be delivered across retries when unicast_queue is full"
        );
    }
}
