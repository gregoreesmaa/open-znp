// SPDX-License-Identifier: MIT OR Apache-2.0

//! Black-box specification tests for Outbound APS Fragmentation (TX) per Zigbee PRO
//! `05-3474-23` §2.2.8.4.5 (`apscWindowSize = 1`, stop-and-wait).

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
use zigbee_host::aps_zcl::{build_aps_frag_ack_into, ApsExtendedHeader};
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
const CLUSTER_BASIC: u16 = 0x0000;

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

/// Decode a Spinel TX frame emitted by `ZigbeeHost` into `(psdu_len, NwkHeader, ApsHeader, aps_payload)`.
fn decode_tx_aps(spinel_frame: &[u8]) -> (usize, NwkHeader, ApsHeader, Vec<u8>) {
    let sp = decode_spinel_frame(spinel_frame).expect("valid Spinel frame");
    let psdu_len = sp.payload.len();
    assert!(
        psdu_len <= MAX_PSDU_LEN,
        "802.15.4 PSDU length {psdu_len} must not exceed {MAX_PSDU_LEN}"
    );
    let mac = parse_frame(sp.payload).expect("valid MAC frame");
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::Data);
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
        .expect("NWK decrypt must succeed");
    let (aps_hdr, aps_len) = ApsHeader::parse(&dec.payload).expect("valid APS header");
    (
        psdu_len,
        dec.header,
        aps_hdr,
        dec.payload[aps_len..].to_vec(),
    )
}

#[allow(clippy::too_many_arguments)]
fn send_frag_ack(
    host: &mut ZigbeeHost,
    peer_short: u16,
    peer_ieee: u64,
    nwk_fc: &mut u32,
    received_aps: &ApsHeader,
    block_number: u8,
    ack_bitfield: u8,
    now_us: u64,
) -> HostEvent {
    let mut ack_buf = [0u8; 12];
    let ack_len = build_aps_frag_ack_into(received_aps, block_number, ack_bitfield, &mut ack_buf);
    *nwk_fc += 1;
    let sp = build_device_nwk_spinel(peer_short, peer_ieee, *nwk_fc, &ack_buf[..ack_len]);
    host.handle_spinel_rx(&sp, now_us)
        .expect("frag ACK must be accepted")
}

/// 67 B OTA block at 7 source-route hops exceeds the 66 B single-frame MTU (full nonce)
/// and must cleanly split into 2 fragmented blocks (64 B + 3 B), advance on fragmented
/// APS ACKs, and complete on the final block ACK.
#[test]
fn ota_67b_at_7_source_route_hops_splits_into_2_blocks_and_completes() {
    let mut host = new_host();
    let dst = 0x4007u16;
    let dst_ieee = 0x0015_8D00_0000_4007u64;
    let t0 = 100_000u64;

    host.import_backup_device(dst, dst_ieee, None);
    // 7-hop source route (stored dst->coord in SourceRouteCache).
    let relays = [0x3007u16, 0x3006, 0x3005, 0x3004, 0x3003, 0x3002, 0x3001];
    host.seed_source_route(dst, &relays, t0);

    let max_single = host.max_unicast_payload_len(dst);
    assert_eq!(
        max_single, 66,
        "7-hop source route with full NWK nonce must have 66 B single-frame MTU"
    );
    assert!(
        host.max_fragmented_unicast_payload_len_with_options(dst, false) >= 67,
        "fragmented MTU at 7 hops must accommodate 67 B OTA block"
    );

    // 67 B OTA ImageBlockResponse payload (distinct byte pattern).
    let payload: Vec<u8> = (0..67u8)
        .map(|i| i.wrapping_mul(3).wrapping_add(1))
        .collect();
    let aps_cnt = host
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_OTA,
            PROFILE_HA,
            true,
            30,
            payload.clone(),
        )
        .expect("enqueue 67 B OTA unicast");

    // First tick emits block 0 (64 B, fragmentation=0x01, block_number=total_blocks=2).
    let tx0 = host.tick(t0 + 50_000);
    assert_eq!(tx0.len(), 1, "block 0 must be transmitted on initial tick");
    let (_psdu0, nwk0, aps0, chunk0) = decode_tx_aps(&tx0[0]);
    assert_eq!(nwk0.dst_addr, dst);
    assert!(nwk0.frame_ctrl.source_route);
    assert_eq!(aps0.frame_type, ApsFrameType::Data);
    assert_eq!(aps0.delivery_mode, ApsDeliveryMode::Unicast);
    assert!(aps0.ack_request);
    assert!(aps0.extended_header);
    assert_eq!(aps0.aps_counter, aps_cnt);
    assert_eq!(
        aps0.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0x01,
            block_number: Some(2),
            ack_bitfield: None,
        })
    );
    assert_eq!(chunk0, &payload[..64]);

    // Fragmented APS ACK for block 0 must NOT complete the transaction yet; it must enqueue block 1.
    let mut nwk_fc = 10u32;
    let ev0 = send_frag_ack(
        &mut host,
        dst,
        dst_ieee,
        &mut nwk_fc,
        &aps0,
        0,
        0x01,
        t0 + 80_000,
    );
    assert_eq!(
        ev0,
        HostEvent::ApsAck {
            src_addr: dst,
            aps_counter: aps_cnt,
            matched_in_flight: false,
        },
        "intermediate block 0 ACK must not complete in-flight transaction"
    );

    let tx1 = host.tick(t0 + 80_000);
    assert_eq!(
        tx1.len(),
        1,
        "block 1 must be emitted immediately after block 0 ACK"
    );
    let (_psdu1, nwk1, aps1, chunk1) = decode_tx_aps(&tx1[0]);
    assert_eq!(nwk1.dst_addr, dst);
    assert_eq!(aps1.aps_counter, aps_cnt);
    assert!(aps1.ack_request);
    assert!(aps1.extended_header);
    assert_eq!(
        aps1.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0x02,
            block_number: Some(1),
            ack_bitfield: None,
        })
    );
    assert_eq!(chunk1, &payload[64..]);

    let mut reassembled = Vec::new();
    reassembled.extend_from_slice(&chunk0);
    reassembled.extend_from_slice(&chunk1);
    assert_eq!(reassembled, payload);

    // Fragmented APS ACK for final block 1 completes the transaction.
    let ev1 = send_frag_ack(
        &mut host,
        dst,
        dst_ieee,
        &mut nwk_fc,
        &aps1,
        1,
        0x01,
        t0 + 110_000,
    );
    assert_eq!(
        ev1,
        HostEvent::ApsAck {
            src_addr: dst,
            aps_counter: aps_cnt,
            matched_in_flight: true,
        },
        "final block 1 ACK must complete in-flight transaction"
    );
    assert!(host.drain_aps_tx_failures().is_empty());
    assert!(
        host.tick(t0 + 5_000_000).is_empty(),
        "no stray retries after completion"
    );
}

/// 200 B ZCL multi-attribute write splits into 3 blocks (0 hops, 80+80+40 B),
/// retries dropped block 1 on timeout, ignores stale block 0 ACK and unfragmented ACK,
/// and completes cleanly when block 1 retry and block 2 are ACKed.
#[test]
fn zcl_200b_multi_attr_write_retries_dropped_block_1_and_completes() {
    let mut host = new_host();
    let dst = 0x5010u16;
    let dst_ieee = 0x0015_8D00_0000_5010u64;
    let t0 = 200_000u64;

    host.import_backup_device(dst, dst_ieee, None);
    let max_single = host.max_unicast_payload_len(dst);
    let block_size = max_single - 2;
    let expected_blocks = 200usize.div_ceil(block_size);
    assert!(
        expected_blocks == 3 || expected_blocks == 4,
        "200 B ZCL write should split into 3-4 blocks, got {expected_blocks}"
    );

    let payload: Vec<u8> = (0..200u8)
        .map(|i| i.wrapping_mul(7).wrapping_add(0x11))
        .collect();
    let aps_cnt = host
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_BASIC,
            PROFILE_HA,
            true,
            30,
            payload.clone(),
        )
        .expect("enqueue 200 B ZCL write");

    // Block 0 TX
    let tx0 = host.tick(t0);
    assert_eq!(tx0.len(), 1);
    let (_, _, aps0, chunk0) = decode_tx_aps(&tx0[0]);
    assert_eq!(
        aps0.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0x01,
            block_number: Some(expected_blocks as u8),
            ack_bitfield: None,
        })
    );
    assert_eq!(chunk0.len(), block_size);

    // Unfragmented APS ACK must be ignored while a fragmented TX session is active.
    let mut nwk_fc = 20u32;
    let mut plain_ack_buf = [0u8; 9];
    let mut plain_aps = aps0;
    plain_aps.extended_header = false;
    plain_aps.ext_hdr = None;
    let plain_ack_len = zigbee_host::build_aps_ack_into(&plain_aps, &mut plain_ack_buf);
    nwk_fc += 1;
    let sp_plain = build_device_nwk_spinel(dst, dst_ieee, nwk_fc, &plain_ack_buf[..plain_ack_len]);
    let ev_plain = host.handle_spinel_rx(&sp_plain, t0 + 10_000).unwrap();
    assert_eq!(
        ev_plain,
        HostEvent::ApsAck {
            src_addr: dst,
            aps_counter: aps_cnt,
            matched_in_flight: false,
        },
        "unfragmented APS ACK must not complete or advance fragmented TX"
    );

    // ACK block 0 -> triggers block 1 TX.
    let ev0 = send_frag_ack(
        &mut host,
        dst,
        dst_ieee,
        &mut nwk_fc,
        &aps0,
        0,
        0x01,
        t0 + 30_000,
    );
    assert!(matches!(
        ev0,
        HostEvent::ApsAck {
            matched_in_flight: false,
            ..
        }
    ));
    let tx1 = host.tick(t0 + 30_000);
    assert_eq!(tx1.len(), 1);
    let (_, _, aps1, chunk1) = decode_tx_aps(&tx1[0]);
    assert_eq!(
        aps1.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0x02,
            block_number: Some(1),
            ack_bitfield: None,
        })
    );

    // Simulate duplicate/stale ACK for block 0 while waiting for block 1 -> ignored.
    let ev_stale = send_frag_ack(
        &mut host,
        dst,
        dst_ieee,
        &mut nwk_fc,
        &aps0,
        0,
        0x01,
        t0 + 50_000,
    );
    assert!(matches!(
        ev_stale,
        HostEvent::ApsAck {
            matched_in_flight: false,
            ..
        }
    ));
    assert!(
        host.tick(t0 + 60_000).is_empty(),
        "stale block 0 ACK must not transmit block 2"
    );

    // Simulate block 1 dropped on the air -> advance past aps_ack_timeout_us (1.5 s) -> block 1 retried!
    let retry_t = t0 + 30_000 + 1_600_000;
    let tx1_retry = host.tick(retry_t);
    assert_eq!(
        tx1_retry.len(),
        1,
        "dropped block 1 must be retried after APS ACK timeout"
    );
    let (_, _, aps1_r, chunk1_r) = decode_tx_aps(&tx1_retry[0]);
    assert_eq!(aps1_r.aps_counter, aps_cnt);
    assert_eq!(aps1_r.ext_hdr, aps1.ext_hdr);
    assert_eq!(chunk1_r, chunk1);

    // Now ACK block 1 -> advances through remaining blocks to completion.
    let mut reassembled = Vec::new();
    reassembled.extend_from_slice(&chunk0);
    reassembled.extend_from_slice(&chunk1_r);

    let mut now = retry_t + 20_000;
    let mut prev_aps = aps1_r;
    for blk in 1..expected_blocks {
        let is_last = blk + 1 == expected_blocks;
        let ev = send_frag_ack(
            &mut host,
            dst,
            dst_ieee,
            &mut nwk_fc,
            &prev_aps,
            blk as u8,
            0x01,
            now,
        );
        assert_eq!(
            ev,
            HostEvent::ApsAck {
                src_addr: dst,
                aps_counter: aps_cnt,
                matched_in_flight: is_last,
            }
        );
        if !is_last {
            let tx_next: Vec<_> = host
                .tick(now)
                .into_iter()
                .filter(|f| {
                    let sp = decode_spinel_frame(f).unwrap();
                    let mac = parse_frame(sp.payload).unwrap();
                    let nwk =
                        decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
                    nwk.header.frame_ctrl.frame_type == zigbee_host::nwk::NwkFrameType::Data
                })
                .collect();
            assert_eq!(tx_next.len(), 1, "block {} must be transmitted", blk + 1);
            let (_, _, aps_next, chunk_next) = decode_tx_aps(&tx_next[0]);
            assert_eq!(aps_next.aps_counter, aps_cnt);
            assert_eq!(
                aps_next.ext_hdr,
                Some(ApsExtendedHeader {
                    fragmentation: 0x02,
                    block_number: Some((blk + 1) as u8),
                    ack_bitfield: None,
                })
            );
            reassembled.extend_from_slice(&chunk_next);
            prev_aps = aps_next;
            now += 30_000;
        }
    }

    assert_eq!(reassembled, payload);
    assert!(host.drain_aps_tx_failures().is_empty());
}

/// Retry exhaustion on a dropped block records APS TX failure and frees the TX frag slot.
#[test]
fn frag_tx_retry_exhaustion_records_failure_and_reclaims_slot() {
    let mut host = new_host();
    let dst = 0x6001u16;
    let dst_ieee = 0x0015_8D00_0000_6001u64;
    let t0 = 500_000u64;
    host.import_backup_device(dst, dst_ieee, None);

    let payload = vec![0xA5u8; 150];
    let aps_cnt = host
        .enqueue_unicast_with_options(dst, 1, 1, CLUSTER_OTA, PROFILE_HA, true, 30, payload)
        .expect("enqueue 150 B");

    // Initial TX of block 0.
    assert_eq!(host.tick(t0).len(), 1);
    // 3 retries at 1.5s intervals (APS_MAX_FRAME_RETRIES = 3), then 4th timeout fails.
    let mut now = t0;
    for retry in 1..=3 {
        now += 1_600_000;
        let frames = host.tick(now);
        let aps_retries: Vec<_> = frames
            .iter()
            .filter_map(|f| {
                let sp = decode_spinel_frame(f).ok()?;
                let mac = parse_frame(sp.payload).ok()?;
                let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).ok()?;
                if dec.header.dst_addr != dst {
                    return None;
                }
                let (aps, _) = ApsHeader::parse(&dec.payload).ok()?;
                Some(aps)
            })
            .collect();
        assert_eq!(
            aps_retries.len(),
            1,
            "retry {retry} must retransmit block 0"
        );
        assert_eq!(aps_retries[0].aps_counter, aps_cnt);
        assert_eq!(aps_retries[0].ext_hdr.map(|e| e.fragmentation), Some(0x01));
    }
    now += 1_600_000;
    assert!(host.tick(now).is_empty());
    let failures = host.drain_aps_tx_failures();
    assert_eq!(failures, vec![(dst, aps_cnt)]);

    // Subsequent fragmented TX must succeed (slot was cleanly reclaimed).
    let payload2 = vec![0x5Au8; 150];
    let aps_cnt2 = host
        .enqueue_unicast_with_options(dst, 1, 1, CLUSTER_OTA, PROFILE_HA, true, 30, payload2)
        .expect("enqueue 2nd 150 B");
    let tx_new = host.tick(now + 50_000);
    assert_eq!(tx_new.len(), 1);
    let (_, _, aps_new, _) = decode_tx_aps(&tx_new[0]);
    assert_eq!(aps_new.aps_counter, aps_cnt2);
    assert_eq!(aps_new.ext_hdr.map(|e| e.fragmentation), Some(0x01));
}

/// Oversized (>230 B) and broadcast/unacknowledged oversized payloads are cleanly rejected.
#[test]
fn oversized_above_230b_and_non_ack_or_broadcast_rejected_cleanly() {
    let mut host = new_host();
    let dst = 0x7001u16;
    let dst_ieee = 0x0015_8D00_0000_7001u64;
    let t0 = 1_000_000u64;
    host.import_backup_device(dst, dst_ieee, None);

    // 1. max_fragmented_unicast_payload_len is capped at 230 B.
    let max_frag = host.max_fragmented_unicast_payload_len_with_options(dst, false);
    assert_eq!(max_frag, 230);

    // 2. 231 B unicast with ack_request=true -> aborted cleanly with APS TX failure, zero RF TX.
    let cnt_231 = host
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_OTA,
            PROFILE_HA,
            true,
            30,
            vec![0xEE; 231],
        )
        .expect("enqueue 231 B");
    assert!(
        host.tick(t0).is_empty(),
        "231 B payload must not emit any RF TX"
    );
    assert_eq!(host.drain_aps_tx_failures(), vec![(dst, cnt_231)]);

    // 3. Oversized broadcast (> single-frame MTU) with ack_request=true -> aborted cleanly, zero RF TX.
    let cnt_bcast = host
        .enqueue_unicast_with_options(
            0xFFFD,
            1,
            1,
            CLUSTER_OTA,
            PROFILE_HA,
            true,
            30,
            vec![0xDD; 150],
        )
        .expect("enqueue oversized broadcast");
    assert!(
        host.tick(t0 + 50_000).is_empty(),
        "oversized broadcast must never fragment"
    );
    assert_eq!(host.drain_aps_tx_failures(), vec![(0xFFFD, cnt_bcast)]);
}

/// Build a MAC Data Request (poll) from a direct sleepy child to the coordinator.
fn build_mac_data_request_spinel(child_short: u16, mac_seq: u8) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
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
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(child_short),
            aux_security: None,
            header_ies: &[],
            payload: &[0x04], // MAC_CMD_DATA_REQUEST
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

/// R4-Ideate Bug #3:
/// 1. The 8 s RX reassembly TTL sweep (`APS_FRAG_TTL_US`) in `sync_clock()` and `tick()` must
///    NEVER evict an active outbound TX fragmentation slot (`APS_FRAG_TX_MARKER`).
/// 2. A late Block 0 fragmented APS ACK after > 8 s must advance to Block 1 (never falsely
///    completing the in-flight transaction without sending Blocks 1..2).
/// 3. An orphaned fragmented APS ACK (`extended_header == true`) with no active TX frag slot
///    must NEVER fall through to `StormShaper::on_aps_data_ack_at` and falsely complete an
///    unfragmented in-flight unicast.
#[test]
fn frag_tx_survives_8s_rx_ttl_and_late_block0_ack_never_falsely_completes() {
    let mut host = new_host();
    let dst = 0x5020u16;
    let dst_ieee = 0x0015_8D00_0000_5020u64;
    let t0 = 1_000_000u64;
    host.import_backup_device(dst, dst_ieee, None);

    // 1. Start a 3-block fragmented TX (200 B).
    let payload: Vec<u8> = (0..200u8).map(|i| i.wrapping_add(0x21)).collect();
    let aps_cnt = host
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_BASIC,
            PROFILE_HA,
            true,
            30,
            payload.clone(),
        )
        .expect("enqueue 200 B");
    let tx0 = host.tick(t0);
    assert_eq!(tx0.len(), 1);
    let (_, _, aps0, _) = decode_tx_aps(&tx0[0]);
    assert_eq!(aps0.ext_hdr.map(|e| e.fragmentation), Some(0x01));

    // Advance past APS_FRAG_TTL_US (8 s) via sync_clock (triggers RX TTL sweep) and also
    // inject a late Block 0 fragmented ACK: must advance to Block 1, NOT falsely complete!
    let t_late = t0 + 9_000_000;
    host.sync_clock(t_late);
    let mut nwk_fc = 100u32;
    let ev0 = send_frag_ack(
        &mut host,
        dst,
        dst_ieee,
        &mut nwk_fc,
        &aps0,
        0,
        0x01,
        t_late,
    );
    assert_eq!(
        ev0,
        HostEvent::ApsAck {
            src_addr: dst,
            aps_counter: aps_cnt,
            matched_in_flight: false,
        },
        "late Block 0 ACK after >8 s must NOT falsely complete 3-block TX"
    );
    let tx1 = host.tick(t_late);
    assert_eq!(
        tx1.len(),
        1,
        "Block 1 must be transmitted after late Block 0 ACK"
    );
    let (_, _, aps1, _) = decode_tx_aps(&tx1[0]);
    assert_eq!(
        aps1.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0x02,
            block_number: Some(1),
            ack_bitfield: None,
        }),
        "must advance to Block 1 after late Block 0 ACK"
    );

    // Advance > 8 s again and run tick(): retry must still retransmit Block 1 (not reset to Block 0!).
    let t_late2 = t_late + 9_000_000;
    let tx1_retry = host.tick(t_late2);
    assert_eq!(tx1_retry.len(), 1);
    let (_, _, aps1_r, _) = decode_tx_aps(&tx1_retry[0]);
    assert_eq!(
        aps1_r.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0x02,
            block_number: Some(1),
            ack_bitfield: None,
        }),
        "tick() RX TTL sweep after >8 s must not wipe TX frag slot and reset back to Block 0"
    );

    // 2. Orphaned fragmented APS ACK with NO active TX frag slot must NEVER complete an
    //    unfragmented in-flight unicast.
    let dst2 = 0x5021u16;
    let dst2_ieee = 0x0015_8D00_0000_5021u64;
    host.import_backup_device(dst2, dst2_ieee, None);
    let plain_cnt = host
        .enqueue_unicast_with_options(
            dst2,
            1,
            1,
            CLUSTER_BASIC,
            PROFILE_HA,
            true,
            30,
            vec![0x01, 0x02, 0x03, 0x04],
        )
        .expect("enqueue small unfragmented unicast");
    let tx_plain: Vec<_> = host
        .tick(t_late2 + 50_000)
        .into_iter()
        .filter(|f| {
            let sp = decode_spinel_frame(f).unwrap();
            let mac = parse_frame(sp.payload).unwrap();
            let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
            nwk.header.frame_ctrl.frame_type == zigbee_host::nwk::NwkFrameType::Data
        })
        .collect();
    assert_eq!(tx_plain.len(), 1);
    let (_, _, aps_plain, _) = decode_tx_aps(&tx_plain[0]);
    assert!(!aps_plain.extended_header);

    let mut nwk_fc2 = 200u32;
    let ev_orphan = send_frag_ack(
        &mut host,
        dst2,
        dst2_ieee,
        &mut nwk_fc2,
        &aps_plain,
        0,
        0x01,
        t_late2 + 70_000,
    );
    assert_eq!(
        ev_orphan,
        HostEvent::ApsAck {
            src_addr: dst2,
            aps_counter: plain_cnt,
            matched_in_flight: false,
        },
        "orphaned fragmented APS ACK must never fall through and complete an unfragmented TX"
    );
}

/// R4-Ideate Bug #4:
/// If a 67 B unicast starts fragmented under a 7-hop source route (`max_single = 66`), and
/// mid-session the source route shrinks so `max_single > 67`, Block 1 must still be sent as
/// a fragmented continuation (using the locked session parameters) and complete cleanly
/// instead of switching to an unfragmented frame and hanging.
#[test]
fn frag_tx_source_route_shrinkage_mid_session_does_not_hang() {
    let mut host = new_host();
    let dst = 0x4008u16;
    let dst_ieee = 0x0015_8D00_0000_4008u64;
    let t0 = 100_000u64;

    host.import_backup_device(dst, dst_ieee, None);
    let relays_7 = [0x3007u16, 0x3006, 0x3005, 0x3004, 0x3003, 0x3002, 0x3001];
    host.seed_source_route(dst, &relays_7, t0);
    assert_eq!(host.max_unicast_payload_len(dst), 66);

    let payload: Vec<u8> = (0..67u8)
        .map(|i| i.wrapping_mul(5).wrapping_add(3))
        .collect();
    let aps_cnt = host
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_OTA,
            PROFILE_HA,
            true,
            30,
            payload.clone(),
        )
        .expect("enqueue 67 B OTA");

    // Block 0 sent fragmented (64 B).
    let tx0 = host.tick(t0 + 50_000);
    assert_eq!(tx0.len(), 1);
    let (_, _, aps0, chunk0) = decode_tx_aps(&tx0[0]);
    assert!(aps0.extended_header);
    assert_eq!(chunk0, &payload[..64]);

    // Mid-session: source route shrinks to 1 hop so max_single grows above 67 B!
    host.seed_source_route(dst, &[0x3001], t0 + 60_000);
    assert!(
        host.max_unicast_payload_len(dst) > 67,
        "shrunk 1-hop source route must have max_single > 67"
    );

    // Block 0 ACK arrives -> must emit fragmented Block 1 (3 B), NOT unfragmented 67 B!
    let mut nwk_fc = 10u32;
    let ev0 = send_frag_ack(
        &mut host,
        dst,
        dst_ieee,
        &mut nwk_fc,
        &aps0,
        0,
        0x01,
        t0 + 80_000,
    );
    assert_eq!(
        ev0,
        HostEvent::ApsAck {
            src_addr: dst,
            aps_counter: aps_cnt,
            matched_in_flight: false,
        }
    );

    let tx1 = host.tick(t0 + 80_000);
    assert_eq!(tx1.len(), 1);
    let (_, _, aps1, chunk1) = decode_tx_aps(&tx1[0]);
    assert!(
        aps1.extended_header,
        "Block 1 must remain fragmented after mid-session source route shrinkage"
    );
    assert_eq!(
        aps1.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0x02,
            block_number: Some(1),
            ack_bitfield: None,
        })
    );
    assert_eq!(chunk1, &payload[64..]);

    // Final Block 1 ACK completes cleanly with Success.
    let ev1 = send_frag_ack(
        &mut host,
        dst,
        dst_ieee,
        &mut nwk_fc,
        &aps1,
        1,
        0x01,
        t0 + 110_000,
    );
    assert_eq!(
        ev1,
        HostEvent::ApsAck {
            src_addr: dst,
            aps_counter: aps_cnt,
            matched_in_flight: true,
        }
    );
    assert!(host.drain_aps_tx_failures().is_empty());
}

/// R4-Ideate Bug #5:
/// For a sleepy end-device child with a 2-block fragmented TX, when Block 0 ACK enqueues
/// Block 1 into `indirect_tx_queue`, the indirect entry must carry `Some(aps_counter)` so
/// `StormShaper` retry deferral prevents duplicate Block 1 enqueue while Block 1 is still
/// pending in indirect TX.
#[test]
fn frag_tx_sleepy_child_block1_preserves_indirect_aps_counter() {
    let mut host = new_host();
    let child_short = 0x6101u16;
    let child_ieee = 0x0015_8D00_0000_6101u64;
    let t0 = 100_000u64;

    host.import_backup_device(child_short, child_ieee, None);
    assert!(host.mark_backup_end_device(child_short, false));

    // 120 B payload -> 2 fragmented blocks for direct sleepy child.
    let payload: Vec<u8> = (0..120u8).map(|i| i.wrapping_add(0x40)).collect();
    let aps_cnt = host
        .enqueue_unicast_with_options(
            child_short,
            1,
            1,
            CLUSTER_OTA,
            PROFILE_HA,
            true,
            30,
            payload,
        )
        .expect("enqueue 120 B for sleepy child");

    // First tick enqueues Block 0 into indirect_tx_queue (not emitted over RF yet).
    let _ = host.tick(t0);
    assert_eq!(host.indirect_tx_len(child_ieee), 1);

    // Child polls (MAC Data Request) -> receives Block 0, indirect_tx_queue now empty.
    let poll0 = build_mac_data_request_spinel(child_short, 1);
    host.handle_spinel_rx(&poll0, t0 + 10_000).unwrap();
    let tx0 = host.tick(t0 + 10_000);
    assert_eq!(host.indirect_tx_len(child_ieee), 0);
    let block0_frame = tx0
        .iter()
        .find(|f| {
            decode_spinel_frame(f)
                .ok()
                .is_some_and(|sp| sp.prop == Some(SpinelProp::StreamRaw))
        })
        .expect("poll must emit Block 0");
    let (_, _, aps0, _) = decode_tx_aps(block0_frame);
    assert_eq!(aps0.aps_counter, aps_cnt);
    assert_eq!(aps0.ext_hdr.map(|e| e.fragmentation), Some(0x01));

    // Child sends Block 0 fragmented APS ACK -> enqueues Block 1 into indirect_tx_queue.
    let mut nwk_fc = 10u32;
    let ev0 = send_frag_ack(
        &mut host,
        child_short,
        child_ieee,
        &mut nwk_fc,
        &aps0,
        0,
        0x01,
        t0 + 50_000,
    );
    assert_eq!(
        ev0,
        HostEvent::ApsAck {
            src_addr: child_short,
            aps_counter: aps_cnt,
            matched_in_flight: false,
        }
    );
    assert_eq!(
        host.indirect_tx_len(child_ieee),
        1,
        "Block 1 must be queued in indirect_tx_queue"
    );

    // Advance past aps_ack_timeout_us (1.5 s) while Block 1 is STILL unexpired in indirect TX
    // (indirect TX TTL is 7.5 s): StormShaper must defer retry and NOT enqueue a duplicate Block 1!
    let _ = host.tick(t0 + 50_000 + 1_600_000);
    assert_eq!(
        host.indirect_tx_len(child_ieee),
        1,
        "StormShaper must not enqueue duplicate Block 1 while unexpired in indirect_tx_queue"
    );
}

#[test]
fn frag_tx_cancel_frees_slot_and_intermediate_ack_preserves_retry_stats() {
    let mut host = new_host();
    let dst = 0x6201u16;
    let dst_ieee = 0x0015_8D00_0000_6201u64;
    let t0 = 100_000u64;
    host.import_backup_device(dst, dst_ieee, None);

    // 1. Start a fragmented TX, let block 0 retry once (incrementing aps_retries_sent),
    //    then ACK block 0: reset_in_flight_block_timer must preserve stats.aps_retries_sent.
    let payload: Vec<u8> = (0..120u8).map(|i| i.wrapping_add(0x11)).collect();
    let aps_cnt = host
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_OTA,
            PROFILE_HA,
            true,
            30,
            payload.clone(),
        )
        .expect("enqueue 120 B");
    let tx0 = host.tick(t0);
    assert_eq!(tx0.len(), 1);
    let (_, _, aps0, _) = decode_tx_aps(&tx0[0]);
    assert_eq!(aps0.aps_counter, aps_cnt);

    // Trigger 1 APS retry of block 0.
    let t_retry = t0 + 1_600_000;
    let retry_tx = host.tick(t_retry);
    assert_eq!(retry_tx.len(), 1);
    let retries_before_ack = host.shaper_stats().aps_retries_sent;
    assert_eq!(retries_before_ack, 1);

    // ACK block 0 -> advances to block 1 without decrementing stats.aps_retries_sent.
    let mut nwk_fc = 20u32;
    let _ = send_frag_ack(
        &mut host,
        dst,
        dst_ieee,
        &mut nwk_fc,
        &aps0,
        0,
        0x01,
        t_retry + 50_000,
    );
    assert_eq!(
        host.shaper_stats().aps_retries_sent,
        retries_before_ack,
        "reset_in_flight_block_timer must not decrement stats.aps_retries_sent"
    );
    let _ = host.tick(t_retry + 50_000);

    // 2. Cancel the in-flight fragmented TX -> must immediately clear its TX frag slot.
    host.cancel_in_flight_unicast(dst, aps_cnt);
    assert_eq!(host.in_flight_count(), 0);

    // Enqueue 4 consecutive fragmented TXs (exceeding APS_FRAG_TX_MAX_SLOTS=2) and cancel each;
    // every one must emit block 0 on its first tick (proving cancel_in_flight_unicast frees slots).
    let mut t = t_retry + 500_000;
    for i in 0..4u16 {
        let d = 0x6210 + i;
        let cnt = host
            .enqueue_unicast_with_options(
                d,
                1,
                1,
                CLUSTER_OTA,
                PROFILE_HA,
                true,
                30,
                payload.clone(),
            )
            .expect("enqueue fragmented TX");
        let frames = host.tick(t);
        let emitted_frag = frames.iter().any(|f| {
            let (_, nwk, aps, _) = decode_tx_aps(f);
            nwk.dst_addr == d && aps.aps_counter == cnt && aps.ext_hdr.is_some()
        });
        assert!(emitted_frag, "slot must be free for fragmented TX #{i}");
        host.cancel_in_flight_unicast(d, cnt);
        t += 100_000;
    }
}
