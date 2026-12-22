// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real-world vendor-quirk & 128/256 scaling replay suite (CONF-5 / CONF-10).
//!
//! Covers Xiaomi/Aqara, Tuya, IKEA RODRET, Philips Hue, and simultaneous full-table
//! scaling under both `tables-256` (ZBT-2, 256) and `tables-128` (ZBT-1, 128).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use zigbee_host::aps_zcl::{
    build_aps_frag_ack_into, ApsDeliveryMode, ApsExtendedHeader, ApsFrameType, ApsHeader,
    UpdateDeviceCommand, UpdateDeviceStatus, ZclHeader, CLUSTER_ON_OFF, PROFILE_HA,
    ZCL_CMD_READ_ATTRIBUTES_RESPONSE, ZCL_CMD_REPORT_ATTRIBUTES,
};
use zigbee_host::host::{
    HostEvent, ZigbeeHost, ZigbeeHostConfig, MAC_CMD_DATA_REQUEST, MAX_DEVICES,
};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_link_status_cmd, build_rejoin_request_cmd,
    decrypt_nwk_frame, encrypt_nwk_frame, parse_leave_cmd, EndDeviceTimeoutReqCmd, LinkStatusEntry,
    NwkAuxSecHeader, NwkFrameControl, NwkHeader, RejoinRequestCmd, MAX_NEIGHBORS,
    MAX_SOURCE_ROUTE_DESTS, NWK_CMD_LEAVE, NWK_INTERPAN_FCF,
};
#[cfg(feature = "vendor-quirks")]
use zigbee_host::nwk::{NWK_BROADCAST_ALL, NWK_BROADCAST_RX_ON_IDLE};
use zigbee_host::persist::encode_snapshot;
use zigbee_host::storm_shaper::MAX_IN_FLIGHT_PER_DEST;

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const CLUSTER_BASIC: u16 = 0x0000;
const CLUSTER_TUYA_EF00: u16 = 0xEF00;

fn new_host(max_end_device_children: u8) -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.extended_pan_id = COORD_IEEE;
    cfg.mtorr_period_us = None;
    cfg.max_end_device_children = max_end_device_children;
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(false);
    host
}

fn drain_raw_tx(host: &mut ZigbeeHost, now_us: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    host.tick_with_burst_cap(now_us, 64, |frame| {
        // Spinel PropValueSet(0x03) + StreamRaw(113 / 0x71)
        if frame.len() > 3 && frame[1] == 0x03 && frame[2] == 113 {
            out.push(frame[3..].to_vec());
        }
    });
    out
}

fn build_mac_data_psdu(seq_num: u8, dst_addr: Addr, src_addr: Addr, payload: &[u8]) -> Vec<u8> {
    let dst_addr_mode = match dst_addr {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let src_addr_mode = match src_addr {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: matches!(dst_addr, Addr::Short(a) if a != 0xFFFF),
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode,
            },
            seq_num: Some(seq_num),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr,
            src_pan_id: None,
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload,
        },
        &mut psdu,
    )
    .expect("build MAC data frame");
    psdu[..len].to_vec()
}

fn build_mac_data_req_psdu(seq_num: u8, src_addr: Addr) -> Vec<u8> {
    let src_addr_mode = match src_addr {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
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
                src_addr_mode,
            },
            seq_num: Some(seq_num),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_DATA_REQUEST],
        },
        &mut psdu,
    )
    .expect("build MAC Data Request");
    psdu[..len].to_vec()
}

#[allow(clippy::too_many_arguments)]
fn build_device_nwk_psdu(
    src_short: u16,
    src_ieee: u64,
    nwk_dst: u16,
    mac_dst: Addr,
    is_command: bool,
    nwk_fc: u32,
    nwk_seq: u8,
    nwk_payload: &[u8],
) -> Vec<u8> {
    let mut fc = if is_command {
        NwkFrameControl::command_secured()
    } else {
        NwkFrameControl::data_secured()
    };
    fc.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fc,
        dst_addr: nwk_dst,
        src_addr: src_short,
        radius: 10,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, nwk_payload, &TEST_NWK_KEY).expect("NWK enc");
    build_mac_data_psdu(nwk_seq, mac_dst, Addr::Short(src_short), &enc_nwk)
}

fn decode_tx_nwk(psdu: &[u8]) -> (NwkHeader, Vec<u8>) {
    let mac = parse_frame(psdu).expect("valid MAC TX PSDU");
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
        .expect("NWK decrypt must succeed");
    (dec.header, dec.payload)
}

fn decode_tx_aps(psdu: &[u8]) -> (NwkHeader, ApsHeader, Vec<u8>) {
    let (nwk, payload) = decode_tx_nwk(psdu);
    let (aps, aps_len) = ApsHeader::parse(&payload).expect("valid APS header");
    (nwk, aps, payload[aps_len..].to_vec())
}

// ============================================================================
// Test 1: Xiaomi rejoin with new short without Leave preserves TCLK & purges old short
// ============================================================================

#[test]
fn xiaomi_rejoin_new_short_without_leave_preserves_tclk_and_purges_old_short() {
    let mut host = new_host(4);
    let dev_ieee = 0x0015_8D00_02AA_1101u64;
    let old_short = 0x2210u16;
    let new_short = 0x2299u16;
    let tclk = [0xA5u8; 16];
    let t0 = 1_000_000u64;

    host.import_backup_device(old_short, dev_ieee, Some(tclk));
    host.seed_source_route(old_short, &[0x1001], t0);
    // Queue an in-flight unicast to the old short address to verify purge on rejoin.
    let _cnt = host
        .enqueue_unicast_with_options(
            old_short,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x11, 0x01, 0x01],
        )
        .expect("enqueue unicast to old_short");
    assert_eq!(drain_raw_tx(&mut host, t0 + 10_000).len(), 1);
    assert_eq!(host.in_flight_count(), 1);

    // Xiaomi/Aqara device silently drops off and rejoins via router 0x1001 with a brand-new
    // short address without ever sending NWK Leave (APS Update-Device StandardSecuredRejoin).
    host.import_backup_device(0x1001, 0x0015_8D00_0100_1001, Some([0x11u8; 16]));
    let ev = host
        .handle_update_device(
            0x1001,
            UpdateDeviceCommand {
                device_ieee: dev_ieee,
                device_short: new_short,
                status: UpdateDeviceStatus::StandardSecuredRejoin,
            },
            t0 + 50_000,
        )
        .expect("secured rejoin Update-Device must succeed");
    assert!(
        matches!(
            ev,
            HostEvent::UpdateDevice {
                parent_short: 0x1001,
                cmd
            } if cmd.device_ieee == dev_ieee && cmd.device_short == new_short
        ),
        "expected UpdateDevice({new_short:#06x}), got {ev:?}"
    );

    // Verified TCLK must be preserved, mapping updated to new_short, and old_short purged.
    assert_eq!(host.ieee_to_short(dev_ieee), Some(new_short));
    assert_eq!(host.short_to_ieee(new_short), Some(dev_ieee));
    assert_eq!(host.short_to_ieee(old_short), None);
    assert_eq!(host.device_link_key(dev_ieee), tclk);
    assert_eq!(
        host.in_flight_count(),
        0,
        "stale in-flight unicasts to old_short must be purged on rejoin"
    );
    assert!(
        host.source_routes().get(old_short).is_none(),
        "stale source route to old_short must be purged on rejoin"
    );
}

// ============================================================================
// Test 2: Xiaomi SED slow poll (65s) -> aged-out Leave(rejoin=true) & FPB chain
// ============================================================================

#[test]
fn xiaomi_sed_slow_poll_65s_aged_out_leave_and_fpb_chain() {
    let mut host = new_host(4);
    let sed_ieee = 0x0015_8D00_02BB_2202u64;
    let sed_short = 0x2301u16;
    let t0 = 1_000_000u64;

    host.import_backup_device(sed_short, sed_ieee, None);

    // First attach as a direct sleepy end-device child via secured NWK Rejoin Request.
    let rejoin_cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 });
    let rejoin_psdu = build_device_nwk_psdu(
        sed_short,
        sed_ieee,
        COORD_SHORT,
        Addr::Short(COORD_SHORT),
        true,
        1,
        1,
        &rejoin_cmd,
    );
    let _ = host
        .handle_mac_psdu_rx_with_meta(&rejoin_psdu, Some(210), t0)
        .expect("direct SED rejoin accepted");
    let poll0 = build_mac_data_req_psdu(2, Addr::Short(sed_short));
    let _ = host
        .handle_mac_psdu_rx_with_meta(&poll0, Some(210), t0 + 10_000)
        .expect("drain rejoin response");
    let _ = drain_raw_tx(&mut host, t0 + 10_000);

    // Negotiate EndDeviceTimeout index 0 (10 s) so a 65 s Xiaomi/Aqara slow poll ages it out.
    let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 0, // 10 seconds
        end_device_config: 0,
    });
    let req_psdu = build_device_nwk_psdu(
        sed_short,
        sed_ieee,
        COORD_SHORT,
        Addr::Short(COORD_SHORT),
        true,
        2,
        2,
        &ed_req,
    );
    let _ = host
        .handle_mac_psdu_rx_with_meta(&req_psdu, Some(210), t0 + 20_000)
        .expect("EndDeviceTimeoutReq accepted");

    // Poll once to drain EndDeviceTimeoutRsp.
    let poll1 = build_mac_data_req_psdu(3, Addr::Short(sed_short));
    let _ = host
        .handle_mac_psdu_rx_with_meta(&poll1, Some(210), t0 + 100_000)
        .expect("initial poll");
    let _ = drain_raw_tx(&mut host, t0 + 100_000);

    // Advance 65 seconds with no polls -> child ages out during tick().
    let t_aged = t0 + 65_000_000;
    let _ = drain_raw_tx(&mut host, t_aged);

    // SED wakes up after 65 s and sends a MAC Data Request poll.
    let poll_late = build_mac_data_req_psdu(4, Addr::Short(sed_short));
    let _ = host
        .handle_mac_psdu_rx_with_meta(&poll_late, Some(210), t_aged + 1_000_000)
        .expect("late poll from aged-out SED");

    // Coordinator must queue an aged-out NWK Leave(request=1, rejoin=1) via FPB indirect TX.
    let (shorts_before, exts_before) = host.indirect_tx_src_match_addrs();
    assert!(
        shorts_before.contains(&sed_short) || exts_before.contains(&sed_ieee),
        "aged-out poll must arm FPB src_match for queued NWK Leave"
    );
    let mut tx_frames = drain_raw_tx(&mut host, t_aged + 1_000_000);
    // Second poll drains the queued Leave and clears FPB.
    let poll_drain = build_mac_data_req_psdu(5, Addr::Short(sed_short));
    let _ = host
        .handle_mac_psdu_rx_with_meta(&poll_drain, Some(210), t_aged + 1_050_000)
        .expect("FPB drain poll");
    tx_frames.extend(drain_raw_tx(&mut host, t_aged + 1_050_000));

    assert!(
        tx_frames.iter().any(|p| {
            let (_nwk, payload) = decode_tx_nwk(p);
            payload.first() == Some(&NWK_CMD_LEAVE)
                && parse_leave_cmd(&payload).is_ok_and(|l| l.rejoin && l.request)
        }),
        "expected aged-out NWK Leave(request=true, rejoin=true) to be transmitted to slow-polling SED"
    );

    // After draining, FPB src_match for this SED must be clean.
    let (shorts_after, exts_after) = host.indirect_tx_src_match_addrs();
    assert!(!shorts_after.contains(&sed_short));
    assert!(!exts_after.contains(&sed_ieee));
}

// ============================================================================
// Test 3: Xiaomi 0xFF01 / Tuya truncated ZCL reports fall through to ZclFrame
// ============================================================================

#[test]
fn xiaomi_nonstandard_post_join_report_falls_through_not_dropped() {
    let mut host = new_host(0);
    let dev_ieee = 0x0015_8D00_02CC_3303u64;
    let dev_short = 0x2401u16;
    let t0 = 2_000_000u64;

    host.import_backup_device(dev_short, dev_ieee, None);

    // 1. Xiaomi/Aqara 0xFF01 ReportAttributes on Basic cluster (0x0000) with OctetString (0x42)
    //    declaring length 0x20 (32 bytes) but only providing 6 bytes (TooShort).
    let mut zcl_report = ZclHeader::global_cmd(1, ZCL_CMD_REPORT_ATTRIBUTES).encode();
    zcl_report.extend_from_slice(&0xFF01u16.to_le_bytes()); // attr_id = 0xFF01
    zcl_report.push(0x42); // OctetString
    zcl_report.push(0x20); // declared 32 bytes
    zcl_report.extend_from_slice(&[0x01, 0x21, 0xBD, 0x0B, 0x03, 0x28]); // truncated TLV

    let mut aps_report = ApsHeader::unicast_ha(1, 1, CLUSTER_BASIC, 1, false).encode();
    aps_report.extend_from_slice(&zcl_report);
    let psdu1 = build_device_nwk_psdu(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        Addr::Short(COORD_SHORT),
        false,
        1,
        1,
        &aps_report,
    );
    let (ev1, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu1, Some(220), t0)
        .expect("truncated Xiaomi 0xFF01 ReportAttributes must NOT return Err");
    match ev1 {
        HostEvent::ZclFrame {
            src_addr,
            src_ep,
            cluster_id,
            payload,
        } => {
            assert_eq!(src_addr, dev_short);
            assert_eq!(src_ep, 1);
            assert_eq!(cluster_id, CLUSTER_BASIC);
            assert_eq!(payload, zcl_report);
        }
        other => panic!("expected HostEvent::ZclFrame fallback for Xiaomi 0xFF01, got {other:?}"),
    }

    // 2. Tuya ReadAttributesResponse with truncated body (status=0x00, type=0x21 u16, only 1 byte).
    let mut zcl_rsp = ZclHeader::global_cmd(2, ZCL_CMD_READ_ATTRIBUTES_RESPONSE).encode();
    zcl_rsp.extend_from_slice(&0x0004u16.to_le_bytes()); // attr_id
    zcl_rsp.push(0x00); // status = SUCCESS
    zcl_rsp.push(0x21); // Uint16 (needs 2 bytes)
    zcl_rsp.push(0xAB); // truncated: only 1 byte

    let mut aps_rsp = ApsHeader::unicast_ha(1, 1, CLUSTER_BASIC, 2, false).encode();
    aps_rsp.extend_from_slice(&zcl_rsp);
    let psdu2 = build_device_nwk_psdu(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        Addr::Short(COORD_SHORT),
        false,
        2,
        2,
        &aps_rsp,
    );
    let (ev2, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu2, Some(220), t0 + 10_000)
        .expect("truncated Tuya ReadAttributesResponse must NOT return Err");
    match ev2 {
        HostEvent::ZclFrame {
            src_addr,
            cluster_id,
            payload,
            ..
        } => {
            assert_eq!(src_addr, dev_short);
            assert_eq!(cluster_id, CLUSTER_BASIC);
            assert_eq!(payload, zcl_rsp);
        }
        other => {
            panic!("expected HostEvent::ZclFrame fallback for Tuya ReadAttrRsp, got {other:?}")
        }
    }
}

// ============================================================================
// Test 4: Tuya rapid rejoin storm rate-limited without starving other routers
// ============================================================================

#[test]
fn tuya_rapid_rejoin_storm_rate_limited_without_starving_other_routers() {
    let mut host = new_host(0);
    let t0 = 5_000_000u64;
    host.permit_join(180, t0);

    let tuya_router_short = 0x3101u16;
    let tuya_router_ieee = 0xA4C1_3800_0000_3101u64;
    let tuya_router_tclk = [0x31u8; 16];
    let healthy_router_short = 0x3202u16;
    let healthy_router_ieee = 0x0017_8801_0000_3202u64;
    let healthy_router_tclk = [0x32u8; 16];

    host.import_backup_device(tuya_router_short, tuya_router_ieee, Some(tuya_router_tclk));
    host.import_backup_device(
        healthy_router_short,
        healthy_router_ieee,
        Some(healthy_router_tclk),
    );

    // Tuya child storms 10 rapid Update-Device(StandardUnsecuredJoin) frames within 200 ms.
    let storm_child_ieee = 0xA4C1_38FF_0000_0001u64;
    let mut accepted = 0usize;
    let mut ignored = 0usize;
    for i in 0..10u32 {
        let upd = UpdateDeviceCommand {
            device_ieee: storm_child_ieee,
            device_short: 0x4100 + i as u16,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        let ev = host
            .handle_update_device(tuya_router_short, upd, t0 + u64::from(i) * 20_000)
            .expect("Update-Device handled cleanly");
        match ev {
            HostEvent::IgnoredMacFrame(_) => ignored += 1,
            _ => accepted += 1,
        }
    }
    assert_eq!(
        accepted, 1,
        "per-IEEE 1 s cooldown must accept only the first storm join"
    );
    assert_eq!(
        ignored, 9,
        "subsequent 9 storm joins within 1 s must be rate-limited"
    );

    // A separate healthy router's legitimate join in the same window must NOT be starved.
    let healthy_child_ieee = 0x0017_88FF_0000_0099u64;
    let healthy_upd = UpdateDeviceCommand {
        device_ieee: healthy_child_ieee,
        device_short: 0x4299,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let ev_ok = host
        .handle_update_device(healthy_router_short, healthy_upd, t0 + 250_000)
        .expect("healthy router join must succeed");
    assert!(
        !matches!(ev_ok, HostEvent::IgnoredMacFrame(_)),
        "healthy router join must not be starved by Tuya storm, got {ev_ok:?}"
    );
    assert_eq!(host.ieee_to_short(healthy_child_ieee), Some(0x4299));
}

// ============================================================================
// Test 5: Tuya missing APS ACK does not HoL-block healthy peers
// ============================================================================

#[cfg(feature = "vendor-quirks")]
#[test]
fn tuya_missing_aps_ack_does_not_hol_block_healthy_peers() {
    let mut host = new_host(0);
    let tuya_bad = 0x5101u16;
    let healthy_peers = [0x5201u16, 0x5202u16, 0x5203u16];
    let t0 = 1_000_000u64;

    host.import_backup_device(tuya_bad, 0xA4C1_3800_0000_5101, None);
    for (idx, &peer) in healthy_peers.iter().enumerate() {
        host.import_backup_device(peer, 0x0017_8801_0000_5201 + idx as u64, None);
    }

    // Flood MAX_IN_FLIGHT_PER_DEST + 4 ACK-requested unicasts (Tuya 0xEF00) to the non-ACKing
    // Tuya router so StormShaper OnOff dedup does not collapse them.
    let tuya_burst = MAX_IN_FLIGHT_PER_DEST + 4;
    for i in 0..tuya_burst {
        assert!(
            host.enqueue_unicast_with_options(
                tuya_bad,
                1,
                1,
                CLUSTER_TUYA_EF00,
                PROFILE_HA,
                true,
                30,
                vec![0x11, (i + 1) as u8, 0x00, 0x00, i as u8],
            )
            .is_some(),
            "enqueue Tuya unicast #{i}"
        );
    }
    // Enqueue unicasts to 3 healthy peers AFTER the Tuya burst.
    for (idx, &peer) in healthy_peers.iter().enumerate() {
        assert!(
            host.enqueue_unicast_with_options(
                peer,
                1,
                1,
                CLUSTER_ON_OFF,
                PROFILE_HA,
                true,
                30,
                vec![0x11, (0x80 + idx) as u8, 0x01],
            )
            .is_some(),
            "enqueue healthy peer {peer:#06x}"
        );
    }

    // Tick at 10 ms pacing intervals (before any 750 ms APS ACK timeout).
    let mut tuya_tx_count = 0usize;
    let mut healthy_sent = Vec::new();
    for step in 0..(tuya_burst + healthy_peers.len() + 4) {
        let now = t0 + (step as u64) * 10_000;
        for psdu in drain_raw_tx(&mut host, now) {
            let (nwk, _aps, _payload) = decode_tx_aps(&psdu);
            if nwk.dst_addr == tuya_bad {
                tuya_tx_count += 1;
            } else if healthy_peers.contains(&nwk.dst_addr) {
                healthy_sent.push(nwk.dst_addr);
            }
        }
    }

    assert_eq!(
        tuya_tx_count, MAX_IN_FLIGHT_PER_DEST,
        "non-ACKing Tuya peer must be capped at MAX_IN_FLIGHT_PER_DEST ({MAX_IN_FLIGHT_PER_DEST})"
    );
    assert_eq!(
        healthy_sent,
        healthy_peers.to_vec(),
        "all 3 healthy peers must drain immediately without HoL blocking"
    );
}

// ============================================================================
// Test 6: Tuya 0xEF00 large payload fragmented with ACK, rejected without ACK
// ============================================================================

#[test]
fn tuya_ef00_large_payload_fragmented_with_ack_and_rejected_without_ack() {
    let mut host = new_host(0);
    let dst = 0x6101u16;
    let dst_ieee = 0xA4C1_3800_0000_6101u64;
    let t0 = 1_000_000u64;

    host.import_backup_device(dst, dst_ieee, None);
    let large_payload: Vec<u8> = (0..160u8)
        .map(|i| i.wrapping_mul(5).wrapping_add(0x11))
        .collect();

    // Without ack_request, oversized payload requiring APS fragmentation MUST NOT emit any RF TX.
    let _no_ack_cnt = host.enqueue_unicast_with_options(
        dst,
        1,
        1,
        CLUSTER_TUYA_EF00,
        PROFILE_HA,
        false,
        30,
        large_payload.clone(),
    );
    assert!(
        drain_raw_tx(&mut host, t0).is_empty(),
        "oversized Tuya 0xEF00 payload with ack_request=false must be rejected with zero RF TX"
    );
    assert_eq!(host.in_flight_count(), 0);

    // With ack_request=true, oversized payload MUST be accepted and fragmented block-by-block.
    let _cnt = host
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_TUYA_EF00,
            PROFILE_HA,
            true,
            30,
            large_payload.clone(),
        )
        .expect("oversized Tuya 0xEF00 payload with ack_request=true must be accepted");

    let mut reassembled = Vec::new();
    let mut nwk_fc = 1u32;
    let mut now = t0;
    let mut blocks = 0u8;
    loop {
        let tx = drain_raw_tx(&mut host, now);
        assert_eq!(
            tx.len(),
            1,
            "expected 1 fragmented block TX at block {blocks}"
        );
        let (nwk, aps, chunk) = decode_tx_aps(&tx[0]);
        assert_eq!(nwk.dst_addr, dst);
        assert_eq!(aps.cluster_id, Some(CLUSTER_TUYA_EF00));
        assert_eq!(aps.frame_type, ApsFrameType::Data);
        let ext = aps
            .ext_hdr
            .expect("fragmented block must carry ApsExtendedHeader");
        reassembled.extend_from_slice(&chunk);

        let ack_block = if blocks == 0 {
            assert_eq!(
                ext.fragmentation, 0x01,
                "first block must have fragmentation=0x01"
            );
            0
        } else {
            assert_eq!(
                ext.fragmentation, 0x02,
                "continuation block must have fragmentation=0x02"
            );
            assert_eq!(ext.block_number, Some(blocks));
            blocks
        };
        let mut ack_buf = [0u8; 12];
        let ack_len = build_aps_frag_ack_into(&aps, ack_block, 0x01, &mut ack_buf);
        let ack_psdu = build_device_nwk_psdu(
            dst,
            dst_ieee,
            COORD_SHORT,
            Addr::Short(COORD_SHORT),
            false,
            nwk_fc,
            nwk_fc as u8,
            &ack_buf[..ack_len],
        );
        nwk_fc += 1;
        now += 20_000;
        let _ = host
            .handle_mac_psdu_rx_with_meta(&ack_psdu, Some(220), now)
            .expect("fragmented APS ACK accepted");
        blocks += 1;
        if host.in_flight_count() == 0 {
            break;
        }
        assert!(blocks < 8, "fragmented TX must terminate cleanly");
        now += 20_000;
    }

    assert!(
        blocks >= 2,
        "160 B Tuya payload must span >= 2 APS fragments"
    );
    assert_eq!(reassembled, large_payload);
}

// ============================================================================
// Test 7: IKEA RODRET burst of 12 groupcasts in 2s + 0x0000 broadcast all delivered
// ============================================================================

#[cfg(feature = "vendor-quirks")]
#[test]
fn ikea_rodret_burst_12_groupcasts_in_2s_and_0x0000_bcast_all_delivered() {
    let mut host = new_host(0);
    let rodret_short = 0x7101u16;
    let rodret_ieee = 0x9035_EAFF_FE00_7101u64;
    let t0 = 10_000_000u64;

    host.import_backup_device(rodret_short, rodret_ieee, None);

    // 12 rapid groupcast button presses within 2 seconds (150 ms apart).
    for i in 0..12u8 {
        let mut aps = ApsHeader::groupcast_ha(0x1001, 1, CLUSTER_ON_OFF, i + 1).encode();
        aps.extend_from_slice(&[0x01, i + 1, 0x02]); // ZCL cluster-specific Toggle
        let psdu = build_device_nwk_psdu(
            rodret_short,
            rodret_ieee,
            NWK_BROADCAST_RX_ON_IDLE,
            Addr::Short(0xFFFF),
            false,
            u32::from(i) + 1,
            i + 1,
            &aps,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(215), t0 + u64::from(i) * 150_000)
            .expect("RODRET groupcast must succeed");
        assert!(
            matches!(ev, HostEvent::ZclFrame { src_addr, cluster_id, .. } if src_addr == rodret_short && cluster_id == CLUSTER_ON_OFF),
            "RODRET press #{i} must be delivered as ZclFrame, got {ev:?}"
        );
    }

    // IKEA RODRET quirk: APS groupcast sent with NWK dst 0x0000 / MAC broadcast 0xFFFF.
    let mut aps_bcast = ApsHeader::groupcast_ha(0x1001, 1, CLUSTER_ON_OFF, 20).encode();
    aps_bcast.extend_from_slice(&[0x01, 20, 0x01]); // ZCL On
    let psdu_0000 = build_device_nwk_psdu(
        rodret_short,
        rodret_ieee,
        COORD_SHORT,
        Addr::Short(0xFFFF),
        false,
        20,
        20,
        &aps_bcast,
    );
    let (ev_0000, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu_0000, Some(215), t0 + 1_900_000)
        .expect("RODRET 0x0000 broadcast must succeed");
    assert!(
        matches!(ev_0000, HostEvent::ZclFrame { src_addr, cluster_id, .. } if src_addr == rodret_short && cluster_id == CLUSTER_ON_OFF),
        "RODRET 0x0000 broadcast must be delivered, got {ev_0000:?}"
    );

    // Also verify NWK_BROADCAST_ALL (0xFFFF) delivery in the same 2 s window.
    let mut aps_all = ApsHeader::groupcast_ha(0x1001, 1, CLUSTER_ON_OFF, 21).encode();
    aps_all.extend_from_slice(&[0x01, 21, 0x00]); // ZCL Off
    let psdu_all = build_device_nwk_psdu(
        rodret_short,
        rodret_ieee,
        NWK_BROADCAST_ALL,
        Addr::Short(0xFFFF),
        false,
        21,
        21,
        &aps_all,
    );
    let (ev_all, _) = host
        .handle_mac_psdu_rx_with_meta(&psdu_all, Some(215), t0 + 1_950_000)
        .expect("RODRET 0xFFFF broadcast must succeed");
    assert!(
        matches!(ev_all, HostEvent::ZclFrame { src_addr, cluster_id, .. } if src_addr == rodret_short && cluster_id == CLUSTER_ON_OFF),
        "RODRET 0xFFFF broadcast must be delivered, got {ev_all:?}"
    );
}

// ============================================================================
// Test 8: Hue fragmented 200B RX reassembly & Touchlink Inter-PAN RX/TX
// ============================================================================

#[test]
fn hue_fragmented_200b_rx_reassembly_and_touchlink_interpan_rx_tx() {
    let mut host = new_host(0);
    let hue_short = 0x8101u16;
    let hue_ieee = 0x0017_8801_0800_8101u64;
    let t0 = 2_000_000u64;

    host.import_backup_device(hue_short, hue_ieee, None);

    // Part A: Philips Hue sends a 200-byte fragmented APS RX payload across 4 blocks (50 B each).
    let mut full_payload = vec![0x01, 0x55, 0x0A]; // cluster-specific ZCL header
    for i in 3..200usize {
        full_payload.push((i as u8).wrapping_mul(7).wrapping_add(3));
    }
    let chunk_size = 50usize;
    let total_blocks = 4u8;
    let aps_counter = 0x42u8;

    let mut final_event = None;
    for blk in 0..total_blocks {
        let start = usize::from(blk) * chunk_size;
        let end = start + chunk_size;
        let mut aps_hdr = ApsHeader::unicast_ha(1, 11, CLUSTER_ON_OFF, aps_counter, true);
        aps_hdr.extended_header = true;
        aps_hdr.ext_hdr = Some(ApsExtendedHeader {
            fragmentation: if blk == 0 { 0x01 } else { 0x02 },
            block_number: Some(if blk == 0 { total_blocks } else { blk }),
            ack_bitfield: None,
        });
        let mut aps_bytes = aps_hdr.encode();
        aps_bytes.extend_from_slice(&full_payload[start..end]);
        let psdu = build_device_nwk_psdu(
            hue_short,
            hue_ieee,
            COORD_SHORT,
            Addr::Short(COORD_SHORT),
            false,
            u32::from(blk) + 1,
            blk + 1,
            &aps_bytes,
        );
        let (ev, _) = host
            .handle_mac_psdu_rx_with_meta(&psdu, Some(230), t0 + u64::from(blk) * 15_000)
            .expect("Hue fragment RX must succeed");
        let acks = drain_raw_tx(&mut host, t0 + u64::from(blk) * 15_000);
        assert!(
            !acks.is_empty(),
            "coordinator must emit fragmented APS ACK for Hue block {blk}"
        );
        if blk + 1 < total_blocks {
            assert!(
                matches!(ev, HostEvent::ApsFragmentReceived { .. }),
                "intermediate Hue block {blk} must buffer, got {ev:?}"
            );
        } else {
            final_event = Some(ev);
        }
    }

    match final_event.expect("final Hue block event") {
        HostEvent::ZclFrame {
            src_addr,
            src_ep,
            cluster_id,
            payload,
        } => {
            assert_eq!(src_addr, hue_short);
            assert_eq!(src_ep, 11);
            assert_eq!(cluster_id, CLUSTER_ON_OFF);
            assert_eq!(payload.len(), 200);
            assert_eq!(payload, full_payload);
        }
        other => panic!("expected reassembled 200B ZclFrame from Hue, got {other:?}"),
    }

    // Part B: Touchlink Inter-PAN RX (& TX when `touchlink` feature is enabled).
    let tl_payload = [0x11, 0x01, 0x00, 0x12, 0x34, 0x56, 0x78, 0x02, 0x12]; // Scan Request
    let tl_aps = ApsHeader::interpan(
        ApsDeliveryMode::Broadcast,
        None,
        0x1000, // CLUSTER_TOUCHLINK
        0xC05E, // PROFILE_ZLL
    )
    .encode();
    let mut interpan_mac_payload = Vec::with_capacity(2 + tl_aps.len() + tl_payload.len());
    interpan_mac_payload.extend_from_slice(&NWK_INTERPAN_FCF);
    interpan_mac_payload.extend_from_slice(&tl_aps);
    interpan_mac_payload.extend_from_slice(&tl_payload);

    let mut tl_psdu = [0u8; MAX_PSDU_LEN];
    let tl_len = build_frame(
        &FrameBuilder {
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
            seq_num: Some(9),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: Some(0xBEEF),
            src_addr: Addr::Extended(hue_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &interpan_mac_payload,
        },
        &mut tl_psdu,
    )
    .expect("build Touchlink Inter-PAN PSDU");

    let (tl_ev, _) = host
        .handle_mac_psdu_rx_with_meta(&tl_psdu[..tl_len], Some(240), t0 + 200_000)
        .expect("Touchlink Inter-PAN RX must not error");

    #[cfg(feature = "touchlink")]
    {
        match tl_ev {
            HostEvent::InterPanFrame {
                src_pan_id,
                src_ieee,
                cluster_id,
                profile_id,
                was_broadcast,
                payload,
                ..
            } => {
                assert_eq!(src_pan_id, 0xBEEF);
                assert_eq!(src_ieee, Some(hue_ieee));
                assert_eq!(cluster_id, 0x1000);
                assert_eq!(profile_id, 0xC05E);
                assert!(was_broadcast);
                assert_eq!(payload, tl_payload);
            }
            other => panic!("expected HostEvent::InterPanFrame, got {other:?}"),
        }

        // Touchlink Inter-PAN TX roundtrip via build_interpan_spinel_into.
        let mut out_sp = [0u8; MAX_PSDU_LEN + 8];
        let sp_len = host
            .build_interpan_spinel_into(
                0xBEEF,
                0x03, // Extended unicast
                hue_ieee.to_le_bytes(),
                0x1000,
                0xC05E,
                &tl_payload,
                &mut out_sp,
            )
            .expect("build_interpan_spinel_into");
        assert!(sp_len > 3);
        let parsed_tx = parse_frame(&out_sp[3..sp_len]).expect("parse Touchlink TX PSDU");
        assert_eq!(parsed_tx.prefix.dst_addr, Addr::Extended(hue_ieee));
        assert_eq!(&parsed_tx.payload[..2], &NWK_INTERPAN_FCF);
    }

    #[cfg(not(feature = "touchlink"))]
    {
        assert!(
            matches!(tl_ev, HostEvent::IgnoredMacFrame(FrameType::Data)),
            "Touchlink disabled build must cleanly ignore Inter-PAN frames, got {tl_ev:?}"
        );
    }
}

// ============================================================================
// Test 9: Simultaneous full tables ZBT-1 (128) and ZBT-2 (256) + eviction cleanup
// ============================================================================

#[test]
fn scale_simultaneous_full_tables_zbt1_128_and_zbt2_256() {
    #[cfg(all(feature = "tables-128", not(feature = "tables-256")))]
    {
        assert_eq!(MAX_DEVICES, 128);
        assert_eq!(MAX_NEIGHBORS, 64);
        assert_eq!(MAX_SOURCE_ROUTE_DESTS, 128);
        assert_eq!(MAX_IN_FLIGHT_PER_DEST, 4);
    }
    #[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
    {
        assert_eq!(MAX_DEVICES, 256);
        assert_eq!(MAX_NEIGHBORS, 256);
        assert_eq!(MAX_SOURCE_ROUTE_DESTS, 256);
        assert_eq!(MAX_IN_FLIGHT_PER_DEST, 8);
    }

    let mut host = new_host(0);
    let t0 = 10_000_000u64;

    // 1. Fill all MAX_DEVICES device table slots + MAX_SOURCE_ROUTE_DESTS source routes.
    for i in 0..MAX_DEVICES {
        let short = 0x1000u16 + i as u16;
        let ieee = 0x0015_8D00_1000_0000u64 + i as u64;
        host.import_backup_device(short, ieee, None);
    }
    assert_eq!(host.export_device_count(), MAX_DEVICES);

    // 2. Fill all MAX_NEIGHBORS direct 1-hop router neighbors via Link Status frames so each
    //    gets an empty direct-hop marker in source_routes, then push 4 extra neighbors to
    //    trigger neighbor eviction and verify stale empty direct-hop markers are cleaned up!
    let extra_neighbors = 4usize;
    for i in 0..(MAX_NEIGHBORS + extra_neighbors) {
        let short = 0x1000u16 + (i % MAX_DEVICES) as u16;
        let ieee = 0x0015_8D00_1000_0000u64 + (i % MAX_DEVICES) as u64;
        // For overflow neighbors beyond MAX_NEIGHBORS when MAX_NEIGHBORS == MAX_DEVICES,
        // use distinct router short addresses 0x2000+ so eviction definitely triggers.
        let (nb_short, nb_ieee) = if i < MAX_NEIGHBORS {
            (short, ieee)
        } else {
            let overflow = (i - MAX_NEIGHBORS) as u16;
            (
                0x2000 + overflow,
                0x0015_8D00_2000_0000u64 + u64::from(overflow),
            )
        };
        let ls = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: COORD_SHORT,
                incoming_cost: 1,
                outgoing_cost: 1,
            }],
            true,
            true,
        );
        let psdu = build_device_nwk_psdu(
            nb_short,
            nb_ieee,
            0xFFFC,
            Addr::Short(0xFFFF),
            true,
            1,
            (i & 0xFF) as u8,
            &ls,
        );
        let _ = host.handle_mac_psdu_rx_with_meta(&psdu, Some(220), t0 + (i as u64) * 1_000);
    }

    // Verify Fix 3: evicted oldest neighbor's stale empty direct-hop marker was removed from
    // source_routes (0x1000 was inserted first at t0 and evicted once MAX_NEIGHBORS overflowed).
    assert!(
        host.source_routes()
            .get(0x1000)
            .is_none_or(|e| !e.relays.is_empty()),
        "evicted neighbor 0x1000 must not retain a stale empty direct-hop marker in source_routes"
    );

    // Seed multi-hop source routes across remaining devices up to MAX_SOURCE_ROUTE_DESTS.
    for i in 0..MAX_SOURCE_ROUTE_DESTS {
        let dst = 0x1000u16 + (i % MAX_DEVICES) as u16;
        let relay = 0x1000u16 + ((i + 1) % MAX_DEVICES) as u16;
        if dst != relay {
            host.seed_source_route(dst, &[relay], t0 + 5_000_000 + (i as u64) * 100);
        }
    }

    // 3. Export & re-import full snapshot at max scale and verify lossless device count.
    let snap = encode_snapshot(&host.export_snapshot());
    let mut restored = new_host(0);
    restored
        .import_snapshot_bytes(&snap, t0 + 10_000_000)
        .expect("full-scale snapshot import must succeed");
    assert_eq!(restored.export_device_count(), MAX_DEVICES);

    // 4. Verify unicast TX works cleanly on restored full-scale host.
    let target = 0x1000u16 + (MAX_DEVICES as u16 - 1);
    assert!(restored
        .enqueue_unicast_with_options(
            target,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x11, 0x01, 0x01],
        )
        .is_some());
    let tx = drain_raw_tx(&mut restored, t0 + 10_050_000);
    assert_eq!(tx.len(), 1);
    let (nwk, _aps, _payload) = decode_tx_aps(&tx[0]);
    assert_eq!(nwk.dst_addr, target);
}
