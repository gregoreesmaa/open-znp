// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for Round 31 consolidated audit fixes in `zigbee-host`
//! (`JJ1-1`, `JJ1-2`, `JJ5-1`, `JJ5-2`, `JJ5-3`, `JJ11-1`, `JJ11-2`, `JJ11-3`).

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
    ApsDeliveryMode, ApsFrameType, RequestKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus,
    CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA,
    REQUEST_KEY_TYPE_TC_LINK_KEY,
};
use zigbee_host::nwk::{
    build_rejoin_request_cmd, build_zigbee_nonce, NwkDiscoverRoute, NwkFrameType, RejoinRequestCmd,
};
use zigbee_host::security::ZIGBEE_ALLIANCE_09_KEY;
use zigbee_host::storm_shaper::{ScheduledTx, StormShaper, StormShaperConfig};
use zigbee_host::{
    encrypt_nwk_frame, ApsHeader, HostError, HostEvent, NwkAuxSecHeader, NwkError, NwkFrameControl,
    NwkHeader, ZigbeeHost, ZigbeeHostConfig,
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
    host.set_tclk_rng_seed([0x31; 32]);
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
    let len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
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
    wrap_psdu_spinel(&psdu[..len])
}

fn build_aps_secured_cmd(
    aps_counter: u8,
    ack_request: bool,
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    cmd_payload: &[u8],
) -> Vec<u8> {
    let hdr = ApsHeader::command(aps_counter, true, ack_request).encode();
    let sec_ctrl_wire: u8 = 0x20; // key_id = 0x00 (Data/Link key), extended_nonce = true, level = 0
    let sec_ctrl_aad: u8 = sec_ctrl_wire | 0x05;
    let mut aux_aad = Vec::with_capacity(13);
    aux_aad.push(sec_ctrl_aad);
    aux_aad.extend_from_slice(&aps_fc.to_le_bytes());
    aux_aad.extend_from_slice(&src_ieee.to_le_bytes());
    let mut aad = Vec::with_capacity(hdr.len() + aux_aad.len());
    aad.extend_from_slice(&hdr);
    aad.extend_from_slice(&aux_aad);
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, sec_ctrl_aad);
    let mut ct = cmd_payload.to_vec();
    let mut mic = [0u8; 4];
    let mic_len = ccm_star_encrypt(
        key,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    let mut out = Vec::with_capacity(hdr.len() + 13 + ct.len() + mic_len);
    out.extend_from_slice(&hdr);
    out.push(sec_ctrl_wire);
    out.extend_from_slice(&aps_fc.to_le_bytes());
    out.extend_from_slice(&src_ieee.to_le_bytes());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic[..mic_len]);
    out
}

fn fill_immediate_tx_to_headroom(host: &mut ZigbeeHost, t0: u64) {
    let filler_short = 0x3190u16;
    let filler_ieee = 0x0015_8D00_3190_0001u64;
    host.import_backup_device(filler_short, filler_ieee, None);
    for i in 0..56u8 {
        let mut d = [0u8; 16];
        let dl = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            security: false,
            ack_request: true,
            ack_format: false,
            extended_header: false,
            dst_endpoint: Some(1),
            group_id: None,
            cluster_id: Some(CLUSTER_ON_OFF),
            profile_id: Some(PROFILE_HA),
            src_endpoint: Some(1),
            aps_counter: 10u8.wrapping_add(i),
            ext_hdr: None,
        }
        .try_encode_into(&mut d)
        .unwrap();
        let rx = build_secured_nwk_rx(
            Addr::Short(filler_short),
            Addr::Short(COORD_SHORT),
            filler_short,
            COORD_SHORT,
            filler_ieee,
            Some(filler_ieee),
            NwkFrameType::Data,
            1,
            100 + u32::from(i),
            i.wrapping_add(1),
            &d[..dl],
        );
        let _ = host.handle_spinel_rx(&rx, t0 + u64::from(i) * 100).unwrap();
    }
}

/// JJ1-1: `is_direct_from_auth_src` must enforce `short_to_ieee`, `ieee_to_short`, and
/// `nwk_header.src_ieee` binding symmetrically on `Addr::Short` just as on `Addr::Extended`.
#[test]
fn jj1_1_direct_from_auth_src_enforces_binding_on_mac_short() {
    let mut host = make_host();
    let victim_short = 0x3101u16;
    let victim_ieee = 0x0015_8D00_3101_0001u64;
    let victim_tclk = [0xA1; 16];
    let other_short = 0x3102u16;
    let other_ieee = 0x0015_8D00_3101_0002u64;
    host.import_backup_device(victim_short, victim_ieee, Some(victim_tclk));
    host.import_backup_device(other_short, other_ieee, Some([0xA2; 16]));
    host.permit_join(60, 1_000);

    // Advance victim's incoming_nwk_fc to 50 with a valid frame.
    let mut zcl_hdr = [0u8; 16];
    let zl = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        security: false,
        ack_request: false,
        ack_format: false,
        extended_header: false,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter: 1,
        ext_hdr: None,
    }
    .try_encode_into(&mut zcl_hdr)
    .unwrap();
    let valid_rx = build_secured_nwk_rx(
        Addr::Short(victim_short),
        Addr::Short(COORD_SHORT),
        victim_short,
        COORD_SHORT,
        victim_ieee,
        Some(victim_ieee),
        NwkFrameType::Data,
        1,
        50,
        1,
        &zcl_hdr[..zl],
    );
    let _ = host.handle_spinel_rx(&valid_rx, 2_000).unwrap();

    // Arm pending_tc_rejoin_fc_reset for victim_ieee (e.g., via Update-Device(StandardUnsecuredJoin)
    // with new_short = 0x3103).
    let _ = host
        .handle_update_device(
            other_short,
            UpdateDeviceCommand {
                device_ieee: victim_ieee,
                device_short: 0x3103,
                status: UpdateDeviceStatus::StandardUnsecuredJoin,
            },
            10_000,
        )
        .unwrap();

    // Now spoof a frame with MAC.src = Short(other_short), NWK.src = other_short (bound to
    // other_ieee != victim_ieee), aux.src_ieee = victim_ieee, low nwk_fc = 1.
    // JJ1-1: Must NOT be treated as `is_direct_from_auth_src`, so deferred NWK FC reset is refused.
    let req_cmd = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();
    let req_aps =
        build_aps_secured_cmd(2, false, 1, victim_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_cmd);
    let spoofed_rx = build_secured_nwk_rx(
        Addr::Short(other_short),
        Addr::Short(COORD_SHORT),
        other_short,
        COORD_SHORT,
        victim_ieee,
        Some(victim_ieee),
        NwkFrameType::Data,
        1,
        1,
        2,
        &req_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&spoofed_rx, 20_000),
        Err(HostError::Nwk(NwkError::ReplayDetected)),
        "JJ1-1: Addr::Short belonging to another IEEE must not pass is_direct_from_auth_src"
    );

    // Also reject when MAC.src = Short(0x0000) / NWK.src = 0x0000 (COORDINATOR_SHORT_ADDR).
    let coord_spoof = build_secured_nwk_rx(
        Addr::Short(COORD_SHORT),
        Addr::Short(COORD_SHORT),
        COORD_SHORT,
        COORD_SHORT,
        victim_ieee,
        Some(victim_ieee),
        NwkFrameType::Data,
        1,
        1,
        3,
        &req_aps,
    );
    let coord_res = host.handle_spinel_rx(&coord_spoof, 30_000);
    assert!(
        coord_res.is_err() || matches!(coord_res, Ok(HostEvent::IgnoredMacFrame(_))),
        "JJ1-1: COORDINATOR_SHORT_ADDR must be rejected, got {coord_res:?}"
    );
}

/// JJ1-2: Sleepy secured `Rejoin Request` enforces `SECURED_REJOIN_REPLY_MAX_PER_SEC` and
/// `immediate_tx` headroom, treats FFD with `rx_on_when_idle=0` as non-sleepy, and checks
/// `should_enqueue` before burning `nwk_frame_counter` on denied sleepy rejoins.
#[test]
fn jj1_2_sleepy_secured_rejoin_rate_limit_ffd_check_and_no_fc_burn() {
    let mut host = make_host();
    let t0 = 10_000_000u64;
    host.permit_join(60, t0);

    // 1. FFD (bit 1 = 1) with rx_on_when_idle = 0 (bit 3 = 0): capability = 0x82.
    //    Must NOT be treated as sleepy indirect -- reply goes to immediate_tx, not indirect_tx_queue.
    let ffd_short = 0x3120u16;
    let ffd_ieee = 0x0015_8D00_3120_0001u64;
    host.import_backup_device(ffd_short, ffd_ieee, Some([0xB1; 16]));
    let ffd_rejoin = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x82 });
    let rx_ffd = build_secured_nwk_rx(
        Addr::Short(ffd_short),
        Addr::Short(COORD_SHORT),
        ffd_short,
        COORD_SHORT,
        ffd_ieee,
        Some(ffd_ieee),
        NwkFrameType::Command,
        1,
        10,
        1,
        &ffd_rejoin,
    );
    let _ = host.handle_spinel_rx(&rx_ffd, t0).unwrap();
    assert_eq!(
        host.indirect_tx_len(ffd_ieee),
        0,
        "JJ1-2: FFD with rx_on_when_idle=0 must not be queued as sleepy indirect"
    );
    assert!(
        !host.tick(t0).is_empty(),
        "JJ1-2: FFD rejoin response must be sent immediately"
    );

    // 2. Sleepy secured rejoin replies must enforce SECURED_REJOIN_REPLY_MAX_PER_SEC (16/s).
    //    (1 was already used by ffd_rejoin in the same second, so 15 more succeed, 16th is throttled.)
    let sed_rejoin = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 });
    for i in 0..16u16 {
        let short = 0x3130 + i;
        let ieee = 0x0015_8D00_3130_0001 + u64::from(i);
        host.import_backup_device(short, ieee, Some([0xB2; 16]));
        let rx = build_secured_nwk_rx(
            Addr::Short(short),
            Addr::Short(COORD_SHORT),
            short,
            COORD_SHORT,
            ieee,
            Some(ieee),
            NwkFrameType::Command,
            1,
            10,
            (i as u8).wrapping_add(10),
            &sed_rejoin,
        );
        let _ = host
            .handle_spinel_rx(&rx, t0 + u64::from(i + 1) * 1_000)
            .unwrap();
        let _ = host.tick(t0 + u64::from(i + 1) * 1_000);
        if i < 15 {
            assert!(
                host.indirect_tx_len(ieee) > 0,
                "JJ1-2: sleepy rejoin {i} within 16/s cap should enqueue"
            );
        } else {
            assert_eq!(
                host.indirect_tx_len(ieee),
                0,
                "JJ1-2: 17th secured rejoin in same second must be throttled"
            );
        }
    }

    // 3. Denied sleepy secured rejoin (when denied per-device cap == 2 is reached) must NOT
    //    burn outgoing nwk_frame_counter.
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 0; // force PAN_AT_CAPACITY (denied) on sleepy rejoin
    let mut host2 = ZigbeeHost::new(cfg);
    let dev_short = 0x3150u16;
    let dev_ieee = 0x0015_8D00_3150_0001u64;
    host2.import_backup_device(dev_short, dev_ieee, Some([0xB3; 16]));
    for k in 0..2u32 {
        let rx = build_secured_nwk_rx(
            Addr::Short(dev_short),
            Addr::Short(COORD_SHORT),
            dev_short,
            COORD_SHORT,
            dev_ieee,
            Some(dev_ieee),
            NwkFrameType::Command,
            1,
            10 + k,
            (k as u8) + 1,
            &sed_rejoin,
        );
        let _ = host2
            .handle_spinel_rx(&rx, 10_000 + u64::from(k) * 1_000)
            .unwrap();
    }
    assert_eq!(host2.indirect_tx_len(dev_ieee), 2);
    let fc_before = host2.nwk_frame_counter();
    let rx3 = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Command,
        1,
        12,
        3,
        &sed_rejoin,
    );
    let _ = host2.handle_spinel_rx(&rx3, 13_000).unwrap();
    assert_eq!(
        host2.nwk_frame_counter(),
        fc_before,
        "JJ1-2: denied sleepy rejoin with should_enqueue=false must not burn nwk_frame_counter"
    );
}

/// JJ5-1: `CLUSTER_LEVEL_CONTROL` is a barrier for `CLUSTER_COLOR_CONTROL` in both
/// `unicast_barrier_start_in` and `cancel_actuator_unicasts_for_light`.
#[test]
fn jj5_1_storm_shaper_color_control_barrier_for_level_control() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let addr = 0x5101u16;
    // Queue: Color1 -> Level (cluster-specific, non-zero) -> Color2.
    // Color2 MUST NOT coalesce backward past Level, so Color1 must survive!
    let color1 = vec![0x11, 0x01, 0x0A, 0xFA, 0x00, 0x00, 0x00]; // MoveToColorTemp(250)
    let level = vec![0x11, 0x02, 0x00, 0x80, 0x00, 0x00]; // MoveToLevel(128)
    let color2 = vec![0x11, 0x03, 0x0A, 0x2C, 0x01, 0x00, 0x00]; // MoveToColorTemp(300)

    assert!(shaper.enqueue_unicast(
        addr,
        1,
        1,
        CLUSTER_COLOR_CONTROL,
        PROFILE_HA,
        color1.clone(),
    ));
    assert!(shaper.enqueue_unicast(addr, 1, 1, CLUSTER_LEVEL_CONTROL, PROFILE_HA, level.clone(),));
    assert!(shaper.enqueue_unicast(
        addr,
        1,
        1,
        CLUSTER_COLOR_CONTROL,
        PROFILE_HA,
        color2.clone(),
    ));

    let mut emitted = Vec::new();
    for step in 0..10u64 {
        let now = 10_000 + step * 500_000;
        for tx in shaper.tick(now) {
            if let ScheduledTx::Unicast(u) = tx {
                shaper.on_aps_ack(u.dst_addr, u.aps_counter);
                emitted.push((u.cluster_id, u.payload));
            }
        }
    }
    assert_eq!(
        emitted.len(),
        3,
        "JJ5-1: Color2 must not coalesce across intervening LevelControl command: {emitted:?}"
    );
    assert_eq!(emitted[0].0, CLUSTER_COLOR_CONTROL);
    assert_eq!(emitted[1].0, CLUSTER_LEVEL_CONTROL);
    assert_eq!(emitted[2].0, CLUSTER_COLOR_CONTROL);
}

/// JJ5-2: `enqueue_light_on_off(on = true)` `has_slot` pre-check must respect the `CLUSTER_ON_OFF`
/// barrier so it does not claim a free slot from an uncancelable `MoveToLevelWithOnOff(0)` behind
/// a ColorControl barrier.
#[test]
fn jj5_2_enqueue_light_on_off_has_slot_respects_on_off_barrier() {
    let cfg = StormShaperConfig {
        max_unicast_queue: 2,
        ..Default::default()
    };
    let mut shaper = StormShaper::new(cfg);
    let addr = 0x5201u16;

    // Queue at capacity (2/2):
    // [0] MoveToLevelWithOnOff(0)
    // [1] ColorControl cluster-specific (acts as OnOff barrier, so [0] cannot be cancelled by On!)
    let level_zero = vec![0x11, 0x01, 0x04, 0x00, 0x00, 0x00];
    let color_cmd = vec![0x11, 0x02, 0x0A, 0xFA, 0x00, 0x00, 0x00];
    assert!(shaper.enqueue_unicast(addr, 1, 1, CLUSTER_LEVEL_CONTROL, PROFILE_HA, level_zero,));
    assert!(shaper.enqueue_unicast(addr, 1, 1, CLUSTER_COLOR_CONTROL, PROFILE_HA, color_cmd,));

    // Enqueue ungrouped `On` while queue is full (2/2): since [0] is behind ColorControl barrier,
    // it cannot be cancelled, so `has_slot` MUST be false and `enqueue_light_on_off` returns false
    // without exceeding max_unicast_queue.
    assert!(
        !shaper.enqueue_light_on_off(addr, true, 3_000),
        "JJ5-2: ungrouped On must return false when only MoveToLevelWithOnOff(0) is behind an OnOff barrier"
    );
}

/// JJ5-3: `StormShaper::register_group(gid, [])` must not insert an empty `Vec` zombie key.
#[test]
fn jj5_3_register_group_empty_does_not_insert_zombie_key() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    // Fill MAX_GROUPS (64) with empty registrations; none should be retained as zombie keys.
    for gid in 1..=100u16 {
        shaper.register_group(gid, core::iter::empty());
    }
    // Registering a real group after 100 empty ones must succeed and coalesce normally.
    shaper.register_group(0x0100, [0x5301, 0x5302]);
    assert!(shaper.enqueue_light_on_off(0x5301, true, 1_000));
    assert!(shaper.enqueue_light_on_off(0x5302, true, 1_500));
    let txs = shaper.tick(200_000);
    assert!(
        txs.iter().any(|t| matches!(
            t,
            ScheduledTx::GroupcastOnOff {
                group_id: 0x0100,
                on: true
            }
        )),
        "JJ5-3: real group must still coalesce after many empty register_group calls: {txs:?}"
    );
}

/// JJ11-1: `Update-Device(StandardUnsecuredJoin)` enforces per-parent cap (8), per-IEEE 1 s
/// cooldown, global 16/s cap, and `immediate_tx` headroom (both for Tunnel-Data and expired
/// `Remove-Device`).
#[test]
fn jj11_1_update_device_unsecured_join_per_parent_cap_rate_limit_and_headroom() {
    let mut host = make_host();
    let t0 = 1_000_000u64;
    host.permit_join(120, t0);

    // 1. Per-parent cap = 8 for a single router 0x1111.
    for i in 0..8u16 {
        let ev = host
            .handle_update_device(
                0x1111,
                UpdateDeviceCommand {
                    device_ieee: 0x0015_8D00_1111_0001 + u64::from(i),
                    device_short: 0x6101 + i,
                    status: UpdateDeviceStatus::StandardUnsecuredJoin,
                },
                t0 + u64::from(i) * 1_000,
            )
            .unwrap();
        assert!(matches!(ev, HostEvent::UpdateDevice { .. }));
        let _ = host.tick(t0 + u64::from(i) * 1_000);
    }
    // 9th child on same parent router 0x1111 must be rejected.
    let ev9 = host
        .handle_update_device(
            0x1111,
            UpdateDeviceCommand {
                device_ieee: 0x0015_8D00_1111_0099,
                device_short: 0x6199,
                status: UpdateDeviceStatus::StandardUnsecuredJoin,
            },
            t0 + 20_000,
        )
        .unwrap();
    assert_eq!(
        ev9,
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "JJ11-1: 9th pending join on same parent router must be rejected"
    );

    // 2. Per-IEEE 1 s cooldown: repeating an existing IEEE within 1 s is ignored without burning APS FC.
    let aps_fc_before = host.aps_frame_counter();
    let ev_dup = host
        .handle_update_device(
            0x1111,
            UpdateDeviceCommand {
                device_ieee: 0x0015_8D00_1111_0001,
                device_short: 0x6101,
                status: UpdateDeviceStatus::StandardUnsecuredJoin,
            },
            t0 + 500_000,
        )
        .unwrap();
    assert_eq!(ev_dup, HostEvent::IgnoredMacFrame(FrameType::Data));
    assert_eq!(
        host.aps_frame_counter(),
        aps_fc_before,
        "JJ11-1: per-IEEE cooldown must reject before burning aps_frame_counter"
    );

    // 3. Headroom guard when immediate_tx >= MAX_IMMEDIATE_TX - 8.
    fill_immediate_tx_to_headroom(&mut host, t0 + 2_000_000);
    let ev_hr = host
        .handle_update_device(
            0x2222,
            UpdateDeviceCommand {
                device_ieee: 0x0015_8D00_2222_0001,
                device_short: 0x6201,
                status: UpdateDeviceStatus::StandardUnsecuredJoin,
            },
            t0 + 2_100_000,
        )
        .unwrap();
    assert_eq!(
        ev_hr,
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "JJ11-1: StandardUnsecuredJoin must be dropped when immediate_tx lacks headroom"
    );
}

/// JJ11-2: `APS Request-Key(TCLK)` enforces per-IEEE 500 ms cooldown and `immediate_tx` headroom
/// for ALL senders (including known/verified TCLK devices, not only unassociated senders).
#[test]
fn jj11_2_aps_request_key_per_ieee_cooldown_and_headroom_for_all_senders() {
    let mut host = make_host();
    let dev_short = 0x6301u16;
    let dev_ieee = 0x0015_8D00_6301_0001u64;
    let dev_tclk = [0xC1; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(dev_tclk));

    let req_cmd = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();

    // First Request-Key at t = 1_000_000 succeeds.
    let aps1 = build_aps_secured_cmd(1, true, 1, dev_ieee, &dev_tclk, &req_cmd);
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
        &aps1,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx1, 1_000_000).unwrap(),
        HostEvent::TclkRequested {
            src_addr: dev_short,
            device_ieee: dev_ieee,
        }
    );
    let _ = host.tick(1_000_000);

    // Second Request-Key from the SAME verified-TCLK sender 100 ms later must be throttled!
    let aps2 = build_aps_secured_cmd(2, true, 2, dev_ieee, &dev_tclk, &req_cmd);
    let rx2 = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        1,
        2,
        2,
        &aps2,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx2, 1_100_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "JJ11-2: Request-Key within 500 ms per-IEEE cooldown must be throttled for verified TCLK sender"
    );

    // After 500 ms cooldown, fill immediate_tx to headroom -> non-sleepy Request-Key must be dropped.
    fill_immediate_tx_to_headroom(&mut host, 2_000_000);
    let aps3 = build_aps_secured_cmd(3, true, 3, dev_ieee, &dev_tclk, &req_cmd);
    let rx3 = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        1,
        3,
        3,
        &aps3,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx3, 2_100_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "JJ11-2: non-sleepy Request-Key must be dropped when immediate_tx lacks headroom"
    );
}

/// JJ11-3: `Update-Device(StandardSecuredRejoin)` and `DeviceLeft` must use headroom-checked
/// `maybe_enqueue_aps_ack` (not critical ACK bypassing headroom).
#[test]
fn jj11_3_update_device_secured_rejoin_and_left_use_headroom_checked_ack() {
    let mut host = make_host();
    let router_short = 0x6401u16;
    let router_ieee = 0x0015_8D00_6401_0001u64;
    let router_tclk = [0xD1; 16];
    let child_short = 0x6402u16;
    let child_ieee = 0x0015_8D00_6401_0002u64;
    host.import_backup_device(router_short, router_ieee, Some(router_tclk));
    host.import_backup_device(child_short, child_ieee, Some([0xD2; 16]));

    // Fill immediate_tx to MAX_IMMEDIATE_TX - 8 (56).
    fill_immediate_tx_to_headroom(&mut host, 1_000_000);

    // Send APS-secured Update-Device(StandardSecuredRejoin) with ack_request=true.
    let upd_rejoin = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: child_short,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    }
    .encode();
    let aps1 = build_aps_secured_cmd(1, true, 1, router_ieee, &router_tclk, &upd_rejoin);
    let rx1 = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        router_short,
        COORD_SHORT,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Data,
        1,
        1,
        1,
        &aps1,
    );
    let ev1 = host.handle_spinel_rx(&rx1, 1_100_000).unwrap();
    assert!(matches!(ev1, HostEvent::UpdateDevice { .. }));

    // Send APS-secured Update-Device(DeviceLeft) with ack_request=true.
    let upd_left = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: child_short,
        status: UpdateDeviceStatus::DeviceLeft,
    }
    .encode();
    let aps2 = build_aps_secured_cmd(2, true, 2, router_ieee, &router_tclk, &upd_left);
    let rx2 = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        router_short,
        COORD_SHORT,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Data,
        1,
        2,
        2,
        &aps2,
    );
    let ev2 = host.handle_spinel_rx(&rx2, 1_200_000).unwrap();
    assert!(matches!(ev2, HostEvent::DeviceLeft { .. }));

    let drained = host.tick(1_200_000);
    assert_eq!(
        drained.len(),
        56,
        "JJ11-3: StandardSecuredRejoin and DeviceLeft ACKs must be dropped when immediate_tx is at headroom"
    );
}
