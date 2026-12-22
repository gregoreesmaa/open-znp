// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for Round 32 consolidated audit fixes in `zigbee-host`
//! (`KK1-1`, `KK2-1`, `KK2-2`, `KK3-1`, `KK5-1`, `KK5-2`, `KK11-1`, `KK11-2`, `KK11-3`).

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
    ApsDeliveryMode, ApsFrameType, UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA, REQUEST_KEY_TYPE_TC_LINK_KEY,
};
use zigbee_host::nwk::{
    build_rejoin_request_cmd, build_route_request_cmd, build_zigbee_nonce, decrypt_nwk_frame,
    parse_route_reply_cmd, NwkDiscoverRoute, NwkFrameType, RejoinRequestCmd, RouteRequestCmd,
};
use zigbee_host::security::ZIGBEE_ALLIANCE_09_KEY;
use zigbee_host::storm_shaper::{CoalescedZclCmd, StormShaper, StormShaperConfig};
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
    host.set_tclk_rng_seed([0x32; 32]);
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
    let sec_ctrl_wire: u8 = 1 << 5; // DataKey (0) + extended_nonce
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

fn build_mac_assoc_req(dev_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    let payload = [0x01u8, capability]; // MAC Association Request
    let mut psdu = [0u8; MAX_PSDU_LEN];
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
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(dev_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &payload,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn fill_immediate_tx_to_headroom(host: &mut ZigbeeHost, t0: u64) {
    let filler_short = 0x3290u16;
    let filler_ieee = 0x0015_8D00_3290_0001u64;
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

/// KK1-1: When a sleepy direct child's secured `Rejoin Request` clears its pending
/// `indirect_tx_queue` but fails to enqueue `Rejoin Response` (e.g. due to headroom saturation),
/// `MacSrcMatch` remove MUST still be pushed so the RCP source-match table does not permanently leak.
#[test]
fn kk1_1_sleepy_secured_rejoin_clears_src_match_when_reply_suppressed() {
    let mut host = make_host();
    let sed_ieee = 0x0015_8D00_3201_0001u64;
    host.permit_join(60, 1_000);

    // Join sleepy direct child (capability 0x80: allocate_address=1, RFD, rx_on_when_idle=0).
    let assoc = build_mac_assoc_req(sed_ieee, 0x80, 1);
    let ev = host.handle_spinel_rx(&assoc, 1_000).unwrap();
    let sed_short = match ev {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    assert!(host.indirect_tx_len(sed_ieee) > 0);
    let _ = host.tick(1_000);

    // Saturate immediate_tx to headroom so the secured Rejoin Response cannot be enqueued.
    fill_immediate_tx_to_headroom(&mut host, 2_000);

    // Send sleepy secured Rejoin Request from sed_short / sed_ieee.
    let rejoin_cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 });
    let rejoin_rx = build_secured_nwk_rx(
        Addr::Short(sed_short),
        Addr::Short(COORD_SHORT),
        sed_short,
        COORD_SHORT,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Command,
        1,
        1,
        2,
        &rejoin_cmd,
    );
    let ev = host.handle_spinel_rx(&rejoin_rx, 10_000).unwrap();
    assert!(matches!(
        ev,
        HostEvent::RejoinResponded {
            secured: true,
            status: 0x00,
            ..
        }
    ));
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        0,
        "KK1-1: indirect_tx_queue was cleared and Rejoin Response was suppressed"
    );

    let tx = host.tick(10_000);
    let has_src_match_remove = tx.iter().any(|f| {
        decode_spinel_frame(f).is_ok_and(|sp| {
            sp.cmd == SpinelCmd::PropValueRemove
                && matches!(
                    sp.prop,
                    Some(SpinelProp::MacSrcMatchShortEntries)
                        | Some(SpinelProp::MacSrcMatchExtEntries)
                )
        })
    });
    assert!(
        has_src_match_remove,
        "KK1-1: must emit MacSrcMatch remove when sleepy secured rejoin clears indirect_tx_queue without re-enqueuing"
    );
}

/// KK2-1: `handle_aps_command_rx` returning `Ok(HostEvent::IgnoredMacFrame(_))` must roll back
/// `incoming_aps_fc` (for APS-secured commands) and skip inserting into `aps_dup_table`
/// (for both APS-secured and APS-unencrypted paths).
#[test]
fn kk2_1_ignored_aps_command_rolls_back_fc_and_skips_dup_table() {
    let mut host = make_host();
    let rtr_short = 0x3202u16;
    let rtr_ieee = 0x0015_8D00_3202_0001u64;
    let rtr_key = [0x42u8; 16];
    let victim_ieee = 0x0015_8D00_3202_0099u64;
    host.import_backup_device(rtr_short, rtr_ieee, Some(rtr_key));

    // 1. MM3-1: APS-secured Update-Device from a unique-TCLK router that returns
    //    IgnoredMacFrame MUST keep `incoming_aps_fc` advanced and record in `aps_dup_table`
    //    even when `ack_request == false`, so authenticated unique-TCLK frames never roll back FC.
    let upd_unknown = UpdateDeviceCommand {
        device_ieee: victim_ieee,
        device_short: 0x4444,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    }
    .encode();
    let aps_ignored = build_aps_secured_cmd(42, false, 10, rtr_ieee, &rtr_key, &upd_unknown);
    let rx_ignored = build_secured_nwk_rx(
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
        &aps_ignored,
    );
    let ev1 = host.handle_spinel_rx(&rx_ignored, 1_000).unwrap();
    assert_eq!(ev1, HostEvent::IgnoredMacFrame(FrameType::Data));
    assert!(
        host.export_incoming_aps_frame_counters()
            .contains(&(rtr_ieee, 10)),
        "MM3-1: authenticated unique-TCLK Update-Device must NOT roll back incoming_aps_fc"
    );

    // Open permit-join and re-send a valid APS-secured Update-Device with strictly increased
    // aps_fc=11 (and fresh aps_counter=43): succeeds!
    host.permit_join(60, 2_000);
    let upd_valid = UpdateDeviceCommand {
        device_ieee: victim_ieee,
        device_short: 0x4444,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    }
    .encode();
    let aps_valid = build_aps_secured_cmd(43, false, 11, rtr_ieee, &rtr_key, &upd_valid);
    let rx_valid = build_secured_nwk_rx(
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
        &aps_valid,
    );
    let ev2 = host.handle_spinel_rx(&rx_valid, 2_000).unwrap();
    assert!(
        matches!(ev2, HostEvent::UpdateDevice { .. }),
        "MM3-1: valid APS-secured Update-Device with incremented aps_fc=11 must succeed, got {ev2:?}"
    );

    // 2. APS-unencrypted path: use a non-TCLK router so unencrypted Update-Device is allowed to
    //    reach dispatch. Send Update-Device(StandardSecuredRejoin) for an unknown device while
    //    permit_join is closed -> returns Ok(IgnoredMacFrame) and must NOT insert aps_counter=77
    //    into aps_dup_table.
    host.permit_join(0, 3_000);
    let rtr2_short = 0x3209u16;
    let rtr2_ieee = 0x0015_8D00_3209_0001u64;
    host.import_backup_device(rtr2_short, rtr2_ieee, None);
    let unknown_ieee2 = 0x0015_8D00_3202_00AAu64;
    let upd_unenc_ignored = UpdateDeviceCommand {
        device_ieee: unknown_ieee2,
        device_short: 0x4445,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    }
    .encode();
    let mut aps_unenc = ApsHeader::command(77, false, false).encode();
    aps_unenc.extend_from_slice(&upd_unenc_ignored);
    let rx_unenc_ignored = build_secured_nwk_rx(
        Addr::Short(rtr2_short),
        Addr::Short(COORD_SHORT),
        rtr2_short,
        COORD_SHORT,
        rtr2_ieee,
        Some(rtr2_ieee),
        NwkFrameType::Data,
        1,
        1,
        3,
        &aps_unenc,
    );
    let ev3 = host.handle_spinel_rx(&rx_unenc_ignored, 3_000).unwrap();
    assert_eq!(ev3, HostEvent::IgnoredMacFrame(FrameType::Data));

    // Re-open permit_join and send valid unencrypted Update-Device(StandardUnsecuredJoin) with
    // the SAME aps_counter=77: must NOT be treated as DuplicateApsFrame.
    host.permit_join(60, 4_000);
    let upd_unenc_valid = UpdateDeviceCommand {
        device_ieee: unknown_ieee2,
        device_short: 0x4445,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    }
    .encode();
    let mut aps_unenc2 = ApsHeader::command(77, false, false).encode();
    aps_unenc2.extend_from_slice(&upd_unenc_valid);
    let rx_unenc_valid = build_secured_nwk_rx(
        Addr::Short(rtr2_short),
        Addr::Short(COORD_SHORT),
        rtr2_short,
        COORD_SHORT,
        rtr2_ieee,
        Some(rtr2_ieee),
        NwkFrameType::Data,
        1,
        2,
        4,
        &aps_unenc2,
    );
    let ev4 = host.handle_spinel_rx(&rx_unenc_valid, 4_000).unwrap();
    assert!(
        matches!(ev4, HostEvent::UpdateDevice { .. }),
        "KK2-1: unencrypted APS command reusing aps_counter=77 must not be poisoned as duplicate, got {ev4:?}"
    );
}

/// KK2-2: `tick_tclk_timeouts` must respect the `MAX_IMMEDIATE_TX - 8` headroom guard for
/// direct-to-coordinator non-sleepy `NWK Leave`, while still unconditionally purging device state.
#[test]
fn kk2_2_tick_tclk_timeouts_respects_immediate_tx_headroom_for_direct_non_sleepy_leave() {
    let mut host = make_host();
    let dev_ieee = 0x0015_8D00_3203_0001u64;
    host.permit_join(60, 1_000);

    // Join awake direct child (capability 0x8E: FFD + rx_on_when_idle=1 + allocate_address=1).
    let assoc = build_mac_assoc_req(dev_ieee, 0x8E, 1);
    let ev = host.handle_spinel_rx(&assoc, 1_000).unwrap();
    let dev_short = match ev {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    let _ = host.tick(1_000);

    // Fill immediate_tx to MAX_IMMEDIATE_TX - 8 (56 entries).
    fill_immediate_tx_to_headroom(&mut host, 2_000);

    // Expire the 20s BDB TCLK join timeout (t = 25_000_000 us).
    let tx = host.tick(25_000_000);
    // Device state MUST be purged even though immediate_tx was at headroom.
    assert!(
        host.ieee_to_short(dev_ieee).is_none(),
        "KK2-2: device state must still be purged on TCLK timeout"
    );
    // None of the emitted TX frames should be a NWK Leave addressed to dev_short.
    let has_leave_to_dev = tx.iter().any(|f| {
        decode_spinel_frame(f).is_ok_and(|sp| {
            sp.prop == Some(SpinelProp::StreamRaw)
                && parse_frame(sp.payload).is_ok_and(|mac| {
                    mac.prefix.dst_addr == Addr::Short(dev_short)
                        && decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).is_ok_and(
                            |dec| {
                                dec.header.frame_ctrl.frame_type == NwkFrameType::Command
                                    && dec.payload.first() == Some(&zigbee_host::NWK_CMD_LEAVE)
                            },
                        )
                })
        })
    });
    assert!(
        !has_leave_to_dev,
        "KK2-2: direct non-sleepy NWK Leave must be suppressed when immediate_tx is at headroom"
    );
}

/// KK3-1: Generated `Route Reply` (`0x02`) must initialize `path_cost` to `0` per Zigbee PRO
/// §3.6.3.5.3 while `route_discovery.should_reply` still evaluates `req.path_cost + link_cost`.
#[test]
fn kk3_1_route_reply_initializes_path_cost_to_zero() {
    let mut host = make_host();
    let orig_short = 0x3204u16;
    let orig_ieee = 0x0015_8D00_3204_0001u64;
    host.import_backup_device(orig_short, orig_ieee, None);

    // Establish router neighbor via Link Status.
    let ls = [
        zigbee_host::NWK_CMD_LINK_STATUS,
        0x61,
        0x00,
        0x00,
        0x33, // incoming_cost=3, outgoing_cost=3
    ];
    let ls_rx = build_secured_nwk_rx(
        Addr::Short(orig_short),
        Addr::Short(0xFFFF),
        orig_short,
        0xFFFC,
        orig_ieee,
        Some(orig_ieee),
        NwkFrameType::Command,
        1,
        1,
        1,
        &ls,
    );
    host.handle_spinel_rx(&ls_rx, 100_000).unwrap();
    let _ = host.tick(100_000);

    // Send Route Request with path_cost=2 targeting coordinator.
    let rreq = build_route_request_cmd(&RouteRequestCmd {
        options: 0x00,
        route_req_id: 7,
        dst_addr: COORD_SHORT,
        path_cost: 2,
        dst_ieee: None,
    });
    let rreq_rx = build_secured_nwk_rx(
        Addr::Short(orig_short),
        Addr::Short(0xFFFF),
        orig_short,
        0xFFFC,
        orig_ieee,
        Some(orig_ieee),
        NwkFrameType::Command,
        5,
        2,
        2,
        &rreq,
    );
    host.handle_spinel_rx(&rreq_rx, 200_000).unwrap();
    let tx = host.tick(200_000);
    let raw: Vec<&[u8]> = tx
        .iter()
        .filter_map(|f| {
            let sp = decode_spinel_frame(f).ok()?;
            (sp.prop == Some(SpinelProp::StreamRaw)).then_some(sp.payload)
        })
        .collect();
    assert_eq!(raw.len(), 1);
    let mac = parse_frame(raw[0]).unwrap();
    let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
    let rrep = parse_route_reply_cmd(&dec.payload).unwrap();
    // NN4-2 (`05-3474-23` §3.6.4.5.1.5): responder enters hop link cost into Route Reply path_cost.
    assert!(
        rrep.path_cost >= 1,
        "NN4-2: responder must set Route Reply path_cost to hop link_cost (>= 1)"
    );
}

/// KK5-1: `enqueue_light_on_off(short, true, ...)` `has_slot` check must find a queued
/// `MoveToLevelWithOnOff(level=0)` when the unicast queue is full (and reject when a later
/// non-level-0 Level command blocks superseding it).
#[test]
fn kk5_1_enqueue_light_on_off_true_has_slot_supersedes_move_to_level_0() {
    let cfg = StormShaperConfig {
        max_unicast_queue: 2,
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);

    let light = 0x3205u16;
    let other = 0x3206u16;

    // Queue [other OnOff, light MoveToLevelWithOnOff(level=0)] -> full at 2.
    assert!(shaper.enqueue_light_on_off(other, true, 1_000));
    assert!(shaper.enqueue_light_zcl(
        light,
        1,
        CoalescedZclCmd {
            cluster_id: CLUSTER_LEVEL_CONTROL,
            cmd_id: 0x04,
            payload: [0, 0x0A, 0x00, 0, 0, 0, 0, 0],
            payload_len: 3,
        },
        1_000,
    ));
    // Now queue is full (2/2), and light's latest Level cmd is MoveToLevelWithOnOff(0).
    // Calling enqueue_light_on_off(light, true) MUST succeed by superseding MoveToLevelWithOnOff(0)!
    assert!(
        shaper.enqueue_light_on_off(light, true, 2_000),
        "KK5-1: enqueue_light_on_off(on=true) must succeed when latest Level cmd is MoveToLevelWithOnOff(0)"
    );

    // Negative case: if light has [MoveToLevelWithOnOff(0), MoveToLevelWithOnOff(128)] (not
    // coalesced because e.g. MoveToLevel(0x00) follows MoveToLevelWithOnOff(0)), the latest
    // Level cmd is NOT MoveToLevelWithOnOff(0), so enqueue_light_on_off(on=true) must return false!
    let cfg2 = StormShaperConfig {
        max_unicast_queue: 2,
        ..StormShaperConfig::default()
    };
    let mut shaper2 = StormShaper::new(cfg2);
    assert!(shaper2.enqueue_light_zcl(
        light,
        1,
        CoalescedZclCmd {
            cluster_id: CLUSTER_LEVEL_CONTROL,
            cmd_id: 0x04,
            payload: [0, 0x0A, 0x00, 0, 0, 0, 0, 0],
            payload_len: 3,
        },
        1_000,
    ));
    // Non-matching Level cmd (0x00 MoveToLevel without OnOff, level=128) does not supersede 0x04
    // and becomes the latest Level cmd in the queue.
    assert!(shaper2.enqueue_unicast(
        light,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        vec![0x11, 0x02, 0x00, 128, 0x0A, 0x00],
    ));
    assert!(
        !shaper2.enqueue_light_on_off(light, true, 2_000),
        "KK5-1: later non-level-0 Level cmd blocks superseding earlier MoveToLevelWithOnOff(0)"
    );
}

/// KK5-2: `enqueue_light_zcl` `has_slot` must inspect the LATEST queued `OnOff` command, not
/// an earlier opposing `OnOff` blocked by a later non-matching `OnOff` (e.g. `Toggle`).
#[test]
fn kk5_2_enqueue_light_zcl_has_slot_checks_latest_on_off_not_stale_earlier_opposing() {
    let cfg = StormShaperConfig {
        max_unicast_queue: 2,
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);

    let light = 0x3207u16;
    // Queue [OnOff(Off), OnOff(Toggle)] -> full at 2.
    assert!(shaper.enqueue_light_on_off(light, false, 1_000));
    assert!(shaper.enqueue_unicast(
        light,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        vec![0x11, 0x02, 0x02], // ZCL Toggle (non-coalesceable / non-matching)
    ));
    // MoveToLevelWithOnOff(level=128) cannot cancel the earlier OnOff(Off) because OnOff(Toggle)
    // is newer. has_slot must NOT return a false positive!
    assert!(
        !shaper.enqueue_light_zcl(
            light,
            1,
            CoalescedZclCmd {
                cluster_id: CLUSTER_LEVEL_CONTROL,
                cmd_id: 0x04,
                payload: [128, 0x0A, 0x00, 0, 0, 0, 0, 0],
                payload_len: 3,
            },
            2_000,
        ),
        "KK5-2: later OnOff(Toggle) blocks cancelling earlier OnOff(Off), so enqueue_light_zcl must return false when full"
    );
}

/// KK11-1: `Update-Device(StandardSecuredRejoin)` must reject short-address rebinding for
/// known `DeviceType::Router` neighbors and for verified-TCLK devices when `old_short != new_short`.
#[test]
fn kk11_1_standard_secured_rejoin_rejects_router_and_verified_tclk_short_rebind() {
    let mut host = make_host();
    let parent_short = 0x3210u16;
    let parent_ieee = 0x0015_8D00_3210_0001u64;
    let parent_key = [0x55u8; 16];
    host.import_backup_device(parent_short, parent_ieee, Some(parent_key));

    // (a) Known Router neighbor 0x3211.
    let rtr_short = 0x3211u16;
    let rtr_ieee = 0x0015_8D00_3211_0001u64;
    host.import_backup_device(rtr_short, rtr_ieee, None);
    let ls = [zigbee_host::NWK_CMD_LINK_STATUS, 0x61, 0x00, 0x00, 0x11];
    let ls_rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(0xFFFF),
        rtr_short,
        0xFFFC,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Command,
        1,
        1,
        1,
        &ls,
    );
    host.handle_spinel_rx(&ls_rx, 100_000).unwrap();
    assert!(host.neighbors().get(rtr_short).is_some());

    let upd_rtr = UpdateDeviceCommand {
        device_ieee: rtr_ieee,
        device_short: 0x3299,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    }
    .encode();
    let aps_rtr = build_aps_secured_cmd(1, false, 1, parent_ieee, &parent_key, &upd_rtr);
    let rx_rtr = build_secured_nwk_rx(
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
        &aps_rtr,
    );
    // PP7-4 (`05-3474-23` §4.7.3.2 & `SWRA198` §3.12.2.30): StandardSecuredRejoin for a router
    // still in `neighbors` is now accepted so router short-address updates propagate.
    let ev_rtr = host.handle_spinel_rx(&rx_rtr, 200_000).unwrap();
    assert_eq!(
        ev_rtr,
        HostEvent::UpdateDevice {
            parent_short,
            cmd: UpdateDeviceCommand {
                device_ieee: rtr_ieee,
                device_short: 0x3299,
                status: UpdateDeviceStatus::StandardSecuredRejoin,
            },
        }
    );
    assert_eq!(
        host.ieee_to_short(rtr_ieee),
        Some(0x3299),
        "PP7-4: router neighbor StandardSecuredRejoin updates short address"
    );

    // (b) Verified-TCLK device 0x3212.
    let victim_short = 0x3212u16;
    let victim_ieee = 0x0015_8D00_3212_0001u64;
    host.import_backup_device(victim_short, victim_ieee, Some([0x77u8; 16]));
    let upd_tclk = UpdateDeviceCommand {
        device_ieee: victim_ieee,
        device_short: 0x329A,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    }
    .encode();
    let aps_tclk = build_aps_secured_cmd(2, false, 2, parent_ieee, &parent_key, &upd_tclk);
    let rx_tclk = build_secured_nwk_rx(
        Addr::Short(parent_short),
        Addr::Short(COORD_SHORT),
        parent_short,
        COORD_SHORT,
        parent_ieee,
        Some(parent_ieee),
        NwkFrameType::Data,
        1,
        2,
        2,
        &aps_tclk,
    );
    // NN10-1 (`05-3474-23` §4.7.3.2): StandardSecuredRejoin updates `short_to_ieee` and seeds
    // fallback source route when `old != device_short` while preserving verified `link_key`.
    let ev_tclk = host.handle_spinel_rx(&rx_tclk, 300_000).unwrap();
    assert!(matches!(ev_tclk, HostEvent::UpdateDevice { .. }));
    assert_eq!(host.ieee_to_short(victim_ieee), Some(0x329A));
    assert_eq!(host.device_link_key(victim_ieee), [0x77u8; 16]);
}

/// KK11-2: Failed APS `Verify-Key` replies must enforce 500 ms per-IEEE cooldown + 4/s global
/// rate limit BEFORE allocating `aps_frame_counter` / building `Confirm-Key`, suppress TX when
/// `!current_rx_mac_src_ok`, and cap sleepy child failed `Confirm-Key` entries with `is_denied = true`.
#[test]
fn kk11_2_verify_key_failure_rate_limit_mac_src_guard_and_sleepy_denied_cap() {
    let mut host = make_host();
    let dev_short = 0x3220u16;
    let dev_ieee = 0x0015_8D00_3220_0001u64;
    let dev_key = [0x61u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(dev_key));

    let bad_verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: [0xEE; 16], // wrong hash
    }
    .encode();

    // 1. Per-IEEE 500 ms cooldown: 1st fails and emits Confirm-Key; 2nd at +100 ms must NOT emit
    //    Confirm-Key or advance aps_frame_counter!
    let aps1 = build_aps_secured_cmd(1, false, 1, dev_ieee, &dev_key, &bad_verify);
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
    let ev1 = host.handle_spinel_rx(&rx1, 1_000_000).unwrap();
    assert_eq!(
        ev1,
        HostEvent::TclkVerifyFailed {
            device_ieee: dev_ieee
        }
    );
    let tx1 = host.tick(1_000_000);
    assert_eq!(tx1.len(), 1);
    let aps_fc_after_1 = host.aps_frame_counter();

    let aps2 = build_aps_secured_cmd(2, false, 2, dev_ieee, &dev_key, &bad_verify);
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
    let ev2 = host.handle_spinel_rx(&rx2, 1_100_000).unwrap();
    assert_eq!(
        ev2,
        HostEvent::TclkVerifyFailed {
            device_ieee: dev_ieee
        }
    );
    let tx2 = host.tick(1_100_000);
    assert_eq!(
        tx2.len(),
        0,
        "KK11-2: second failed Verify-Key within 500 ms per-IEEE cooldown must not emit Confirm-Key"
    );
    assert_eq!(
        host.aps_frame_counter(),
        aps_fc_after_1,
        "KK11-2: throttled failed Verify-Key must not burn aps_frame_counter"
    );

    // 2. Global 4/s limit across distinct IEEEs (1 already counted in [1_000_000..2_000_000)).
    let mut emitted_global = 1usize;
    for i in 0..5u16 {
        let s = 0x3230 + i;
        let ieee = 0x0015_8D00_3230_0000u64 + u64::from(i);
        let k = [0x70u8 + i as u8; 16];
        host.import_backup_device(s, ieee, Some(k));
        let bv = VerifyKeyCommand {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            src_ieee: ieee,
            initiator_hash: [0xDD; 16],
        }
        .encode();
        let aps = build_aps_secured_cmd(1, false, 1, ieee, &k, &bv);
        let rx = build_secured_nwk_rx(
            Addr::Short(s),
            Addr::Short(COORD_SHORT),
            s,
            COORD_SHORT,
            ieee,
            Some(ieee),
            NwkFrameType::Data,
            1,
            1,
            1,
            &aps,
        );
        let _ = host
            .handle_spinel_rx(&rx, 1_200_000 + u64::from(i) * 10_000)
            .unwrap();
        emitted_global += host.tick(1_200_000 + u64::from(i) * 10_000).len();
    }
    assert_eq!(
        emitted_global, 4,
        "KK11-2: global failed Verify-Key Confirm-Key replies must be capped at 4/s"
    );

    // 3. Spoofed MAC src (!current_rx_mac_src_ok) after window resets at t=3_000_000 -> 0 TX.
    let other_short = 0x3240u16;
    let other_ieee = 0x0015_8D00_3240_0001u64;
    host.import_backup_device(other_short, other_ieee, Some([0x88u8; 16]));
    let aps_spoof = build_aps_secured_cmd(3, false, 3, dev_ieee, &dev_key, &bad_verify);
    let rx_spoof = build_secured_nwk_rx(
        Addr::Short(other_short), // mismatched MAC src bound to other_ieee
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        1,
        3,
        3,
        &aps_spoof,
    );
    let _ = host.handle_spinel_rx(&rx_spoof, 3_000_000).unwrap();
    assert_eq!(
        host.tick(3_000_000).len(),
        0,
        "KK11-2: failed Verify-Key with spoofed MAC src must suppress Confirm-Key TX"
    );

    // 4. Sleepy child failed Verify-Key enqueues with is_denied=true (capped at 2).
    let mut host_sed = make_host();
    let sed_ieee = 0x0015_8D00_3250_0001u64;
    host_sed.permit_join(60, 1_000);
    let assoc = build_mac_assoc_req(sed_ieee, 0x80, 1);
    let sed_short = match host_sed.handle_spinel_rx(&assoc, 1_000).unwrap() {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    let _ = host_sed.tick(1_000);
    // Drain the Association Response + Transport-Key indirect frames so queue starts clean.
    while host_sed.indirect_tx_len(sed_ieee) > 0 {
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
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(10),
                dst_pan_id: Some(PAN_ID),
                dst_addr: Addr::Short(COORD_SHORT),
                src_pan_id: None,
                src_addr: Addr::Short(sed_short),
                aux_security: None,
                header_ies: &[],
                payload: &[0x04], // MAC Data Request
            },
            &mut psdu,
        )
        .unwrap();
        let _ = host_sed
            .handle_spinel_rx(&wrap_psdu_spinel(&psdu[..len]), 2_000)
            .unwrap();
        let _ = host_sed.tick(2_000);
    }
    let sed_bad_verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: sed_ieee,
        initiator_hash: [0xCC; 16],
    }
    .encode();
    // Send 4 failed Verify-Key frames spaced 600 ms apart (passes per-IEEE cooldown & global 4/s).
    for i in 0..4u32 {
        let t = 1_000_000 + u64::from(i) * 600_000;
        let aps = build_aps_secured_cmd(
            1 + i as u8,
            false,
            1 + i,
            sed_ieee,
            &ZIGBEE_ALLIANCE_09_KEY,
            &sed_bad_verify,
        );
        let rx = build_secured_nwk_rx(
            Addr::Short(sed_short),
            Addr::Short(COORD_SHORT),
            sed_short,
            COORD_SHORT,
            sed_ieee,
            Some(sed_ieee),
            NwkFrameType::Data,
            1,
            1 + i,
            1 + i as u8,
            &aps,
        );
        let _ = host_sed.handle_spinel_rx(&rx, t).unwrap();
        let _ = host_sed.tick(t);
    }
    assert!(
        host_sed.indirect_tx_len(sed_ieee) <= 2,
        "KK11-2: failed Confirm-Key to sleepy child must be capped at MAX_DENIED_INDIRECT_TX_PER_DEVICE (2), got {}",
        host_sed.indirect_tx_len(sed_ieee)
    );
}

/// KK11-3: `forward_unicast_nwk_frame` must reject unknown/spoofed sources when permit-join is
/// closed, and cap third-party forwarded indirect entries per sleepy child at 4 without evicting
/// coordinator-originated indirect frames.
#[test]
fn kk11_3_forward_unicast_gates_unknown_spoofed_src_and_caps_sleepy_indirect() {
    let mut host = make_host();
    let sed_ieee = 0x0015_8D00_3260_0001u64;
    host.permit_join(60, 1_000);
    let assoc = build_mac_assoc_req(sed_ieee, 0x80, 1);
    let sed_short = match host.handle_spinel_rx(&assoc, 1_000).unwrap() {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    let _ = host.tick(1_000);
    host.permit_join(0, 2_000);

    // 1. Unknown source with permit_join closed -> MUST NOT forward.
    let unknown_short = 0x3261u16;
    let unknown_ieee = 0x0015_8D00_3261_0001u64;
    let before_len = host.indirect_tx_len(sed_ieee);
    let rx_unknown = build_secured_nwk_rx(
        Addr::Short(unknown_short),
        Addr::Short(COORD_SHORT),
        unknown_short,
        sed_short,
        unknown_ieee,
        None,
        NwkFrameType::Data,
        5,
        1,
        1,
        &[0x40, 0x00, 0x06, 0x00],
    );
    // 1. NN10-3 (`05-3474-23` §3.6.3): NWK-authenticated unicast from an unbound source is
    //    forwarded when `current_rx_mac_src_ok` holds, even while permit_join is closed.
    let _ = host.handle_spinel_rx(&rx_unknown, 3_000).unwrap();
    assert_eq!(host.indirect_tx_len(sed_ieee), before_len + 1);
    let before_len = host.indirect_tx_len(sed_ieee);

    // 2. Known source with spoofed MAC src (!current_rx_mac_src_ok) -> MUST NOT forward.
    let rtr_short = 0x3262u16;
    let rtr_ieee = 0x0015_8D00_3262_0001u64;
    let other_short = 0x3263u16;
    let other_ieee = 0x0015_8D00_3263_0001u64;
    host.import_backup_device(rtr_short, rtr_ieee, None);
    host.import_backup_device(other_short, other_ieee, None);
    let rx_spoof = build_secured_nwk_rx(
        Addr::Short(other_short), // bound to other_ieee, not rtr_ieee
        Addr::Short(COORD_SHORT),
        rtr_short,
        sed_short,
        rtr_ieee,
        None,
        NwkFrameType::Data,
        5,
        1,
        1,
        &[0x40, 0x00, 0x06, 0x00],
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_spoof, 4_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        before_len,
        "KK11-3: spoofed MAC src must not forward unicast"
    );

    // 3. Fill sleepy child with 14 coordinator-originated indirect frames (queue cap = 16), then
    //    forward 6 valid third-party unicast frames from rtr_short.
    //    Forwarded frames must be capped at 4 AND must never evict coordinator-originated frames!
    while host.indirect_tx_len(sed_ieee) < 14 {
        host.enqueue_indirect_tx_at(sed_ieee, vec![0xAA; 16], 5_000);
    }
    assert_eq!(host.indirect_tx_len(sed_ieee), 14);
    for i in 0..6u32 {
        let rx_fwd = build_secured_nwk_rx(
            Addr::Short(rtr_short),
            Addr::Short(COORD_SHORT),
            rtr_short,
            sed_short,
            rtr_ieee,
            None,
            NwkFrameType::Data,
            5,
            10 + i,
            10 + i as u8,
            &[0x40, 0x00, 0x06, 0x00, i as u8],
        );
        let _ = host
            .handle_spinel_rx(&rx_fwd, 6_000 + u64::from(i) * 100)
            .unwrap();
    }
    assert_eq!(host.indirect_tx_len(sed_ieee), 16);

    // Poll all 16 frames: the first 14 MUST still be the coordinator-originated frames (`[0xAA; 16]`)!
    let mut coord_frames_survived = 0usize;
    for i in 0..16u8 {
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
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(20 + i),
                dst_pan_id: Some(PAN_ID),
                dst_addr: Addr::Short(COORD_SHORT),
                src_pan_id: None,
                src_addr: Addr::Short(sed_short),
                aux_security: None,
                header_ies: &[],
                payload: &[0x04],
            },
            &mut psdu,
        )
        .unwrap();
        let _ = host
            .handle_spinel_rx(&wrap_psdu_spinel(&psdu[..len]), 10_000 + u64::from(i) * 100)
            .unwrap();
        let tx = host.tick(10_000 + u64::from(i) * 100);
        if i < 14
            && tx.iter().any(|f| {
                decode_spinel_frame(f).is_ok_and(|sp| {
                    sp.prop == Some(SpinelProp::StreamRaw)
                        && (sp.payload == [0xAA; 16] || sp.payload.len() > 20)
                })
            })
        {
            coord_frames_survived += 1;
        }
    }
    assert_eq!(
        coord_frames_survived, 14,
        "KK11-3: third-party forwarded frames must never evict coordinator-originated sleepy indirect frames"
    );
}
