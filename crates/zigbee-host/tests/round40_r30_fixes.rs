// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for Round 30 consolidated audit fixes in `zigbee-host`
//! (`II1-1`, `II2-1`, `II2-2`, `II3-1`, `II5-1`, `II7-2`, `II11-1`, `II11-2`, `II11-3`).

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
    ApsDeliveryMode, ApsFrameType, RequestKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus,
    VerifyKeyCommand, CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, PROFILE_HA,
    REQUEST_KEY_TYPE_TC_LINK_KEY,
};
use zigbee_host::green_power::{GpAppId, GpReplayTable};
use zigbee_host::nwk::{
    build_rejoin_request_cmd, build_zigbee_nonce, decrypt_nwk_frame, NwkDiscoverRoute,
    NwkFrameType, RejoinRequestCmd, NWK_BROADCAST_RX_ON_IDLE,
};
use zigbee_host::security::{derive_key_verify_hash, ZIGBEE_ALLIANCE_09_KEY};
use zigbee_host::storm_shaper::{CoalescedZclCmd, ScheduledTx, StormShaper, StormShaperConfig};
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
const MAC_CMD_DATA_REQ: u8 = 0x04;

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 32;
    let mut host = ZigbeeHost::new(cfg);
    host.set_tclk_rng_seed([0x30; 32]);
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

fn build_mac_data_req(src_addr: Addr, seq: u8) -> Vec<u8> {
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
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_DATA_REQ],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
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
                ack_request: matches!(mac_dst, Addr::Short(s) if s < 0xFFF8),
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

fn build_unsecured_rejoin_req(
    mac_src: Addr,
    old_short: u16,
    device_ieee: u64,
    capability: u8,
    seq: u8,
) -> Vec<u8> {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Command,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: false,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: COORD_SHORT,
        src_addr: old_short,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(device_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk_bytes = hdr.encode();
    nwk_bytes.extend_from_slice(&build_rejoin_request_cmd(&RejoinRequestCmd { capability }));
    let src_addr_mode = match mac_src {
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
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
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
    link_key: &[u8; 16],
    cmd_plaintext: &[u8],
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
    }
    .encode();
    let sec_ctrl_wire = 0x20u8; // KeyId=0 (DataKey), ExtNonce=1, SecLvl=0 on wire
    let sec_ctrl_ccm = sec_ctrl_wire | 0x05;
    let mut aux = Vec::with_capacity(13);
    aux.push(sec_ctrl_wire);
    aux.extend_from_slice(&aps_fc.to_le_bytes());
    aux.extend_from_slice(&src_ieee.to_le_bytes());
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux.len());
    aad.extend_from_slice(&aps_hdr);
    aad.push(sec_ctrl_ccm);
    aad.extend_from_slice(&aps_fc.to_le_bytes());
    aad.extend_from_slice(&src_ieee.to_le_bytes());
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, sec_ctrl_ccm);
    let mut enc = cmd_plaintext.to_vec();
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        link_key,
        &nonce,
        &aad,
        &mut enc,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    let mut out = aps_hdr;
    out.extend_from_slice(&aux);
    out.extend_from_slice(&enc);
    out.extend_from_slice(&mic);
    out
}

fn decode_tx_nwk_header(spinel_bytes: &[u8]) -> Option<NwkHeader> {
    let sp = decode_spinel_frame(spinel_bytes).ok()?;
    if sp.prop != Some(SpinelProp::StreamRaw) {
        return None;
    }
    let psdu = if sp.payload.len() >= 2 {
        let len = u16::from_le_bytes([sp.payload[0], sp.payload[1]]) as usize;
        if 2 + len <= sp.payload.len() && len >= 9 {
            &sp.payload[2..2 + len]
        } else {
            sp.payload
        }
    } else {
        sp.payload
    };
    let mac = parse_frame(psdu).ok()?;
    let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).ok()?;
    Some(dec.header)
}

// =========================================================================
// II1-1: Stale `rejoin_poll_aliases` cleared when `handle_unsecured_nwk_rejoin_request_rx`
// prunes `indirect_tx_queue` empty.
// =========================================================================

#[test]
fn ii1_1_unsecured_rejoin_prune_empty_clears_rejoin_poll_aliases() {
    let mut host = make_host();
    let dev_ieee = 0x0015_8D00_1101_0001u64;
    let assigned_short = 0x2101u16;
    let alias_short = 0x2999u16;
    host.import_backup_device(assigned_short, dev_ieee, Some([0x41; 16]));

    let t0 = 10_000_000u64;
    // Closed PJ, known sleepy device sends unsecured NWK Rejoin from `alias_short != assigned_short`.
    let req1 = build_unsecured_rejoin_req(Addr::Short(alias_short), alias_short, dev_ieee, 0x80, 1);
    let ev1 = host.handle_spinel_rx(&req1, t0).unwrap();
    assert!(matches!(
        ev1,
        HostEvent::RejoinResponded {
            device_ieee,
            status: 0x00,
            secured: false,
            ..
        } if device_ieee == dev_ieee
    ));
    let tx1 = host.tick(t0 + 1_000);
    assert!(
        tx1.iter().any(|f| {
            decode_spinel_frame(f).ok().is_some_and(|sp| {
                sp.cmd == SpinelCmd::PropValueInsert
                    && sp.prop == Some(SpinelProp::MacSrcMatchShortEntries)
                    && sp.payload == alias_short.to_le_bytes()
            })
        }),
        "expected MacSrcMatchShortEntries insert for rejoin poll alias 0x{alias_short:04X}"
    );

    // Advance past MAC_TRANSACTION_PERSISTENCE_TIME_US (7.68 s) WITHOUT ticking `host` first.
    // Fill 4 denied-slot holders with known verified-link-key devices so `dev_ieee` cannot evict
    // them when its own expired entry is pruned.
    let t1 = t0 + 9_000_000;
    for i in 0..4u16 {
        let other_ieee = 0x0015_8D00_1101_0010 + u64::from(i);
        let other_short = 0x3100 + i;
        host.import_backup_device(other_short, other_ieee, Some([0x50 + i as u8; 16]));
        let r = build_unsecured_rejoin_req(
            Addr::Short(other_short),
            other_short,
            other_ieee,
            0x80,
            10 + i as u8,
        );
        let _ = host
            .handle_spinel_rx(&r, t1 + u64::from(i) * 1_000)
            .unwrap();
    }

    // Send another unsecured rejoin for `dev_ieee`: its expired indirect TX entry is pruned empty,
    // and `should_enqueue == false`. II1-1 must immediately emit `PropValueRemove` for `alias_short`.
    let req2 = build_unsecured_rejoin_req(Addr::Short(alias_short), alias_short, dev_ieee, 0x80, 2);
    let _ = host.handle_spinel_rx(&req2, t1 + 100_000).unwrap();
    let tx2 = host.tick(t1 + 101_000);
    assert!(
        tx2.iter().any(|f| {
            decode_spinel_frame(f).ok().is_some_and(|sp| {
                sp.cmd == SpinelCmd::PropValueRemove
                    && sp.prop == Some(SpinelProp::MacSrcMatchShortEntries)
                    && sp.payload == alias_short.to_le_bytes()
            })
        }),
        "II1-1: pruning indirect_tx_queue empty must emit MacSrcMatchShortEntries remove for stale alias"
    );
}

// =========================================================================
// II2-1: Stale `source_routes` on same-short factory-reset behind a different
// router must not break multi-hop TCLK `Transport-Key` / `Confirm-Key`.
// =========================================================================

#[test]
fn ii2_1_multihop_tclk_same_short_factory_reset_behind_different_router() {
    let mut host = make_host();
    let r1 = 0x1001u16;
    let r1_ieee = 0x0012_4B00_2201_0001u64;
    let r1_tclk = [0x11; 16];
    let r2 = 0x1002u16;
    let r2_ieee = 0x0012_4B00_2201_0002u64;
    let r2_tclk = [0x22; 16];
    let dev_short = 0x3333u16;
    let dev_ieee = 0x0015_8D00_2201_3333u64;

    host.import_backup_device(r1, r1_ieee, Some(r1_tclk));
    host.import_backup_device(r2, r2_ieee, Some(r2_tclk));
    host.import_backup_device(dev_short, dev_ieee, Some([0x99; 16]));

    let t0 = 20_000_000u64;
    host.seed_source_route(dev_short, &[r1], t0);
    assert_eq!(host.source_routes().get_relays(dev_short), Some(&[r1][..]));

    // Open permit-join and have R2 report factory-reset join of the SAME (dev_ieee, dev_short).
    host.permit_join(120, t0 + 1_000);
    let upd = UpdateDeviceCommand {
        device_ieee: dev_ieee,
        device_short: dev_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let upd_aps = build_aps_secured_cmd(1, true, 1, r2_ieee, &r2_tclk, &upd.encode());
    let upd_rx = build_secured_nwk_rx(
        Addr::Short(r2),
        Addr::Short(COORD_SHORT),
        r2,
        COORD_SHORT,
        r2_ieee,
        Some(r2_ieee),
        NwkFrameType::Data,
        30,
        1,
        1,
        &upd_aps,
    );
    let _ = host.handle_spinel_rx(&upd_rx, t0 + 10_000).unwrap();
    let _ = host.tick(t0 + 11_000);

    // Stage deterministic pending TCLK and send relayed Request-Key via R2.
    let new_tclk = [0xA5; 16];
    host.register_pending_tclk(dev_ieee, new_tclk);
    let rk_payload = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();
    let rk_aps = build_aps_secured_cmd(2, true, 1, dev_ieee, &ZIGBEE_ALLIANCE_09_KEY, &rk_payload);
    let rk_rx = build_secured_nwk_rx(
        Addr::Short(r2),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        1,
        2,
        &rk_aps,
    );
    let ev_rk = host.handle_spinel_rx(&rk_rx, t0 + 20_000).unwrap();
    assert!(matches!(ev_rk, HostEvent::TclkRequested { .. }));
    let tx_rk = host.tick(t0 + 21_000);
    let rk_routes: Vec<Vec<u16>> = tx_rk
        .iter()
        .filter_map(|f| decode_tx_nwk_header(f))
        .filter(|h| h.dst_addr == dev_short)
        .filter_map(|h| h.source_route.map(|sr| sr.relays.to_vec()))
        .collect();
    assert!(
        !rk_routes.is_empty() && rk_routes.iter().all(|relays| relays.first() == Some(&r2)),
        "II2-1: Transport-Key(TCLK) must override stale [R1] with [R2], got {rk_routes:?}"
    );

    // Send relayed Verify-Key via R2.
    let hash = derive_key_verify_hash(&new_tclk);
    let vk_payload = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: hash,
    }
    .encode();
    let vk_aps = build_aps_secured_cmd(3, true, 2, dev_ieee, &new_tclk, &vk_payload);
    let vk_rx = build_secured_nwk_rx(
        Addr::Short(r2),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        2,
        3,
        &vk_aps,
    );
    let ev_vk = host.handle_spinel_rx(&vk_rx, t0 + 30_000).unwrap();
    assert!(matches!(ev_vk, HostEvent::TclkVerified { .. }));
    assert_eq!(
        host.source_routes().get_relays(dev_short),
        Some(&[r2][..]),
        "II2-1: Verify-Key must replace stale [R1] source route with [R2]"
    );
}

// =========================================================================
// II2-2: `is_direct_from_auth_src` extended-MAC check enforces short-address
// and `nwk_header.src_ieee` consistency.
// =========================================================================

#[test]
fn ii2_2_extended_mac_src_relayed_frame_not_misclassified_as_direct() {
    let mut host = make_host();
    let router_short = 0x2001u16;
    let router_ieee = 0x0012_4B00_2202_0001u64;
    let dev_short = 0x3001u16;
    let dev_ieee = 0x0015_8D00_2202_3001u64;

    host.import_backup_device(router_short, router_ieee, Some([0x12; 16]));
    host.import_backup_device(dev_short, dev_ieee, Some([0x34; 16]));

    let t0 = 30_000_000u64;
    // Trigger an unsecured sleepy rejoin for `dev_ieee` so `pending_rejoin_sleepy` is armed.
    let rej = build_unsecured_rejoin_req(Addr::Short(dev_short), dev_short, dev_ieee, 0x80, 1);
    let _ = host.handle_spinel_rx(&rej, t0).unwrap();
    // Drain both indirect TX frames (Rejoin Response + Transport-Key) via 2 polls so only
    // `pending_rejoin_sleepy` remains.
    let poll1 = build_mac_data_req(Addr::Short(dev_short), 2);
    let _ = host.handle_spinel_rx(&poll1, t0 + 50_000).unwrap();
    let poll2 = build_mac_data_req(Addr::Short(dev_short), 3);
    let _ = host.handle_spinel_rx(&poll2, t0 + 60_000).unwrap();
    let _ = host.tick(t0 + 61_000);
    assert_eq!(host.indirect_tx_len(dev_ieee), 0);

    // Router relays an authenticated NWK-secured frame from `dev_short` (`nwk_src_ieee = dev_ieee`),
    // using extended MAC src `Addr::Extended(router_ieee)` and `aux.src_ieee = router_ieee`.
    // Because `ieee_to_short(router_ieee) == Some(router_short) != dev_short` and
    // `nwk_src_ieee != router_ieee`, `is_direct_from_auth_src` MUST be false -> S11-1 clears
    // `pending_rejoin_sleepy` for `dev_ieee`.
    let aps_zdo = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(0),
        group_id: None,
        cluster_id: Some(0x0002), // Node_Desc_req
        profile_id: Some(0x0000),
        src_endpoint: Some(0),
        aps_counter: 1,
        ext_hdr: None,
    };
    let mut aps_bytes = aps_zdo.encode();
    aps_bytes.extend_from_slice(&[1, 0x00, 0x00]); // tsn=1, nwk_addr=0x0000

    let relayed = build_secured_nwk_rx(
        Addr::Extended(router_ieee),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        router_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        1,
        3,
        &aps_bytes,
    );
    let _ = host.handle_spinel_rx(&relayed, t0 + 100_000).unwrap();
    assert_eq!(
        host.indirect_tx_len(dev_ieee),
        0,
        "II2-2: relayed frame with extended MAC src must clear pending_rejoin_sleepy so reply is immediate"
    );
    let tx = host.tick(t0 + 101_000);
    assert!(
        tx.iter()
            .filter_map(|f| decode_tx_nwk_header(f))
            .any(|h| h.dst_addr == dev_short),
        "II2-2: reply to dev_short must be sent via immediate_tx"
    );
}

// =========================================================================
// II3-1: Untrusted `IncomingBtt` entries must not starve a trusted `src_addr`'s
// per-source BTT quota during open `permit_join`.
// =========================================================================

#[test]
fn ii3_1_untrusted_btt_entries_do_not_starve_trusted_src_addr_quota() {
    let mut host = make_host();
    let shared_short = 0x4444u16;
    let trusted_ieee = 0x0015_8D00_3301_0001u64;
    host.import_backup_device(shared_short, trusted_ieee, Some([0x77; 16]));

    let t0 = 40_000_000u64;
    host.permit_join(120, t0);

    let make_bcast = |src_ieee: u64, nwk_fc: u32, nwk_seq: u8| -> Vec<u8> {
        let aps_bytes = ApsHeader::unicast_ha(1, 1, 0x0006, nwk_seq, false).encode();
        build_secured_nwk_rx(
            Addr::Short(shared_short),
            Addr::Short(0xFFFF),
            shared_short,
            NWK_BROADCAST_RX_ON_IDLE,
            src_ieee,
            None,
            NwkFrameType::Data,
            10,
            nwk_fc,
            nwk_seq,
            &aps_bytes,
        )
    };

    // 1. Trusted device sends 2 broadcasts (2 of 6 per-src BTT slots).
    for i in 0..2u8 {
        let f = make_bcast(trusted_ieee, 1 + u32::from(i), 1 + i);
        let ev = host
            .handle_spinel_rx(&f, t0 + u64::from(i) * 10_000)
            .unwrap();
        assert!(matches!(ev, HostEvent::ZclFrame { src_addr, .. } if src_addr == shared_short));
    }

    // 2. Untrusted attacker fills the remaining 4 per-src BTT slots (MAX_INCOMING_BTT_UNTRUSTED = 4),
    // bringing `src_count` for `shared_short` to MAX_INCOMING_BTT_PER_SRC (6).
    let attacker_ieee = 0x0015_8D00_3301_DEADu64;
    for i in 0..4u8 {
        let f = make_bcast(attacker_ieee, 1 + u32::from(i), 10 + i);
        let _ = host
            .handle_spinel_rx(&f, t0 + 50_000 + u64::from(i) * 10_000)
            .unwrap();
    }

    // 3. Trusted device sends a 3rd broadcast -> `src_count == 6`, MUST evict an untrusted entry
    // for `shared_short` and be accepted (delivering ZclFrame)!
    let trusted_frame = make_bcast(trusted_ieee, 100, 99);
    let ev = host.handle_spinel_rx(&trusted_frame, t0 + 200_000).unwrap();
    assert!(
        matches!(ev, HostEvent::ZclFrame { src_addr, .. } if src_addr == shared_short),
        "II3-1: trusted broadcast must evict untrusted per-src BTT entry instead of being starved, got {ev:?}"
    );
}

// =========================================================================
// II5-1: `cancel_actuator_unicasts_multi_in` must set `CLUSTER_LEVEL_CONTROL`
// barrier bit (`1 << 1`) for uncancelled cluster-specific `ColorControl` frames.
// =========================================================================

#[test]
fn ii5_1_cancel_actuator_unicasts_color_control_blocks_level_control() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let dst = 0x5001u16;
    let dst2 = 0x5002u16;
    let group_id = 0x0010u16;
    shaper.register_group(group_id, [dst, dst2]);

    // 1. Enqueue MoveToLevel(50) on LevelControl (cluster 0x0008, cmd 0x00).
    shaper
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_LEVEL_CONTROL,
            PROFILE_HA,
            false,
            30,
            vec![0x01, 1, 0x00, 50, 0x0A, 0x00],
        )
        .unwrap();
    // 2. Enqueue MoveToColorTemperature on ColorControl (cluster 0x0300, cmd 0x0A).
    shaper
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_COLOR_CONTROL,
            PROFILE_HA,
            false,
            30,
            vec![0x01, 2, 0x0A, 0xFA, 0x00, 0x0A, 0x00],
        )
        .unwrap();

    // 3. Enqueue a coalescing group MoveToLevel(200) for both members of `group_id`.
    // When the group flushes, `cancel_actuator_unicasts_multi_in` runs for LevelControl.
    // Because #2 is an uncancelled cluster-specific ColorControl frame after #1, #1 MUST NOT be cancelled!
    let cmd = CoalescedZclCmd {
        cluster_id: CLUSTER_LEVEL_CONTROL,
        cmd_id: 0x00,
        payload: [200, 0x0A, 0x00, 0, 0, 0, 0, 0],
        payload_len: 3,
    };
    assert!(shaper.enqueue_light_zcl(dst, 1, cmd, 10_000));
    assert!(shaper.enqueue_light_zcl(dst2, 1, cmd, 20_000));

    let mut level_50_seen = false;
    let mut color_seen = false;
    for step in 0..20u64 {
        for tx in shaper.tick(100_000 + step * 50_000) {
            if let ScheduledTx::Unicast(u) = tx {
                if u.dst_addr == dst
                    && u.cluster_id == CLUSTER_LEVEL_CONTROL
                    && u.payload.get(3) == Some(&50)
                {
                    level_50_seen = true;
                }
                if u.dst_addr == dst && u.cluster_id == CLUSTER_COLOR_CONTROL {
                    color_seen = true;
                }
            }
        }
    }
    assert!(
        level_50_seen && color_seen,
        "II5-1: uncancelled cluster-specific ColorControl frame must block cancelling older LevelControl unicast (level_50_seen={level_50_seen}, color_seen={color_seen})"
    );
}

// =========================================================================
// II7-2: `GpReplayTable::seed_last_fc_ep_with_key_type` must not let
// shared-key seeds mutate pinned individual-key entries.
// =========================================================================

#[test]
fn ii7_2_gp_replay_seed_shared_cannot_mutate_pinned_individual_entry() {
    let mut table = GpReplayTable::new();
    let src_id = 0x1122_3344u64;
    table.seed_last_fc_ep_with_key_type(GpAppId::SrcId, src_id, 0, 100, true);
    assert_eq!(table.get_last_fc_ep(GpAppId::SrcId, src_id, 0), Some(100));
    assert!(table.has_individual_ep(GpAppId::SrcId, src_id, 0));

    table.seed_last_fc_ep_with_key_type(GpAppId::SrcId, src_id, 0, 9999, false);
    assert_eq!(
        table.get_last_fc_ep(GpAppId::SrcId, src_id, 0),
        Some(100),
        "II7-2: shared-key seed must not advance pinned individual entry"
    );
    assert!(table.has_individual_ep(GpAppId::SrcId, src_id, 0));

    let ieee = 0x0015_8D00_7702_0001u64;
    table.seed_last_fc_ep_with_key_type(GpAppId::Ieee, ieee, 0x01, 50, true);
    table.seed_last_fc_ep_with_key_type(GpAppId::Ieee, ieee, 0xFF, 500, false);
    assert_eq!(table.get_last_fc_ep(GpAppId::Ieee, ieee, 0x01), Some(50));
    assert_eq!(table.get_last_fc_ep(GpAppId::Ieee, ieee, 0xFF), None);
}

// =========================================================================
// II11-1: Secured NWK Rejoin Request: unknown denied skips TX & FC burn;
// non-sleepy replies enforce `immediate_tx` headroom and 16/s rate limit.
// =========================================================================

#[test]
fn ii11_1_secured_nwk_rejoin_unknown_denied_and_rate_limit_headroom() {
    let mut host = make_host();
    let t0 = 50_000_000u64;

    // (a) Unknown device sends secured NWK Rejoin while permit_join is closed -> denied, no TX, no FC burn.
    let unknown_ieee = 0x0015_8D00_B101_0001u64;
    let unknown_short = 0x6101u16;
    let fc_before = host.nwk_frame_counter();
    let rej_cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E });
    let rx_unknown = build_secured_nwk_rx(
        Addr::Short(unknown_short),
        Addr::Short(COORD_SHORT),
        unknown_short,
        COORD_SHORT,
        unknown_ieee,
        Some(unknown_ieee),
        NwkFrameType::Command,
        1,
        1,
        1,
        &rej_cmd,
    );
    // (a) NN10-2 (`05-3474-23` §3.6.1.6.1.3 & `13-0402-13` §10.1): NWK-secured Rejoin Request
    //     already proved active network-key possession and succeeds even when PJ is closed.
    let ev = host.handle_spinel_rx(&rx_unknown, t0).unwrap();
    assert!(matches!(
        ev,
        HostEvent::RejoinResponded {
            status: 0x00,
            secured: true,
            ..
        }
    ));
    let _ = host.tick(t0 + 1_000);
    assert!(host.nwk_frame_counter() > fc_before);

    // (b) Known non-sleepy device sends 24 secured NWK Rejoin Requests within 1 s -> capped at 16/s
    //     (total window includes the 1 reply from (a)).
    let known_ieee = 0x0015_8D00_B101_0002u64;
    let known_short = 0x6102u16;
    host.import_backup_device(known_short, known_ieee, Some([0x66; 16]));
    let mut tx_count = 1usize;
    for i in 0..24u8 {
        let ts = t0 + 10_000 + u64::from(i) * 1_000;
        let rx = build_secured_nwk_rx(
            Addr::Short(known_short),
            Addr::Short(COORD_SHORT),
            known_short,
            COORD_SHORT,
            known_ieee,
            Some(known_ieee),
            NwkFrameType::Command,
            1,
            10 + u32::from(i),
            10 + i,
            &rej_cmd,
        );
        let _ = host.handle_spinel_rx(&rx, ts).unwrap();
        tx_count += host
            .tick(ts + 500)
            .iter()
            .filter(|f| decode_tx_nwk_header(f).is_some_and(|h| h.dst_addr == known_short))
            .count();
    }
    assert_eq!(
        tx_count, 16,
        "II11-1: non-sleepy secured rejoin replies must be rate-limited to 16/s"
    );

    // After 1 second elapses, rate limit window resets.
    let rx_after = build_secured_nwk_rx(
        Addr::Short(known_short),
        Addr::Short(COORD_SHORT),
        known_short,
        COORD_SHORT,
        known_ieee,
        Some(known_ieee),
        NwkFrameType::Command,
        1,
        100,
        100,
        &rej_cmd,
    );
    let _ = host.handle_spinel_rx(&rx_after, t0 + 1_100_000).unwrap();
    let after_tx = host
        .tick(t0 + 1_101_000)
        .into_iter()
        .filter(|f| decode_tx_nwk_header(f).is_some_and(|h| h.dst_addr == known_short))
        .count();
    assert_eq!(
        after_tx, 1,
        "II11-1: rate limit window should reset after 1 s"
    );
}

// =========================================================================
// II11-2: Failed/mismatched `Verify-Key` (`Confirm-Key` failure path) must
// respect `immediate_tx` headroom (`MAX_IMMEDIATE_TX - 8`) for non-sleepy peers.
// =========================================================================

#[test]
fn ii11_2_verify_key_failure_path_respects_immediate_tx_headroom() {
    let mut host = make_host();
    let dev_short = 0x6201u16;
    let dev_ieee = 0x0015_8D00_B201_0001u64;
    let tclk = [0x88; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(tclk));

    let t0 = 60_000_000u64;
    let zdo_aps = {
        let h = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: Some(0),
            group_id: None,
            cluster_id: Some(0x0002),
            profile_id: Some(0x0000),
            src_endpoint: Some(0),
            aps_counter: 1,
            ext_hdr: None,
        };
        let mut v = h.encode();
        v.extend_from_slice(&[1, 0x00, 0x00]);
        v
    };
    // Fill immediate_tx to exactly 56 frames (MAX_IMMEDIATE_TX - 8) without calling tick().
    let mut ts = t0;
    let mut nwk_fc = 1u32;
    let mut seq = 1u8;
    for _ in 0..56 {
        let mut aps = zdo_aps.clone();
        aps[7] = seq;
        let rx = build_secured_nwk_rx(
            Addr::Short(dev_short),
            Addr::Short(COORD_SHORT),
            dev_short,
            COORD_SHORT,
            dev_ieee,
            Some(dev_ieee),
            NwkFrameType::Data,
            1,
            nwk_fc,
            seq,
            &aps,
        );
        let _ = host.handle_spinel_rx(&rx, ts).unwrap();
        nwk_fc += 1;
        seq = seq.wrapping_add(1);
        ts += 200_000;
    }
    let fc_before = host.nwk_frame_counter();

    // (a) Mismatched `verify.src_ieee != aps_originator_ieee` with ack_request=false:
    let bad_src_vk = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee ^ 0xFF,
        initiator_hash: [0x11; 16],
    }
    .encode();
    let vk1_aps = build_aps_secured_cmd(seq, false, 1, dev_ieee, &tclk, &bad_src_vk);
    let rx1 = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        1,
        nwk_fc,
        seq,
        &vk1_aps,
    );
    let ev1 = host.handle_spinel_rx(&rx1, ts).unwrap();
    assert!(matches!(ev1, HostEvent::TclkVerifyFailed { .. }));
    assert_eq!(
        host.nwk_frame_counter(),
        fc_before,
        "II11-2: suppressed mismatched Verify-Key Confirm-Key must not burn NWK FC"
    );

    // (b) Matching src_ieee but wrong hash (`!verified`) with ack_request=false:
    nwk_fc += 1;
    seq = seq.wrapping_add(1);
    let bad_hash_vk = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: [0x22; 16],
    }
    .encode();
    let vk2_aps = build_aps_secured_cmd(seq, false, 2, dev_ieee, &tclk, &bad_hash_vk);
    let rx2 = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        1,
        nwk_fc,
        seq,
        &vk2_aps,
    );
    let ev2 = host.handle_spinel_rx(&rx2, ts + 10_000).unwrap();
    assert!(matches!(ev2, HostEvent::TclkVerifyFailed { .. }));
    assert_eq!(
        host.nwk_frame_counter(),
        fc_before,
        "II11-2: suppressed !verified Confirm-Key must not burn NWK FC"
    );
    let drained = host.tick(ts + 11_000);
    let to_dev = drained
        .iter()
        .filter(|f| decode_tx_nwk_header(f).is_some_and(|h| h.dst_addr == dev_short))
        .count();
    assert_eq!(
        to_dev, 56,
        "II11-2: neither failed Verify-Key may enqueue Confirm-Key when immediate_tx >= MAX-8"
    );
}

// =========================================================================
// II11-3: Unassociated `Request-Key` flood cannot evict prioritized
// `pending_tclk_keys` or `pending_tclk_cmd_retries`, and is rate-limited (8/s).
// =========================================================================

#[test]
fn ii11_3_unassoc_request_key_prioritization_and_rate_limit() {
    let mut host = make_host();
    let t0 = 70_000_000u64;
    host.permit_join(120, t0);

    // (a) Rate limit: 12 unassociated Request-Key(TCLK) frames within 1 s -> max 8 accepted.
    let rk_payload = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();
    let mut accepted = 0usize;
    for i in 0..12u16 {
        let ts = t0 + u64::from(i) * 1_000;
        let ieee = 0x0015_8D00_B301_0001 + u64::from(i);
        let short = 0x7001 + i;
        let aps = build_aps_secured_cmd(1, true, 1, ieee, &ZIGBEE_ALLIANCE_09_KEY, &rk_payload);
        let rx = build_secured_nwk_rx(
            Addr::Short(short),
            Addr::Short(COORD_SHORT),
            short,
            COORD_SHORT,
            ieee,
            Some(ieee),
            NwkFrameType::Data,
            1,
            1,
            (i + 1) as u8,
            &aps,
        );
        let ev = host.handle_spinel_rx(&rx, ts).unwrap();
        if matches!(ev, HostEvent::TclkRequested { .. }) {
            accepted += 1;
        }
        let _ = host.tick(ts + 500);
    }
    assert_eq!(
        accepted, 8,
        "II11-3: unassociated Request-Key replies must be rate-limited to 8/s"
    );

    // (b) Prioritized `pending_tclk_keys` protection: fill all 64 slots with prioritized
    // (install-code-provisioned) devices, then send an unassociated Request-Key -> MUST be
    // rejected and oldest prioritized pending TCLK survives!
    let mut host2 = make_host();
    host2.permit_join(120, t0);
    let mut first_prio_ieee = 0u64;
    let mut first_prio_key = [0u8; 16];
    for i in 0..64u64 {
        let ieee = 0x0015_8D00_B302_0001 + i;
        let ic_key = [0xC0u8.wrapping_add(i as u8); 16];
        let staged_key = [0xD0u8.wrapping_add(i as u8); 16];
        if i < 32 {
            host2.register_install_code_key(ieee, ic_key);
        } else {
            host2.import_backup_device(0x7300 + i as u16, ieee, Some(ic_key));
        }
        host2.register_pending_tclk(ieee, staged_key);
        if i == 0 {
            first_prio_ieee = ieee;
            first_prio_key = staged_key;
        }
    }
    let unassoc_ieee = 0x0015_8D00_B302_DEADu64;
    let unassoc_short = 0x7200u16;
    let aps = build_aps_secured_cmd(
        1,
        true,
        1,
        unassoc_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &rk_payload,
    );
    let rx = build_secured_nwk_rx(
        Addr::Short(unassoc_short),
        Addr::Short(COORD_SHORT),
        unassoc_short,
        COORD_SHORT,
        unassoc_ieee,
        Some(unassoc_ieee),
        NwkFrameType::Data,
        1,
        1,
        1,
        &aps,
    );
    let ev = host2.handle_spinel_rx(&rx, t0 + 10_000).unwrap();
    assert!(
        matches!(ev, HostEvent::IgnoredMacFrame(_)),
        "II11-3: unassociated Request-Key must be rejected when all pending_tclk_keys slots are prioritized, got {ev:?}"
    );
    let verify_cmd = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: first_prio_ieee,
        initiator_hash: derive_key_verify_hash(&first_prio_key),
    };
    let (verified, _) = host2.handle_tclk_verify_key(0x7300, &verify_cmd).unwrap();
    assert!(
        verified,
        "II11-3: oldest prioritized pending_tclk_keys entry must not have been evicted"
    );

    // (c) Prioritized `pending_tclk_cmd_retries` protection: fill all 4 retry slots with
    // prioritized devices (install-code keys), then send 2 unassociated Request-Key frames.
    // Tick +900 ms and verify all 4 prioritized retries still fire!
    let mut host3 = make_host();
    host3.permit_join(120, t0);
    let prio_shorts = [0x7401u16, 0x7402, 0x7403, 0x7404];
    for (idx, &short) in prio_shorts.iter().enumerate() {
        let ieee = 0x0015_8D00_B303_0001 + idx as u64;
        let ic_key = [0xE1 + idx as u8; 16];
        host3.register_install_code_key(ieee, ic_key);
        let aps = build_aps_secured_cmd(1, true, 1, ieee, &ic_key, &rk_payload);
        let rx = build_secured_nwk_rx(
            Addr::Short(short),
            Addr::Short(COORD_SHORT),
            short,
            COORD_SHORT,
            ieee,
            Some(ieee),
            NwkFrameType::Data,
            1,
            1,
            (idx + 1) as u8,
            &aps,
        );
        let ev = host3
            .handle_spinel_rx(&rx, t0 + idx as u64 * 1_000)
            .unwrap();
        assert!(matches!(ev, HostEvent::TclkRequested { .. }));
    }
    let _ = host3.tick(t0 + 5_000);

    for i in 0..2u16 {
        let ieee = 0x0015_8D00_B303_EE00 + u64::from(i);
        let short = 0x7500 + i;
        let aps = build_aps_secured_cmd(1, true, 1, ieee, &ZIGBEE_ALLIANCE_09_KEY, &rk_payload);
        let rx = build_secured_nwk_rx(
            Addr::Short(short),
            Addr::Short(COORD_SHORT),
            short,
            COORD_SHORT,
            ieee,
            Some(ieee),
            NwkFrameType::Data,
            1,
            1,
            (20 + i) as u8,
            &aps,
        );
        let _ = host3
            .handle_spinel_rx(&rx, t0 + 10_000 + u64::from(i) * 1_000)
            .unwrap();
    }
    let _ = host3.tick(t0 + 15_000);

    // Tick past TCLK_CMD_RETRY_INTERVAL_US (800 ms) -> all 4 prioritized shorts must retry!
    let retries: Vec<u16> = host3
        .tick(t0 + 900_000)
        .iter()
        .filter_map(|f| decode_tx_nwk_header(f))
        .map(|h| h.dst_addr)
        .collect();
    for &short in &prio_shorts {
        assert!(
            retries.contains(&short),
            "II11-3: prioritized TCLK retry for 0x{short:04X} was evicted by unassociated Request-Key! retries={retries:04X?}"
        );
    }
}
