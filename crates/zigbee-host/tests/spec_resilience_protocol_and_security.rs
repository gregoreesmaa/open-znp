// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spec-Grounded Resilience Suite: Protocol, Routing, Broadcast, Fragmentation & Security Cliffs
//!
//! Directly hammers the protocol, timing, routing, broadcast, and security cliffs hardened in
//! `zigbee-host`:
//!
//! 1. **Split-Horizon & Asymmetric Neighbor Unicast Forwarding (`forward_unicast_nwk_frame`)**
//!    (`05-3474-23` §3.6.3–§3.6.4)
//! 2. **Source-Route Failover Never Promotes Asymmetric Backup (`handle_mac_no_ack_for_dst`)**
//!    (`05-3474-23` §3.6.3.5.3, `LL11-5`)
//! 3. **Broadcast Relay + Passive-ACK Burst Cap & Dead-Router Scrub**
//!    (`05-3474-23` §3.6.6, `LL11-4`)
//! 4. **Well-Known-Key APS-Encrypted Data Rollback (`handle_aps_encrypted_data_rx`)**
//!    (`05-3474-23` §4.4.1.2, §4.4.7.2.3)
//! 5. **Security & Table Hardening**:
//!    - `S11-2` multi-hop `Update-Device` TCLK preservation (`05-3474-23` §4.4.11.2, §4.6.3.2)
//!    - Green Power individual-key pinning & replay protection (`14-0563-19` §A.1.5.4, §A.3.6.1.3)
//!    - APS fragmentation interleaved FC / out-of-order / duplicate / timeout cleanup (`05-3474-23` §2.2.8.4.5.4)
//!    - `register_install_code` `Zeroizing<[u8; 16]>` & atomic error rejection (`13-0402-13` §10.1)
//!    - Checked `relays.len()` boundary in source-routed APS & Leave/Remove-Device TX
//!    - `cancel_in_flight_unicast` indirect queue purge & `import_backup_device_with_rx_fc` monotonicity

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
use zeroize::Zeroizing;
use zigbee_host::aps::ApsExtendedHeader;
use zigbee_host::aps_zcl::{
    build_zcl_on_off, derive_install_code_link_key, zigbee_install_code_crc16, ApsDeliveryMode,
    ApsFrameType, ApsHeader, ApsZclError, UpdateDeviceCommand, UpdateDeviceStatus,
    ZDO_NODE_DESC_REQ, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::green_power::{
    decrypt_gp_frame_into, encrypt_gp_frame_into, parse_gp_frame, GpAppId, GpDirection, GpError,
    GpFrame, GpFrameType, GpReplayTable, GpSecurityLevel, GP_REPLAY_CAP,
};
use zigbee_host::nwk::{
    build_link_status_cmd, build_zigbee_nonce, decrypt_nwk_frame, encrypt_nwk_frame,
    parse_network_status_cmd, LinkStatusEntry, NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl,
    NwkFrameType, NwkHeader, SourceRouteCache, SourceRouteSubframe, ZigbeeKeyType,
    MAX_SOURCE_ROUTE_HOPS, NWK_BROADCAST_ROUTERS, NWK_CMD_NETWORK_STATUS, NWK_CMD_ROUTE_RECORD,
    NWK_CMD_ROUTE_REQUEST, NWK_PASSIVE_ACK_TIMEOUT_US, NWK_STATUS_LINK_FAILURE,
    NWK_STATUS_SOURCE_ROUTE_FAILURE,
};
use zigbee_host::{
    DeviceSnapshotEntry, HostError, HostEvent, OnOffCmd, SpinelTxMeta, ZigbeeHost,
    ZigbeeHostConfig, CLUSTER_ON_OFF, MAC_CMD_DATA_REQUEST, PROFILE_HA, PROFILE_ZDO,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const VERIFIED_TCLK: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x10,
];
const ROUTER_TCLK: [u8; 16] = [
    0x41, 0x52, 0x63, 0x74, 0x85, 0x96, 0xA7, 0xB8, 0xC9, 0xDA, 0xEB, 0xFC, 0x0D, 0x1E, 0x2F, 0x40,
];
const APS_FRAG_TTL_US: u64 = 8_000_000;
const LINK_STATUS_PERIOD_US: u64 = 20_000_000;

// ============================================================================
// Shared Deterministic Helpers
// ============================================================================

fn new_host() -> ZigbeeHost {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    ZigbeeHost::new(cfg)
}

fn new_host_with_passive_ack() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.passive_ack_retries = 3;
    ZigbeeHost::new(cfg)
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
    .expect("Spinel frame encodes");
    sp_buf[..sp_len].to_vec()
}

fn build_mac_data_spinel(mac_dst: Addr, mac_src: Addr, seq: u8, payload: &[u8]) -> Vec<u8> {
    let dst_addr_mode = match mac_dst {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let src_addr_mode = match mac_src {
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
                ack_request: false,
                pan_id_compression: !matches!(mac_src, Addr::None),
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: mac_dst,
            src_pan_id: None,
            src_addr: mac_src,
            aux_security: None,
            header_ies: &[],
            payload,
        },
        &mut psdu,
    )
    .expect("MAC data frame builds");
    wrap_psdu_in_spinel(&psdu[..len])
}

fn build_route_record_payload(relays: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + relays.len() * 2);
    out.push(NWK_CMD_ROUTE_RECORD);
    out.push(relays.len() as u8);
    for &r in relays {
        out.extend_from_slice(&r.to_le_bytes());
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_nwk_frame_spinel(
    mac_dst: Addr,
    mac_src: Addr,
    nwk_hdr: &NwkHeader,
    aux_src_ieee: u64,
    nwk_fc: u32,
    payload: &[u8],
    mac_seq: u8,
) -> Vec<u8> {
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_src_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(nwk_hdr, &aux, payload, &TEST_NWK_KEY).expect("NWK encrypt");
    build_mac_data_spinel(mac_dst, mac_src, mac_seq, &enc_nwk)
}

fn encrypt_aps_frame(
    aps_hdr: &ApsHeader,
    aps_payload: &[u8],
    aps_fc: u32,
    originator_ieee: u64,
    link_key: &[u8; 16],
) -> Vec<u8> {
    let hdr_bytes = aps_hdr.encode();
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(originator_ieee),
        key_seq_num: None,
    };
    let mut aux_crypto_buf = [0u8; 14];
    let aux_len = aux.encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto_buf);
    let mut aad = Vec::with_capacity(hdr_bytes.len() + aux_len);
    aad.extend_from_slice(&hdr_bytes);
    aad.extend_from_slice(&aux_crypto_buf[..aux_len]);

    let nonce = build_zigbee_nonce(originator_ieee, aps_fc, aux.sec_ctrl_crypto());
    let mut ct = aps_payload.to_vec();
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        link_key,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .expect("APS CCM* encrypt");

    let mut aux_wire_buf = [0u8; 14];
    let aux_wire_len = aux.encode_into(aux.sec_ctrl_wire(), &mut aux_wire_buf);
    let mut out = Vec::with_capacity(hdr_bytes.len() + aux_wire_len + ct.len() + 4);
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(&aux_wire_buf[..aux_wire_len]);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    out
}

fn encrypt_aps_command(
    aps_counter: u8,
    cmd_payload: &[u8],
    aps_fc: u32,
    originator_ieee: u64,
    link_key: &[u8; 16],
) -> Vec<u8> {
    let aps_hdr = ApsHeader {
        frame_type: ApsFrameType::Command,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: true,
        ack_request: false,
        extended_header: false,
        dst_endpoint: None,
        group_id: None,
        cluster_id: None,
        profile_id: None,
        src_endpoint: None,
        aps_counter,
        ext_hdr: None,
    };
    encrypt_aps_frame(&aps_hdr, cmd_payload, aps_fc, originator_ieee, link_key)
}

fn inject_link_status(
    host: &mut ZigbeeHost,
    router_short: u16,
    router_ieee: u64,
    entries: &[LinkStatusEntry],
    nwk_fc: u32,
    now_us: u64,
) {
    let payload = build_link_status_cmd(entries, true, true);
    let mut fcf = NwkFrameControl::command_secured();
    fcf.src_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: NWK_BROADCAST_ROUTERS,
        src_addr: router_short,
        radius: 1,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: Some(router_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp = build_nwk_frame_spinel(
        Addr::Short(0xFFFF),
        Addr::Short(router_short),
        &hdr,
        router_ieee,
        nwk_fc,
        &payload,
        (nwk_fc & 0xFF) as u8,
    );
    host.handle_spinel_rx(&sp, now_us)
        .expect("Link Status RX succeeds");
}

fn register_router_neighbor(
    host: &mut ZigbeeHost,
    router_short: u16,
    router_ieee: u64,
    outgoing_cost_to_coord: u8,
    nwk_fc: u32,
    now_us: u64,
) {
    let entries = if outgoing_cost_to_coord > 0 {
        vec![LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: outgoing_cost_to_coord,
            outgoing_cost: 1,
        }]
    } else {
        // Router does not report coordinator (or reports incoming_cost = 0),
        // making coordinator's outgoing_cost to this router == 0 (asymmetric).
        vec![LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 0,
            outgoing_cost: 1,
        }]
    };
    inject_link_status(host, router_short, router_ieee, &entries, nwk_fc, now_us);
}

#[derive(Debug)]
struct DecodedTxFrame {
    mac_dst: Addr,
    nwk_hdr: NwkHeader,
    nwk_payload: Vec<u8>,
}

fn drain_tx_frames(host: &mut ZigbeeHost, now_us: u64) -> Vec<DecodedTxFrame> {
    let raw_frames = host.tick(now_us);
    decode_spinel_tx_batch(&raw_frames)
}

fn decode_spinel_tx_batch(raw_frames: &[Vec<u8>]) -> Vec<DecodedTxFrame> {
    let mut out = Vec::new();
    for raw in raw_frames {
        let Ok(sp) = decode_spinel_frame(raw) else {
            continue;
        };
        if sp.prop != Some(SpinelProp::StreamRaw) {
            continue;
        }
        let Ok(mac) = parse_frame(sp.payload) else {
            continue;
        };
        if mac.prefix.fcf.frame_type != FrameType::Data {
            continue;
        }
        if let Ok(dec) = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)) {
            out.push(DecodedTxFrame {
                mac_dst: mac.prefix.dst_addr,
                nwk_hdr: dec.header,
                nwk_payload: dec.payload,
            });
        }
    }
    out
}

fn build_simple_aps_data_payload(aps_counter: u8, zcl_tsn: u8) -> Vec<u8> {
    let aps_hdr = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter,
        ext_hdr: None,
    };
    let zcl = build_zcl_on_off(zcl_tsn, OnOffCmd::Toggle);
    let mut out = aps_hdr.encode();
    out.extend_from_slice(&zcl);
    out
}

// ============================================================================
// 1. Split-Horizon & Asymmetric Neighbor Unicast Forwarding
// ============================================================================

#[test]
fn split_horizon_short_mac_src_loop_emits_link_failure_and_never_ping_pongs() {
    let mut host = new_host();
    let r1_short = 0x1111;
    let r1_ieee = 0x0015_8D00_0000_1111;
    let dst_short = 0x2222;
    let t0 = 1_000_000;

    // Register R1 as healthy neighbor and seed a source route for DST whose first hop is R1.
    register_router_neighbor(&mut host, r1_short, r1_ieee, 1, 1, t0);
    host.seed_source_route(dst_short, &[r1_short], t0);
    let _ = drain_tx_frames(&mut host, t0);

    // R1 sends a multi-hop NWK Data frame to DST (not coordinator); next hop would be R1 == mac_src.
    let aps_payload = build_simple_aps_data_payload(1, 1);
    let mut fcf = NwkFrameControl::data_secured();
    fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: dst_short,
        src_addr: r1_short,
        radius: 10,
        seq_num: 10,
        dst_ieee: None,
        src_ieee: Some(r1_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp = build_nwk_frame_spinel(
        Addr::Short(COORD_SHORT),
        Addr::Short(r1_short),
        &nwk_hdr,
        r1_ieee,
        2,
        &aps_payload,
        2,
    );
    host.handle_spinel_rx(&sp, t0 + 10_000)
        .expect("RX handled cleanly");

    let tx = drain_tx_frames(&mut host, t0 + 20_000);
    // Must NOT forward a NWK Data frame back to R1.
    assert!(
        !tx.iter()
            .any(|f| f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Data),
        "split-horizon violated: coordinator ping-ponged NWK Data frame back to R1: {tx:?}"
    );
    // Must emit NWK_STATUS_LINK_FAILURE targeting DST back to R1.
    let status = tx
        .iter()
        .find(|f| {
            f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Command
                && f.nwk_payload.first() == Some(&NWK_CMD_NETWORK_STATUS)
        })
        .expect("expected NWK_STATUS_LINK_FAILURE command");
    assert_eq!(status.mac_dst, Addr::Short(r1_short));
    assert_eq!(status.nwk_hdr.dst_addr, r1_short);
    let parsed = parse_network_status_cmd(&status.nwk_payload).expect("valid Network Status");
    assert_eq!(parsed.status_code, NWK_STATUS_LINK_FAILURE);
    assert_eq!(parsed.target_addr, Some(dst_short));
}

#[test]
fn split_horizon_ext_mac_src_loop_resolved_via_ieee_emits_link_failure() {
    let mut host = new_host();
    let r1_short = 0x1112;
    let r1_ieee = 0x0015_8D00_0000_1112;
    let dst_short = 0x2223;
    let t0 = 1_000_000;

    register_router_neighbor(&mut host, r1_short, r1_ieee, 1, 1, t0);
    host.seed_source_route(dst_short, &[r1_short], t0);
    let _ = drain_tx_frames(&mut host, t0);

    // Same loop condition, except MAC source uses Extended IEEE address instead of short address.
    let aps_payload = build_simple_aps_data_payload(2, 2);
    let mut fcf = NwkFrameControl::data_secured();
    fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: dst_short,
        src_addr: r1_short,
        radius: 8,
        seq_num: 11,
        dst_ieee: None,
        src_ieee: Some(r1_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp = build_nwk_frame_spinel(
        Addr::Short(COORD_SHORT),
        Addr::Extended(r1_ieee),
        &nwk_hdr,
        r1_ieee,
        2,
        &aps_payload,
        3,
    );
    host.handle_spinel_rx(&sp, t0 + 10_000)
        .expect("RX handled cleanly");

    let tx = drain_tx_frames(&mut host, t0 + 20_000);
    assert!(
        !tx.iter()
            .any(|f| f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Data),
        "split-horizon violated for Addr::Extended mac_src"
    );
    let status = tx
        .iter()
        .find(|f| {
            f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Command
                && f.nwk_payload.first() == Some(&NWK_CMD_NETWORK_STATUS)
        })
        .expect("expected NWK_STATUS_LINK_FAILURE");
    let parsed = parse_network_status_cmd(&status.nwk_payload).expect("valid Network Status");
    assert_eq!(parsed.status_code, NWK_STATUS_LINK_FAILURE);
    assert_eq!(parsed.target_addr, Some(dst_short));
}

#[test]
fn split_horizon_incoming_source_route_pointing_back_to_mac_src_emits_source_route_failure() {
    let mut host = new_host();
    let r1_short = 0x1113;
    let r1_ieee = 0x0015_8D00_0000_1113;
    let dst_short = 0x2224;
    let t0 = 1_000_000;

    register_router_neighbor(&mut host, r1_short, r1_ieee, 1, 1, t0);
    let _ = drain_tx_frames(&mut host, t0);

    // Incoming source-routed frame with relays [R1, COORD] and relay_index = 1:
    // next hop would be relays[0] == R1 == mac_src.
    let aps_payload = build_simple_aps_data_payload(3, 3);
    let mut fcf = NwkFrameControl::data_secured();
    fcf.src_ieee = true;
    fcf.source_route = true;
    fcf.discover_route = NwkDiscoverRoute::Suppress;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: dst_short,
        src_addr: r1_short,
        radius: 10,
        seq_num: 12,
        dst_ieee: None,
        src_ieee: Some(r1_ieee),
        multicast_ctrl: None,
        source_route: Some(SourceRouteSubframe {
            relay_index: 1,
            relays: vec![r1_short, COORD_SHORT],
        }),
    };
    let sp = build_nwk_frame_spinel(
        Addr::Short(COORD_SHORT),
        Addr::Short(r1_short),
        &nwk_hdr,
        r1_ieee,
        2,
        &aps_payload,
        4,
    );
    host.handle_spinel_rx(&sp, t0 + 10_000)
        .expect("RX handled cleanly");

    let tx = drain_tx_frames(&mut host, t0 + 20_000);
    assert!(
        !tx.iter()
            .any(|f| f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Data),
        "split-horizon violated on incoming source route"
    );
    let status = tx
        .iter()
        .find(|f| {
            f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Command
                && f.nwk_payload.first() == Some(&NWK_CMD_NETWORK_STATUS)
        })
        .expect("expected NWK_STATUS_SOURCE_ROUTE_FAILURE");
    let parsed = parse_network_status_cmd(&status.nwk_payload).expect("valid Network Status");
    assert_eq!(parsed.status_code, NWK_STATUS_SOURCE_ROUTE_FAILURE);
    assert_eq!(parsed.target_addr, Some(dst_short));
}

#[test]
fn asymmetric_neighbor_zero_outgoing_cost_blocks_forwarding_and_emits_link_failure() {
    let mut host = new_host();
    let r1_short = 0x1114;
    let r1_ieee = 0x0015_8D00_0000_1114;
    let r_asym_short = 0x3334;
    let r_asym_ieee = 0x0015_8D00_0000_3334;
    let dst_short = 0x4444;
    let t0 = 1_000_000;

    // R1 is symmetric (outgoing_cost = 1); R_ASYM is asymmetric (outgoing_cost = 0).
    register_router_neighbor(&mut host, r1_short, r1_ieee, 1, 1, t0);
    register_router_neighbor(&mut host, r_asym_short, r_asym_ieee, 0, 1, t0 + 1_000);
    assert_eq!(
        host.neighbors()
            .get(r_asym_short)
            .expect("R_ASYM in neighbor table")
            .outgoing_cost,
        0
    );

    // Seed source route to DST via asymmetric first-hop R_ASYM.
    host.seed_source_route(dst_short, &[r_asym_short], t0 + 2_000);
    let _ = drain_tx_frames(&mut host, t0 + 2_000);

    let aps_payload = build_simple_aps_data_payload(4, 4);
    let mut fcf = NwkFrameControl::data_secured();
    fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: dst_short,
        src_addr: r1_short,
        radius: 10,
        seq_num: 13,
        dst_ieee: None,
        src_ieee: Some(r1_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp = build_nwk_frame_spinel(
        Addr::Short(COORD_SHORT),
        Addr::Short(r1_short),
        &nwk_hdr,
        r1_ieee,
        2,
        &aps_payload,
        5,
    );
    host.handle_spinel_rx(&sp, t0 + 10_000)
        .expect("RX handled cleanly");

    let tx = drain_tx_frames(&mut host, t0 + 20_000);
    assert!(
        !tx.iter()
            .any(|f| f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Data),
        "must not forward over asymmetric neighbor (outgoing_cost == 0)"
    );
    let status = tx
        .iter()
        .find(|f| {
            f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Command
                && f.nwk_payload.first() == Some(&NWK_CMD_NETWORK_STATUS)
        })
        .expect("expected NWK_STATUS_LINK_FAILURE");
    assert_eq!(status.mac_dst, Addr::Short(r1_short));
    let parsed = parse_network_status_cmd(&status.nwk_payload).expect("valid Network Status");
    assert_eq!(parsed.status_code, NWK_STATUS_LINK_FAILURE);
    assert_eq!(parsed.target_addr, Some(dst_short));
}

#[test]
fn asymmetric_neighbor_in_incoming_source_route_blocks_forwarding_and_emits_source_route_failure() {
    let mut host = new_host();
    let r1_short = 0x1115;
    let r1_ieee = 0x0015_8D00_0000_1115;
    let r_asym_short = 0x3335;
    let r_asym_ieee = 0x0015_8D00_0000_3335;
    let dst_short = 0x4445;
    let t0 = 1_000_000;

    register_router_neighbor(&mut host, r1_short, r1_ieee, 1, 1, t0);
    register_router_neighbor(&mut host, r_asym_short, r_asym_ieee, 0, 1, t0 + 1_000);
    let _ = drain_tx_frames(&mut host, t0 + 2_000);

    let aps_payload = build_simple_aps_data_payload(5, 5);
    let mut fcf = NwkFrameControl::data_secured();
    fcf.src_ieee = true;
    fcf.source_route = true;
    fcf.discover_route = NwkDiscoverRoute::Suppress;
    let relays = [r_asym_short, COORD_SHORT];
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: dst_short,
        src_addr: r1_short,
        radius: 9,
        seq_num: 14,
        dst_ieee: None,
        src_ieee: Some(r1_ieee),
        multicast_ctrl: None,
        source_route: Some(SourceRouteSubframe {
            relay_index: 1,
            relays: relays.to_vec(),
        }),
    };
    let sp = build_nwk_frame_spinel(
        Addr::Short(COORD_SHORT),
        Addr::Short(r1_short),
        &nwk_hdr,
        r1_ieee,
        2,
        &aps_payload,
        6,
    );
    host.handle_spinel_rx(&sp, t0 + 10_000)
        .expect("RX handled cleanly");

    let tx = drain_tx_frames(&mut host, t0 + 20_000);
    assert!(
        !tx.iter()
            .any(|f| f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Data),
        "must not forward incoming source route over asymmetric next hop"
    );
    let status = tx
        .iter()
        .find(|f| {
            f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Command
                && f.nwk_payload.first() == Some(&NWK_CMD_NETWORK_STATUS)
        })
        .expect("expected NWK_STATUS_SOURCE_ROUTE_FAILURE");
    let parsed = parse_network_status_cmd(&status.nwk_payload).expect("valid Network Status");
    assert_eq!(parsed.status_code, NWK_STATUS_SOURCE_ROUTE_FAILURE);
    assert_eq!(parsed.target_addr, Some(dst_short));
}

#[test]
fn valid_healthy_next_hop_forwards_cleanly_with_decremented_radius() {
    let mut host = new_host();
    let r1_short = 0x1116;
    let r1_ieee = 0x0015_8D00_0000_1116;
    let r2_short = 0x3336;
    let r2_ieee = 0x0015_8D00_0000_3336;
    let dst_short = 0x4446;
    let t0 = 1_000_000;

    // Both R1 and R2 are symmetric healthy neighbors; DST is reachable via R2.
    register_router_neighbor(&mut host, r1_short, r1_ieee, 1, 1, t0);
    register_router_neighbor(&mut host, r2_short, r2_ieee, 2, 1, t0 + 1_000);
    host.seed_source_route(dst_short, &[r2_short], t0 + 2_000);
    let _ = drain_tx_frames(&mut host, t0 + 2_000);

    let aps_payload = build_simple_aps_data_payload(6, 6);
    let mut fcf = NwkFrameControl::data_secured();
    fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: dst_short,
        src_addr: r1_short,
        radius: 6,
        seq_num: 15,
        dst_ieee: None,
        src_ieee: Some(r1_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp = build_nwk_frame_spinel(
        Addr::Short(COORD_SHORT),
        Addr::Short(r1_short),
        &nwk_hdr,
        r1_ieee,
        2,
        &aps_payload,
        7,
    );
    host.handle_spinel_rx(&sp, t0 + 10_000)
        .expect("RX handled cleanly");

    let tx = drain_tx_frames(&mut host, t0 + 20_000);
    assert!(
        !tx.iter().any(|f| {
            f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Command
                && f.nwk_payload.first() == Some(&NWK_CMD_NETWORK_STATUS)
        }),
        "healthy forward must not emit NWK_STATUS"
    );
    let fwd = tx
        .iter()
        .find(|f| f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Data)
        .expect("expected forwarded NWK Data frame");
    assert_eq!(fwd.mac_dst, Addr::Short(r2_short));
    assert_eq!(fwd.nwk_hdr.src_addr, r1_short);
    assert_eq!(fwd.nwk_hdr.dst_addr, dst_short);
    assert_eq!(fwd.nwk_hdr.radius, 5);
    assert_eq!(fwd.nwk_payload, aps_payload);
}

#[test]
fn split_horizon_third_party_route_record_drops_silently_without_nwk_status() {
    let mut host = new_host();
    let r1_short = 0x1117;
    let r1_ieee = 0x0015_8D00_0000_1117;
    let other_conc = 0x2227;
    let t0 = 1_000_000;

    register_router_neighbor(&mut host, r1_short, r1_ieee, 1, 1, t0);
    host.seed_source_route(other_conc, &[r1_short], t0);
    let _ = drain_tx_frames(&mut host, t0);

    // Third-party Route Record addressed to another concentrator whose route loops back to R1.
    let rr_payload = build_route_record_payload(&[0x5555]);
    let mut fcf = NwkFrameControl::command_secured();
    fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: other_conc,
        src_addr: r1_short,
        radius: 10,
        seq_num: 16,
        dst_ieee: None,
        src_ieee: Some(r1_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp = build_nwk_frame_spinel(
        Addr::Short(COORD_SHORT),
        Addr::Short(r1_short),
        &nwk_hdr,
        r1_ieee,
        2,
        &rr_payload,
        8,
    );
    host.handle_spinel_rx(&sp, t0 + 10_000)
        .expect("RX handled cleanly");

    let tx = drain_tx_frames(&mut host, t0 + 20_000);
    assert!(
        tx.is_empty(),
        "looping third-party Route Record must drop silently without forwarding or NWK_STATUS: {tx:?}"
    );
}

// ============================================================================
// 2. Source-Route Failover Never Promotes Asymmetric Backup
// ============================================================================

#[test]
fn failover_strips_asymmetric_backup_and_never_promotes_dead_first_hop() {
    let mut host = new_host();
    let r_primary = 0x2001;
    let r_primary_ieee = 0x0015_8D00_0000_2001;
    let r_asym = 0x2002;
    let r_asym_ieee = 0x0015_8D00_0000_2002;
    let dst = 0x5001;
    let t0 = 1_000_000;

    register_router_neighbor(&mut host, r_primary, r_primary_ieee, 1, 1, t0);
    register_router_neighbor(&mut host, r_asym, r_asym_ieee, 0, 1, t0 + 1_000);
    let _ = drain_tx_frames(&mut host, t0 + 2_000);

    // Insert backup first, then primary (insert_slice promotes newest to index 0).
    host.seed_source_route(dst, &[0x9001, r_asym], t0 + 3_000);
    host.seed_source_route(dst, &[0x9002, r_primary], t0 + 4_000);
    assert_eq!(host.source_routes().get_all(dst).len(), 2);
    assert_eq!(
        host.source_routes().get_relays(dst),
        Some(&[0x9002, r_primary][..])
    );

    // MAC_NO_ACK on primary: asymmetric backup MUST be stripped, NEVER promoted!
    host.handle_mac_no_ack_for_dst(dst, t0 + 5_000);
    let remaining = host.source_routes().get_all(dst);
    assert!(
        !remaining.iter().any(|e| e.relays.last() == Some(&r_asym)),
        "asymmetric backup route was not stripped: {remaining:?}"
    );
    assert_ne!(
        host.source_routes().get_relays(dst),
        Some(&[0x9001, r_asym][..]),
        "asymmetric backup MUST NOT be promoted"
    );
}

#[test]
fn failover_promotes_healthy_backup_when_primary_fails() {
    let mut host = new_host();
    let r_primary = 0x2011;
    let r_primary_ieee = 0x0015_8D00_0000_2011;
    let r_healthy = 0x2012;
    let r_healthy_ieee = 0x0015_8D00_0000_2012;
    let dst = 0x5002;
    let t0 = 1_000_000;

    register_router_neighbor(&mut host, r_primary, r_primary_ieee, 1, 1, t0);
    register_router_neighbor(&mut host, r_healthy, r_healthy_ieee, 2, 1, t0 + 1_000);
    let _ = drain_tx_frames(&mut host, t0 + 2_000);

    // Backup inserted first, primary inserted second.
    host.seed_source_route(dst, &[0x9011, r_healthy], t0 + 3_000);
    host.seed_source_route(dst, &[0x9012, r_primary], t0 + 4_000);

    host.handle_mac_no_ack_for_dst(dst, t0 + 5_000);
    assert_eq!(
        host.source_routes().get_relays(dst),
        Some(&[0x9011, r_healthy][..]),
        "healthy backup must be promoted on primary MAC_NO_ACK"
    );
}

#[test]
fn failover_skips_asymmetric_backup_and_promotes_subsequent_healthy_backup() {
    let mut host = new_host();
    let r_primary = 0x2021;
    let r_asym = 0x2022;
    let r_healthy = 0x2023;
    let dst = 0x5003;
    let t0 = 1_000_000;

    register_router_neighbor(&mut host, r_primary, 0x0015_8D00_0000_2021, 1, 1, t0);
    register_router_neighbor(&mut host, r_asym, 0x0015_8D00_0000_2022, 0, 1, t0 + 1_000);
    register_router_neighbor(
        &mut host,
        r_healthy,
        0x0015_8D00_0000_2023,
        1,
        1,
        t0 + 2_000,
    );
    let _ = drain_tx_frames(&mut host, t0 + 3_000);

    // Order in cache: index 0 = primary, index 1 = asymmetric backup, index 2 = healthy backup.
    host.seed_source_route(dst, &[r_healthy], t0 + 4_000);
    host.seed_source_route(dst, &[r_asym], t0 + 5_000);
    host.seed_source_route(dst, &[r_primary], t0 + 6_000);
    assert_eq!(host.source_routes().get_all(dst).len(), 3);

    host.handle_mac_no_ack_for_dst(dst, t0 + 7_000);
    assert_eq!(
        host.source_routes().get_relays(dst),
        Some(&[r_healthy][..]),
        "failover must strip asymmetric backup at index 1 and promote healthy backup at index 2"
    );
    assert_eq!(host.source_routes().get_all(dst).len(), 1);
}

#[test]
fn failover_drops_asymmetric_sole_primary_immediately_and_triggers_mtorr() {
    let mut host = new_host();
    let r_asym = 0x2031;
    let dst = 0x5004;
    let t0 = 1_000_000;

    register_router_neighbor(&mut host, r_asym, 0x0015_8D00_0000_2031, 0, 1, t0);
    let _ = drain_tx_frames(&mut host, t0 + 1_000);

    host.seed_source_route(dst, &[r_asym], t0 + 2_000);
    host.handle_mac_no_ack_for_dst(dst, t0 + 3_000);

    assert_eq!(
        host.source_routes().get_relays(dst),
        None,
        "asymmetric sole primary must be dropped immediately on first MAC_NO_ACK"
    );

    // Failover MTORR should be emitted on next tick.
    let tx = drain_tx_frames(&mut host, t0 + 50_000);
    assert!(
        tx.iter().any(|f| {
            f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Command
                && f.nwk_payload.first() == Some(&NWK_CMD_ROUTE_REQUEST)
        }),
        "expected failover MTORR broadcast after sole asymmetric route drop"
    );
}

#[test]
fn source_route_cache_retain_backups_leaves_primary_untouched() {
    let mut cache = SourceRouteCache::new();
    let dst = 0x5005;
    cache.insert(dst, vec![0xAAAA], 10);
    cache.insert(dst, vec![0xBBBB], 20);
    cache.insert(dst, vec![0xCCCC], 30); // Primary at index 0

    // Predicate rejects 0xCCCC and 0xBBBB, accepts only 0xAAAA.
    // Primary (0xCCCC) MUST remain untouched; 0xBBBB must be stripped; 0xAAAA kept.
    cache.retain_backups(dst, |relays| relays == [0xAAAA]);
    let all = cache.get_all(dst);
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].relays, vec![0xCCCC]);
    assert_eq!(all[1].relays, vec![0xAAAA]);
}

// ============================================================================
// 3. Broadcast Relay + Passive-ACK Burst Cap & Dead-Router Scrub
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn inject_incoming_broadcast_via(
    host: &mut ZigbeeHost,
    mac_src: u16,
    aux_src_ieee: u64,
    nwk_src: u16,
    nwk_src_ieee: u64,
    nwk_seq: u8,
    nwk_fc: u32,
    now_us: u64,
) {
    let aps_payload = build_simple_aps_data_payload(nwk_seq, nwk_seq);
    let mut fcf = NwkFrameControl::data_secured();
    fcf.src_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: NWK_BROADCAST_ROUTERS,
        src_addr: nwk_src,
        radius: 10,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: Some(nwk_src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp = build_nwk_frame_spinel(
        Addr::Short(0xFFFF),
        Addr::Short(mac_src),
        &hdr,
        aux_src_ieee,
        nwk_fc,
        &aps_payload,
        nwk_seq,
    );
    let _ = host.handle_spinel_rx(&sp, now_us);
}

fn inject_incoming_broadcast(
    host: &mut ZigbeeHost,
    src_short: u16,
    src_ieee: u64,
    nwk_seq: u8,
    nwk_fc: u32,
    now_us: u64,
) {
    inject_incoming_broadcast_via(
        host, src_short, src_ieee, src_short, src_ieee, nwk_seq, nwk_fc, now_us,
    );
}

#[test]
fn burst_cap_bounds_combined_relays_at_12_and_drains_remainder_cleanly() {
    let mut host = new_host_with_passive_ack();
    let r1 = 0x3001;
    let r1_ieee = 0x0015_8D00_0000_3001;
    let r2 = 0x3002;
    let r2_ieee = 0x0015_8D00_0000_3002;
    let dst = 0x5501;
    let t0 = 1_000_000;

    register_router_neighbor(&mut host, r1, r1_ieee, 1, 1, t0);
    register_router_neighbor(&mut host, r2, r2_ieee, 1, 1, t0 + 1_000);
    host.seed_source_route(dst, &[r2], t0 + 1_500);
    let _ = drain_tx_frames(&mut host, t0 + 2_000);

    // Wave 1: 4 broadcasts -> flush so all 4 register in pending_passive_acks awaiting R2.
    for i in 0u8..4 {
        inject_incoming_broadcast_via(
            &mut host,
            r1,
            r1_ieee,
            0x3100,
            0x0015_8D00_0000_3100,
            10 + i,
            10 + u32::from(i),
            t0 + 10_000 + u64::from(i) * 100,
        );
    }
    let t_wave1_flush = t0 + 200_000;
    let mut w1 = 0usize;
    host.tick_with_burst_cap_and_shaper_meta(t_wave1_flush, 12, false, |_, _| w1 += 1);
    assert_eq!(w1, 4, "all 4 wave-1 relays should emit");

    // Wave 2: 3 more broadcasts (4 + 3 = 7 <= BTT_MAX_ACTIVE so Wave-1 passive-ACKs are never evicted).
    let t_wave2_rx = t_wave1_flush + NWK_PASSIVE_ACK_TIMEOUT_US - 100_000;
    for i in 0u8..3 {
        inject_incoming_broadcast_via(
            &mut host,
            r1,
            r1_ieee,
            0x3110,
            0x0015_8D00_0000_3110,
            30 + i,
            30 + u32::from(i),
            t_wave2_rx + u64::from(i) * 100,
        );
    }

    // Also queue 7 forwarded unicasts in immediate_tx.
    for i in 0u8..7 {
        let aps_payload = build_simple_aps_data_payload(50 + i, 50 + i);
        let mut fcf = NwkFrameControl::data_secured();
        fcf.src_ieee = true;
        let hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: dst,
            src_addr: r1,
            radius: 6,
            seq_num: 50 + i,
            dst_ieee: None,
            src_ieee: Some(r1_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let sp = build_nwk_frame_spinel(
            Addr::Short(COORD_SHORT),
            Addr::Short(r1),
            &hdr,
            r1_ieee,
            50 + u32::from(i),
            &aps_payload,
            50 + i,
        );
        host.handle_spinel_rx(&sp, t_wave2_rx + 5_000 + u64::from(i) * 100)
            .expect("forward RX");
    }

    // Now 7 immediate_tx + 3 delayed_broadcast_relays + 4 pending_passive_acks = 14 due frames!
    // max_immediate = 12 MUST cap batch 1 at 12, leaving 2 passive-ACK retries for batch 2.
    let t_flush = t_wave1_flush + NWK_PASSIVE_ACK_TIMEOUT_US + 10_000;
    let mut batch1 = Vec::new();
    host.tick_with_burst_cap_and_shaper_meta(t_flush, 12, false, |frame, _| {
        batch1.push(frame.to_vec());
    });
    assert!(
        batch1.len() <= 12,
        "emitted {} frames, exceeding max_immediate=12",
        batch1.len()
    );
    assert_eq!(
        batch1.len(),
        12,
        "expected full cap of 12 frames in batch 1"
    );

    // Next tick drains the remaining 2 due passive-ACK retries.
    let mut batch2 = Vec::new();
    host.tick_with_burst_cap_and_shaper_meta(t_flush + 1_000, 12, false, |frame, _| {
        batch2.push(frame.to_vec());
    });
    assert!(batch2.len() <= 12);
    assert_eq!(batch2.len(), 2, "expected remaining 2 frames in batch 2");
}

#[test]
fn burst_cap_enforces_small_caps_3_and_5_across_relays_and_passive_acks() {
    let mut host = new_host_with_passive_ack();
    let r1 = 0x3011;
    let r1_ieee = 0x0015_8D00_0000_3011;
    let r2 = 0x3012;
    let r2_ieee = 0x0015_8D00_0000_3012;
    let t0 = 1_000_000;

    register_router_neighbor(&mut host, r1, r1_ieee, 1, 1, t0);
    register_router_neighbor(&mut host, r2, r2_ieee, 1, 1, t0 + 1_000);
    let _ = drain_tx_frames(&mut host, t0 + 2_000);

    // Wave 1: 4 broadcasts from originator A -> flush so all 4 register pending passive-ACKs awaiting R2.
    for i in 0u8..4 {
        inject_incoming_broadcast_via(
            &mut host,
            r1,
            r1_ieee,
            0x3201,
            0x0015_8D00_0000_3201,
            20 + i,
            20 + u32::from(i),
            t0 + 10_000,
        );
    }
    let t_wave1_flush = t0 + 200_000;
    let mut flushed = 0usize;
    host.tick_with_burst_cap_and_shaper_meta(t_wave1_flush, 12, false, |_, _| flushed += 1);
    assert_eq!(flushed, 4);

    // Wave 2: 3 more broadcasts from originator B (4 + 3 = 7 <= BTT_MAX_ACTIVE, zero eviction).
    let t_wave2_rx = t_wave1_flush + NWK_PASSIVE_ACK_TIMEOUT_US - 100_000;
    for i in 0u8..3 {
        inject_incoming_broadcast_via(
            &mut host,
            r1,
            r1_ieee,
            0x3202,
            0x0015_8D00_0000_3202,
            40 + i,
            40 + u32::from(i),
            t_wave2_rx,
        );
    }

    // Now BOTH delayed_broadcast_relays (3) and pending_passive_acks (4) = 7 frames are due!
    let t_both_due = t_wave1_flush + NWK_PASSIVE_ACK_TIMEOUT_US + 10_000;

    // First tick with cap=3 emits the 3 delayed broadcast relays (leaving 4 passive-ACKs).
    let mut count_cap3 = 0usize;
    host.tick_with_burst_cap_and_shaper_meta(t_both_due, 3, false, |_, _| count_cap3 += 1);
    assert_eq!(count_cap3, 3, "cap=3 must emit exactly 3 combined frames");

    // Second tick with cap=2 emits 2 of the 4 due passive-ACKs.
    let mut count_cap2 = 0usize;
    host.tick_with_burst_cap_and_shaper_meta(t_both_due + 1_000, 2, false, |_, _| {
        count_cap2 += 1;
    });
    assert_eq!(
        count_cap2, 2,
        "cap=2 must emit exactly 2 passive-ACK frames"
    );

    // Third tick with cap=5 drains the remaining 2 passive-ACKs without exceeding cap.
    let mut count_rem = 0usize;
    host.tick_with_burst_cap_and_shaper_meta(t_both_due + 2_000, 5, false, |_, _| {
        count_rem += 1;
    });
    assert_eq!(count_rem, 2, "remaining 2 frames should drain cleanly");
}

#[test]
fn burst_cap_accounts_for_immediate_tx_plus_relays_plus_passive_acks_together() {
    let mut host = new_host_with_passive_ack();
    let r1 = 0x3021;
    let r1_ieee = 0x0015_8D00_0000_3021;
    let r2 = 0x3022;
    let r2_ieee = 0x0015_8D00_0000_3022;
    let t0 = 1_000_000;

    register_router_neighbor(&mut host, r1, r1_ieee, 1, 1, t0);
    register_router_neighbor(&mut host, r2, r2_ieee, 1, 1, t0 + 1_000);
    let _ = drain_tx_frames(&mut host, t0 + 2_000);

    // 1) Create 2 pending passive-ACKs (originator A).
    for i in 0u8..2 {
        inject_incoming_broadcast_via(
            &mut host,
            r1,
            r1_ieee,
            0x3301,
            0x0015_8D00_0000_3301,
            10 + i,
            10 + u32::from(i),
            t0 + 10_000,
        );
    }
    let t1 = t0 + 200_000;
    host.tick_with_burst_cap_and_shaper_meta(t1, 12, false, |_, _| {});

    // 2) Queue 2 more delayed broadcast relays (originator B).
    let t2 = t1 + NWK_PASSIVE_ACK_TIMEOUT_US - 100_000;
    for i in 0u8..2 {
        inject_incoming_broadcast_via(
            &mut host,
            r1,
            r1_ieee,
            0x3302,
            0x0015_8D00_0000_3302,
            20 + i,
            20 + u32::from(i),
            t2,
        );
    }

    // 3) Queue 2 immediate_tx frames by sending 2 unicast frames to be forwarded via R2.
    let dst = 0x5555;
    host.seed_source_route(dst, &[r2], t2);
    for i in 0u8..2 {
        let aps_payload = build_simple_aps_data_payload(30 + i, 30 + i);
        let mut fcf = NwkFrameControl::data_secured();
        fcf.src_ieee = true;
        let hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: dst,
            src_addr: r1,
            radius: 6,
            seq_num: 30 + i,
            dst_ieee: None,
            src_ieee: Some(r1_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let sp = build_nwk_frame_spinel(
            Addr::Short(COORD_SHORT),
            Addr::Short(r1),
            &hdr,
            r1_ieee,
            30 + u32::from(i),
            &aps_payload,
            30 + i,
        );
        host.handle_spinel_rx(&sp, t2 + 1_000 + u64::from(i) * 100)
            .expect("forward RX");
    }

    // Now immediate_tx (2) + delayed_broadcast_relays (2) + pending_passive_acks (2) = 6 frames due.
    let t_due = t1 + NWK_PASSIVE_ACK_TIMEOUT_US + 10_000;
    let mut emitted = 0usize;
    host.tick_with_burst_cap_and_shaper_meta(t_due, 4, false, |_, _| emitted += 1);
    assert_eq!(
        emitted, 4,
        "combined immediate_tx + relays + passive_acks must not exceed max_immediate=4"
    );

    let mut emitted2 = 0usize;
    host.tick_with_burst_cap_and_shaper_meta(t_due + 1_000, 4, false, |_, _| emitted2 += 1);
    assert_eq!(emitted2, 2, "remaining 2 frames must drain on next tick");
}

#[test]
fn tick_link_status_eviction_scrubs_dead_router_from_pending_passive_acks() {
    let mut host = new_host_with_passive_ack();
    let r_dead = 0x3031;
    let r_dead_ieee = 0x0015_8D00_0000_3031;
    let r_src = 0x3032;
    let r_src_ieee = 0x0015_8D00_0000_3032;
    let t0 = 1_000_000;

    // Register R_DEAD and R_SRC as neighbors.
    register_router_neighbor(&mut host, r_dead, r_dead_ieee, 1, 1, t0);
    register_router_neighbor(&mut host, r_src, r_src_ieee, 1, 1, t0 + 1_000);
    let _ = drain_tx_frames(&mut host, t0 + 2_000);

    // R_SRC sends a broadcast -> coordinator relays it and registers pending_passive_ack expecting R_DEAD.
    inject_incoming_broadcast(&mut host, r_src, r_src_ieee, 50, 50, t0 + 10_000);
    let t_relay = t0 + 200_000;
    let relayed = drain_tx_frames(&mut host, t_relay);
    assert_eq!(relayed.len(), 1, "initial broadcast relay emitted");

    // Advance Link Status ticks without refreshing R_DEAD (keep R_SRC alive) until R_DEAD is evicted.
    let mut t = t_relay;
    for k in 1u64..=5 {
        t += LINK_STATUS_PERIOD_US;
        register_router_neighbor(&mut host, r_src, r_src_ieee, 1, 100 + k as u32, t - 1_000);
        host.tick_link_status(t);
        // Drain only Link Status frames emitted by tick_link_status itself (not passive-ACK check yet).
        if host.neighbors().get(r_dead).is_none() {
            break;
        }
        // Drain any scheduled frames between Link Status periods.
        let _ = drain_tx_frames(&mut host, t);
    }
    assert!(
        host.neighbors().get(r_dead).is_none(),
        "R_DEAD must be evicted after LINK_STATUS_MAX_MISSED"
    );

    // Drain any Link Status frame from the eviction tick, then verify NO passive-ACK retransmit
    // of seq 50 is emitted even after NWK_PASSIVE_ACK_TIMEOUT_US.
    let tx_after_evict = drain_tx_frames(&mut host, t + NWK_PASSIVE_ACK_TIMEOUT_US + 50_000);
    assert!(
        !tx_after_evict
            .iter()
            .any(|f| f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Data
                && f.nwk_hdr.seq_num == 50),
        "dead router was not scrubbed from pending_passive_acks: phantom retransmit emitted!"
    );
}

#[test]
fn tick_link_status_eviction_scrubs_dead_router_from_delayed_broadcast_relays() {
    let mut host = new_host_with_passive_ack();
    let r_dead = 0x3041;
    let r_dead_ieee = 0x0015_8D00_0000_3041;
    let r_src = 0x3042;
    let r_src_ieee = 0x0015_8D00_0000_3042;
    let mut t = 1_000_000;

    register_router_neighbor(&mut host, r_dead, r_dead_ieee, 1, 1, t);
    register_router_neighbor(&mut host, r_src, r_src_ieee, 1, 1, t + 1_000);
    let _ = drain_tx_frames(&mut host, t + 2_000);

    // Age R_DEAD up to the brink of eviction (keep R_SRC fresh).
    // Stop as soon as R_DEAD's age reaches LINK_STATUS_MAX_MISSED (3) so the next tick evicts it.
    let mut r_src_fc = 10u32;
    while host.neighbors().get(r_dead).is_some_and(|n| n.age < 4) {
        t += LINK_STATUS_PERIOD_US;
        r_src_fc += 1;
        register_router_neighbor(&mut host, r_src, r_src_ieee, 1, r_src_fc, t - 1_000);
        host.tick_link_status(t);
        let _ = drain_tx_frames(&mut host, t);
    }
    assert!(
        host.neighbors().get(r_dead).is_some(),
        "R_DEAD should still be present right before the eviction tick"
    );

    // Inject broadcast from R_SRC right before the eviction tick:
    // delayed_broadcast_relays now holds expected_relayers = [R_DEAD].
    let t_bcast = t + LINK_STATUS_PERIOD_US - 5_000;
    r_src_fc += 1;
    inject_incoming_broadcast(&mut host, r_src, r_src_ieee, 77, r_src_fc, t_bcast);

    // Next Link Status tick evicts R_DEAD and MUST scrub R_DEAD from delayed_broadcast_relays!
    let t_evict = t + LINK_STATUS_PERIOD_US;
    r_src_fc += 1;
    register_router_neighbor(&mut host, r_src, r_src_ieee, 1, r_src_fc, t_evict - 1_000);
    host.tick_link_status(t_evict);
    assert!(
        host.neighbors().get(r_dead).is_none(),
        "R_DEAD must now be evicted"
    );

    // Flush the delayed broadcast relay itself (emits once after jitter).
    let t_relay = t_evict + 100_000;
    let tx_relay = drain_tx_frames(&mut host, t_relay);
    assert!(
        tx_relay
            .iter()
            .any(|f| f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Data
                && f.nwk_hdr.seq_num == 77),
        "delayed broadcast relay itself should still emit once"
    );

    // Advance past NWK_PASSIVE_ACK_TIMEOUT_US: because R_DEAD was scrubbed from expected_relayers,
    // ZERO passive-ACK retries should be scheduled or emitted!
    let tx_retry = drain_tx_frames(&mut host, t_relay + NWK_PASSIVE_ACK_TIMEOUT_US + 50_000);
    assert!(
        !tx_retry
            .iter()
            .any(|f| f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Data
                && f.nwk_hdr.seq_num == 77),
        "R_DEAD was not scrubbed from delayed_broadcast_relays: phantom passive-ACK retry emitted!"
    );
}

#[test]
fn tick_link_status_eviction_preserves_live_router_passive_ack_tracking() {
    let mut host = new_host_with_passive_ack();
    let r_dead = 0x3051;
    let r_dead_ieee = 0x0015_8D00_0000_3051;
    let r_alive = 0x3052;
    let r_alive_ieee = 0x0015_8D00_0000_3052;
    let r_src = 0x3053;
    let r_src_ieee = 0x0015_8D00_0000_3053;
    let mut t = 1_000_000;

    register_router_neighbor(&mut host, r_dead, r_dead_ieee, 1, 1, t);
    register_router_neighbor(&mut host, r_alive, r_alive_ieee, 1, 1, t + 1_000);
    register_router_neighbor(&mut host, r_src, r_src_ieee, 1, 1, t + 2_000);
    let _ = drain_tx_frames(&mut host, t + 3_000);

    // Age R_DEAD to brink of eviction while keeping R_ALIVE and R_SRC fresh.
    let mut fc_alive = 10u32;
    let mut fc_src = 10u32;
    while host.neighbors().get(r_dead).is_some_and(|n| n.age < 4) {
        t += LINK_STATUS_PERIOD_US;
        fc_alive += 1;
        fc_src += 1;
        register_router_neighbor(&mut host, r_alive, r_alive_ieee, 1, fc_alive, t - 2_000);
        register_router_neighbor(&mut host, r_src, r_src_ieee, 1, fc_src, t - 1_000);
        host.tick_link_status(t);
        let _ = drain_tx_frames(&mut host, t);
    }

    // Broadcast from R_SRC -> expects passive-ACK from both R_DEAD and R_ALIVE.
    let t_bcast = t + LINK_STATUS_PERIOD_US - 5_000;
    fc_src += 1;
    inject_incoming_broadcast(&mut host, r_src, r_src_ieee, 88, fc_src, t_bcast);

    // Evict R_DEAD on next tick while keeping R_ALIVE and R_SRC fresh.
    let t_evict = t + LINK_STATUS_PERIOD_US;
    fc_alive += 1;
    fc_src += 1;
    register_router_neighbor(
        &mut host,
        r_alive,
        r_alive_ieee,
        1,
        fc_alive,
        t_evict - 2_000,
    );
    register_router_neighbor(&mut host, r_src, r_src_ieee, 1, fc_src, t_evict - 1_000);
    host.tick_link_status(t_evict);
    assert!(host.neighbors().get(r_dead).is_none());
    assert!(host.neighbors().get(r_alive).is_some());

    // Emit initial relay.
    let t_relay = t_evict + 100_000;
    let _ = drain_tx_frames(&mut host, t_relay);

    // R_ALIVE has NOT relayed yet -> passive-ACK retry MUST fire after timeout!
    let tx_retry = drain_tx_frames(&mut host, t_relay + NWK_PASSIVE_ACK_TIMEOUT_US + 10_000);
    assert!(
        tx_retry
            .iter()
            .any(|f| f.nwk_hdr.frame_ctrl.frame_type == NwkFrameType::Data
                && f.nwk_hdr.seq_num == 88),
        "live router R_ALIVE passive-ACK tracking must be preserved after R_DEAD eviction"
    );
}

// ============================================================================
// 4. Well-Known-Key APS-Encrypted Data Rollback
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn build_aps_encrypted_data_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    aps_hdr: &ApsHeader,
    aps_fc: u32,
    aps_payload: &[u8],
    link_key: &[u8; 16],
) -> Vec<u8> {
    let enc_aps = encrypt_aps_frame(aps_hdr, aps_payload, aps_fc, src_ieee, link_key);
    let mut fcf = NwkFrameControl::data_secured();
    fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: src_short,
        radius: 10,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    build_nwk_frame_spinel(
        Addr::Short(COORD_SHORT),
        Addr::Short(src_short),
        &nwk_hdr,
        src_ieee,
        nwk_fc,
        &enc_aps,
        (nwk_fc & 0xFF) as u8,
    )
}

fn std_aps_data_hdr(
    aps_counter: u8,
    profile_id: u16,
    cluster_id: u16,
    ack_request: bool,
) -> ApsHeader {
    ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: true,
        ack_request,
        extended_header: false,
        dst_endpoint: Some(if profile_id == PROFILE_ZDO { 0 } else { 1 }),
        group_id: None,
        cluster_id: Some(cluster_id),
        profile_id: Some(profile_id),
        src_endpoint: Some(if profile_id == PROFILE_ZDO { 0 } else { 1 }),
        aps_counter,
        ext_hdr: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_aps_encrypted_data_via_router_spinel(
    mac_src: u16,
    aux_src_ieee: u64,
    nwk_src: u16,
    aps_originator_ieee: u64,
    nwk_fc: u32,
    aps_hdr: &ApsHeader,
    aps_fc: u32,
    aps_payload: &[u8],
    link_key: &[u8; 16],
) -> Vec<u8> {
    let enc_aps = encrypt_aps_frame(aps_hdr, aps_payload, aps_fc, aps_originator_ieee, link_key);
    let mut fcf = NwkFrameControl::data_secured();
    fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: nwk_src,
        radius: 10,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: Some(aps_originator_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    build_nwk_frame_spinel(
        Addr::Short(COORD_SHORT),
        Addr::Short(mac_src),
        &nwk_hdr,
        aux_src_ieee,
        nwk_fc,
        &enc_aps,
        (nwk_fc & 0xFF) as u8,
    )
}

#[test]
fn closed_permit_join_rejects_unknown_well_known_key_aps_data_without_polluting_devices() {
    let mut host = new_host();
    let t0 = 1_000_000;
    let router_short = 0x5400;
    let router_ieee = 0x0015_8D00_0000_5400;
    host.import_backup_device(router_short, router_ieee, Some(ROUTER_TCLK));
    assert!(!host.is_permit_join_open(t0));
    let count_before = host.export_device_count();

    // Send 5 forged multi-hop well-known-key APS-encrypted frames from distinct unknown
    // APS originators relayed via known router R while permit_join is CLOSED.
    for i in 0u16..5 {
        let unknown_short = 0x5500 + i;
        let unknown_ieee = 0x0015_8D00_DEAD_5500 + u64::from(i);
        let aps_hdr = std_aps_data_hdr((i + 1) as u8, PROFILE_HA, CLUSTER_ON_OFF, false);
        let zcl = build_zcl_on_off(1, OnOffCmd::On);
        let sp = build_aps_encrypted_data_via_router_spinel(
            router_short,
            router_ieee,
            unknown_short,
            unknown_ieee,
            10 + u32::from(i),
            &aps_hdr,
            100 + u32::from(i),
            &zcl,
            &ZIGBEE_ALLIANCE_09_KEY,
        );
        let res = host.handle_spinel_rx(&sp, t0 + u64::from(i) * 1_000);
        assert!(
            matches!(res, Err(HostError::ApsZcl(ApsZclError::ReplayDetected))),
            "expected ReplayDetected for unknown device with permit_join closed, got {res:?}"
        );
        assert_eq!(host.ieee_to_short(unknown_ieee), None);
    }

    assert_eq!(
        host.export_device_count(),
        count_before,
        "devices table must NOT be polluted by unknown well-known-key APS data frames"
    );
}

#[test]
fn open_permit_join_invalid_payload_well_known_key_rolls_back_device_and_fc() {
    let mut host = new_host();
    let t0 = 1_000_000;
    let router_short = 0x5410;
    let router_ieee = 0x0015_8D00_0000_5410;
    host.import_backup_device(router_short, router_ieee, Some(ROUTER_TCLK));
    host.permit_join(60, t0);
    assert!(host.is_permit_join_open(t0));
    let count_before = host.export_device_count();

    let unknown_short = 0x5510;
    let unknown_ieee = 0x0015_8D00_DEAD_5510;
    // Truncated ZDO Node_Desc_req (1 byte instead of 3) triggers Err(ApsZclError::TooShort)
    // inside dispatch_aps_data_payload, exercising well-known-key DeviceRecord + FC rollback.
    let truncated_zdo = [0x01u8];
    let aps_hdr = std_aps_data_hdr(1, PROFILE_ZDO, ZDO_NODE_DESC_REQ, false);
    let sp = build_aps_encrypted_data_via_router_spinel(
        router_short,
        router_ieee,
        unknown_short,
        unknown_ieee,
        1,
        &aps_hdr,
        999_999,
        &truncated_zdo,
        &ZIGBEE_ALLIANCE_09_KEY,
    );
    let res = host.handle_spinel_rx(&sp, t0 + 1_000);
    assert!(
        matches!(res, Err(HostError::ApsZcl(ApsZclError::TooShort))),
        "truncated ZDO Node_Desc_req must return Err(TooShort), got {res:?}"
    );
    assert_eq!(
        host.export_device_count(),
        count_before,
        "rollback must remove newly created DeviceRecord for invalid well-known-key frame"
    );

    // Verify a subsequent valid frame with a LOW aps_fc (e.g. 5) is NOT blocked by 999_999!
    let valid_zcl = build_zcl_on_off(2, OnOffCmd::Off);
    let aps_hdr2 = std_aps_data_hdr(2, PROFILE_HA, CLUSTER_ON_OFF, false);
    let sp2 = build_aps_encrypted_data_via_router_spinel(
        router_short,
        router_ieee,
        unknown_short,
        unknown_ieee,
        2,
        &aps_hdr2,
        5,
        &valid_zcl,
        &ZIGBEE_ALLIANCE_09_KEY,
    );
    let ev = host
        .handle_spinel_rx(&sp2, t0 + 2_000)
        .expect("subsequent valid frame with aps_fc=5 must succeed after rollback");
    assert!(
        matches!(ev, HostEvent::ZclFrame { .. }),
        "expected ZclFrame event, got {ev:?}"
    );
}

#[test]
fn known_device_without_custom_link_key_malformed_aps_data_rolls_back_high_fc() {
    let mut host = new_host();
    let dev_short = 0x5520;
    let dev_ieee = 0x0015_8D00_0000_5520;
    let t0 = 1_000_000;

    // Import known device with NO custom link key (uses ZigBeeAlliance09) and incoming_aps_fc = 10.
    host.import_backup_device_with_rx_fc(dev_short, dev_ieee, None, Some(10));
    assert!(!host.has_verified_tclk(dev_ieee));

    // Attacker sends malformed APS-encrypted Data frame (truncated ZDO Node_Desc_req)
    // signed with ZigBeeAlliance09 and huge FC.
    let bad_aps_hdr = std_aps_data_hdr(1, PROFILE_ZDO, ZDO_NODE_DESC_REQ, false);
    let sp_bad = build_aps_encrypted_data_spinel(
        dev_short,
        dev_ieee,
        1,
        &bad_aps_hdr,
        0x7FFF_0000,
        &[0x01],
        &ZIGBEE_ALLIANCE_09_KEY,
    );
    let res = host.handle_spinel_rx(&sp_bad, t0 + 1_000);
    assert!(
        matches!(res, Err(HostError::ApsZcl(ApsZclError::TooShort))),
        "truncated ZDO Node_Desc_req payload must fail with TooShort, got {res:?}"
    );

    // Legitimate frame with aps_fc = 11 MUST still succeed (FC was rolled back to 10!).
    let ok_aps_hdr = std_aps_data_hdr(2, PROFILE_HA, CLUSTER_ON_OFF, false);
    let ok_zcl = build_zcl_on_off(1, OnOffCmd::Toggle);
    let sp_ok = build_aps_encrypted_data_spinel(
        dev_short,
        dev_ieee,
        2,
        &ok_aps_hdr,
        11,
        &ok_zcl,
        &ZIGBEE_ALLIANCE_09_KEY,
    );
    let ev = host
        .handle_spinel_rx(&sp_ok, t0 + 2_000)
        .expect("legitimate aps_fc=11 must succeed after high-FC rollback");
    assert!(matches!(ev, HostEvent::ZclFrame { .. }));
}

#[test]
fn known_device_without_custom_link_key_malformed_fragmented_aps_data_rolls_back_high_fc() {
    let mut host = new_host();
    let dev_short = 0x5521;
    let dev_ieee = 0x0015_8D00_0000_5521;
    let t0 = 1_000_000;

    host.import_backup_device_with_rx_fc(dev_short, dev_ieee, None, Some(5));

    // Malformed fragmented frame: fragmentation = 0x02 (subsequent block) with block_number = Some(0)
    // is illegal per spec and rejected by handle_aps_fragmented_data_rx.
    let bad_frag_hdr = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: true,
        ack_request: true,
        extended_header: true,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter: 1,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 0x02,
            block_number: Some(0),
            ack_bitfield: None,
        }),
    };
    let sp_bad = build_aps_encrypted_data_spinel(
        dev_short,
        dev_ieee,
        1,
        &bad_frag_hdr,
        500_000,
        &[0xAA, 0xBB, 0xCC],
        &ZIGBEE_ALLIANCE_09_KEY,
    );
    let res = host.handle_spinel_rx(&sp_bad, t0 + 1_000);
    assert!(
        matches!(
            res,
            Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
        ),
        "expected UnsupportedExtendedHeader, got {res:?}"
    );

    // Subsequent valid frame at aps_fc = 6 MUST succeed (high FC 500_000 rolled back to 5).
    let ok_aps_hdr = std_aps_data_hdr(2, PROFILE_HA, CLUSTER_ON_OFF, false);
    let ok_zcl = build_zcl_on_off(3, OnOffCmd::On);
    let sp_ok = build_aps_encrypted_data_spinel(
        dev_short,
        dev_ieee,
        2,
        &ok_aps_hdr,
        6,
        &ok_zcl,
        &ZIGBEE_ALLIANCE_09_KEY,
    );
    let ev = host
        .handle_spinel_rx(&sp_ok, t0 + 2_000)
        .expect("aps_fc=6 must succeed after fragmented rollback");
    assert!(matches!(ev, HostEvent::ZclFrame { .. }));
}

#[test]
fn verified_tclk_device_updates_aps_fc_normally_and_rejects_replay() {
    let mut host = new_host();
    let dev_short = 0x5530;
    let dev_ieee = 0x0015_8D00_0000_5530;
    let t0 = 1_000_000;

    host.import_backup_device_with_rx_fc(dev_short, dev_ieee, Some(VERIFIED_TCLK), Some(10));
    assert!(host.has_verified_tclk(dev_ieee));

    let zcl = build_zcl_on_off(1, OnOffCmd::On);
    let hdr1 = std_aps_data_hdr(1, PROFILE_HA, CLUSTER_ON_OFF, false);
    let sp1 =
        build_aps_encrypted_data_spinel(dev_short, dev_ieee, 1, &hdr1, 20, &zcl, &VERIFIED_TCLK);
    let ev = host
        .handle_spinel_rx(&sp1, t0 + 1_000)
        .expect("verified TCLK frame with aps_fc=20 accepted");
    assert!(matches!(ev, HostEvent::ZclFrame { .. }));

    // Confirm rx_fc persisted as 20.
    let (exported_key, exported_fc) = host
        .export_link_key_with_rx_fc_at(0)
        .expect("link key exported");
    assert_eq!(exported_key, &VERIFIED_TCLK);
    assert_eq!(exported_fc, 20);

    // Replay with same FC (20) and new APS counter must be rejected.
    let hdr_replay_eq = std_aps_data_hdr(2, PROFILE_HA, CLUSTER_ON_OFF, false);
    let sp_replay_eq = build_aps_encrypted_data_spinel(
        dev_short,
        dev_ieee,
        2,
        &hdr_replay_eq,
        20,
        &zcl,
        &VERIFIED_TCLK,
    );
    assert!(matches!(
        host.handle_spinel_rx(&sp_replay_eq, t0 + 2_000),
        Err(HostError::ApsZcl(ApsZclError::ReplayDetected))
    ));

    // Replay with older FC (15) must be rejected.
    let hdr_replay_old = std_aps_data_hdr(3, PROFILE_HA, CLUSTER_ON_OFF, false);
    let sp_replay_old = build_aps_encrypted_data_spinel(
        dev_short,
        dev_ieee,
        3,
        &hdr_replay_old,
        15,
        &zcl,
        &VERIFIED_TCLK,
    );
    assert!(matches!(
        host.handle_spinel_rx(&sp_replay_old, t0 + 3_000),
        Err(HostError::ApsZcl(ApsZclError::ReplayDetected))
    ));
}

#[test]
fn verified_tclk_device_rejects_well_known_key_downgrade_on_aps_data() {
    let mut host = new_host();
    let dev_short = 0x5531;
    let dev_ieee = 0x0015_8D00_0000_5531;
    let t0 = 1_000_000;

    host.import_backup_device_with_rx_fc(dev_short, dev_ieee, Some(VERIFIED_TCLK), Some(10));

    let zcl = build_zcl_on_off(1, OnOffCmd::On);
    let hdr = std_aps_data_hdr(1, PROFILE_HA, CLUSTER_ON_OFF, false);
    let sp_downgrade = build_aps_encrypted_data_spinel(
        dev_short,
        dev_ieee,
        1,
        &hdr,
        50,
        &zcl,
        &ZIGBEE_ALLIANCE_09_KEY,
    );
    assert!(
        host.handle_spinel_rx(&sp_downgrade, t0 + 1_000).is_err(),
        "verified TCLK device must reject APS Data encrypted with ZigBeeAlliance09"
    );

    // incoming_aps_fc must remain untouched at 10.
    let (_, exported_fc) = host
        .export_link_key_with_rx_fc_at(0)
        .expect("link key exported");
    assert_eq!(exported_fc, 10);
}

// ============================================================================
// 5. Security & Table Hardening
// ============================================================================

#[test]
fn s11_2_multihop_update_device_unsecured_join_never_overwrites_verified_tclk() {
    let mut host = new_host();
    let router_short = 0x6001;
    let router_ieee = 0x0015_8D00_0000_6001;
    let dev_short = 0x6002;
    let dev_ieee = 0x0015_8D00_0000_6002;
    let t0 = 1_000_000;

    host.import_backup_device(router_short, router_ieee, Some(ROUTER_TCLK));
    host.import_backup_device(dev_short, dev_ieee, Some(VERIFIED_TCLK));
    assert!(host.has_verified_tclk(dev_ieee));
    assert_eq!(host.device_link_key(dev_ieee), VERIFIED_TCLK);

    // Case A: permit_join CLOSED -> router sends Update-Device(StandardDeviceUnsecuredJoin).
    let upd_cmd = UpdateDeviceCommand {
        device_ieee: dev_ieee,
        device_short: dev_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let aps_cmd = encrypt_aps_command(1, &upd_cmd.encode(), 1, router_ieee, &ROUTER_TCLK);
    let mut fcf = NwkFrameControl::data_secured();
    fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: router_short,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(router_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let sp1 = build_nwk_frame_spinel(
        Addr::Short(COORD_SHORT),
        Addr::Short(router_short),
        &nwk_hdr,
        router_ieee,
        1,
        &aps_cmd,
        1,
    );
    let _ = host.handle_spinel_rx(&sp1, t0 + 1_000);
    assert!(
        host.has_verified_tclk(dev_ieee),
        "verified TCLK must survive Update-Device(UnsecuredJoin) with permit_join closed"
    );
    assert_eq!(host.device_link_key(dev_ieee), VERIFIED_TCLK);

    // Case B: permit_join OPEN -> router sends Update-Device(StandardDeviceUnsecuredJoin).
    // Even with permit_join open, S11-2 MUST preserve the verified TCLK in `devices` until an
    // actual authenticated re-key handshake completes (never overwrite/downgrade on Update-Device).
    host.permit_join(60, t0 + 2_000);
    let aps_cmd2 = encrypt_aps_command(2, &upd_cmd.encode(), 2, router_ieee, &ROUTER_TCLK);
    let mut nwk_hdr2 = nwk_hdr;
    nwk_hdr2.seq_num = 2;
    let sp2 = build_nwk_frame_spinel(
        Addr::Short(COORD_SHORT),
        Addr::Short(router_short),
        &nwk_hdr2,
        router_ieee,
        2,
        &aps_cmd2,
        2,
    );
    let _ = host.handle_spinel_rx(&sp2, t0 + 3_000);
    assert!(
        host.has_verified_tclk(dev_ieee),
        "S11-2: Update-Device(UnsecuredJoin) must NOT strip or downgrade VERIFIED_KEY TCLK"
    );
    assert_eq!(host.device_link_key(dev_ieee), VERIFIED_TCLK);
}

#[test]
fn s11_2_multihop_update_device_rejoin_variants_never_downgrade_verified_tclk() {
    let mut host = new_host();
    let router_short = 0x6011;
    let router_ieee = 0x0015_8D00_0000_6011;
    let dev_short = 0x6012;
    let dev_ieee = 0x0015_8D00_0000_6012;
    let t0 = 1_000_000;

    host.import_backup_device(router_short, router_ieee, Some(ROUTER_TCLK));
    host.import_backup_device(dev_short, dev_ieee, Some(VERIFIED_TCLK));
    host.permit_join(60, t0);

    for (idx, status) in [
        UpdateDeviceStatus::StandardSecuredRejoin,
        UpdateDeviceStatus::TrustCenterRejoin,
    ]
    .into_iter()
    .enumerate()
    {
        let seq = (idx + 1) as u8;
        let upd_cmd = UpdateDeviceCommand {
            device_ieee: dev_ieee,
            device_short: dev_short + (idx as u16) + 1,
            status,
        };
        let aps_cmd = encrypt_aps_command(
            seq,
            &upd_cmd.encode(),
            u32::from(seq),
            router_ieee,
            &ROUTER_TCLK,
        );
        let mut fcf = NwkFrameControl::data_secured();
        fcf.src_ieee = true;
        let nwk_hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: COORD_SHORT,
            src_addr: router_short,
            radius: 10,
            seq_num: seq,
            dst_ieee: None,
            src_ieee: Some(router_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let sp = build_nwk_frame_spinel(
            Addr::Short(COORD_SHORT),
            Addr::Short(router_short),
            &nwk_hdr,
            router_ieee,
            u32::from(seq),
            &aps_cmd,
            seq,
        );
        let _ = host.handle_spinel_rx(&sp, t0 + u64::from(seq) * 5_000);
        assert!(
            host.has_verified_tclk(dev_ieee),
            "verified TCLK must remain intact across {status:?}"
        );
        assert_eq!(host.device_link_key(dev_ieee), VERIFIED_TCLK);
    }
}

#[test]
fn green_power_individual_key_pinning_blocks_shared_key_downgrade_and_eviction() {
    let mut table = GpReplayTable::new();
    let pinned_src_id = 0x1122_3344u64;
    let pinned_ieee = 0x0015_8D00_6000_0001u64;

    // Register two individual-key GPDs (SrcId and IEEE).
    table
        .check_and_update_ep_with_key_type(GpAppId::SrcId, pinned_src_id, 0, 100, true)
        .expect("initial individual SrcId accepted");
    table
        .check_and_update_ep_with_key_type(GpAppId::Ieee, pinned_ieee, 1, 200, true)
        .expect("initial individual IEEE accepted");

    // Flood 2x GP_REPLAY_CAP distinct shared-key GPDs to attempt LRU eviction.
    for i in 0..(GP_REPLAY_CAP * 2) {
        let shared_id = 0x8000_0000u64 + (i as u64);
        table
            .check_and_update_ep_with_key_type(GpAppId::SrcId, shared_id, 0, 1, false)
            .expect("shared-key insert succeeds");
    }

    // Individual-key entries MUST NOT have been evicted by shared-key flood!
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::SrcId, pinned_src_id, 0, 100, true),
        Err(GpError::ReplayDetected),
        "pinned SrcId entry was evicted by shared-key flood!"
    );
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, pinned_ieee, 1, 200, true),
        Err(GpError::ReplayDetected),
        "pinned IEEE entry was evicted by shared-key flood!"
    );

    // Shared-key spoof against pinned IEEE GPD (even with higher FC or wildcard endpoint) must fail!
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, pinned_ieee, 0xFF, 999, false),
        Err(GpError::ReplayDetected),
        "shared-key wildcard-EP frame must not downgrade pinned individual-key IEEE GPD"
    );
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, pinned_ieee, 0x00, 999, false),
        Err(GpError::ReplayDetected),
        "shared-key EP 0x00 frame must not downgrade pinned individual-key IEEE GPD"
    );

    // Legitimate higher FC with individual key still succeeds.
    table
        .check_and_update_ep_with_key_type(GpAppId::SrcId, pinned_src_id, 0, 101, true)
        .expect("monotonically higher individual FC accepted");
    table
        .check_and_update_ep_with_key_type(GpAppId::Ieee, pinned_ieee, 1, 201, true)
        .expect("monotonically higher individual IEEE FC accepted");
}

#[test]
fn green_power_individual_key_rejects_wrong_key_and_replay_fc_end_to_end() {
    let individual_key: [u8; 16] = [
        0xC0, 0x21, 0x42, 0x63, 0x84, 0xA5, 0xC6, 0xE7, 0x18, 0x39, 0x5A, 0x7B, 0x9C, 0xBD, 0xDE,
        0xFF,
    ];
    let wrong_key: [u8; 16] = [0x5A; 16];
    let src_id: u32 = 0x0102_0304;
    let payload = [0xDE, 0xAD, 0xBE, 0xEF];

    let frame = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: true,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(50),
        payload_offset: 0,
        command_id: 0x22, // Toggle
        command_payload: &payload,
        mic: None,
    };

    let mut wire = [0u8; MAX_PSDU_LEN];
    let wire_len =
        encrypt_gp_frame_into(&frame, &individual_key, &mut wire).expect("GP encrypt succeeds");
    let parsed = parse_gp_frame(&wire[..wire_len], None).expect("GP wire parses");
    assert!(parsed.security_key);

    let mut replay = GpReplayTable::new();
    let mut dec_buf = [0u8; MAX_PSDU_LEN];

    // Wrong key MUST fail CCM* MIC verification and not advance replay table.
    let wrong_res = decrypt_gp_frame_into(&wire[..wire_len], &parsed, &wrong_key, &mut dec_buf);
    assert!(
        matches!(wrong_res, Err(GpError::Crypto(_))),
        "spoofed key must fail GP AEAD MIC, got {wrong_res:?}"
    );

    // Correct individual key succeeds and advances replay counter to 50.
    let dec_len = decrypt_gp_frame_into(&wire[..wire_len], &parsed, &individual_key, &mut dec_buf)
        .expect("individual key decrypts cleanly");
    assert_eq!(dec_len, 1 + payload.len());
    assert_eq!(dec_buf[0], 0x22);
    assert_eq!(&dec_buf[1..dec_len], &payload);
    replay
        .check_and_update_ep_with_key_type(GpAppId::SrcId, u64::from(src_id), 0, 50, true)
        .expect("FC 50 accepted");

    // Replaying FC 50 or older FC 49 is rejected; FC u32::MAX returns FrameCounterExhausted.
    assert_eq!(
        replay.check_and_update_ep_with_key_type(GpAppId::SrcId, u64::from(src_id), 0, 50, true),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(
        replay.check_and_update_ep_with_key_type(GpAppId::SrcId, u64::from(src_id), 0, 49, true),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(
        replay.check_and_update_ep_with_key_type(
            GpAppId::SrcId,
            u64::from(src_id),
            0,
            u32::MAX,
            true
        ),
        Err(GpError::FrameCounterExhausted)
    );
}

#[test]
fn aps_fragmentation_interleaved_fc_out_of_order_and_duplicate_block_resilience() {
    let mut host = new_host();
    let dev_short = 0x7001;
    let dev_ieee = 0x0015_8D00_0000_7001;
    let t0 = 1_000_000;

    host.import_backup_device_with_rx_fc(dev_short, dev_ieee, Some(VERIFIED_TCLK), Some(99));

    // Construct a 3-block ZCL payload: 3-byte ZCL header + 27-byte body = 30 bytes (10 bytes/block).
    let mut full_zcl = vec![0x01u8, 0x42, 0x02]; // Cluster-specific, TSN 0x42, Toggle
    full_zcl.extend(0u8..27);
    let blk0 = &full_zcl[0..10];
    let blk1 = &full_zcl[10..20];
    let blk2 = &full_zcl[20..30];

    let make_frag = |frag_mode: u8, blk_num: u8, nwk_fc: u32, aps_fc: u32, data: &[u8]| {
        let hdr = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: true,
            ack_request: true,
            extended_header: true,
            dst_endpoint: Some(1),
            group_id: None,
            cluster_id: Some(CLUSTER_ON_OFF),
            profile_id: Some(PROFILE_HA),
            src_endpoint: Some(1),
            aps_counter: 0x33,
            ext_hdr: Some(ApsExtendedHeader {
                fragmentation: frag_mode,
                block_number: Some(blk_num),
                ack_bitfield: None,
            }),
        };
        build_aps_encrypted_data_spinel(
            dev_short,
            dev_ieee,
            nwk_fc,
            &hdr,
            aps_fc,
            data,
            &VERIFIED_TCLK,
        )
    };

    // 1) Block 0 (first block, total_blocks = 3) at aps_fc = 100.
    let sp0 = make_frag(0x01, 3, 1, 100, blk0);
    let ev0 = host
        .handle_spinel_rx(&sp0, t0 + 1_000)
        .expect("block 0 accepted");
    assert!(matches!(
        ev0,
        HostEvent::ApsFragmentReceived {
            src_addr,
            aps_counter: 0x33,
            block_number: 0,
            total_blocks: 3,
        } if src_addr == dev_short
    ));

    // 2) Duplicate Block 0 with SAME aps_fc = 100 (retry): must return DuplicateApsFrame and not corrupt slot.
    let sp0_dup = make_frag(0x01, 3, 2, 100, blk0);
    let ev0_dup = host
        .handle_spinel_rx(&sp0_dup, t0 + 2_000)
        .expect("duplicate block 0 handled");
    assert!(
        matches!(
            ev0_dup,
            HostEvent::DuplicateApsFrame {
                src_addr,
                aps_counter: 0x33
            } if src_addr == dev_short
        ),
        "expected DuplicateApsFrame for retried block 0, got {ev0_dup:?}"
    );

    // 3) Out-of-order Block 2 before Block 1 (aps_fc = 101): must NOT complete prematurely.
    let sp2_ooo = make_frag(0x02, 2, 3, 101, blk2);
    let ev_ooo = host
        .handle_spinel_rx(&sp2_ooo, t0 + 3_000)
        .expect("out-of-order block 2 handled cleanly");
    assert!(
        !matches!(ev_ooo, HostEvent::ZclFrame { .. }),
        "out-of-order block 2 must not prematurely deliver ZCL command"
    );

    // 4) Block 1 (aps_fc = 102) then Block 2 (aps_fc = 103) -> completes cleanly!
    let sp1 = make_frag(0x02, 1, 4, 102, blk1);
    let ev1 = host
        .handle_spinel_rx(&sp1, t0 + 4_000)
        .expect("block 1 accepted");
    assert!(matches!(
        ev1,
        HostEvent::ApsFragmentReceived {
            src_addr,
            aps_counter: 0x33,
            block_number: 1,
            total_blocks: 3,
        } if src_addr == dev_short
    ));

    let sp2 = make_frag(0x02, 2, 5, 103, blk2);
    let ev2 = host
        .handle_spinel_rx(&sp2, t0 + 5_000)
        .expect("block 2 completes reassembly");
    match ev2 {
        HostEvent::ZclFrame {
            src_addr,
            cluster_id,
            payload,
            ..
        } => {
            assert_eq!(src_addr, dev_short);
            assert_eq!(cluster_id, CLUSTER_ON_OFF);
            assert_eq!(payload, full_zcl);
        }
        other => panic!("expected reassembled ZclFrame, got {other:?}"),
    }
}

#[test]
fn aps_fragmentation_timeout_cleans_up_abandoned_slot_for_reuse() {
    let mut host = new_host();
    let dev_short = 0x7002;
    let dev_ieee = 0x0015_8D00_0000_7002;
    let t0 = 1_000_000;

    host.import_backup_device_with_rx_fc(dev_short, dev_ieee, Some(VERIFIED_TCLK), Some(10));

    let make_frag =
        |aps_cnt: u8, frag_mode: u8, blk_num: u8, nwk_fc: u32, aps_fc: u32, data: &[u8]| {
            let hdr = ApsHeader {
                frame_type: ApsFrameType::Data,
                delivery_mode: ApsDeliveryMode::Unicast,
                ack_format: false,
                security: true,
                ack_request: true,
                extended_header: true,
                dst_endpoint: Some(1),
                group_id: None,
                cluster_id: Some(CLUSTER_ON_OFF),
                profile_id: Some(PROFILE_HA),
                src_endpoint: Some(1),
                aps_counter: aps_cnt,
                ext_hdr: Some(ApsExtendedHeader {
                    fragmentation: frag_mode,
                    block_number: Some(blk_num),
                    ack_bitfield: None,
                }),
            };
            build_aps_encrypted_data_spinel(
                dev_short,
                dev_ieee,
                nwk_fc,
                &hdr,
                aps_fc,
                data,
                &VERIFIED_TCLK,
            )
        };

    // Start abandoned 2-block transfer at t0 with stale bytes 0xEE.
    let stale_blk0 = [0x01, 0x10, 0x02, 0xEE, 0xEE, 0xEE];
    let sp_abandoned = make_frag(0x11, 0x01, 2, 1, 20, &stale_blk0);
    host.handle_spinel_rx(&sp_abandoned, t0)
        .expect("abandoned block 0 accepted");

    // Advance past APS_FRAG_TTL_US (8 s) and send a fresh 2-block transfer.
    let t_fresh = t0 + APS_FRAG_TTL_US + 1_000_000;
    let fresh_blk0 = [0x01, 0x22, 0x01, 0xAA, 0xBB];
    let fresh_blk1 = [0xCC, 0xDD];

    let sp_f0 = make_frag(0x12, 0x01, 2, 2, 21, &fresh_blk0);
    host.handle_spinel_rx(&sp_f0, t_fresh)
        .expect("fresh block 0 accepted after TTL");
    let sp_f1 = make_frag(0x12, 0x02, 1, 3, 22, &fresh_blk1);
    let ev = host
        .handle_spinel_rx(&sp_f1, t_fresh + 10_000)
        .expect("fresh block 1 completes cleanly");

    match ev {
        HostEvent::ZclFrame { payload, .. } => {
            assert_eq!(payload, vec![0x01, 0x22, 0x01, 0xAA, 0xBB, 0xCC, 0xDD]);
        }
        other => panic!("expected clean ZclFrame after timeout reuse, got {other:?}"),
    }
}

#[test]
fn register_install_code_returns_zeroizing_and_rejects_invalid_crc_or_length_atomically() {
    let mut host = new_host();
    let dev_ieee = 0x0015_8D00_0000_8001;

    // 1) Invalid lengths must fail without modifying device_link_key.
    for bad_len in [&[][..], &[0x11; 7][..], &[0x22; 19][..]] {
        let res: Result<Zeroizing<[u8; 16]>, ApsZclError> =
            host.register_install_code(dev_ieee, bad_len);
        assert!(res.is_err(), "length {} must be rejected", bad_len.len());
        assert_eq!(
            host.device_link_key(dev_ieee),
            ZIGBEE_ALLIANCE_09_KEY,
            "failed install code must leave no partial state"
        );
    }

    // 2) Valid 16-byte code + corrupted 2-byte CRC-16 must fail atomically.
    let raw_code = [
        0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16, 0xD5,
        0x05,
    ];
    let crc = zigbee_install_code_crc16(&raw_code);
    let mut bad_ic = [0u8; 18];
    bad_ic[..16].copy_from_slice(&raw_code);
    bad_ic[16..18].copy_from_slice(&(crc ^ 0x0001).to_le_bytes());

    let bad_res: Result<Zeroizing<[u8; 16]>, ApsZclError> =
        host.register_install_code(dev_ieee, &bad_ic);
    assert!(bad_res.is_err(), "corrupted CRC-16 must be rejected");
    assert_eq!(
        host.device_link_key(dev_ieee),
        ZIGBEE_ALLIANCE_09_KEY,
        "corrupted CRC must not pollute device_link_key"
    );

    // 3) Valid 18-byte install code returns Zeroizing<[u8; 16]> matching MMO derivation.
    let mut good_ic = [0u8; 18];
    good_ic[..16].copy_from_slice(&raw_code);
    good_ic[16..18].copy_from_slice(&crc.to_le_bytes());

    let expected = derive_install_code_link_key(&good_ic).expect("derive succeeds");
    let key: Zeroizing<[u8; 16]> = host
        .register_install_code(dev_ieee, &good_ic)
        .expect("valid install code registers");
    assert_eq!(*key, expected);
    assert_eq!(host.device_link_key(dev_ieee), expected);
}

#[test]
fn checked_relays_len_boundary_in_source_routed_aps_and_leave_tx_never_panics() {
    let t0 = 1_000_000;
    let dst_short = 0x7700;
    let dst_ieee = 0x0015_8D00_0000_7700;

    // Test 0 relays, 1 relay, MAX_SOURCE_ROUTE_HOPS relays, and over-max (MAX + 2) relays.
    let cases: [(&str, Vec<u16>, Option<usize>); 4] = [
        ("zero relays", vec![], None),
        ("one relay", vec![0x1111], Some(1)),
        (
            "max relays",
            (0..MAX_SOURCE_ROUTE_HOPS)
                .map(|i| 0x2000 + i as u16)
                .collect(),
            Some(MAX_SOURCE_ROUTE_HOPS),
        ),
        (
            "over-max relays",
            (0..MAX_SOURCE_ROUTE_HOPS + 2)
                .map(|i| 0x3000 + i as u16)
                .collect(),
            None,
        ),
    ];

    for (label, relays, expected_sr_len) in cases {
        let mut host = new_host();
        host.import_backup_device(dst_short, dst_ieee, Some(VERIFIED_TCLK));
        host.seed_source_route(dst_short, &relays, t0);

        // 1) Source-routed APS Unicast TX (exercises ch2_aps/mod.rs checked relays.len()).
        let zcl = build_zcl_on_off(1, OnOffCmd::Toggle);
        assert!(host.enqueue_unicast(dst_short, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl));
        let tx = drain_tx_frames(&mut host, t0 + 10_000);
        assert_eq!(tx.len(), 1, "[{label}] expected 1 unicast TX frame");
        match expected_sr_len {
            Some(expected_len) => {
                let sr = tx[0]
                    .nwk_hdr
                    .source_route
                    .as_ref()
                    .expect("source route subframe must be present");
                assert_eq!(sr.relays.len(), expected_len, "[{label}] relay count");
                assert_eq!(
                    sr.relay_index,
                    (expected_len - 1) as u8,
                    "[{label}] relay_index"
                );
            }
            None => {
                assert!(
                    tx[0].nwk_hdr.source_route.is_none(),
                    "[{label}] empty or over-max relays must not emit source route subframe"
                );
            }
        }

        // 2) Source-routed APS Remove-Device TX (exercises leave_tx.rs checked relays.len()).
        let rm_sp = host
            .build_remove_device_spinel(dst_short, dst_ieee, 0x0015_8D00_0000_9999)
            .expect("build_remove_device_spinel must never panic");
        let rm_tx = decode_spinel_tx_batch(&[rm_sp]);
        assert_eq!(rm_tx.len(), 1, "[{label}] remove-device frame decodes");
        match expected_sr_len {
            Some(expected_len) => {
                let sr = rm_tx[0]
                    .nwk_hdr
                    .source_route
                    .as_ref()
                    .expect("remove-device source route subframe present");
                assert_eq!(
                    sr.relays.len(),
                    expected_len,
                    "[{label}] remove-device relays"
                );
                assert_eq!(sr.relay_index, (expected_len - 1) as u8);
            }
            None => {
                assert!(rm_tx[0].nwk_hdr.source_route.is_none());
            }
        }
    }
}

#[test]
fn cancel_in_flight_unicast_purges_indirect_tx_queue_for_sleepy_device() {
    let mut host = new_host();
    let sed_short = 0x7801;
    let sed_ieee = 0x0015_8D00_0000_7801;
    let t0 = 1_000_000;

    let mut snap = host.export_snapshot();
    snap.devices.push(DeviceSnapshotEntry {
        ieee_addr: sed_ieee,
        short_addr: sed_short,
        incoming_nwk_fc: 0,
        incoming_aps_fc: 0,
        link_key: Some(VERIFIED_TCLK),
        has_nwk_fc: false,
        has_aps_fc: false,
        is_end_device: true,
        rx_on_when_idle: false,
        end_device_timeout_idx: Some(3),
    });
    host.restore_snapshot(&snap);

    // Enqueue APS-ACK unicast to sleepy child -> buffered in indirect_tx_queue on tick.
    let zcl = build_zcl_on_off(1, OnOffCmd::Off);
    let aps_cnt = host
        .enqueue_unicast_with_options(sed_short, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, true, 30, zcl)
        .expect("enqueue succeeds");
    let mut emitted_meta = Vec::new();
    host.tick_with_burst_cap_and_shaper_meta(t0 + 10_000, 12, true, |_, meta| {
        emitted_meta.push(meta);
    });
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        1,
        "sleepy child frame should be buffered in indirect_tx_queue"
    );

    // Cancel in-flight unicast (e.g., NCP 15s PendingAfConfirm timeout -> ApsNoAck).
    host.cancel_in_flight_unicast(sed_short, aps_cnt);
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        0,
        "cancel_in_flight_unicast must purge matching buffered indirect TX entry"
    );
    assert_eq!(host.in_flight_count(), 0);

    // Subsequent MAC Data Request poll from SED must NOT receive a phantom frame!
    let mut poll_psdu = [0u8; MAX_PSDU_LEN];
    let poll_len = build_frame(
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
            seq_num: Some(1),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(sed_short),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_DATA_REQUEST],
        },
        &mut poll_psdu,
    )
    .expect("MAC Data Request builds");
    let poll_sp = wrap_psdu_in_spinel(&poll_psdu[..poll_len]);
    host.handle_spinel_rx(&poll_sp, t0 + 20_000)
        .expect("Data Request handled");
    let mut poll_tx = Vec::new();
    host.tick_with_burst_cap_and_shaper_meta(t0 + 25_000, 12, true, |f, meta| {
        if !matches!(meta, SpinelTxMeta::Other) || decode_spinel_tx_batch(&[f.to_vec()]).len() == 1
        {
            poll_tx.push(f.to_vec());
        }
    });
    assert!(
        decode_spinel_tx_batch(&poll_tx).is_empty(),
        "SED must NOT receive phantom canceled command on Data Request"
    );
}

#[test]
fn import_export_backup_device_with_rx_fc_preserves_monotonic_aps_fc() {
    let mut host = new_host();
    let dev_short = 0x7901;
    let dev_ieee = 0x0015_8D00_0000_7901;

    host.import_backup_device_with_rx_fc(dev_short, dev_ieee, Some(VERIFIED_TCLK), Some(420));
    let (k1, fc1) = host
        .export_link_key_with_rx_fc_at(0)
        .expect("link key + rx_fc exported");
    assert_eq!(k1, &VERIFIED_TCLK);
    assert_eq!(fc1, 420);

    // Re-importing with a LOWER rx_fc must NOT downgrade the stored monotonic counter.
    host.import_backup_device_with_rx_fc(dev_short, dev_ieee, Some(VERIFIED_TCLK), Some(100));
    let (_, fc2) = host
        .export_link_key_with_rx_fc_at(0)
        .expect("link key + rx_fc exported");
    assert_eq!(
        fc2, 420,
        "lower backup rx_fc must not downgrade higher rx_fc"
    );

    // Re-importing with a HIGHER rx_fc advances it.
    host.import_backup_device_with_rx_fc(dev_short, dev_ieee, Some(VERIFIED_TCLK), Some(900));
    let (_, fc3) = host
        .export_link_key_with_rx_fc_at(0)
        .expect("link key + rx_fc exported");
    assert_eq!(fc3, 900);
}
