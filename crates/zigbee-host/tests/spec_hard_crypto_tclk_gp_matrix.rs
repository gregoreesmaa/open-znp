// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hard Spec Suite 3:
//! 1. TCLK Dual-Key Cartesian State-Matrix Runner (`13-0402-13` §10.2–10.3, `05-3474-23` §4.4.1.2 / §4.4.7.2.3)
//! 2. Adversarial Multi-Hop `Update-Device` & Deferred TC-Rejoin Collision State Machine (`05-3474-23` §4.4.11.2 / §4.6.3.2 / §4.7.3)
//! 3. Cross-Layer Security Downgrade & Spoofing Mutator with Zero-Side-Effect Oracle (`05-3474-23` Table 4-7 & §4.3–§4.5)
//! 4. Install-Code Join-Storm Simulator (`13-0402-13` §10.1) & 4-Quadrant GP Security / Wildcard EP Lifecycle (`14-0563-19` §A.1.5.4 / §A.3.6–A.3.7)

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]
#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, Aes128, CcmError, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_aps_tunnel_data, build_remove_device_aps, decrypt_aps_command_payload,
    decrypt_aps_command_payload_into, derive_install_code_link_key, derive_key_verify_hash,
    parse_aps_tunnel_data, parse_remove_device_aps, parse_transport_key_aps,
    parse_transport_link_key_aps, zigbee_install_code_crc16, ApsDeliveryMode, ApsFrameType,
    ApsHeader, ApsZclError, ConfirmKeyCommand, RemoveDeviceCommand, RequestKeyCommand,
    UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand, APS_CMD_TUNNEL_DATA,
    APS_STATUS_SUCCESS, REQUEST_KEY_TYPE_TC_LINK_KEY, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::green_power::{
    build_gp_nonce, decrypt_gp_frame_into, encrypt_gp_frame_into, parse_gp_frame, GpAppId,
    GpDirection, GpError, GpFrame, GpFrameType, GpReplayTable, GpSecurityLevel,
    GP_CCM_SECURITY_CONTROL, GP_CCM_SECURITY_CONTROL_IEEE_TO_ZGPD, GP_DUPLICATE_TIMEOUT_US,
    GP_REPLAY_CAP,
};
use zigbee_host::nwk::{
    build_leave_cmd, build_rejoin_request_cmd, build_zigbee_nonce, decrypt_nwk_frame,
    decrypt_nwk_frame_into, encrypt_nwk_frame, parse_leave_cmd, LeaveCmd, NwkAuxSecHeader,
    NwkError, NwkFrameControl, NwkFrameType, NwkHeader, RejoinRequestCmd, ZigbeeKeyType,
};
use zigbee_host::{
    HostError, HostEvent, ZigbeeHost, ZigbeeHostConfig, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
    MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST, MAC_CMD_DATA_REQUEST,
};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;

const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const VERIFIED_TCLK: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x10,
];
const PENDING_TCLK: [u8; 16] = [
    0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F, 0x20,
];
const IC_KEY: [u8; 16] = [
    0x31, 0x42, 0x53, 0x64, 0x75, 0x86, 0x97, 0xA8, 0xB9, 0xCA, 0xDB, 0xEC, 0xFD, 0x0E, 0x1F, 0x30,
];
const ROUTER_B_TCLK: [u8; 16] = [
    0x41, 0x52, 0x63, 0x74, 0x85, 0x96, 0xA7, 0xB8, 0xC9, 0xDA, 0xEB, 0xFC, 0x0D, 0x1E, 0x2F, 0x40,
];
const DEVICE_W_TCLK: [u8; 16] = [
    0x51, 0x62, 0x73, 0x84, 0x95, 0xA6, 0xB7, 0xC8, 0xD9, 0xEA, 0xFB, 0x0C, 0x1D, 0x2E, 0x3F, 0x50,
];
const SED_TCLK: [u8; 16] = [
    0x61, 0x72, 0x83, 0x94, 0xA5, 0xB6, 0xC7, 0xD8, 0xE9, 0xFA, 0x0B, 0x1C, 0x2D, 0x3E, 0x4F, 0x60,
];
const TCLK_RNG_SEED: [u8; 32] = [0xA5; 32];

// ============================================================================
// Shared Frame / Spinel Helpers
// ============================================================================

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

fn extract_stream_raw_psdus(spinel_frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    spinel_frames
        .iter()
        .filter_map(|raw| {
            let sp = decode_spinel_frame(raw).ok()?;
            if sp.prop == Some(SpinelProp::StreamRaw) {
                Some(sp.payload.to_vec())
            } else {
                None
            }
        })
        .collect()
}

fn build_mac_data_spinel(
    dst_pan_id: u16,
    mac_dst: Addr,
    mac_src: Addr,
    seq: u8,
    payload: &[u8],
) -> Vec<u8> {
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
            dst_pan_id: Some(dst_pan_id),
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

#[allow(clippy::too_many_arguments)]
fn build_nwk_data_spinel(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    nwk_src_ieee: Option<u64>,
    aux_src_ieee: u64,
    nwk_fc: u32,
    key_seq_num: u8,
    aps_payload: &[u8],
) -> Vec<u8> {
    let mut fcf = NwkFrameControl::data_secured();
    fcf.src_ieee = nwk_src_ieee.is_some();
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 10,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_src_ieee, key_seq_num);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, aps_payload, &NWK_KEY).expect("NWK encrypt");
    let mac_dst = if nwk_dst >= 0xFFF8 {
        Addr::Short(0xFFFF)
    } else {
        Addr::Short(COORD_SHORT)
    };
    build_mac_data_spinel(
        PAN_ID,
        mac_dst,
        Addr::Short(mac_src),
        (nwk_fc & 0xFF) as u8,
        &enc_nwk,
    )
}

#[allow(clippy::too_many_arguments)]
fn encrypt_aps_cmd(
    aps_counter: u8,
    ack_request: bool,
    delivery_mode: ApsDeliveryMode,
    aps_fc: u32,
    src_ieee: u64,
    key_type: ZigbeeKeyType,
    key: &[u8; 16],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut hdr = ApsHeader::command(aps_counter, true, ack_request);
    hdr.delivery_mode = delivery_mode;
    let aps_hdr = hdr.encode();
    let aux = NwkAuxSecHeader {
        key_type,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(src_ieee),
        key_seq_num: if key_type == ZigbeeKeyType::NetworkKey {
            Some(0)
        } else {
            None
        },
    };
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux.encoded_len());
    aad.extend_from_slice(&aps_hdr);
    aad.extend_from_slice(&aux.encode_crypto());
    let mut ct = plaintext.to_vec();
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_crypto());
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        key,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .expect("APS CCM* encrypt");

    let mut out = aps_hdr;
    out.extend_from_slice(&aux.encode_wire());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    out
}

fn build_unencrypted_aps_cmd(
    aps_counter: u8,
    ack_request: bool,
    delivery_mode: ApsDeliveryMode,
    payload: &[u8],
) -> Vec<u8> {
    let mut hdr = ApsHeader::command(aps_counter, false, ack_request);
    hdr.delivery_mode = delivery_mode;
    let mut out = hdr.encode();
    out.extend_from_slice(payload);
    out
}

fn build_assoc_req_spinel(device_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    let payload = [MAC_CMD_ASSOCIATION_REQUEST, capability];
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
            src_addr: Addr::Extended(device_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &payload,
        },
        &mut psdu,
    )
    .expect("AssocReq builds");
    wrap_psdu_in_spinel(&psdu[..len])
}

fn build_data_req_spinel(mac_src: Addr, seq: u8) -> Vec<u8> {
    let payload = [MAC_CMD_DATA_REQUEST];
    let src_addr_mode = match mac_src {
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
            src_addr: mac_src,
            aux_security: None,
            header_ies: &[],
            payload: &payload,
        },
        &mut psdu,
    )
    .expect("DataReq builds");
    wrap_psdu_in_spinel(&psdu[..len])
}

fn build_unsecured_rejoin_req_spinel(
    src_short: u16,
    src_ieee: u64,
    capability: u8,
    seq: u8,
) -> Vec<u8> {
    let mut fcf = NwkFrameControl::command_secured();
    fcf.security = false;
    fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: src_short,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk = nwk_hdr.encode();
    let cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability });
    nwk.extend_from_slice(&cmd);
    build_mac_data_spinel(
        PAN_ID,
        Addr::Short(COORD_SHORT),
        Addr::Short(src_short),
        seq,
        &nwk,
    )
}

fn incoming_aps_fc_of(host: &ZigbeeHost, ieee: u64) -> Option<u32> {
    host.export_incoming_aps_frame_counters()
        .into_iter()
        .find(|&(k, _)| k == ieee)
        .map(|(_, fc)| fc)
}

fn incoming_nwk_fc_of(host: &ZigbeeHost, ieee: u64) -> Option<u32> {
    host.export_incoming_frame_counters()
        .into_iter()
        .find(|&(k, _)| k == ieee)
        .map(|(_, fc)| fc)
}

fn make_install_code_with_crc(raw16: [u8; 16]) -> [u8; 18] {
    let crc = zigbee_install_code_crc16(&raw16);
    let mut out = [0u8; 18];
    out[..16].copy_from_slice(&raw16);
    out[16..18].copy_from_slice(&crc.to_le_bytes());
    out
}

// ============================================================================
// AREA 1: TCLK Dual-Key Cartesian State-Matrix Runner
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StoredKey {
    None,
    Ic,
    VerifiedTclk,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingTclkState {
    None,
    Active,
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingJoinState {
    None,
    Active,
    WrongShort,
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MatrixCmd {
    RequestKey,
    VerifyKey,
    UpdateDevice,
    UnknownCmd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RxKey {
    Verified,
    Pending,
    Ic,
    WellKnown,
}

/// `13-0402-13` §10.2–10.3 & `05-3474-23` §4.4.1.2 / §4.4.7.2.3:
/// Full 576-cell Cartesian sweep over:
/// `stored_key × pending_tclk × pending_join × cmd × rx_key`.
///
/// Verifies:
/// - Exact decrypt accept vs reject across primary key, active pending TCLK, and
///   initial-join fallback (strictly for `Request-Key` with active matching `pending_join`).
/// - `incoming_aps_fc` monotonicity vs rollback (`decide_aps_fc_rollback`):
///   custom-key `IgnoredMacFrame` & `Err` NEVER roll back `incoming_aps_fc`, while
///   well-known-key `IgnoredMacFrame` & `Err` DO roll back `incoming_aps_fc`.
/// - `aps_dup_table` insertion on custom-key `IgnoredMacFrame` (blocking replay).
/// - Atomic promotion on `Verify-Key` under `Pending` key.
#[test]
fn tclk_dual_key_cartesian_matrix_sweep() {
    const DEV_SHORT: u16 = 0x2010;
    const WRONG_SHORT: u16 = 0x2099;
    const DEV_IEEE: u64 = 0x0015_8D00_0001_2010;
    const ROUTER_SHORT: u16 = 0x1010;
    const ROUTER_IEEE: u64 = 0x0015_8D00_0001_1010;
    const CHILD_SHORT: u16 = 0x3010;
    const CHILD_IEEE: u64 = 0x0015_8D00_0001_3010;
    const T0: u64 = 1_000_000;
    const INITIAL_APS_FC: u32 = 10;
    const RX_APS_FC: u32 = 50;
    const APS_CNT: u8 = 0x42;

    let mut cases_run = 0usize;

    for stored_key in [StoredKey::None, StoredKey::Ic, StoredKey::VerifiedTclk] {
        for pending_tclk in [
            PendingTclkState::None,
            PendingTclkState::Active,
            PendingTclkState::Expired,
        ] {
            for pending_join in [
                PendingJoinState::None,
                PendingJoinState::Active,
                PendingJoinState::WrongShort,
                PendingJoinState::Expired,
            ] {
                for cmd in [
                    MatrixCmd::RequestKey,
                    MatrixCmd::VerifyKey,
                    MatrixCmd::UpdateDevice,
                    MatrixCmd::UnknownCmd,
                ] {
                    for rx_key in [RxKey::Verified, RxKey::Pending, RxKey::Ic, RxKey::WellKnown] {
                        cases_run += 1;
                        let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
                        cfg.tc_require_key_exchange = false;
                        let mut host = ZigbeeHost::new(cfg);
                        // Leave tclk_rng_seed = None so Request-Key without pending_tclk
                        // triggers MissingPendingTclk (testing Err rollback behavior!).
                        host.sync_clock(T0);
                        host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_B_TCLK));
                        // Bind device short <-> IEEE and configure stored_key.
                        match stored_key {
                            StoredKey::None => {
                                host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
                            }
                            StoredKey::Ic => {
                                host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
                                host.register_install_code_key(DEV_IEEE, IC_KEY);
                            }
                            StoredKey::VerifiedTclk => {
                                host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(VERIFIED_TCLK));
                            }
                        }

                        // Arm pending_join at T0.
                        match pending_join {
                            PendingJoinState::None => {}
                            PendingJoinState::Active | PendingJoinState::Expired => {
                                host.permit_join(120, T0);
                                let _ = host.handle_update_device(
                                    ROUTER_SHORT,
                                    UpdateDeviceCommand {
                                        device_ieee: DEV_IEEE,
                                        device_short: DEV_SHORT,
                                        status: UpdateDeviceStatus::StandardUnsecuredJoin,
                                    },
                                    T0,
                                );
                                // Re-seed stored_key state if unsecured join cleared non-TCLK record.
                                if stored_key == StoredKey::None {
                                    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
                                }
                                let _ = host.tick(T0);
                            }
                            PendingJoinState::WrongShort => {
                                host.permit_join(120, T0);
                                let _ = host.handle_update_device(
                                    ROUTER_SHORT,
                                    UpdateDeviceCommand {
                                        device_ieee: DEV_IEEE,
                                        device_short: WRONG_SHORT,
                                        status: UpdateDeviceStatus::StandardUnsecuredJoin,
                                    },
                                    T0,
                                );
                                // Ensure DEV_SHORT is still bound to DEV_IEEE for this cell.
                                match stored_key {
                                    StoredKey::None => {
                                        host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
                                    }
                                    StoredKey::Ic => {
                                        host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
                                    }
                                    StoredKey::VerifiedTclk => {
                                        host.import_backup_device(
                                            DEV_SHORT,
                                            DEV_IEEE,
                                            Some(VERIFIED_TCLK),
                                        );
                                    }
                                }
                                let _ = host.tick(T0);
                            }
                        }

                        // Stage pending_tclk at T0 (expires at T0 + 15s).
                        if pending_tclk != PendingTclkState::None {
                            host.sync_clock(T0);
                            host.register_pending_tclk(DEV_IEEE, PENDING_TCLK);
                        }

                        // Seed initial incoming_aps_fc = 10 to distinguish monotonicity vs rollback.
                        host.restore_incoming_aps_frame_counters(&[(DEV_IEEE, INITIAL_APS_FC)]);

                        // Choose evaluation timestamp so Active (<15s) vs Expired (>15s) match.
                        let now_us = if pending_tclk == PendingTclkState::Expired
                            || pending_join == PendingJoinState::Expired
                        {
                            // Keep permit_join open for UpdateDevice / RequestKey when testing
                            // expiry of pending_tclk or pending_join.
                            if pending_tclk == PendingTclkState::Active {
                                // Re-stage pending_tclk at T0 + 16s so pending_join is expired
                                // while pending_tclk is still active!
                                let t_late = T0 + 16_000_000;
                                host.sync_clock(t_late);
                                host.register_pending_tclk(DEV_IEEE, PENDING_TCLK);
                                host.permit_join(120, t_late);
                                t_late + 1_000_000
                            } else if pending_join == PendingJoinState::Active
                                && pending_tclk == PendingTclkState::Expired
                            {
                                // pending_tclk staged at T0 (expired at T0+16s); re-arm
                                // pending_join at T0+16s so pending_join is active!
                                let t_late = T0 + 16_000_000;
                                host.permit_join(120, t_late);
                                let _ = host.handle_update_device(
                                    ROUTER_SHORT,
                                    UpdateDeviceCommand {
                                        device_ieee: DEV_IEEE,
                                        device_short: DEV_SHORT,
                                        status: UpdateDeviceStatus::StandardUnsecuredJoin,
                                    },
                                    t_late,
                                );
                                if stored_key == StoredKey::None {
                                    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
                                }
                                host.restore_incoming_aps_frame_counters(&[(
                                    DEV_IEEE,
                                    INITIAL_APS_FC,
                                )]);
                                let _ = host.tick(t_late);
                                t_late + 1_000_000
                            } else {
                                let t_late = T0 + 20_000_000;
                                host.permit_join(120, t_late);
                                t_late
                            }
                        } else {
                            let t_now = T0 + 1_000_000;
                            host.permit_join(120, t_now);
                            t_now
                        };

                        let key_bytes = match rx_key {
                            RxKey::Verified => &VERIFIED_TCLK,
                            RxKey::Pending => &PENDING_TCLK,
                            RxKey::Ic => &IC_KEY,
                            RxKey::WellKnown => &ZIGBEE_ALLIANCE_09_KEY,
                        };

                        // Build APS command payload.
                        let verify_target_key = if pending_tclk == PendingTclkState::Active {
                            &PENDING_TCLK
                        } else {
                            match stored_key {
                                StoredKey::VerifiedTclk => &VERIFIED_TCLK,
                                StoredKey::Ic => &IC_KEY,
                                StoredKey::None => &ZIGBEE_ALLIANCE_09_KEY,
                            }
                        };
                        let cmd_payload: Vec<u8> = match cmd {
                            MatrixCmd::RequestKey => RequestKeyCommand {
                                key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
                                partner_ieee: None,
                            }
                            .encode(),
                            MatrixCmd::VerifyKey => VerifyKeyCommand {
                                key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
                                src_ieee: DEV_IEEE,
                                initiator_hash: derive_key_verify_hash(verify_target_key),
                            }
                            .encode()
                            .to_vec(),
                            MatrixCmd::UpdateDevice => UpdateDeviceCommand {
                                device_ieee: CHILD_IEEE,
                                device_short: CHILD_SHORT,
                                status: UpdateDeviceStatus::StandardUnsecuredJoin,
                            }
                            .encode()
                            .to_vec(),
                            MatrixCmd::UnknownCmd => vec![0xEE, 0x01, 0x02, 0x03],
                        };

                        let aps_bytes = encrypt_aps_cmd(
                            APS_CNT,
                            true,
                            ApsDeliveryMode::Unicast,
                            RX_APS_FC,
                            DEV_IEEE,
                            ZigbeeKeyType::DataKey,
                            key_bytes,
                            &cmd_payload,
                        );
                        let rx_frame = build_nwk_data_spinel(
                            DEV_SHORT,
                            DEV_SHORT,
                            COORD_SHORT,
                            Some(DEV_IEEE),
                            DEV_IEEE,
                            100,
                            0,
                            &aps_bytes,
                        );

                        // Compute exact expected oracle for this cell.
                        let primary_matches = matches!(
                            (stored_key, rx_key),
                            (StoredKey::None, RxKey::WellKnown)
                                | (StoredKey::Ic, RxKey::Ic)
                                | (StoredKey::VerifiedTclk, RxKey::Verified)
                        );
                        let pending_matches = !primary_matches
                            && pending_tclk == PendingTclkState::Active
                            && rx_key == RxKey::Pending;
                        let initial_fallback_matches = !primary_matches
                            && !pending_matches
                            && stored_key == StoredKey::VerifiedTclk
                            && pending_join == PendingJoinState::Active
                            && rx_key == RxKey::WellKnown
                            && cmd == MatrixCmd::RequestKey;
                        let has_custom = stored_key != StoredKey::None;

                        let res = host.handle_spinel_rx(&rx_frame, now_us);
                        let ctx = format!(
                            "cell(stored={stored_key:?}, pend_tclk={pending_tclk:?}, pend_join={pending_join:?}, cmd={cmd:?}, rx={rx_key:?})"
                        );

                        if !primary_matches && !pending_matches && !initial_fallback_matches {
                            assert_eq!(
                                res,
                                Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed))),
                                "{ctx}: wrong key must fail CCM* auth"
                            );
                            assert_eq!(
                                incoming_aps_fc_of(&host, DEV_IEEE),
                                Some(INITIAL_APS_FC),
                                "{ctx}: failed CCM* must not advance incoming_aps_fc"
                            );
                            continue;
                        }

                        if pending_matches {
                            if cmd != MatrixCmd::VerifyKey {
                                assert_eq!(
                                    res,
                                    Err(HostError::ApsZcl(ApsZclError::Crypto(
                                        CcmError::AuthFailed
                                    ))),
                                    "{ctx}: pending TCLK may ONLY decrypt Verify-Key"
                                );
                                assert_eq!(
                                    incoming_aps_fc_of(&host, DEV_IEEE),
                                    Some(INITIAL_APS_FC),
                                    "{ctx}: rejected pending-key non-VerifyKey must preserve incoming_aps_fc"
                                );
                            } else {
                                assert_eq!(
                                    res,
                                    Ok(HostEvent::TclkVerified {
                                        device_ieee: DEV_IEEE
                                    }),
                                    "{ctx}: Verify-Key under active pending TCLK must verify & promote"
                                );
                                assert_eq!(
                                    host.device_link_key(DEV_IEEE),
                                    PENDING_TCLK,
                                    "{ctx}: pending TCLK must be atomically promoted"
                                );
                                assert!(host.has_verified_tclk(DEV_IEEE));
                                assert_eq!(
                                    incoming_aps_fc_of(&host, DEV_IEEE),
                                    Some(RX_APS_FC),
                                    "{ctx}: promoted pending Verify-Key must anchor incoming_aps_fc to verified_pending_aps_fc"
                                );
                            }
                            continue;
                        }

                        if initial_fallback_matches {
                            // cmd == RequestKey, stored_key == VerifiedTclk, pending_join == Active, rx == WellKnown
                            if pending_tclk == PendingTclkState::Active {
                                assert_eq!(
                                    res,
                                    Ok(HostEvent::TclkRequested {
                                        src_addr: DEV_SHORT,
                                        device_ieee: DEV_IEEE,
                                    }),
                                    "{ctx}: initial-join fallback Request-Key must succeed with staged pending TCLK"
                                );
                            } else {
                                assert_eq!(
                                    res,
                                    Err(HostError::MissingPendingTclk(DEV_IEEE)),
                                    "{ctx}: initial-join fallback Request-Key without staged TCLK/RNG returns MissingPendingTclk"
                                );
                            }
                            assert_eq!(
                                incoming_aps_fc_of(&host, DEV_IEEE),
                                Some(INITIAL_APS_FC),
                                "{ctx}: initial-join fallback must NOT overwrite verified TCLK incoming_aps_fc"
                            );
                            continue;
                        }

                        // Primary key matched!
                        match cmd {
                            MatrixCmd::RequestKey => {
                                if pending_tclk == PendingTclkState::Active {
                                    assert_eq!(
                                        res,
                                        Ok(HostEvent::TclkRequested {
                                            src_addr: DEV_SHORT,
                                            device_ieee: DEV_IEEE,
                                        }),
                                        "{ctx}: Request-Key with staged TCLK must succeed"
                                    );
                                    assert_eq!(
                                        incoming_aps_fc_of(&host, DEV_IEEE),
                                        Some(RX_APS_FC),
                                        "{ctx}: accepted Request-Key must advance incoming_aps_fc"
                                    );
                                } else {
                                    assert_eq!(
                                        res,
                                        Err(HostError::MissingPendingTclk(DEV_IEEE)),
                                        "{ctx}: Request-Key without staged TCLK/RNG returns MissingPendingTclk"
                                    );
                                    let expected_fc = if has_custom {
                                        RX_APS_FC
                                    } else {
                                        INITIAL_APS_FC
                                    };
                                    assert_eq!(
                                        incoming_aps_fc_of(&host, DEV_IEEE),
                                        Some(expected_fc),
                                        "{ctx}: decide_aps_fc_rollback on Err must keep FC for custom key and rollback for well-known key"
                                    );
                                }
                            }
                            MatrixCmd::VerifyKey => {
                                if pending_tclk == PendingTclkState::Active {
                                    assert_eq!(
                                        res,
                                        Ok(HostEvent::TclkVerified {
                                            device_ieee: DEV_IEEE
                                        }),
                                        "{ctx}: Verify-Key under primary key with valid pending hash must promote"
                                    );
                                    assert_eq!(host.device_link_key(DEV_IEEE), PENDING_TCLK);
                                    // Atomic promotion resets incoming_aps_fc to 0 when Verify-Key was decrypted with old primary key!
                                    assert_eq!(
                                        incoming_aps_fc_of(&host, DEV_IEEE),
                                        None,
                                        "{ctx}: atomic promotion under primary key must reset incoming_aps_fc (clears HAS_APS_FC)"
                                    );
                                } else if stored_key == StoredKey::None {
                                    assert_eq!(
                                        res,
                                        Ok(HostEvent::TclkVerifyFailed {
                                            device_ieee: DEV_IEEE
                                        }),
                                        "{ctx}: Verify-Key with no custom/pending key fails verification"
                                    );
                                    assert_eq!(
                                        incoming_aps_fc_of(&host, DEV_IEEE),
                                        Some(RX_APS_FC)
                                    );
                                } else {
                                    assert_eq!(
                                        res,
                                        Ok(HostEvent::TclkVerified {
                                            device_ieee: DEV_IEEE
                                        }),
                                        "{ctx}: Verify-Key against existing custom key must verify"
                                    );
                                    assert_eq!(
                                        incoming_aps_fc_of(&host, DEV_IEEE),
                                        Some(RX_APS_FC)
                                    );
                                }
                            }
                            MatrixCmd::UpdateDevice => {
                                assert_eq!(
                                    res,
                                    Ok(HostEvent::UpdateDevice {
                                        parent_short: DEV_SHORT,
                                        cmd: UpdateDeviceCommand {
                                            device_ieee: CHILD_IEEE,
                                            device_short: CHILD_SHORT,
                                            status: UpdateDeviceStatus::StandardUnsecuredJoin,
                                        },
                                    }),
                                    "{ctx}: Update-Device must dispatch"
                                );
                                assert_eq!(incoming_aps_fc_of(&host, DEV_IEEE), Some(RX_APS_FC));
                            }
                            MatrixCmd::UnknownCmd => {
                                assert_eq!(
                                    res,
                                    Ok(HostEvent::IgnoredMacFrame(FrameType::Data)),
                                    "{ctx}: Unknown APS cmd returns IgnoredMacFrame"
                                );
                                if has_custom {
                                    assert_eq!(
                                        incoming_aps_fc_of(&host, DEV_IEEE),
                                        Some(RX_APS_FC),
                                        "{ctx}: custom-key IgnoredMacFrame MUST NOT roll back incoming_aps_fc"
                                    );
                                    // Replay exact same APS frame (same aps_counter & RX_APS_FC, new nwk_fc=101):
                                    // Because aps_dup_table was populated on KeepAndInsertDup and ack_request=true,
                                    // host MUST report DuplicateApsFrame rather than re-dispatching!
                                    let replay_frame = build_nwk_data_spinel(
                                        DEV_SHORT,
                                        DEV_SHORT,
                                        COORD_SHORT,
                                        Some(DEV_IEEE),
                                        DEV_IEEE,
                                        101,
                                        0,
                                        &aps_bytes,
                                    );
                                    assert_eq!(
                                        host.handle_spinel_rx(&replay_frame, now_us + 10_000),
                                        Ok(HostEvent::DuplicateApsFrame {
                                            src_addr: DEV_SHORT,
                                            aps_counter: APS_CNT,
                                        }),
                                        "{ctx}: custom-key IgnoredMacFrame must insert into aps_dup_table"
                                    );
                                } else {
                                    assert_eq!(
                                        incoming_aps_fc_of(&host, DEV_IEEE),
                                        Some(INITIAL_APS_FC),
                                        "{ctx}: well-known-key IgnoredMacFrame MUST roll back incoming_aps_fc"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    assert_eq!(cases_run, 3 * 3 * 4 * 4 * 4);
}

/// `13-0402-13` §10.3.2: Atomic promotion on `Verify-Key` replaces the old key,
/// resets `incoming_aps_fc`, and invalidates `tclk_cipher_cache` so the old cached
/// `Aes128` schedule can never decrypt subsequent APS commands.
#[test]
fn tclk_atomic_verify_key_promotion_resets_fc_and_invalidates_cipher_cache() {
    const DEV_SHORT: u16 = 0x2100;
    const DEV_IEEE: u64 = 0x0015_8D00_0002_2100;
    const T0: u64 = 1_000_000;

    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL));
    host.sync_clock(T0);
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(VERIFIED_TCLK));
    host.register_pending_tclk(DEV_IEEE, PENDING_TCLK);

    // 1. Warm `tclk_cipher_cache` with an APS command encrypted under VERIFIED_TCLK at aps_fc = 500.
    let warm_aps = encrypt_aps_cmd(
        1,
        false,
        ApsDeliveryMode::Unicast,
        500,
        DEV_IEEE,
        ZigbeeKeyType::DataKey,
        &VERIFIED_TCLK,
        &[0xEE, 0x00],
    );
    let warm_rx = build_nwk_data_spinel(
        DEV_SHORT,
        DEV_SHORT,
        COORD_SHORT,
        Some(DEV_IEEE),
        DEV_IEEE,
        10,
        0,
        &warm_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&warm_rx, T0 + 100_000),
        Ok(HostEvent::IgnoredMacFrame(FrameType::Data))
    );
    assert_eq!(incoming_aps_fc_of(&host, DEV_IEEE), Some(500));

    // 2. Send NWK-only `Verify-Key` proving possession of PENDING_TCLK.
    let verify_cmd = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: DEV_IEEE,
        initiator_hash: derive_key_verify_hash(&PENDING_TCLK),
    };
    let verify_aps =
        build_unencrypted_aps_cmd(2, true, ApsDeliveryMode::Unicast, &verify_cmd.encode());
    let verify_rx = build_nwk_data_spinel(
        DEV_SHORT,
        DEV_SHORT,
        COORD_SHORT,
        Some(DEV_IEEE),
        DEV_IEEE,
        11,
        0,
        &verify_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&verify_rx, T0 + 200_000),
        Ok(HostEvent::TclkVerified {
            device_ieee: DEV_IEEE
        })
    );
    assert_eq!(host.device_link_key(DEV_IEEE), PENDING_TCLK);
    assert!(host.has_verified_tclk(DEV_IEEE));
    assert_eq!(
        incoming_aps_fc_of(&host, DEV_IEEE),
        None,
        "incoming_aps_fc must be reset on atomic TCLK promotion"
    );

    // 3. Old VERIFIED_TCLK (previously cached in tclk_cipher_cache) MUST now fail AuthFailed!
    let old_key_aps = encrypt_aps_cmd(
        3,
        false,
        ApsDeliveryMode::Unicast,
        501,
        DEV_IEEE,
        ZigbeeKeyType::DataKey,
        &VERIFIED_TCLK,
        &[0xEE, 0x01],
    );
    let old_key_rx = build_nwk_data_spinel(
        DEV_SHORT,
        DEV_SHORT,
        COORD_SHORT,
        Some(DEV_IEEE),
        DEV_IEEE,
        12,
        0,
        &old_key_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&old_key_rx, T0 + 300_000),
        Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed))),
        "tclk_cipher_cache must be invalidated on promotion so old key is rejected"
    );

    // 4. New PENDING_TCLK with aps_fc = 1 (< old 500) MUST succeed!
    let new_key_aps = encrypt_aps_cmd(
        4,
        false,
        ApsDeliveryMode::Unicast,
        1,
        DEV_IEEE,
        ZigbeeKeyType::DataKey,
        &PENDING_TCLK,
        &[0xEE, 0x02],
    );
    let new_key_rx = build_nwk_data_spinel(
        DEV_SHORT,
        DEV_SHORT,
        COORD_SHORT,
        Some(DEV_IEEE),
        DEV_IEEE,
        13,
        0,
        &new_key_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&new_key_rx, T0 + 400_000),
        Ok(HostEvent::IgnoredMacFrame(FrameType::Data)),
        "new promoted TCLK must accept fresh aps_fc = 1 after reset"
    );
    assert_eq!(incoming_aps_fc_of(&host, DEV_IEEE), Some(1));
}

/// `13-0402-13` §10.2.5: `tick_tclk_timeouts` eviction frame type across all 3 topologies:
/// - Direct FFD -> immediate NWK `Leave(request=1, rejoin=0)`
/// - Direct Sleepy SED -> indirect-queued NWK `Leave(request=1, rejoin=0)` delivered on MAC poll
/// - Multi-hop child -> APS `Remove-Device(child_ieee)` sent to parent router
#[test]
fn tclk_timeouts_eviction_frame_type_across_all_three_topologies() {
    const T0: u64 = 1_000_000;
    const FFD_IEEE: u64 = 0x0015_8D00_0003_0001;
    const SED_IEEE: u64 = 0x0015_8D00_0003_0002;
    const PARENT_SHORT: u16 = 0x1200;
    const PARENT_IEEE: u64 = 0x0015_8D00_0003_1200;
    const CHILD_SHORT: u16 = 0x3200;
    const CHILD_IEEE: u64 = 0x0015_8D00_0003_3200;

    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 4;
    cfg.tc_require_key_exchange = true;
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(120, T0);
    host.import_backup_device(PARENT_SHORT, PARENT_IEEE, Some(ROUTER_B_TCLK));

    // Topology 1: Direct FFD (cap = 0x8E: FFD + mains + rx_on_when_idle + alloc_addr).
    let ffd_assoc = build_assoc_req_spinel(FFD_IEEE, 0x8E, 1);
    let ffd_short = match host.handle_spinel_rx(&ffd_assoc, T0).expect("FFD assoc") {
        HostEvent::AssociationResponded {
            assigned_short,
            status,
            ..
        } => {
            assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
            assigned_short
        }
        other => panic!("unexpected FFD assoc event: {other:?}"),
    };
    let _ = host
        .handle_spinel_rx(
            &build_data_req_spinel(Addr::Extended(FFD_IEEE), 2),
            T0 + 10_000,
        )
        .expect("FFD poll");
    let _ = host.tick(T0 + 20_000);

    // Topology 2: Direct Sleepy SED (cap = 0x80: RFD + rx_on_when_idle=0 + alloc_addr).
    let sed_assoc = build_assoc_req_spinel(SED_IEEE, 0x80, 3);
    let sed_short = match host
        .handle_spinel_rx(&sed_assoc, T0 + 30_000)
        .expect("SED assoc")
    {
        HostEvent::AssociationResponded {
            assigned_short,
            status,
            ..
        } => {
            assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
            assigned_short
        }
        other => panic!("unexpected SED assoc event: {other:?}"),
    };
    // Poll twice to drain Association Response + Transport-Key(NWK).
    let _ = host
        .handle_spinel_rx(
            &build_data_req_spinel(Addr::Extended(SED_IEEE), 4),
            T0 + 40_000,
        )
        .expect("SED poll 1");
    let _ = host
        .handle_spinel_rx(
            &build_data_req_spinel(Addr::Extended(SED_IEEE), 5),
            T0 + 50_000,
        )
        .expect("SED poll 2");
    let _ = host.tick(T0 + 60_000);
    assert!(
        host.is_sleepy_direct_neighbor(sed_short),
        "SED must be tracked as sleepy direct neighbor"
    );
    assert_eq!(host.indirect_tx_len(SED_IEEE), 0);

    // Topology 3: Multi-hop child joined via PARENT_SHORT.
    host.handle_update_device(
        PARENT_SHORT,
        UpdateDeviceCommand {
            device_ieee: CHILD_IEEE,
            device_short: CHILD_SHORT,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        },
        T0 + 70_000,
    )
    .expect("Update-Device child");
    let _ = host.tick(T0 + 80_000);

    // Advance past 15s BDB_TC_NODE_JOIN_TIMEOUT_US -> tick_tclk_timeouts fires for all 3!
    let t_expire = T0 + 16_000_000;
    let emitted = host.tick(t_expire);
    let psdus = extract_stream_raw_psdus(&emitted);

    let mut saw_ffd_leave = false;
    let mut saw_sed_immediate_leave = false;
    let mut saw_parent_remove_device = false;

    for psdu in &psdus {
        let mac = parse_frame(psdu).expect("valid MAC");
        if mac.prefix.fcf.frame_type != FrameType::Data {
            continue;
        }
        let Ok(nwk) = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)) else {
            continue;
        };
        if nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
            && nwk.header.dst_addr == ffd_short
        {
            let leave = parse_leave_cmd(&nwk.payload).expect("FFD NWK Leave");
            assert!(leave.request && !leave.rejoin && !leave.remove_children);
            saw_ffd_leave = true;
        } else if nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
            && nwk.header.dst_addr == sed_short
        {
            saw_sed_immediate_leave = true;
        } else if nwk.header.frame_ctrl.frame_type == NwkFrameType::Data
            && nwk.header.dst_addr == PARENT_SHORT
        {
            if let Ok((_aps, _fc, rem)) =
                parse_remove_device_aps(&nwk.payload, &ROUTER_B_TCLK, Some(COORD_IEEE))
            {
                assert_eq!(rem.target_ieee, CHILD_IEEE);
                saw_parent_remove_device = true;
            }
        }
    }

    assert!(
        saw_ffd_leave,
        "Direct FFD timeout must emit immediate NWK Leave"
    );
    assert!(
        !saw_sed_immediate_leave,
        "Direct sleepy SED timeout must NOT transmit NWK Leave immediately"
    );
    assert!(
        saw_parent_remove_device,
        "Multi-hop child timeout must emit APS Remove-Device to parent router"
    );

    // All 3 unverified joiners must be purged from short_to_ieee.
    assert_eq!(host.short_to_ieee(ffd_short), None);
    assert_eq!(host.short_to_ieee(sed_short), None);
    assert_eq!(host.short_to_ieee(CHILD_SHORT), None);

    // Sleepy SED's NWK Leave must be queued in indirect_tx_queue and delivered on MAC Data Request!
    assert_eq!(
        host.indirect_tx_len(SED_IEEE),
        1,
        "Sleepy SED timeout must enqueue NWK Leave in indirect_tx_queue"
    );
    let poll_ev = host
        .handle_spinel_rx(
            &build_data_req_spinel(Addr::Short(sed_short), 6),
            t_expire + 100_000,
        )
        .expect("SED short-addr poll via rejoin_poll_alias");
    assert_eq!(
        poll_ev,
        HostEvent::IndirectPoll {
            device_ieee: SED_IEEE,
            frame_sent: true,
        }
    );
    let sed_frames = extract_stream_raw_psdus(&host.tick(t_expire + 100_000));
    let mut saw_sed_polled_leave = false;
    for psdu in &sed_frames {
        let mac = parse_frame(psdu).expect("valid MAC");
        if let Ok(nwk) = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)) {
            if nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
                && nwk.header.dst_addr == sed_short
            {
                let leave = parse_leave_cmd(&nwk.payload).expect("SED NWK Leave");
                assert!(leave.request && !leave.rejoin && !leave.remove_children);
                saw_sed_polled_leave = true;
            }
        }
    }
    assert!(
        saw_sed_polled_leave,
        "Sleepy SED must receive queued NWK Leave upon MAC Data Request poll"
    );
}

// ============================================================================
// AREA 2: Adversarial Multi-Hop Update-Device & Deferred TC-Rejoin Collisions
// ============================================================================

/// `05-3474-23` §4.4.11.2 / §4.6.3.2 / §4.7.3:
/// Multi-actor adversarial harness (TC, Global-Key HA1.2 Router A, Unique-Key Z3.0 Router B,
/// Victim Z3.0 device V, and Verified Z3.0 device W).
/// Verifies that spoofed `Update-Device(StandardUnsecuredJoin | TrustCenterRejoin | DeviceLeft)`
/// with new short or colliding verified-TCLK short NEVER wipes V's verified TCLK, FCs, or
/// `short_to_ieee` until V proves TCLK possession.
#[test]
fn adversarial_multihop_update_device_spoofing_preserves_victim_tclk_and_fc() {
    const ROUTER_A_SHORT: u16 = 0x1100;
    const ROUTER_A_IEEE: u64 = 0x0015_8D00_AAAA_1100;
    const ROUTER_B_SHORT: u16 = 0x2200;
    const ROUTER_B_IEEE: u64 = 0x0015_8D00_BBBB_2200;
    const VICTIM_SHORT: u16 = 0x3300;
    const VICTIM_IEEE: u64 = 0x0015_8D00_CCCC_3300;
    const DEVICE_W_SHORT: u16 = 0x4400;
    const DEVICE_W_IEEE: u64 = 0x0015_8D00_DDDD_4400;
    const SPOOF_NEW_SHORT: u16 = 0x5555;
    const T0: u64 = 2_000_000;

    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL));
    host.permit_join(120, T0);
    // Router A: Global-Key HA 1.2 router (no unique TCLK).
    host.import_backup_device(ROUTER_A_SHORT, ROUTER_A_IEEE, None);
    // Router B: Unique-Key Z3.0 router.
    host.import_backup_device(ROUTER_B_SHORT, ROUTER_B_IEEE, Some(ROUTER_B_TCLK));
    // Victim V: Verified Z3.0 device behind Router B.
    host.import_backup_device(VICTIM_SHORT, VICTIM_IEEE, Some(VERIFIED_TCLK));
    host.seed_source_route(VICTIM_SHORT, &[ROUTER_B_SHORT], T0);
    // Device W: Another verified Z3.0 device at 0x4400.
    host.import_backup_device(DEVICE_W_SHORT, DEVICE_W_IEEE, Some(DEVICE_W_TCLK));

    host.restore_incoming_frame_counters(&[(VICTIM_IEEE, 1000)]);
    host.restore_incoming_aps_frame_counters(&[(VICTIM_IEEE, 200)]);

    // 1. Router A (global key, NWK-only) sends spoofed Update-Device(StandardUnsecuredJoin) for V
    //    claiming a brand-new short 0x5555.
    let upd_unsec = UpdateDeviceCommand {
        device_ieee: VICTIM_IEEE,
        device_short: SPOOF_NEW_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let aps_a1 = build_unencrypted_aps_cmd(1, true, ApsDeliveryMode::Unicast, &upd_unsec.encode());
    let rx_a1 = build_nwk_data_spinel(
        ROUTER_A_SHORT,
        ROUTER_A_SHORT,
        COORD_SHORT,
        Some(ROUTER_A_IEEE),
        ROUTER_A_IEEE,
        10,
        0,
        &aps_a1,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_a1, T0 + 100_000),
        Ok(HostEvent::UpdateDevice {
            parent_short: ROUTER_A_SHORT,
            cmd: upd_unsec,
        })
    );
    // Victim V's verified TCLK, FCs, and short_to_ieee MUST remain completely untouched!
    assert_eq!(host.device_link_key(VICTIM_IEEE), VERIFIED_TCLK);
    assert!(host.has_verified_tclk(VICTIM_IEEE));
    assert_eq!(incoming_nwk_fc_of(&host, VICTIM_IEEE), Some(1000));
    assert_eq!(incoming_aps_fc_of(&host, VICTIM_IEEE), Some(200));
    assert_eq!(host.short_to_ieee(VICTIM_SHORT), Some(VICTIM_IEEE));
    assert_eq!(host.short_to_ieee(SPOOF_NEW_SHORT), None);

    // 2. Router B (unique key, APS-secured) sends spoofed Update-Device(TrustCenterRejoin) for V
    //    claiming colliding verified-TCLK short 0x4400 (owned by W)!
    let upd_collide = UpdateDeviceCommand {
        device_ieee: VICTIM_IEEE,
        device_short: DEVICE_W_SHORT,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let aps_b1 = encrypt_aps_cmd(
        1,
        true,
        ApsDeliveryMode::Unicast,
        10,
        ROUTER_B_IEEE,
        ZigbeeKeyType::DataKey,
        &ROUTER_B_TCLK,
        &upd_collide.encode(),
    );
    let rx_b1 = build_nwk_data_spinel(
        ROUTER_B_SHORT,
        ROUTER_B_SHORT,
        COORD_SHORT,
        Some(ROUTER_B_IEEE),
        ROUTER_B_IEEE,
        10,
        0,
        &aps_b1,
    );
    let _ = host
        .handle_spinel_rx(&rx_b1, T0 + 200_000)
        .expect("Update-Device handled");
    // W's binding and TCLK MUST remain untouched, and V's binding/TCLK/FCs untouched!
    assert_eq!(host.short_to_ieee(DEVICE_W_SHORT), Some(DEVICE_W_IEEE));
    assert_eq!(host.device_link_key(DEVICE_W_IEEE), DEVICE_W_TCLK);
    assert_eq!(host.short_to_ieee(VICTIM_SHORT), Some(VICTIM_IEEE));
    assert_eq!(host.device_link_key(VICTIM_IEEE), VERIFIED_TCLK);
    assert_eq!(incoming_nwk_fc_of(&host, VICTIM_IEEE), Some(1000));

    // 3. Attacker tries to exploit armed pending_tc_rejoin_fc_reset with a low-FC NWK-only Data frame
    //    for V (nwk_fc = 1 <= 1000) -> MUST be rejected as ReplayDetected!
    let spoof_zcl_aps = ApsHeader::unicast_ha(1, 1, 0x0006, 1, false).encode();
    let spoof_nwk = build_nwk_data_spinel(
        VICTIM_SHORT,
        VICTIM_SHORT,
        COORD_SHORT,
        Some(VICTIM_IEEE),
        VICTIM_IEEE,
        1,
        0,
        &spoof_zcl_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&spoof_nwk, T0 + 300_000),
        Err(HostError::Nwk(NwkError::ReplayDetected)),
        "NWK-only data frame must NOT re-anchor deferred incoming_nwk_fc"
    );
    assert_eq!(incoming_nwk_fc_of(&host, VICTIM_IEEE), Some(1000));

    // 4. Spoofed Update-Device(DeviceLeft) for V from wrong parent (Router A != Router B) -> Ignored!
    let upd_left_wrong_parent = UpdateDeviceCommand {
        device_ieee: VICTIM_IEEE,
        device_short: VICTIM_SHORT,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let aps_a2 = build_unencrypted_aps_cmd(
        2,
        true,
        ApsDeliveryMode::Unicast,
        &upd_left_wrong_parent.encode(),
    );
    let rx_a2 = build_nwk_data_spinel(
        ROUTER_A_SHORT,
        ROUTER_A_SHORT,
        COORD_SHORT,
        Some(ROUTER_A_IEEE),
        ROUTER_A_IEEE,
        11,
        0,
        &aps_a2,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_a2, T0 + 400_000),
        Ok(HostEvent::IgnoredMacFrame(FrameType::Data)),
        "DeviceLeft from wrong parent router must be ignored for verified-TCLK child"
    );
    assert!(host.source_routes().get_relays(VICTIM_SHORT).is_some());

    // 5. Spoofed Update-Device(DeviceLeft) for V from Router B with wrong short -> Ignored!
    let upd_left_wrong_short = UpdateDeviceCommand {
        device_ieee: VICTIM_IEEE,
        device_short: SPOOF_NEW_SHORT,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let aps_b2 = encrypt_aps_cmd(
        2,
        true,
        ApsDeliveryMode::Unicast,
        11,
        ROUTER_B_IEEE,
        ZigbeeKeyType::DataKey,
        &ROUTER_B_TCLK,
        &upd_left_wrong_short.encode(),
    );
    let rx_b2 = build_nwk_data_spinel(
        ROUTER_B_SHORT,
        ROUTER_B_SHORT,
        COORD_SHORT,
        Some(ROUTER_B_IEEE),
        ROUTER_B_IEEE,
        11,
        0,
        &aps_b2,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_b2, T0 + 500_000),
        Ok(HostEvent::IgnoredMacFrame(FrameType::Data)),
        "DeviceLeft with wrong short addr must be ignored for verified-TCLK child"
    );
    assert!(host.source_routes().get_relays(VICTIM_SHORT).is_some());

    // 6. Legitimate Update-Device(DeviceLeft) from Router B with V's real short:
    //    clears transient source route, but PRESERVES V's verified TCLK!
    let upd_left_real = UpdateDeviceCommand {
        device_ieee: VICTIM_IEEE,
        device_short: VICTIM_SHORT,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let aps_b3 = encrypt_aps_cmd(
        3,
        true,
        ApsDeliveryMode::Unicast,
        12,
        ROUTER_B_IEEE,
        ZigbeeKeyType::DataKey,
        &ROUTER_B_TCLK,
        &upd_left_real.encode(),
    );
    let rx_b3 = build_nwk_data_spinel(
        ROUTER_B_SHORT,
        ROUTER_B_SHORT,
        COORD_SHORT,
        Some(ROUTER_B_IEEE),
        ROUTER_B_IEEE,
        12,
        0,
        &aps_b3,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_b3, T0 + 600_000),
        Ok(HostEvent::DeviceLeft {
            short_addr: VICTIM_SHORT,
            ieee: VICTIM_IEEE,
            rejoin: false,
        })
    );
    assert_eq!(host.source_routes().get_relays(VICTIM_SHORT), None);
    assert_eq!(
        host.device_link_key(VICTIM_IEEE),
        VERIFIED_TCLK,
        "Third-party Update-Device(DeviceLeft) must preserve verified TCLK"
    );
    assert!(host.has_verified_tclk(VICTIM_IEEE));
}

/// `05-3474-23` §4.4.11.2 / §4.7.3:
/// Deferred multi-hop TC-rejoin short-address promotion, parent roaming cleanup for a direct
/// sleepy SED moving behind a router, 30 s TTL expiry rejection, and out-of-order `Verify-Key`
/// vs `Update-Device`.
#[test]
fn deferred_tc_rejoin_promotion_ttl_expiry_out_of_order_and_roaming_sed() {
    const ROUTER_B_SHORT: u16 = 0x2200;
    const ROUTER_B_IEEE: u64 = 0x0015_8D00_BBBB_2200;
    const SED_OLD_SHORT: u16 = 0x3001;
    const SED_NEW_SHORT: u16 = 0x6001;
    const SED_IEEE: u64 = 0x0015_8D00_EEEE_3001;

    const SED2_OLD_SHORT: u16 = 0x3002;
    const SED2_NEW_SHORT: u16 = 0x6002;
    const SED2_IEEE: u64 = 0x0015_8D00_EEEE_3002;

    const SED3_SHORT: u16 = 0x6003;
    const SED3_IEEE: u64 = 0x0015_8D00_EEEE_3003;
    const T0: u64 = 10_000_000;

    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 4;
    cfg.tclk_rng_seed = Some(TCLK_RNG_SEED);
    let mut host = ZigbeeHost::new(cfg);
    host.sync_clock(T0);

    host.import_backup_device(ROUTER_B_SHORT, ROUTER_B_IEEE, Some(ROUTER_B_TCLK));
    host.import_backup_device(SED_OLD_SHORT, SED_IEEE, Some(SED_TCLK));
    assert!(host.mark_backup_end_device(SED_OLD_SHORT, false));
    assert!(host.is_sleepy_direct_neighbor(SED_OLD_SHORT));
    host.restore_incoming_frame_counters(&[(SED_IEEE, 500)]);
    host.restore_incoming_aps_frame_counters(&[(SED_IEEE, 50)]);

    // --- Subtest A: Deferred promotion + direct-child roaming cleanup ---
    let upd_rejoin = UpdateDeviceCommand {
        device_ieee: SED_IEEE,
        device_short: SED_NEW_SHORT,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let aps_upd = encrypt_aps_cmd(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        ROUTER_B_IEEE,
        ZigbeeKeyType::DataKey,
        &ROUTER_B_TCLK,
        &upd_rejoin.encode(),
    );
    let rx_upd = build_nwk_data_spinel(
        ROUTER_B_SHORT,
        ROUTER_B_SHORT,
        COORD_SHORT,
        Some(ROUTER_B_IEEE),
        ROUTER_B_IEEE,
        10,
        0,
        &aps_upd,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_upd, T0 + 100_000),
        Ok(HostEvent::UpdateDevice {
            parent_short: ROUTER_B_SHORT,
            cmd: upd_rejoin,
        })
    );
    // Before SED proves TCLK possession: old binding & sleepy direct child MUST remain intact.
    assert_eq!(host.short_to_ieee(SED_OLD_SHORT), Some(SED_IEEE));
    assert_eq!(host.short_to_ieee(SED_NEW_SHORT), None);
    assert!(host.is_sleepy_direct_neighbor(SED_OLD_SHORT));
    assert_eq!(incoming_nwk_fc_of(&host, SED_IEEE), Some(500));

    // Now SED proves TCLK possession by sending APS-secured Verify-Key from SED_NEW_SHORT
    // relayed via Router B (aps_fc = 51 > 50).
    let vk = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: SED_IEEE,
        initiator_hash: derive_key_verify_hash(&SED_TCLK),
    };
    let aps_vk = encrypt_aps_cmd(
        2,
        true,
        ApsDeliveryMode::Unicast,
        51,
        SED_IEEE,
        ZigbeeKeyType::DataKey,
        &SED_TCLK,
        &vk.encode(),
    );
    let rx_vk = build_nwk_data_spinel(
        ROUTER_B_SHORT, // 1-hop MAC relay = Router B
        SED_NEW_SHORT,  // NWK originator = SED's new short addr
        COORD_SHORT,
        Some(SED_IEEE),
        ROUTER_B_IEEE, // NWK aux src = relaying Router B
        11,
        0,
        &aps_vk,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_vk, T0 + 200_000),
        Ok(HostEvent::TclkVerified {
            device_ieee: SED_IEEE
        })
    );
    // Deferred short-addr promotion + direct-child roaming cleanup + fallback route + NWK FC reset!
    assert_eq!(host.short_to_ieee(SED_NEW_SHORT), Some(SED_IEEE));
    assert_eq!(host.ieee_to_short(SED_IEEE), Some(SED_NEW_SHORT));
    assert_eq!(host.short_to_ieee(SED_OLD_SHORT), None);
    assert!(
        !host.is_sleepy_direct_neighbor(SED_OLD_SHORT),
        "roamed direct sleepy child must be removed from old sleepy neighbor slot"
    );
    assert_eq!(
        host.source_routes().get_relays(SED_NEW_SHORT),
        Some(&[ROUTER_B_SHORT][..])
    );
    assert_eq!(
        incoming_nwk_fc_of(&host, SED_IEEE),
        None,
        "relayed verified APS command must complete deferred NWK FC reset"
    );

    // --- Subtest B: TTL expiry (> 30s) blocks deferred short-addr promotion ---
    host.import_backup_device(SED2_OLD_SHORT, SED2_IEEE, Some(DEVICE_W_TCLK));
    host.restore_incoming_aps_frame_counters(&[(SED2_IEEE, 10)]);
    let upd_rejoin2 = UpdateDeviceCommand {
        device_ieee: SED2_IEEE,
        device_short: SED2_NEW_SHORT,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let aps_upd2 = encrypt_aps_cmd(
        3,
        true,
        ApsDeliveryMode::Unicast,
        2,
        ROUTER_B_IEEE,
        ZigbeeKeyType::DataKey,
        &ROUTER_B_TCLK,
        &upd_rejoin2.encode(),
    );
    let rx_upd2 = build_nwk_data_spinel(
        ROUTER_B_SHORT,
        ROUTER_B_SHORT,
        COORD_SHORT,
        Some(ROUTER_B_IEEE),
        ROUTER_B_IEEE,
        12,
        0,
        &aps_upd2,
    );
    let _ = host
        .handle_spinel_rx(&rx_upd2, T0 + 300_000)
        .expect("Update-Device SED2");

    // Wait 35 seconds (> 30s PENDING_TC_REJOIN_FC_RESET_TTL_US), then SED2 sends APS-secured Verify-Key.
    let t_expired = T0 + 35_300_000;
    let vk2 = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: SED2_IEEE,
        initiator_hash: derive_key_verify_hash(&DEVICE_W_TCLK),
    };
    let aps_vk2 = encrypt_aps_cmd(
        4,
        true,
        ApsDeliveryMode::Unicast,
        11,
        SED2_IEEE,
        ZigbeeKeyType::DataKey,
        &DEVICE_W_TCLK,
        &vk2.encode(),
    );
    let rx_vk2 = build_nwk_data_spinel(
        ROUTER_B_SHORT,
        SED2_NEW_SHORT,
        COORD_SHORT,
        Some(SED2_IEEE),
        ROUTER_B_IEEE,
        13,
        0,
        &aps_vk2,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_vk2, t_expired),
        Ok(HostEvent::TclkVerified {
            device_ieee: SED2_IEEE
        })
    );
    assert_eq!(
        host.short_to_ieee(SED2_NEW_SHORT),
        None,
        "expired (>30s) pending_tc_rejoin_fc_reset MUST NOT promote new short addr"
    );
    assert_eq!(host.short_to_ieee(SED2_OLD_SHORT), Some(SED2_IEEE));

    // --- Subtest C: Out-of-order Verify-Key before Update-Device ---
    host.sync_clock(t_expired);
    host.register_pending_tclk(SED3_IEEE, PENDING_TCLK);
    let vk3 = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: SED3_IEEE,
        initiator_hash: derive_key_verify_hash(&PENDING_TCLK),
    };
    let aps_vk3 = build_unencrypted_aps_cmd(5, true, ApsDeliveryMode::Unicast, &vk3.encode());
    let rx_vk3 = build_nwk_data_spinel(
        ROUTER_B_SHORT,
        SED3_SHORT,
        COORD_SHORT,
        Some(SED3_IEEE),
        ROUTER_B_IEEE,
        14,
        0,
        &aps_vk3,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_vk3, t_expired + 100_000),
        Ok(HostEvent::TclkVerified {
            device_ieee: SED3_IEEE
        })
    );
    assert_eq!(host.device_link_key(SED3_IEEE), PENDING_TCLK);

    // Late Update-Device(TrustCenterRejoin) arrives afterwards: verified TCLK stays intact.
    let upd_late = UpdateDeviceCommand {
        device_ieee: SED3_IEEE,
        device_short: SED3_SHORT,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let aps_upd3 = encrypt_aps_cmd(
        6,
        true,
        ApsDeliveryMode::Unicast,
        3,
        ROUTER_B_IEEE,
        ZigbeeKeyType::DataKey,
        &ROUTER_B_TCLK,
        &upd_late.encode(),
    );
    let rx_upd3 = build_nwk_data_spinel(
        ROUTER_B_SHORT,
        ROUTER_B_SHORT,
        COORD_SHORT,
        Some(ROUTER_B_IEEE),
        ROUTER_B_IEEE,
        15,
        0,
        &aps_upd3,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_upd3, t_expired + 200_000),
        Ok(HostEvent::UpdateDevice {
            parent_short: ROUTER_B_SHORT,
            cmd: upd_late,
        })
    );
    assert_eq!(host.device_link_key(SED3_IEEE), PENDING_TCLK);
    assert!(host.has_verified_tclk(SED3_IEEE));
}

// ============================================================================
// AREA 3: Cross-Layer Security Downgrade & Spoofing Mutator + Zero-Side-Effect Oracle
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct HostSecurityOracle {
    nwk_fcs: Vec<(u64, u32)>,
    aps_fcs: Vec<(u64, u32)>,
    victim_key: [u8; 16],
    router_b_key: [u8; 16],
    short_a: Option<u64>,
    short_b: Option<u64>,
    short_v: Option<u64>,
    short_fake: Option<u64>,
    verified_count: usize,
}

fn capture_oracle(
    host: &ZigbeeHost,
    router_a_short: u16,
    router_b_short: u16,
    router_b_ieee: u64,
    victim_short: u16,
    victim_ieee: u64,
    fake_short: u16,
) -> HostSecurityOracle {
    let mut nwk_fcs = host.export_incoming_frame_counters();
    nwk_fcs.sort_unstable();
    let mut aps_fcs = host.export_incoming_aps_frame_counters();
    aps_fcs.sort_unstable();
    HostSecurityOracle {
        nwk_fcs,
        aps_fcs,
        victim_key: host.device_link_key(victim_ieee),
        router_b_key: host.device_link_key(router_b_ieee),
        short_a: host.short_to_ieee(router_a_short),
        short_b: host.short_to_ieee(router_b_short),
        short_v: host.short_to_ieee(victim_short),
        short_fake: host.short_to_ieee(fake_short),
        verified_count: host.verified_link_key_count(),
    }
}

/// `05-3474-23` Table 4-7 & §4.3–§4.5:
/// Systematic cross-layer security downgrade & spoofing mutator with Zero-Side-Effect Oracle.
#[test]
fn cross_layer_security_downgrade_mutator_zero_side_effect_oracle() {
    const ROUTER_A_SHORT: u16 = 0x1100;
    const ROUTER_A_IEEE: u64 = 0x0015_8D00_1111_1100;
    const ROUTER_B_SHORT: u16 = 0x2200;
    const ROUTER_B_IEEE: u64 = 0x0015_8D00_2222_2200;
    const VICTIM_SHORT: u16 = 0x3300;
    const VICTIM_IEEE: u64 = 0x0015_8D00_3333_3300;
    const FAKE_SHORT: u16 = 0x7777;
    const FAKE_IEEE: u64 = 0x0015_8D00_7777_7777;
    const T0: u64 = 5_000_000;

    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL));
    host.permit_join(120, T0);
    host.import_backup_device(ROUTER_A_SHORT, ROUTER_A_IEEE, None);
    host.import_backup_device(ROUTER_B_SHORT, ROUTER_B_IEEE, Some(ROUTER_B_TCLK));
    host.import_backup_device(VICTIM_SHORT, VICTIM_IEEE, Some(VERIFIED_TCLK));
    host.restore_incoming_frame_counters(&[
        (ROUTER_A_IEEE, 50),
        (ROUTER_B_IEEE, 100),
        (VICTIM_IEEE, 200),
    ]);
    host.restore_incoming_aps_frame_counters(&[
        (ROUTER_A_IEEE, 10),
        (ROUTER_B_IEEE, 20),
        (VICTIM_IEEE, 30),
    ]);

    let snap_full = |host: &ZigbeeHost| {
        capture_oracle(
            host,
            ROUTER_A_SHORT,
            ROUTER_B_SHORT,
            ROUTER_B_IEEE,
            VICTIM_SHORT,
            VICTIM_IEEE,
            FAKE_SHORT,
        )
    };

    // --- Group A: Pre-NWK-accept mutations (100% Zero-Side-Effect including NWK FCs) ---
    let baseline = snap_full(&host);

    // A1: Wrong PAN ID at MAC layer -> IgnoredMacFrame.
    let valid_aps = build_unencrypted_aps_cmd(1, false, ApsDeliveryMode::Unicast, &[0xEE]);
    let mut fcf_sec = NwkFrameControl::data_secured();
    fcf_sec.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf_sec,
        dst_addr: COORD_SHORT,
        src_addr: ROUTER_A_SHORT,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(ROUTER_A_IEEE),
        multicast_ctrl: None,
        source_route: None,
    };
    let nwk_enc = encrypt_nwk_frame(
        &nwk_hdr,
        &NwkAuxSecHeader::network_key(51, ROUTER_A_IEEE, 0),
        &valid_aps,
        &NWK_KEY,
    )
    .expect("NWK enc");
    let wrong_pan = build_mac_data_spinel(
        PAN_ID ^ 0x00FF,
        Addr::Short(COORD_SHORT),
        Addr::Short(ROUTER_A_SHORT),
        1,
        &nwk_enc,
    );
    assert_eq!(
        host.handle_spinel_rx(&wrong_pan, T0 + 10_000),
        Ok(HostEvent::IgnoredMacFrame(FrameType::Data))
    );
    assert_eq!(
        snap_full(&host),
        baseline,
        "A1 wrong PAN must have zero side effects"
    );

    // A2: Unsecured NWK Data frame -> SecurityNotEnabled.
    let mut fcf_unsec = NwkFrameControl::data_secured();
    fcf_unsec.security = false;
    let mut unsec_nwk = NwkHeader {
        frame_ctrl: fcf_unsec,
        dst_addr: COORD_SHORT,
        src_addr: ROUTER_A_SHORT,
        radius: 10,
        seq_num: 2,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    }
    .encode();
    unsec_nwk.extend_from_slice(&valid_aps);
    let unsec_data_rx = build_mac_data_spinel(
        PAN_ID,
        Addr::Short(COORD_SHORT),
        Addr::Short(ROUTER_A_SHORT),
        2,
        &unsec_nwk,
    );
    assert_eq!(
        host.handle_spinel_rx(&unsec_data_rx, T0 + 20_000),
        Err(HostError::Nwk(NwkError::SecurityNotEnabled))
    );
    assert_eq!(
        snap_full(&host),
        baseline,
        "A2 unsecured NWK Data must have zero side effects"
    );

    // A3: Unsecured NWK Command (non-Rejoin, e.g. NWK Leave) -> SecurityNotEnabled.
    let mut fcf_cmd_unsec = NwkFrameControl::command_secured();
    fcf_cmd_unsec.security = false;
    let mut unsec_leave = NwkHeader {
        frame_ctrl: fcf_cmd_unsec,
        dst_addr: COORD_SHORT,
        src_addr: VICTIM_SHORT,
        radius: 1,
        seq_num: 3,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    }
    .encode();
    unsec_leave.extend_from_slice(&build_leave_cmd(&LeaveCmd {
        remove_children: false,
        request: false,
        rejoin: false,
    }));
    let unsec_leave_rx = build_mac_data_spinel(
        PAN_ID,
        Addr::Short(COORD_SHORT),
        Addr::Short(VICTIM_SHORT),
        3,
        &unsec_leave,
    );
    assert_eq!(
        host.handle_spinel_rx(&unsec_leave_rx, T0 + 30_000),
        Err(HostError::Nwk(NwkError::SecurityNotEnabled))
    );
    assert_eq!(
        snap_full(&host),
        baseline,
        "A3 unsecured NWK Leave must have zero side effects"
    );

    // A4: NWK Aux KeyId confusion (DataKey / KeyTransportKey / KeyLoadKey on NWK layer).
    for bad_kt in [
        ZigbeeKeyType::DataKey,
        ZigbeeKeyType::KeyTransportKey,
        ZigbeeKeyType::KeyLoadKey,
    ] {
        let aux_bad = NwkAuxSecHeader {
            key_type: bad_kt,
            extended_nonce: true,
            sec_ctrl_upper: 0,
            frame_counter: 52,
            source_ieee: Some(ROUTER_A_IEEE),
            key_seq_num: None,
        };
        let bad_nwk = encrypt_nwk_frame(&nwk_hdr, &aux_bad, &valid_aps, &NWK_KEY).expect("enc");
        let rx = build_mac_data_spinel(
            PAN_ID,
            Addr::Short(COORD_SHORT),
            Addr::Short(ROUTER_A_SHORT),
            4,
            &bad_nwk,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx, T0 + 40_000),
            Err(HostError::Nwk(NwkError::InvalidKeyType(bad_kt as u8))),
            "A4 NWK KeyId confusion ({bad_kt:?}) must fail InvalidKeyType"
        );
        assert_eq!(
            snap_full(&host),
            baseline,
            "A4 NWK KeyId confusion must have zero side effects"
        );
    }

    // A5: NWK Aux wrong key_seq_num -> InvalidKeySeqNum.
    let bad_seq_rx = build_nwk_data_spinel(
        ROUTER_A_SHORT,
        ROUTER_A_SHORT,
        COORD_SHORT,
        Some(ROUTER_A_IEEE),
        ROUTER_A_IEEE,
        53,
        1, // wrong key_seq_num
        &valid_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&bad_seq_rx, T0 + 50_000),
        Err(HostError::Nwk(NwkError::InvalidKeySeqNum(1)))
    );
    assert_eq!(
        snap_full(&host),
        baseline,
        "A5 wrong NWK key_seq_num must have zero side effects"
    );

    // A6: Tampered NWK MIC -> AuthFailed.
    let mut tampered_nwk = nwk_enc.clone();
    *tampered_nwk.last_mut().unwrap() ^= 0x01;
    let tampered_nwk_rx = build_mac_data_spinel(
        PAN_ID,
        Addr::Short(COORD_SHORT),
        Addr::Short(ROUTER_A_SHORT),
        6,
        &tampered_nwk,
    );
    assert_eq!(
        host.handle_spinel_rx(&tampered_nwk_rx, T0 + 60_000),
        Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)))
    );
    assert_eq!(
        snap_full(&host),
        baseline,
        "A6 tampered NWK MIC must have zero side effects"
    );

    // --- Group B: Post-NWK-decrypt / APS-layer downgrade & spoofing mutations ---
    // Track Router B / Router A / Victim NWK FCs independently; assert Victim's NWK FC,
    // ALL APS FCs, ALL link keys, and ALL short_to_ieee bindings stay 100% invariant!
    let mut nwk_fc_a = 51u32;
    let mut nwk_fc_b = 101u32;
    let mut nwk_fc_v = 201u32;

    let assert_aps_security_invariants = |host: &ZigbeeHost, label: &str| {
        assert_eq!(
            host.device_link_key(VICTIM_IEEE),
            VERIFIED_TCLK,
            "{label}: victim TCLK mutated"
        );
        assert_eq!(
            host.device_link_key(ROUTER_B_IEEE),
            ROUTER_B_TCLK,
            "{label}: router B TCLK mutated"
        );
        assert_eq!(
            host.short_to_ieee(VICTIM_SHORT),
            Some(VICTIM_IEEE),
            "{label}: victim short_to_ieee mutated"
        );
        assert_eq!(
            host.short_to_ieee(ROUTER_B_SHORT),
            Some(ROUTER_B_IEEE),
            "{label}: router B short_to_ieee mutated"
        );
        assert_eq!(
            host.short_to_ieee(FAKE_SHORT),
            None,
            "{label}: fake short unexpectedly bound"
        );
        assert_eq!(
            incoming_aps_fc_of(host, VICTIM_IEEE),
            Some(30),
            "{label}: victim incoming_aps_fc mutated"
        );
        assert_eq!(
            incoming_aps_fc_of(host, ROUTER_B_IEEE),
            Some(20),
            "{label}: router B incoming_aps_fc mutated"
        );
        assert_eq!(
            incoming_aps_fc_of(host, ROUTER_A_IEEE),
            Some(10),
            "{label}: router A incoming_aps_fc mutated"
        );
    };

    // B1: `nwk.src_ieee != short_to_ieee[nwk.src_addr]` / `nwk.src_ieee != aux.src_ieee` spoofing:
    //     Router A sends frame with `nwk.src_addr = VICTIM_SHORT`, `nwk.src_ieee = Some(ROUTER_A_IEEE)`.
    let spoof_src_rx = build_nwk_data_spinel(
        ROUTER_A_SHORT,
        VICTIM_SHORT,
        COORD_SHORT,
        Some(ROUTER_A_IEEE),
        ROUTER_A_IEEE,
        nwk_fc_a,
        0,
        &valid_aps,
    );
    nwk_fc_a += 1;
    assert_eq!(
        host.handle_spinel_rx(&spoof_src_rx, T0 + 100_000),
        Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed))),
        "B1 nwk.src_ieee != bound short_to_ieee must fail AuthFailed"
    );
    assert_eq!(incoming_nwk_fc_of(&host, VICTIM_IEEE), Some(200));
    assert_aps_security_invariants(&host, "B1");

    // B2: APS security downgrade (`aps.security = false`) for unique-TCLK Router B on Update-Device.
    let upd_fake = UpdateDeviceCommand {
        device_ieee: FAKE_IEEE,
        device_short: FAKE_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let aps_downgrade =
        build_unencrypted_aps_cmd(10, true, ApsDeliveryMode::Unicast, &upd_fake.encode());
    let rx_b2 = build_nwk_data_spinel(
        ROUTER_B_SHORT,
        ROUTER_B_SHORT,
        COORD_SHORT,
        Some(ROUTER_B_IEEE),
        ROUTER_B_IEEE,
        nwk_fc_b,
        0,
        &aps_downgrade,
    );
    nwk_fc_b += 1;
    assert_eq!(
        host.handle_spinel_rx(&rx_b2, T0 + 110_000),
        Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled)),
        "B2 aps.security=false for unique-TCLK router must fail SecurityNotEnabled"
    );
    assert_aps_security_invariants(&host, "B2");

    // B3: APS security downgrade (`aps.security = false`) on Request-Key.
    let rk_unsec = build_unencrypted_aps_cmd(
        11,
        true,
        ApsDeliveryMode::Unicast,
        &RequestKeyCommand {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            partner_ieee: None,
        }
        .encode(),
    );
    let rx_b3 = build_nwk_data_spinel(
        VICTIM_SHORT,
        VICTIM_SHORT,
        COORD_SHORT,
        Some(VICTIM_IEEE),
        VICTIM_IEEE,
        nwk_fc_v,
        0,
        &rk_unsec,
    );
    nwk_fc_v += 1;
    assert_eq!(
        host.handle_spinel_rx(&rx_b3, T0 + 120_000),
        Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled)),
        "B3 aps.security=false on Request-Key must fail SecurityNotEnabled"
    );
    assert_aps_security_invariants(&host, "B3");

    // B4: APS Aux KeyId confusion (NetworkKey / KeyTransportKey / KeyLoadKey instead of DataKey).
    for bad_kt in [
        ZigbeeKeyType::NetworkKey,
        ZigbeeKeyType::KeyTransportKey,
        ZigbeeKeyType::KeyLoadKey,
    ] {
        let aps_bad_kt = encrypt_aps_cmd(
            12,
            true,
            ApsDeliveryMode::Unicast,
            21,
            ROUTER_B_IEEE,
            bad_kt,
            &ROUTER_B_TCLK,
            &upd_fake.encode(),
        );
        let rx_b4 = build_nwk_data_spinel(
            ROUTER_B_SHORT,
            ROUTER_B_SHORT,
            COORD_SHORT,
            Some(ROUTER_B_IEEE),
            ROUTER_B_IEEE,
            nwk_fc_b,
            0,
            &aps_bad_kt,
        );
        nwk_fc_b += 1;
        assert_eq!(
            host.handle_spinel_rx(&rx_b4, T0 + 130_000),
            Err(HostError::ApsZcl(ApsZclError::Nwk(
                NwkError::InvalidKeyType(bad_kt as u8)
            ))),
            "B4 APS Aux KeyId confusion ({bad_kt:?}) must fail InvalidKeyType"
        );
        assert_aps_security_invariants(&host, "B4");
    }

    // B5: Non-unicast APS commands (Broadcast delivery mode / Broadcast NWK dst) for
    //     Update-Device, Request-Key, and Verify-Key.
    let bcast_upd =
        build_unencrypted_aps_cmd(13, false, ApsDeliveryMode::Broadcast, &upd_fake.encode());
    let rx_b5a = build_nwk_data_spinel(
        ROUTER_A_SHORT,
        ROUTER_A_SHORT,
        0xFFFC,
        Some(ROUTER_A_IEEE),
        ROUTER_A_IEEE,
        nwk_fc_a,
        0,
        &bcast_upd,
    );
    nwk_fc_a += 1;
    assert_eq!(
        host.handle_spinel_rx(&rx_b5a, T0 + 140_000),
        Err(HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(
            ApsDeliveryMode::Broadcast as u8
        ))),
        "B5a broadcast Update-Device must fail InvalidDeliveryMode"
    );
    assert_aps_security_invariants(&host, "B5a");

    let bcast_vk = build_unencrypted_aps_cmd(
        14,
        false,
        ApsDeliveryMode::Broadcast,
        &VerifyKeyCommand {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            src_ieee: VICTIM_IEEE,
            initiator_hash: derive_key_verify_hash(&VERIFIED_TCLK),
        }
        .encode(),
    );
    let rx_b5b = build_nwk_data_spinel(
        VICTIM_SHORT,
        VICTIM_SHORT,
        0xFFFC,
        Some(VICTIM_IEEE),
        VICTIM_IEEE,
        nwk_fc_v,
        0,
        &bcast_vk,
    );
    nwk_fc_v += 1;
    assert_eq!(
        host.handle_spinel_rx(&rx_b5b, T0 + 150_000),
        Err(HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(
            ApsDeliveryMode::Broadcast as u8
        ))),
        "B5b broadcast Verify-Key must fail InvalidDeliveryMode"
    );
    assert_aps_security_invariants(&host, "B5b");

    // B6: `Tunnel-Data` (0x0E) wrapping non-`Transport-Key` (e.g., `Remove-Device` / `Update-Device`)
    //     sent to TC -> must NOT unwrap or execute inner command (returns IgnoredMacFrame).
    let inner_remove = build_remove_device_aps(
        &RemoveDeviceCommand {
            target_ieee: VICTIM_IEEE,
        },
        15,
        1,
        ROUTER_A_IEEE,
        &ZIGBEE_ALLIANCE_09_KEY,
    )
    .expect("remove cmd");
    let tunnel_payload = build_aps_tunnel_data(COORD_IEEE, &inner_remove);
    assert_eq!(tunnel_payload[0], APS_CMD_TUNNEL_DATA);
    let outer_tunnel =
        build_unencrypted_aps_cmd(16, false, ApsDeliveryMode::Unicast, &tunnel_payload);
    let rx_b6 = build_nwk_data_spinel(
        ROUTER_A_SHORT,
        ROUTER_A_SHORT,
        COORD_SHORT,
        Some(ROUTER_A_IEEE),
        ROUTER_A_IEEE,
        nwk_fc_a,
        0,
        &outer_tunnel,
    );
    let _ = nwk_fc_a;
    assert_eq!(
        host.handle_spinel_rx(&rx_b6, T0 + 160_000),
        Ok(HostEvent::IgnoredMacFrame(FrameType::Data)),
        "B6 Tunnel-Data wrapping non-Transport-Key must be ignored with zero side effects"
    );
    assert_aps_security_invariants(&host, "B6");

    // B7: Tampered APS MIC -> AuthFailed with zero APS FC / device side effects.
    let mut tampered_aps = encrypt_aps_cmd(
        17,
        true,
        ApsDeliveryMode::Unicast,
        31,
        VICTIM_IEEE,
        ZigbeeKeyType::DataKey,
        &VERIFIED_TCLK,
        &upd_fake.encode(),
    );
    *tampered_aps.last_mut().unwrap() ^= 0x80;
    let rx_b7 = build_nwk_data_spinel(
        VICTIM_SHORT,
        VICTIM_SHORT,
        COORD_SHORT,
        Some(VICTIM_IEEE),
        VICTIM_IEEE,
        nwk_fc_v,
        0,
        &tampered_aps,
    );
    let _ = nwk_fc_v;
    assert_eq!(
        host.handle_spinel_rx(&rx_b7, T0 + 170_000),
        Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed))),
        "B7 tampered APS MIC must fail AuthFailed"
    );
    assert_aps_security_invariants(&host, "B7");
}

/// `05-3474-23` §4.3.1.2 / §4.4.1.2 & `14-0563-19` §A.1.5.4:
/// Output buffers MUST be scrubbed to zero on CCM* authentication failure across NWK, APS, and GP.
#[test]
fn ccm_star_tamper_output_buffer_scrubbing_nwk_aps_gp() {
    // 1. NWK layer (`decrypt_nwk_frame_into`)
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: COORD_SHORT,
        src_addr: 0x1234,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(0x0015_8D00_0000_1234),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(42, 0x0015_8D00_0000_1234, 0);
    let secret = b"SUPER_SECRET_NWK_PLAINTEXT";
    let mut enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, secret, &NWK_KEY).expect("NWK enc");
    *enc_nwk.last_mut().unwrap() ^= 0x01; // tamper MIC
    let nwk_cipher = Aes128::new(&NWK_KEY);
    let mut nwk_out = [0xAAu8; MAX_PSDU_LEN];
    assert_eq!(
        decrypt_nwk_frame_into(&enc_nwk, &nwk_cipher, None, &mut nwk_out),
        Err(NwkError::Crypto(CcmError::AuthFailed))
    );
    assert!(
        nwk_out[..secret.len()].iter().all(|&b| b == 0),
        "decrypt_nwk_frame_into must zeroize output plaintext slice on CCM* AuthFailed"
    );

    // 2. APS layer (`decrypt_aps_command_payload_into`)
    let aps_secret = b"SUPER_SECRET_APS_CMD_DATA";
    let mut enc_aps = encrypt_aps_cmd(
        7,
        false,
        ApsDeliveryMode::Unicast,
        99,
        0x0015_8D00_0000_1234,
        ZigbeeKeyType::DataKey,
        &VERIFIED_TCLK,
        aps_secret,
    );
    let (_aps_hdr, aps_hdr_len) = ApsHeader::parse(&enc_aps).expect("APS hdr");
    *enc_aps.last_mut().unwrap() ^= 0x01; // tamper MIC
    let mut aps_out = [0xBBu8; 64];
    assert_eq!(
        decrypt_aps_command_payload_into(&enc_aps, aps_hdr_len, &VERIFIED_TCLK, None, &mut aps_out),
        Err(ApsZclError::Crypto(CcmError::AuthFailed))
    );
    assert!(
        aps_out[..aps_secret.len()].iter().all(|&b| b == 0),
        "decrypt_aps_command_payload_into must zeroize output plaintext slice on CCM* AuthFailed"
    );

    // 3. Green Power layer (`decrypt_gp_frame_into` SecLevel 2 & SecLevel 3)
    for sec_level in [
        GpSecurityLevel::Full4ByteFc4ByteMic,
        GpSecurityLevel::Encrypted4ByteFc4ByteMic,
    ] {
        let gp_frame = GpFrame {
            nwk_fcf: 0,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::SrcId,
            security_level: sec_level,
            security_key: true,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: Some(0x1122_3344),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: Some(77),
            payload_offset: 0,
            command_id: 0x20,
            command_payload: b"GP_SECRET_PAYLOAD",
            mic: None,
        };
        let mut wire = [0u8; 128];
        let wire_len = encrypt_gp_frame_into(&gp_frame, &VERIFIED_TCLK, &mut wire).expect("GP enc");
        wire[wire_len - 1] ^= 0x01; // tamper MIC
        let parsed = parse_gp_frame(&wire[..wire_len], None).expect("GP parse");
        let mut gp_out = [0xCCu8; 64];
        assert_eq!(
            decrypt_gp_frame_into(&wire[..wire_len], &parsed, &VERIFIED_TCLK, &mut gp_out),
            Err(GpError::Crypto(CcmError::AuthFailed))
        );
        let body_len = 1 + gp_frame.command_payload.len();
        assert!(
            gp_out[..body_len].iter().all(|&b| b == 0),
            "decrypt_gp_frame_into ({sec_level:?}) must zeroize output slice on CCM* AuthFailed"
        );
    }
}

// ============================================================================
// AREA 4: Install-Code Join-Storm Simulator & 4-Quadrant GP Security / Wildcard EP
// ============================================================================

/// `13-0402-13` §10.1–10.3:
/// Fill `pending_tclk_keys` (64 slots) and `pending_tclk_cmd_retries` (4 slots) with
/// unprioritized joiners while an install-code device joins via a router; assert
/// preemption of unprioritized slots + full end-to-end TCLK completion!
#[test]
fn install_code_join_storm_preemption_and_full_tclk_completion() {
    const T0: u64 = 1_000_000;
    const IC_ROUTER_SHORT: u16 = 0x1500;
    const IC_ROUTER_IEEE: u64 = 0x0015_8D00_5500_1500;
    const IC_DEV_SHORT: u16 = 0x4500;
    const IC_DEV_IEEE: u64 = 0x0015_8D00_5500_4500;

    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.tclk_rng_seed = Some(TCLK_RNG_SEED);
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(254, T0);
    host.import_backup_device(IC_ROUTER_SHORT, IC_ROUTER_IEEE, Some(ROUTER_B_TCLK));

    // Register an install code (with valid CRC-16) for IC_DEV_IEEE.
    let ic_raw = make_install_code_with_crc([
        0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16, 0xD5,
        0x05,
    ]);
    let expected_ic_key = derive_install_code_link_key(&ic_raw).expect("valid IC");
    let registered_ic_key = host
        .register_install_code(IC_DEV_IEEE, &ic_raw)
        .expect("register IC");
    assert_eq!(*registered_ic_key, expected_ic_key);

    // Storm: saturate pending_tclk_keys (64 slots) & pending_tclk_cmd_retries (4 slots)
    // with unprioritized well-known-key Request-Key joiners spaced across seconds so
    // UNASSOC_REQ_KEY_MAX_PER_SEC (8/s) lets all 64 fill the table!
    let mut t = T0;
    for i in 0..64u16 {
        if i % 8 == 0 && i > 0 {
            t += 1_100_000; // advance past 1 s window
            let _ = host.tick(t);
        }
        let flood_short = 0x7000 + i;
        let flood_ieee = 0x0015_8D00_F000_0000 + u64::from(i);
        let rk_aps = encrypt_aps_cmd(
            (i & 0xFF) as u8,
            true,
            ApsDeliveryMode::Unicast,
            1,
            flood_ieee,
            ZigbeeKeyType::DataKey,
            &ZIGBEE_ALLIANCE_09_KEY,
            &RequestKeyCommand {
                key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
                partner_ieee: None,
            }
            .encode(),
        );
        let rx = build_nwk_data_spinel(
            flood_short,
            flood_short,
            COORD_SHORT,
            Some(flood_ieee),
            flood_ieee,
            1,
            0,
            &rk_aps,
        );
        let ev = host.handle_spinel_rx(&rx, t).expect("unassoc storm req");
        assert_eq!(
            ev,
            HostEvent::TclkRequested {
                src_addr: flood_short,
                device_ieee: flood_ieee,
            }
        );
    }
    let _ = host.tick(t + 50_000);

    // Now the install-code device joins via IC_ROUTER_SHORT!
    t += 100_000;
    let upd = UpdateDeviceCommand {
        device_ieee: IC_DEV_IEEE,
        device_short: IC_DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let upd_aps = encrypt_aps_cmd(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        IC_ROUTER_IEEE,
        ZigbeeKeyType::DataKey,
        &ROUTER_B_TCLK,
        &upd.encode(),
    );
    let upd_rx = build_nwk_data_spinel(
        IC_ROUTER_SHORT,
        IC_ROUTER_SHORT,
        COORD_SHORT,
        Some(IC_ROUTER_IEEE),
        IC_ROUTER_IEEE,
        10,
        0,
        &upd_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&upd_rx, t),
        Ok(HostEvent::UpdateDevice {
            parent_short: IC_ROUTER_SHORT,
            cmd: upd,
        })
    );

    // Verify Tunnel-Data(Transport-Key(NWK)) is emitted and encrypted under expected_ic_key!
    let tx_after_upd = extract_stream_raw_psdus(&host.tick(t));
    let mut saw_ic_tunnel = false;
    for psdu in &tx_after_upd {
        let mac = parse_frame(psdu).expect("MAC");
        if let Ok(nwk) = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)) {
            if nwk.header.dst_addr == IC_ROUTER_SHORT {
                let (aps, hdr_len) = ApsHeader::parse(&nwk.payload).expect("APS");
                if aps.frame_type == ApsFrameType::Command && !aps.security {
                    if let Ok(tun) = parse_aps_tunnel_data(&nwk.payload[hdr_len..]) {
                        assert_eq!(tun.dst_ieee, IC_DEV_IEEE);
                        let (_inner_hdr, _fc, tk) = parse_transport_key_aps(
                            &tun.inner_aps_frame,
                            &expected_ic_key,
                            Some(COORD_IEEE),
                        )
                        .expect("Tunneled Transport-Key(NWK) must decrypt under install-code key");
                        assert_eq!(tk.network_key, NWK_KEY);
                        assert_eq!(tk.dst_ieee, IC_DEV_IEEE);
                        saw_ic_tunnel = true;
                    }
                }
            }
        }
    }
    assert!(
        saw_ic_tunnel,
        "Install-code joiner must receive Tunnel-Data(Transport-Key) encrypted under IC key"
    );

    // Install-code device sends Request-Key(TCLK) encrypted under expected_ic_key -> MUST preempt
    // unprioritized storm entries in pending_tclk_keys & pending_tclk_cmd_retries!
    t += 100_000;
    let rk_ic_aps = encrypt_aps_cmd(
        10,
        true,
        ApsDeliveryMode::Unicast,
        1,
        IC_DEV_IEEE,
        ZigbeeKeyType::DataKey,
        &expected_ic_key,
        &RequestKeyCommand {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            partner_ieee: None,
        }
        .encode(),
    );
    let rk_ic_rx = build_nwk_data_spinel(
        IC_ROUTER_SHORT,
        IC_DEV_SHORT,
        COORD_SHORT,
        Some(IC_DEV_IEEE),
        IC_ROUTER_IEEE,
        11,
        0,
        &rk_ic_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rk_ic_rx, t),
        Ok(HostEvent::TclkRequested {
            src_addr: IC_DEV_SHORT,
            device_ieee: IC_DEV_IEEE,
        })
    );

    // Recover new_tclk from emitted Transport-Key(TCLK) encrypted under expected_ic_key.
    let tx_after_rk = extract_stream_raw_psdus(&host.tick(t));
    let mut delivered_tclk: Option<[u8; 16]> = None;
    for psdu in &tx_after_rk {
        let mac = parse_frame(psdu).expect("MAC");
        if let Ok(nwk) = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)) {
            if nwk.header.dst_addr == IC_DEV_SHORT {
                if let Ok((_aps, _fc, tlk)) =
                    parse_transport_link_key_aps(&nwk.payload, &expected_ic_key, Some(COORD_IEEE))
                {
                    assert_eq!(tlk.dst_ieee, IC_DEV_IEEE);
                    delivered_tclk = Some(tlk.link_key);
                }
            }
        }
    }
    let new_tclk = delivered_tclk.expect("Transport-Key(TCLK) must be emitted under IC key");
    assert_ne!(new_tclk, expected_ic_key);
    assert_ne!(new_tclk, ZIGBEE_ALLIANCE_09_KEY);

    // Complete handshake with Verify-Key(HMAC(new_tclk, 0x03)).
    t += 100_000;
    let vk_ic = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: IC_DEV_IEEE,
        initiator_hash: derive_key_verify_hash(&new_tclk),
    };
    let vk_ic_aps = build_unencrypted_aps_cmd(11, true, ApsDeliveryMode::Unicast, &vk_ic.encode());
    let vk_ic_rx = build_nwk_data_spinel(
        IC_ROUTER_SHORT,
        IC_DEV_SHORT,
        COORD_SHORT,
        Some(IC_DEV_IEEE),
        IC_ROUTER_IEEE,
        12,
        0,
        &vk_ic_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&vk_ic_rx, t),
        Ok(HostEvent::TclkVerified {
            device_ieee: IC_DEV_IEEE
        })
    );
    assert!(host.has_verified_tclk(IC_DEV_IEEE));
    assert_eq!(host.device_link_key(IC_DEV_IEEE), new_tclk);

    // Confirm-Key(SUCCESS) must be APS-encrypted under new_tclk!
    let tx_after_vk = extract_stream_raw_psdus(&host.tick(t));
    let mut saw_confirm = false;
    for psdu in &tx_after_vk {
        let mac = parse_frame(psdu).expect("MAC");
        if let Ok(nwk) = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)) {
            if nwk.header.dst_addr == IC_DEV_SHORT {
                let (aps, hdr_len) = ApsHeader::parse(&nwk.payload).expect("APS");
                if aps.frame_type == ApsFrameType::Command && aps.security {
                    if let Ok((_fc, pt)) = decrypt_aps_command_payload(
                        &nwk.payload,
                        hdr_len,
                        &new_tclk,
                        Some(COORD_IEEE),
                    ) {
                        if let Ok(confirm) = ConfirmKeyCommand::parse(&pt) {
                            assert_eq!(confirm.status, APS_STATUS_SUCCESS);
                            assert_eq!(confirm.dst_ieee, IC_DEV_IEEE);
                            saw_confirm = true;
                        }
                    }
                }
            }
        }
    }
    assert!(
        saw_confirm,
        "Confirm-Key(SUCCESS) must be emitted under promoted TCLK"
    );
}

/// `13-0402-13` §10.1: `bdbJoinUsesInstallCodeKey = true` MUST be enforced across ALL 4
/// entry paths (MAC Association, Unsecured NWK Rejoin, APS `Update-Device`, APS `Request-Key`).
#[test]
fn bdb_join_uses_install_code_key_enforced_across_all_4_entry_paths() {
    const T0: u64 = 1_000_000;
    const ROUTER_SHORT: u16 = 0x1600;
    const ROUTER_IEEE: u64 = 0x0015_8D00_6600_1600;
    const NO_IC_IEEE: u64 = 0x0015_8D00_6600_0001;
    const NO_IC_SHORT: u16 = 0x4601;
    const WITH_IC_IEEE: u64 = 0x0015_8D00_6600_0002;
    const WITH_IC_SHORT: u16 = 0x4602;

    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.tclk_rng_seed = Some(TCLK_RNG_SEED);
    cfg.allow_rejoins_with_well_known_key = true;
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(254, T0);
    host.set_join_uses_install_code_key(true);
    assert!(host.join_uses_install_code_key());
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_B_TCLK));
    host.register_install_code_key(WITH_IC_IEEE, IC_KEY);

    // Path 1: MAC Association (`0x01`)
    let no_ic_assoc = host
        .handle_spinel_rx(&build_assoc_req_spinel(NO_IC_IEEE, 0x8E, 1), T0 + 10_000)
        .expect("no-IC assoc");
    assert_eq!(
        no_ic_assoc,
        HostEvent::AssociationResponded {
            device_ieee: NO_IC_IEEE,
            assigned_short: 0xFFFF,
            status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
        },
        "Path 1: MAC Assoc without IC must be denied when bdbJoinUsesInstallCodeKey=true"
    );
    let with_ic_assoc = host
        .handle_spinel_rx(&build_assoc_req_spinel(WITH_IC_IEEE, 0x8E, 2), T0 + 20_000)
        .expect("with-IC assoc");
    match with_ic_assoc {
        HostEvent::AssociationResponded {
            device_ieee,
            status,
            ..
        } => {
            assert_eq!(device_ieee, WITH_IC_IEEE);
            assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
        }
        other => panic!("Path 1: MAC Assoc with IC must succeed, got {other:?}"),
    }

    // Path 2: Unsecured NWK Rejoin Request (`0x06`)
    let no_ic_rejoin = host
        .handle_spinel_rx(
            &build_unsecured_rejoin_req_spinel(NO_IC_SHORT, NO_IC_IEEE, 0x8E, 3),
            T0 + 30_000,
        )
        .expect("no-IC rejoin");
    match no_ic_rejoin {
        HostEvent::RejoinResponded {
            device_ieee,
            status,
            secured,
            ..
        } => {
            assert_eq!(device_ieee, NO_IC_IEEE);
            assert!(!secured);
            assert_eq!(
                status, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
                "Path 2: Unsecured NWK Rejoin without IC must be denied"
            );
        }
        other => panic!("Path 2: unexpected no-IC rejoin event: {other:?}"),
    }
    let with_ic_rejoin = host
        .handle_spinel_rx(
            &build_unsecured_rejoin_req_spinel(WITH_IC_SHORT, WITH_IC_IEEE, 0x8E, 4),
            T0 + 40_000,
        )
        .expect("with-IC rejoin");
    match with_ic_rejoin {
        HostEvent::RejoinResponded {
            device_ieee,
            status,
            secured,
            ..
        } => {
            assert_eq!(device_ieee, WITH_IC_IEEE);
            assert!(!secured);
            assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
        }
        other => panic!("Path 2: unexpected with-IC rejoin event: {other:?}"),
    }

    // Path 3: APS `Update-Device` (`StandardUnsecuredJoin`, `StandardSecuredRejoin`, `TrustCenterRejoin`)
    for status in [
        UpdateDeviceStatus::StandardUnsecuredJoin,
        UpdateDeviceStatus::StandardSecuredRejoin,
        UpdateDeviceStatus::TrustCenterRejoin,
    ] {
        let res_no_ic = host
            .handle_update_device(
                ROUTER_SHORT,
                UpdateDeviceCommand {
                    device_ieee: NO_IC_IEEE,
                    device_short: NO_IC_SHORT,
                    status,
                },
                T0 + 1_100_000,
            )
            .expect("Update-Device no-IC");
        assert_eq!(
            res_no_ic,
            HostEvent::IgnoredMacFrame(FrameType::Data),
            "Path 3: Update-Device({status:?}) without IC must be ignored"
        );
    }
    let res_with_ic = host
        .handle_update_device(
            ROUTER_SHORT,
            UpdateDeviceCommand {
                device_ieee: WITH_IC_IEEE,
                device_short: WITH_IC_SHORT,
                status: UpdateDeviceStatus::StandardUnsecuredJoin,
            },
            T0 + 1_200_000,
        )
        .expect("Update-Device with-IC");
    assert_eq!(
        res_with_ic,
        HostEvent::UpdateDevice {
            parent_short: ROUTER_SHORT,
            cmd: UpdateDeviceCommand {
                device_ieee: WITH_IC_IEEE,
                device_short: WITH_IC_SHORT,
                status: UpdateDeviceStatus::StandardUnsecuredJoin,
            },
        }
    );

    // Path 4: APS `Request-Key(TCLK)`
    let rk_no_ic = encrypt_aps_cmd(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        NO_IC_IEEE,
        ZigbeeKeyType::DataKey,
        &ZIGBEE_ALLIANCE_09_KEY,
        &RequestKeyCommand {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            partner_ieee: None,
        }
        .encode(),
    );
    let rx_rk_no_ic = build_nwk_data_spinel(
        NO_IC_SHORT,
        NO_IC_SHORT,
        COORD_SHORT,
        Some(NO_IC_IEEE),
        NO_IC_IEEE,
        10,
        0,
        &rk_no_ic,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_rk_no_ic, T0 + 1_300_000),
        Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled)),
        "Path 4: Request-Key without IC must fail SecurityNotEnabled"
    );

    let rk_with_ic = encrypt_aps_cmd(
        2,
        true,
        ApsDeliveryMode::Unicast,
        1,
        WITH_IC_IEEE,
        ZigbeeKeyType::DataKey,
        &IC_KEY,
        &RequestKeyCommand {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            partner_ieee: None,
        }
        .encode(),
    );
    let rx_rk_with_ic = build_nwk_data_spinel(
        WITH_IC_SHORT,
        WITH_IC_SHORT,
        COORD_SHORT,
        Some(WITH_IC_IEEE),
        WITH_IC_IEEE,
        11,
        0,
        &rk_with_ic,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_rk_with_ic, T0 + 1_400_000),
        Ok(HostEvent::TclkRequested {
            src_addr: WITH_IC_SHORT,
            device_ieee: WITH_IC_IEEE,
        }),
        "Path 4: Request-Key with registered IC must succeed"
    );
}

/// `13-0402-13` §10.1: Registering `> 32` install codes evicts an existing install code
/// AND invalidates its `tclk_cipher_cache` slot so the evicted key can no longer decrypt APS commands.
#[test]
fn install_code_table_eviction_above_32_invalidates_tclk_cipher_cache() {
    const T0: u64 = 1_000_000;

    // Pass 1: discover deterministically which IEEE FxHashMap evicts when inserting the 33rd IC.
    let mut probe = ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL));
    for i in 0..32u64 {
        let ieee = 0x0015_8D00_8800_0000 + i;
        let mut key = IC_KEY;
        key[15] = i as u8;
        probe.register_install_code_key(ieee, key);
    }
    probe.register_install_code_key(0x0015_8D00_8800_0020, VERIFIED_TCLK);
    let evicted_idx = (0..32u64)
        .find(|&i| probe.initial_join_link_key(0x0015_8D00_8800_0000 + i) == ZIGBEE_ALLIANCE_09_KEY)
        .expect("33rd install code must evict one of the 32 existing entries");

    // Pass 2: warm `tclk_cipher_cache` with that exact `evicted_ieee` BEFORE the 33rd insert!
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL));
    let mut evicted_key = [0u8; 16];
    let evicted_ieee = 0x0015_8D00_8800_0000 + evicted_idx;
    let evicted_short = 0x5100 + evicted_idx as u16;
    for i in 0..32u64 {
        let ieee = 0x0015_8D00_8800_0000 + i;
        let mut key = IC_KEY;
        key[15] = i as u8;
        if i == evicted_idx {
            evicted_key = key;
        }
        host.register_install_code_key(ieee, key);
    }
    host.import_backup_device(evicted_short, evicted_ieee, None);

    // Warm tclk_cipher_cache with evicted_ieee using evicted_key -> succeeds.
    let warm_aps = encrypt_aps_cmd(
        1,
        false,
        ApsDeliveryMode::Unicast,
        1,
        evicted_ieee,
        ZigbeeKeyType::DataKey,
        &evicted_key,
        &[0xEE, 0x01],
    );
    let warm_rx = build_nwk_data_spinel(
        evicted_short,
        evicted_short,
        COORD_SHORT,
        Some(evicted_ieee),
        evicted_ieee,
        1,
        0,
        &warm_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&warm_rx, T0),
        Ok(HostEvent::IgnoredMacFrame(FrameType::Data))
    );

    // Insert 33rd install code -> evicts `evicted_ieee` and invalidates its tclk_cipher_cache slot!
    host.register_install_code_key(0x0015_8D00_8800_0020, VERIFIED_TCLK);
    assert_eq!(
        host.initial_join_link_key(evicted_ieee),
        ZIGBEE_ALLIANCE_09_KEY
    );

    // Subsequent APS command encrypted under evicted_key MUST fail AuthFailed!
    let post_evict_aps = encrypt_aps_cmd(
        2,
        false,
        ApsDeliveryMode::Unicast,
        2,
        evicted_ieee,
        ZigbeeKeyType::DataKey,
        &evicted_key,
        &[0xEE, 0x02],
    );
    let post_evict_rx = build_nwk_data_spinel(
        evicted_short,
        evicted_short,
        COORD_SHORT,
        Some(evicted_ieee),
        evicted_ieee,
        2,
        0,
        &post_evict_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&post_evict_rx, T0 + 100_000),
        Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed))),
        "evicted install code must no longer decrypt via stale tclk_cipher_cache"
    );
}

/// `14-0563-19` §A.1.5.4.3 Table 12:
/// 4-quadrant GP nonces (`AppId ∈ {SrcId, Ieee} × Direction ∈ {FromZgpd, ToZgpd}`, `0x05` vs `0xC5`)
/// × `SecLevel 2 / 3` roundtrip, wire confidentiality check, tamper zeroization, and `u32::MAX` FC exhaustion.
#[test]
fn gp_four_quadrant_nonces_sec_levels_2_and_3_with_tamper_zeroization() {
    const SRC_ID: u32 = 0x0102_0304;
    const GPD_IEEE: u64 = 0x0015_8D00_1234_5678;
    const FC: u32 = 0x0000_0042;
    const GP_KEY: [u8; 16] = [
        0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE,
        0xCF,
    ];
    let payload = [0x11u8, 0x22, 0x33, 0x44, 0x55];

    let quadrants = [
        (
            GpAppId::SrcId,
            GpDirection::FromZgpd,
            GP_CCM_SECURITY_CONTROL,
        ),
        (GpAppId::SrcId, GpDirection::ToZgpd, GP_CCM_SECURITY_CONTROL),
        (
            GpAppId::Ieee,
            GpDirection::FromZgpd,
            GP_CCM_SECURITY_CONTROL,
        ),
        (
            GpAppId::Ieee,
            GpDirection::ToZgpd,
            GP_CCM_SECURITY_CONTROL_IEEE_TO_ZGPD,
        ),
    ];

    for (app_id, dir, expected_sc) in quadrants {
        let nonce = build_gp_nonce(
            app_id,
            dir,
            (app_id == GpAppId::SrcId).then_some(SRC_ID),
            (app_id == GpAppId::Ieee).then_some(GPD_IEEE),
            FC,
        )
        .expect("GP nonce");

        // Verify exact 13-byte nonce layout per 14-0563-19 §A.1.5.4.3 Table 12.
        match (app_id, dir) {
            (GpAppId::SrcId, GpDirection::FromZgpd) => {
                assert_eq!(&nonce[0..4], &SRC_ID.to_le_bytes());
                assert_eq!(&nonce[4..8], &SRC_ID.to_le_bytes());
            }
            (GpAppId::SrcId, GpDirection::ToZgpd) => {
                assert_eq!(&nonce[0..4], &[0, 0, 0, 0]);
                assert_eq!(&nonce[4..8], &SRC_ID.to_le_bytes());
            }
            (GpAppId::Ieee, _) => {
                assert_eq!(&nonce[0..8], &GPD_IEEE.to_le_bytes());
            }
        }
        assert_eq!(&nonce[8..12], &FC.to_le_bytes());
        assert_eq!(nonce[12], expected_sc);

        for sec_level in [
            GpSecurityLevel::Full4ByteFc4ByteMic,
            GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        ] {
            let frame = GpFrame {
                nwk_fcf: 0,
                frame_type: GpFrameType::Data,
                auto_commissioning: false,
                ext_nwk_fcf_present: true,
                app_id,
                security_level: sec_level,
                security_key: true,
                rx_after_tx: false,
                direction: dir,
                src_id: (app_id == GpAppId::SrcId).then_some(SRC_ID),
                src_ieee: (app_id == GpAppId::Ieee).then_some(GPD_IEEE),
                endpoint: (app_id == GpAppId::Ieee).then_some(0x01),
                sec_frame_counter: Some(FC),
                payload_offset: 0,
                command_id: 0x22,
                command_payload: &payload,
                mic: None,
            };

            let mut wire = [0u8; 128];
            let wire_len = encrypt_gp_frame_into(&frame, &GP_KEY, &mut wire).expect("GP encrypt");
            let parsed = parse_gp_frame(
                &wire[..wire_len],
                (app_id == GpAppId::Ieee).then_some(GPD_IEEE),
            )
            .expect("GP parse");

            // SecLevel 2 leaves command_id + payload in cleartext; SecLevel 3 encrypts them.
            if sec_level == GpSecurityLevel::Full4ByteFc4ByteMic {
                assert_eq!(parsed.command_id, 0x22);
                assert_eq!(parsed.command_payload, &payload);
            } else {
                assert_ne!(
                    &wire[parsed.payload_offset..parsed.payload_offset + 1 + payload.len()],
                    &[0x22, 0x11, 0x22, 0x33, 0x44, 0x55],
                    "SecLevel 3 must encrypt command_id || command_payload on the wire"
                );
            }

            // Valid decrypt roundtrip.
            let mut pt = [0u8; 64];
            let pt_len = decrypt_gp_frame_into(&wire[..wire_len], &parsed, &GP_KEY, &mut pt)
                .expect("GP decrypt");
            assert_eq!(pt_len, 1 + payload.len());
            assert_eq!(pt[0], 0x22);
            assert_eq!(&pt[1..pt_len], &payload);

            // Tamper header (AAD), payload/ct, MIC, and wrong key -> AuthFailed + zeroized buffer!
            for tamper_idx in [0usize, parsed.payload_offset, wire_len - 1] {
                let mut bad = wire;
                bad[tamper_idx] ^= 0x01;
                if let Ok(bad_parsed) = parse_gp_frame(
                    &bad[..wire_len],
                    (app_id == GpAppId::Ieee).then_some(GPD_IEEE),
                ) {
                    let mut out = [0xDDu8; 64];
                    assert_eq!(
                        decrypt_gp_frame_into(&bad[..wire_len], &bad_parsed, &GP_KEY, &mut out),
                        Err(GpError::Crypto(CcmError::AuthFailed))
                    );
                    assert!(
                        out[..pt_len].iter().all(|&b| b == 0),
                        "tampered GP frame ({app_id:?}, {dir:?}, {sec_level:?}, idx={tamper_idx}) must zeroize output"
                    );
                }
            }

            let mut wrong_key = GP_KEY;
            wrong_key[0] ^= 0xFF;
            let mut out_wk = [0xEEu8; 64];
            assert_eq!(
                decrypt_gp_frame_into(&wire[..wire_len], &parsed, &wrong_key, &mut out_wk),
                Err(GpError::Crypto(CcmError::AuthFailed))
            );
            assert!(out_wk[..pt_len].iter().all(|&b| b == 0));

            // Frame counter exhaustion (u32::MAX) must be rejected on encrypt.
            let mut exhausted = frame;
            exhausted.sec_frame_counter = Some(u32::MAX);
            assert_eq!(
                encrypt_gp_frame_into(&exhausted, &GP_KEY, &mut wire),
                Err(GpError::FrameCounterExhausted)
            );
        }
    }
}

/// `14-0563-19` §A.1.5.1.1 & §A.3.6–A.3.7:
/// `AppId::Ieee` wildcard EP (`0x00` / `0xFF`) key-transition & replay matrix, individual-key
/// pinning under 32-slot saturation, and `ZigbeeHost` cGP stub filtering + 2 s duplicate window.
#[test]
fn gp_ieee_wildcard_endpoint_key_transition_and_replay_matrix() {
    const IEEE_A: u64 = 0x0015_8D00_9900_0001;
    const IEEE_B: u64 = 0x0015_8D00_9900_0002;
    let mut table = GpReplayTable::new();

    // 1. Specific endpoints track independently under shared key.
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_A, 0x01, 10, false),
        Ok(())
    );
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_A, 0x02, 20, false),
        Ok(())
    );
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_A, 0x01, 11, false),
        Ok(())
    );
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_A, 0x02, 20, false),
        Err(GpError::ReplayDetected)
    );

    // 2. Wildcard EP (0x00 / 0xFF) enforces strict monotonicity against MAX across all EPs (20).
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_A, 0x00, 20, false),
        Err(GpError::ReplayDetected),
        "Wildcard EP 0x00 with fc <= max(EP 0x01, EP 0x02) must be rejected"
    );
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_A, 0xFF, 21, false),
        Ok(())
    );

    // 3. Once wildcard EP 0xFF is at fc = 21, specific EPs with fc <= 21 MUST be rejected!
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_A, 0x01, 21, false),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_A, 0x01, 22, false),
        Ok(())
    );

    // 4. Key transition: shared -> individual upgrade resets FC baseline on that EP,
    //    then blocks ALL shared-key downgrades (exact EP and wildcard 0x00 / 0xFF)!
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_A, 0x01, 1, true),
        Ok(()),
        "Shared -> Individual key upgrade must accept fresh individual fc = 1"
    );
    assert!(table.has_individual_ep(GpAppId::Ieee, IEEE_A, 0x01));
    assert!(table.has_individual_ep(GpAppId::Ieee, IEEE_A, 0x00));
    assert!(table.has_individual_ep(GpAppId::Ieee, IEEE_A, 0xFF));

    // Downgrade attempts (individual -> shared) even with huge FC MUST fail!
    for ep in [0x01u8, 0x00, 0xFF] {
        assert_eq!(
            table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_A, ep, 9999, false),
            Err(GpError::ReplayDetected),
            "Individual -> Shared downgrade on ep=0x{ep:02X} must be rejected"
        );
    }

    // Individual wildcard EP 0xFF on IEEE_B blocks shared-key frames on ANY specific EP!
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_B, 0xFF, 30, true),
        Ok(())
    );
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_B, 0x05, 9999, false),
        Err(GpError::ReplayDetected),
        "Individual wildcard EP must block shared-key frame on any specific EP"
    );
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_B, 0x05, 30, true),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_B, 0x05, 31, true),
        Ok(())
    );

    // 5. `remove_all_ep` cleanly clears all endpoints for key rotation / decommission.
    assert!(table.remove_all_ep(GpAppId::Ieee, IEEE_A));
    assert!(!table.has_any_ep(GpAppId::Ieee, IEEE_A));
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, IEEE_A, 0x01, 1, false),
        Ok(())
    );

    // 6. Individual-key pinning under 32-slot table saturation (`GP_REPLAY_CAP = 32`).
    let mut full = GpReplayTable::new();
    for i in 0..GP_REPLAY_CAP {
        assert_eq!(
            full.check_and_update_ep_with_key_type(GpAppId::SrcId, 0x1000 + i as u64, 0, 1, true),
            Ok(())
        );
    }
    assert_eq!(full.len(), GP_REPLAY_CAP);
    // 33rd shared-key entry MUST be refused without evicting any individual-key slot!
    assert_eq!(
        full.check_and_update_ep_with_key_type(GpAppId::SrcId, 0x9999, 0, 1, false),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(full.get_last_fc(GpAppId::SrcId, 0x1000), Some(1));

    // 7. `ZigbeeHost` cGP stub RX filtering (`14-0563-19` §A.1.5.1.1 & §A.3.6.1.2):
    //    - Direction::ToZgpd dropped
    //    - Reserved EP 0xF1..=0xFE dropped; wildcard 0x00 / 0xFF accepted
    //    - Unsecured duplicate dropped within GP_DUPLICATE_TIMEOUT_US (2s), accepted after 2s
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL));
    let send_gp =
        |host: &mut ZigbeeHost, dir: GpDirection, ep: u8, mac_seq: u8, now_us: u64| -> HostEvent {
            let gp = GpFrame {
                nwk_fcf: 0,
                frame_type: GpFrameType::Data,
                auto_commissioning: false,
                ext_nwk_fcf_present: true,
                app_id: GpAppId::Ieee,
                security_level: GpSecurityLevel::NoSecurity,
                security_key: false,
                rx_after_tx: false,
                direction: dir,
                src_id: None,
                src_ieee: Some(IEEE_A),
                endpoint: Some(ep),
                sec_frame_counter: None,
                payload_offset: 0,
                command_id: 0x20,
                command_payload: &[],
                mic: None,
            };
            let mut wire = [0u8; 64];
            let len = encrypt_gp_frame_into(&gp, &[0u8; 16], &mut wire).expect("GP encode");
            let rx = build_mac_data_spinel(
                0xFFFF,
                Addr::Short(0xFFFF),
                Addr::Extended(IEEE_A),
                mac_seq,
                &wire[..len],
            );
            host.handle_spinel_rx(&rx, now_us).expect("GP RX handled")
        };

    assert_eq!(
        send_gp(&mut host, GpDirection::ToZgpd, 0x00, 1, 1_000_000),
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "ToZgpd GPDF must be silently dropped by cGP stub"
    );
    assert_eq!(
        send_gp(&mut host, GpDirection::FromZgpd, 0xF2, 2, 1_000_000),
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "Reserved GP endpoint 0xF2 (0xF1..=0xFE) must be silently dropped"
    );
    assert!(
        matches!(
            send_gp(&mut host, GpDirection::FromZgpd, 0xFF, 3, 1_000_000),
            HostEvent::GreenPowerFrame { seq_num: 3, .. }
        ),
        "Wildcard GP endpoint 0xFF FromZgpd must be accepted"
    );
    assert_eq!(
        send_gp(
            &mut host,
            GpDirection::FromZgpd,
            0xFF,
            3,
            1_000_000 + GP_DUPLICATE_TIMEOUT_US - 1
        ),
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "Duplicate unsecured GPDF within gpDuplicateTimeout (2s) must be dropped"
    );
    assert!(
        matches!(
            send_gp(
                &mut host,
                GpDirection::FromZgpd,
                0xFF,
                3,
                1_000_000 + GP_DUPLICATE_TIMEOUT_US + 1
            ),
            HostEvent::GreenPowerFrame { seq_num: 3, .. }
        ),
        "Same unsecured GPDF mac_seq after gpDuplicateTimeout (2s) must be accepted"
    );
}
