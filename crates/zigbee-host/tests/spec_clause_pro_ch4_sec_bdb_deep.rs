// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clause-by-Clause Deep Conformance Test Suite:
//! - Zigbee PRO Specification (`05-3474-23` Rev 23.1) Chapter 4 - Security Services
//!   (§4.3 NWK Security, §4.4 APS Security & Table 4-7, §4.5 Common Security Elements,
//!   §4.6 Functional Description, §4.7 Centralized Security Networks, Annex B/C).
//! - Zigbee Base Device Behavior (`13-0402-13` v1.0) §6–§10
//!   (§6 General/Link Keys/Persistent Data, §8 Commissioning/Permit-Join, §10 Install Codes & TCLK).

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]
#![allow(clippy::too_many_arguments)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, Aes128, CcmError, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    aes_mmo_hash, aes_mmo_hash_slices, build_aps_ack, build_aps_tunnel_data, build_confirm_key_aps,
    build_remove_device_aps, build_switch_key_aps, build_transport_key_aps,
    build_transport_link_key_aps, build_zcl_on_off, decrypt_aps_command_payload,
    decrypt_aps_command_payload_into, derive_install_code_link_key, derive_key_load_key,
    derive_key_transport_key, derive_key_verify_hash, parse_aps_tunnel_data,
    parse_remove_device_aps, parse_transport_key_aps, parse_transport_link_key_aps,
    zigbee_alliance_09_key_load_key, zigbee_alliance_09_key_transport_key,
    zigbee_install_code_crc16, ApsDeliveryMode, ApsFrameType, ApsHeader, ApsTunnelData,
    ApsZclError, ConfirmKeyCommand, OnOffCmd, RemoveDeviceCommand, RequestKeyCommand,
    SwitchKeyCommand, TransportKeyCommand, TransportLinkKeyCommand, UpdateDeviceCommand,
    UpdateDeviceStatus, VerifyKeyCommand, APS_CMD_CONFIRM_KEY, APS_CMD_REMOVE_DEVICE,
    APS_CMD_REQUEST_KEY, APS_CMD_SWITCH_KEY, APS_CMD_TRANSPORT_KEY, APS_CMD_TUNNEL_DATA,
    APS_CMD_UPDATE_DEVICE, APS_CMD_VERIFY_KEY, APS_STATUS_ILLEGAL_REQUEST,
    APS_STATUS_NOT_SUPPORTED, APS_STATUS_SECURITY_FAIL, APS_STATUS_SUCCESS, CLUSTER_ON_OFF,
    REQUEST_KEY_TYPE_APP_LINK_KEY, REQUEST_KEY_TYPE_TC_LINK_KEY, STANDARD_KEY_TYPE_APP_LINK_KEY,
    TRANSPORT_KEY_TYPE_STANDARD_NWK, TRANSPORT_KEY_TYPE_TC_LINK_KEY, ZIGBEE_ALLIANCE_09_KEY,
    ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY, ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY,
};
use zigbee_host::nwk::{
    build_zigbee_nonce, decrypt_nwk_frame, encrypt_nwk_frame, encrypt_nwk_frame_into,
    parse_leave_cmd, NwkAuxSecHeader, NwkError, NwkFrameControl, NwkFrameType, NwkHeader,
    SourceRouteSubframe, ZigbeeKeyType, NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_LEAVE,
};
use zigbee_host::{
    decode_snapshot, encode_snapshot, HostError, HostEvent, ZigbeeHost, ZigbeeHostConfig,
    MAC_ASSOC_STATUS_PAN_ACCESS_DENIED, MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST,
    MAC_CMD_ASSOCIATION_RESPONSE, MAC_CMD_DATA_REQUEST, SNAPSHOT_FC_SAFETY_JUMP,
};

const PAN_ID: u16 = 0x1A62;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const NWK_KEY_1: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const NWK_KEY_2: [u8; 16] = [
    0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90,
];
const ROUTER_SHORT: u16 = 0x2000;
const ROUTER_IEEE: u64 = 0x0015_8D00_2000_0001;
const ROUTER_TCLK: [u8; 16] = [
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40,
];
const DEV_SHORT: u16 = 0x3001;
const DEV_IEEE: u64 = 0x0015_8D00_3001_0001;
const DEV_TCLK: [u8; 16] = [
    0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60,
];
const DEV_TCLK_2: [u8; 16] = [
    0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F, 0x80,
];

fn new_host() -> ZigbeeHost {
    let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY_1, 15);
    ZigbeeHost::new(cfg)
}

fn wrap_psdu_spinel(psdu: &[u8]) -> Vec<u8> {
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: psdu,
    };
    let mut raw = vec![0u8; psdu.len() + 16];
    let n = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(n);
    raw
}

fn try_extract_psdu_spinel(sp_frame: &[u8]) -> Option<&[u8]> {
    let sp = decode_spinel_frame(sp_frame).ok()?;
    if sp.header.iid == Iid::Zigbee && sp.prop == Some(SpinelProp::StreamRaw) {
        Some(sp.payload)
    } else {
        None
    }
}

fn extract_psdu_spinel(sp_frame: &[u8]) -> &[u8] {
    try_extract_psdu_spinel(sp_frame).expect("expected Zigbee StreamRaw Spinel frame")
}

fn build_nwk_data_spinel_full(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    auth_ieee: u64,
    nwk_src_ieee: Option<u64>,
    nwk_key: &[u8; 16],
    key_seq_num: u8,
    nwk_fc: u32,
    nwk_seq: u8,
    aps_bytes: &[u8],
) -> Vec<u8> {
    let mut fcf = NwkFrameControl::data_secured();
    fcf.src_ieee = nwk_src_ieee.is_some();
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 10,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, auth_ieee, key_seq_num);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, aps_bytes, nwk_key).unwrap();
    let mac_dst = if nwk_dst >= 0xFFF8 { 0xFFFF } else { 0x0000 };
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: mac_dst != 0xFFFF,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Short,
        },
        seq_num: Some(nwk_seq),
        dst_pan_id: Some(PAN_ID),
        dst_addr: Addr::Short(mac_dst),
        src_pan_id: None,
        src_addr: Addr::Short(mac_src),
        aux_security: None,
        header_ies: &[],
        payload: &enc_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn build_aps_cmd_secured(
    aps_counter: u8,
    ack_request: bool,
    delivery_mode: ApsDeliveryMode,
    aps_fc: u32,
    src_ieee: u64,
    extended_nonce: bool,
    key_type: ZigbeeKeyType,
    key: &[u8; 16],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut aps_hdr = ApsHeader::command(aps_counter, true, ack_request);
    aps_hdr.delivery_mode = delivery_mode;
    let aps_hdr_bytes = aps_hdr.encode();
    let aux = NwkAuxSecHeader {
        key_type,
        extended_nonce,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: if extended_nonce { Some(src_ieee) } else { None },
        key_seq_num: if key_type == ZigbeeKeyType::NetworkKey {
            Some(0)
        } else {
            None
        },
    };
    let mut aad = Vec::with_capacity(aps_hdr_bytes.len() + aux.encoded_len());
    aad.extend_from_slice(&aps_hdr_bytes);
    aad.extend_from_slice(&aux.encode_crypto());
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_crypto());
    let mut ct = plaintext.to_vec();
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        key,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    let mut out = aps_hdr_bytes;
    out.extend_from_slice(&aux.encode_wire());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    out
}

fn build_aps_cmd_unsecured(
    aps_counter: u8,
    ack_request: bool,
    delivery_mode: ApsDeliveryMode,
    payload: &[u8],
) -> Vec<u8> {
    let mut aps_hdr = ApsHeader::command(aps_counter, false, ack_request);
    aps_hdr.delivery_mode = delivery_mode;
    let mut out = aps_hdr.encode();
    out.extend_from_slice(payload);
    out
}

fn build_assoc_req_spinel(device_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    let payload = [MAC_CMD_ASSOCIATION_REQUEST, capability];
    let builder = FrameBuilder {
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
        src_addr: Addr::Extended(device_ieee),
        aux_security: None,
        header_ies: &[],
        payload: &payload,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn build_data_req_ext_spinel(device_ieee: u64, seq: u8) -> Vec<u8> {
    let payload = [MAC_CMD_DATA_REQUEST];
    let builder = FrameBuilder {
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
        src_addr: Addr::Extended(device_ieee),
        aux_security: None,
        header_ies: &[],
        payload: &payload,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn make_install_code(body: &[u8]) -> Vec<u8> {
    let crc = zigbee_install_code_crc16(body);
    let mut out = body.to_vec();
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn reference_hmac_aes_mmo(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let mut ipad = [0u8; 16];
    let mut opad = [0u8; 16];
    for i in 0..16 {
        ipad[i] = key[i] ^ 0x36;
        opad[i] = key[i] ^ 0x5C;
    }
    let mut inner_in = Vec::with_capacity(16 + msg.len());
    inner_in.extend_from_slice(&ipad);
    inner_in.extend_from_slice(msg);
    let inner_hash = aes_mmo_hash(&inner_in);
    let mut outer_in = [0u8; 32];
    outer_in[..16].copy_from_slice(&opad);
    outer_in[16..].copy_from_slice(&inner_hash);
    aes_mmo_hash(&outer_in)
}

fn find_confirm_key_in_tx(
    frames: &[Vec<u8>],
    nwk_key: &[u8; 16],
    decrypt_key: Option<&[u8; 16]>,
) -> Option<(ApsHeader, ConfirmKeyCommand)> {
    for f in frames {
        let psdu = extract_psdu_spinel(f);
        let Ok(mac) = parse_frame(psdu) else {
            continue;
        };
        if mac.prefix.fcf.frame_type != FrameType::Data {
            continue;
        }
        let Ok(nwk) = decrypt_nwk_frame(mac.payload, nwk_key, Some(COORD_IEEE)) else {
            continue;
        };
        let Ok((aps, aps_len)) = ApsHeader::parse(&nwk.payload) else {
            continue;
        };
        if aps.frame_type != ApsFrameType::Command {
            continue;
        }
        let pt = if aps.security {
            let key = decrypt_key?;
            let (_, dec) =
                decrypt_aps_command_payload(&nwk.payload, aps_len, key, Some(COORD_IEEE)).ok()?;
            dec
        } else {
            nwk.payload[aps_len..].to_vec()
        };
        if pt.first() == Some(&APS_CMD_CONFIRM_KEY) {
            let cmd = ConfirmKeyCommand::parse(&pt).ok()?;
            return Some((aps, cmd));
        }
    }
    None
}

// ============================================================================
// SECTION A: 05-3474-23 §4.4.1.3 Table 4-7 -- APS Command x KeyType x Encryption
// ============================================================================

#[test]
fn pro_4_4_1_3_table4_7_transport_key_nwk_aps_encrypted_ktk_key_type() {
    let cmd = TransportKeyCommand {
        network_key: NWK_KEY_1,
        key_seq_num: 3,
        dst_ieee: DEV_IEEE,
        src_ieee: COORD_IEEE,
    };
    let aps_bytes = build_transport_key_aps(&cmd, 0x11, 5, &ZIGBEE_ALLIANCE_09_KEY).unwrap();
    let (hdr, hdr_len) = ApsHeader::parse(&aps_bytes).unwrap();
    assert_eq!(hdr.frame_type, ApsFrameType::Command);
    assert_eq!(hdr.delivery_mode, ApsDeliveryMode::Unicast);
    assert!(hdr.security);
    assert!(!hdr.ack_request); // 05-3474-23 §4.4.11 rule 4
    let (aux, _) = NwkAuxSecHeader::parse(&aps_bytes[hdr_len..]).unwrap();
    assert_eq!(aux.key_type, ZigbeeKeyType::KeyTransportKey);
    assert!(aux.extended_nonce);
    assert_eq!(aux.source_ieee, Some(COORD_IEEE));
    assert_eq!(aux.frame_counter, 5);
}

#[test]
fn pro_4_4_1_3_table4_7_transport_key_tclk_aps_encrypted_klk_key_type() {
    let cmd = TransportLinkKeyCommand {
        link_key: DEV_TCLK,
        dst_ieee: DEV_IEEE,
        src_ieee: COORD_IEEE,
    };
    let aps_bytes = build_transport_link_key_aps(&cmd, 0x22, 9, &ZIGBEE_ALLIANCE_09_KEY).unwrap();
    let (hdr, hdr_len) = ApsHeader::parse(&aps_bytes).unwrap();
    assert_eq!(hdr.frame_type, ApsFrameType::Command);
    assert_eq!(hdr.delivery_mode, ApsDeliveryMode::Unicast);
    assert!(hdr.security);
    assert!(hdr.ack_request); // 05-3474-23 §4.4.11 rule 4
    let (aux, _) = NwkAuxSecHeader::parse(&aps_bytes[hdr_len..]).unwrap();
    assert_eq!(aux.key_type, ZigbeeKeyType::KeyLoadKey);
    assert!(aux.extended_nonce);
    assert_eq!(aux.source_ieee, Some(COORD_IEEE));
    assert_eq!(aux.frame_counter, 9);
}

#[test]
fn pro_4_4_1_3_table4_7_update_device_unique_key_requires_aps_encryption() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    host.permit_join(60, 1_000);

    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    // Unencrypted Update-Device from unique-TCLK router MUST be dropped (Table 4-7).
    let unenc_aps = build_aps_cmd_unsecured(1, true, ApsDeliveryMode::Unicast, &upd.encode());
    let rx_unenc = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        ROUTER_SHORT,
        0x0000,
        ROUTER_IEEE,
        Some(ROUTER_IEEE),
        &NWK_KEY_1,
        0,
        10,
        1,
        &unenc_aps,
    );
    let err = host.handle_spinel_rx(&rx_unenc, 2_000).unwrap_err();
    assert_eq!(err, HostError::ApsZcl(ApsZclError::SecurityNotEnabled));

    // APS-encrypted Update-Device with DataKey under ROUTER_TCLK is accepted.
    let enc_aps = build_aps_cmd_secured(
        2,
        true,
        ApsDeliveryMode::Unicast,
        1,
        ROUTER_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ROUTER_TCLK,
        &upd.encode(),
    );
    let rx_enc = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        ROUTER_SHORT,
        0x0000,
        ROUTER_IEEE,
        Some(ROUTER_IEEE),
        &NWK_KEY_1,
        0,
        11,
        2,
        &enc_aps,
    );
    let ev = host.handle_spinel_rx(&rx_enc, 3_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::UpdateDevice {
            parent_short: ROUTER_SHORT,
            cmd: upd
        }
    );
}

#[test]
fn pro_4_4_1_3_table4_7_update_device_global_key_accepts_unencrypted_and_encrypted() {
    let mut host = new_host();
    // Global-key router (no unique TCLK).
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, None);
    host.permit_join(60, 1_000);

    let upd1 = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let unenc = build_aps_cmd_unsecured(1, true, ApsDeliveryMode::Unicast, &upd1.encode());
    let rx1 = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        ROUTER_SHORT,
        0x0000,
        ROUTER_IEEE,
        Some(ROUTER_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &unenc,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx1, 2_000).unwrap(),
        HostEvent::UpdateDevice { .. }
    ));

    // Same global-key router sending APS-encrypted Update-Device (DataKey = ZigBeeAlliance09)
    // is also accepted (§4.4.1.4 conditional encryption).
    let upd2 = UpdateDeviceCommand {
        device_ieee: DEV_IEEE + 1,
        device_short: DEV_SHORT + 1,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let enc = build_aps_cmd_secured(
        2,
        true,
        ApsDeliveryMode::Unicast,
        1,
        ROUTER_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ZIGBEE_ALLIANCE_09_KEY,
        &upd2.encode(),
    );
    let rx2 = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        ROUTER_SHORT,
        0x0000,
        ROUTER_IEEE,
        Some(ROUTER_IEEE),
        &NWK_KEY_1,
        0,
        2,
        2,
        &enc,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx2, 3_000).unwrap(),
        HostEvent::UpdateDevice { .. }
    ));
}

#[test]
fn pro_4_4_1_3_table4_7_remove_device_requires_aps_encryption_data_key() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    let frame = host
        .build_remove_device_spinel(ROUTER_SHORT, ROUTER_IEEE, DEV_IEEE)
        .unwrap();
    let psdu = extract_psdu_spinel(&frame);
    let mac = parse_frame(psdu).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, Some(COORD_IEEE)).unwrap();
    let (aps_hdr, hdr_len) = ApsHeader::parse(&nwk.payload).unwrap();
    assert_eq!(aps_hdr.frame_type, ApsFrameType::Command);
    assert!(aps_hdr.security);
    assert!(aps_hdr.ack_request);
    let (aux, _) = NwkAuxSecHeader::parse(&nwk.payload[hdr_len..]).unwrap();
    assert_eq!(aux.key_type, ZigbeeKeyType::DataKey);
    assert!(aux.extended_nonce);

    // Unencrypted Remove-Device rejected by parse_remove_device_aps.
    let unenc = build_aps_cmd_unsecured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        &RemoveDeviceCommand {
            target_ieee: DEV_IEEE,
        }
        .encode(),
    );
    assert_eq!(
        parse_remove_device_aps(&unenc, &ROUTER_TCLK, Some(COORD_IEEE)),
        Err(ApsZclError::SecurityNotEnabled)
    );

    // Non-DataKey (KeyTransportKey, KeyLoadKey, NetworkKey) rejected.
    for bad_kt in [
        ZigbeeKeyType::KeyTransportKey,
        ZigbeeKeyType::KeyLoadKey,
        ZigbeeKeyType::NetworkKey,
    ] {
        let bad = build_aps_cmd_secured(
            2,
            true,
            ApsDeliveryMode::Unicast,
            1,
            COORD_IEEE,
            true,
            bad_kt,
            &ROUTER_TCLK,
            &RemoveDeviceCommand {
                target_ieee: DEV_IEEE,
            }
            .encode(),
        );
        assert_eq!(
            parse_remove_device_aps(&bad, &ROUTER_TCLK, Some(COORD_IEEE)),
            Err(ApsZclError::Nwk(NwkError::InvalidKeyType(bad_kt as u8)))
        );
    }
}

#[test]
fn pro_4_4_1_3_table4_7_request_key_unencrypted_dropped_unique_and_global() {
    let mut host = new_host();
    host.set_tclk_rng_seed([0xAA; 32]);
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    host.permit_join(60, 1_000);

    let req = RequestKeyCommand::trust_center_link_key().encode();
    // Unique-key device sending unencrypted Request-Key -> SecurityNotEnabled.
    let unenc1 = build_aps_cmd_unsecured(1, true, ApsDeliveryMode::Unicast, &req);
    let rx1 = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        ROUTER_SHORT,
        0x0000,
        ROUTER_IEEE,
        Some(ROUTER_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &unenc1,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx1, 2_000),
        Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
    );

    // Global-key device sending unencrypted Request-Key -> SecurityNotEnabled (Table 4-7).
    let unenc2 = build_aps_cmd_unsecured(2, true, ApsDeliveryMode::Unicast, &req);
    let rx2 = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        2,
        &unenc2,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx2, 3_000),
        Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
    );
}

#[test]
fn pro_4_4_1_3_table4_7_request_key_wrong_aps_key_type_rejected() {
    let mut host = new_host();
    host.set_tclk_rng_seed([0xAB; 32]);
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));

    let req = RequestKeyCommand::trust_center_link_key().encode();
    for (i, bad_kt) in [
        ZigbeeKeyType::KeyTransportKey,
        ZigbeeKeyType::KeyLoadKey,
        ZigbeeKeyType::NetworkKey,
    ]
    .into_iter()
    .enumerate()
    {
        let key = match bad_kt {
            ZigbeeKeyType::KeyTransportKey => derive_key_transport_key(&DEV_TCLK),
            ZigbeeKeyType::KeyLoadKey => derive_key_load_key(&DEV_TCLK),
            _ => DEV_TCLK,
        };
        let aps = build_aps_cmd_secured(
            10 + i as u8,
            true,
            ApsDeliveryMode::Unicast,
            1 + i as u32,
            DEV_IEEE,
            true,
            bad_kt,
            &key,
            &req,
        );
        let rx = build_nwk_data_spinel_full(
            DEV_SHORT,
            DEV_SHORT,
            0x0000,
            DEV_IEEE,
            Some(DEV_IEEE),
            &NWK_KEY_1,
            0,
            10 + i as u32,
            10 + i as u8,
            &aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx, 5_000 + i as u64 * 1_000),
            Err(HostError::ApsZcl(ApsZclError::Nwk(
                NwkError::InvalidKeyType(bad_kt as u8)
            )))
        );
    }
}

#[test]
fn pro_4_4_1_3_table4_7_switch_key_no_aps_encryption_broadcast_and_unicast() {
    let cmd = SwitchKeyCommand { key_seq_num: 7 };
    let bcast = build_switch_key_aps(&cmd, 0x33, true);
    let (hdr_b, len_b) = ApsHeader::parse(&bcast).unwrap();
    assert_eq!(hdr_b.frame_type, ApsFrameType::Command);
    assert_eq!(hdr_b.delivery_mode, ApsDeliveryMode::Broadcast);
    assert!(!hdr_b.security); // Table 4-7: SHALL NOT be used
    assert!(!hdr_b.ack_request);
    assert_eq!(SwitchKeyCommand::parse(&bcast[len_b..]).unwrap(), cmd);

    let unicast = build_switch_key_aps(&cmd, 0x34, false);
    let (hdr_u, len_u) = ApsHeader::parse(&unicast).unwrap();
    assert_eq!(hdr_u.frame_type, ApsFrameType::Command);
    assert_eq!(hdr_u.delivery_mode, ApsDeliveryMode::Unicast);
    assert!(!hdr_u.security); // Table 4-7: SHALL NOT be used
    assert!(hdr_u.ack_request); // §4.4.11 rule 4
    assert_eq!(SwitchKeyCommand::parse(&unicast[len_u..]).unwrap(), cmd);
}

#[test]
fn pro_4_4_1_3_table4_7_tunnel_data_outer_no_aps_encryption_inner_aps_encrypted() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    let sp = host
        .build_transport_key_via_router_spinel(ROUTER_SHORT, DEV_IEEE, 4, &ZIGBEE_ALLIANCE_09_KEY)
        .unwrap();
    let psdu = extract_psdu_spinel(&sp);
    let mac = parse_frame(psdu).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, Some(COORD_IEEE)).unwrap();
    assert!(nwk.header.frame_ctrl.security);
    assert_eq!(nwk.header.dst_addr, ROUTER_SHORT);

    // Outer Tunnel-Data APS: security=false, ack_request=false (Table 4-7 & §4.4.11).
    let (outer_aps, outer_len) = ApsHeader::parse(&nwk.payload).unwrap();
    assert_eq!(outer_aps.frame_type, ApsFrameType::Command);
    assert!(!outer_aps.security);
    assert!(!outer_aps.ack_request);
    let tunnel = parse_aps_tunnel_data(&nwk.payload[outer_len..]).unwrap();
    assert_eq!(tunnel.dst_ieee, DEV_IEEE);

    // Inner Transport-Key APS: security=true, KeyTransportKey, ack_request=false.
    let (inner_aps, fc, tk) =
        parse_transport_key_aps(&tunnel.inner_aps_frame, &ZIGBEE_ALLIANCE_09_KEY, None).unwrap();
    assert!(inner_aps.security);
    assert!(!inner_aps.ack_request);
    assert_eq!(fc, 4);
    assert_eq!(tk.network_key, NWK_KEY_1);
    assert_eq!(tk.dst_ieee, DEV_IEEE);
}

#[test]
fn pro_4_4_1_3_table4_7_verify_key_accepts_unencrypted_and_aps_encrypted() {
    // Unencrypted Verify-Key (standard Table 4-7).
    let mut host1 = new_host();
    host1.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    host1.register_pending_tclk(DEV_IEEE, DEV_TCLK);
    let vk = VerifyKeyCommand::for_tclk(DEV_IEEE, &DEV_TCLK);
    let unenc = build_aps_cmd_unsecured(1, true, ApsDeliveryMode::Unicast, &vk.encode());
    let rx1 = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &unenc,
    );
    assert_eq!(
        host1.handle_spinel_rx(&rx1, 10_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: DEV_IEEE
        }
    );

    // APS-encrypted Verify-Key (Table 4-7 line 10353: SHALL accept additional security).
    let mut host2 = new_host();
    host2.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    host2.register_pending_tclk(DEV_IEEE, DEV_TCLK);
    let enc = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        DEV_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ZIGBEE_ALLIANCE_09_KEY,
        &vk.encode(),
    );
    let rx2 = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &enc,
    );
    assert_eq!(
        host2.handle_spinel_rx(&rx2, 10_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: DEV_IEEE
        }
    );
}

#[test]
fn pro_4_4_1_3_table4_7_confirm_key_tclk_with_key_entry_aps_encrypted_data_key() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    host.register_pending_tclk(DEV_IEEE, DEV_TCLK);
    let vk = VerifyKeyCommand::for_tclk(DEV_IEEE, &DEV_TCLK);
    let unenc = build_aps_cmd_unsecured(5, true, ApsDeliveryMode::Unicast, &vk.encode());
    let rx = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &unenc,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: DEV_IEEE
        }
    );
    let tx = host.tick(10_000);
    let (aps_hdr, confirm) = find_confirm_key_in_tx(&tx, &NWK_KEY_1, Some(&DEV_TCLK))
        .expect("Confirm-Key must be emitted and encrypted with verified DEV_TCLK");
    assert!(aps_hdr.security);
    assert!(aps_hdr.ack_request);
    assert_eq!(confirm.status, APS_STATUS_SUCCESS);
    assert_eq!(confirm.key_type, REQUEST_KEY_TYPE_TC_LINK_KEY);
    assert_eq!(confirm.dst_ieee, DEV_IEEE);
}

#[test]
fn pro_4_4_1_3_table4_7_confirm_key_no_key_entry_unencrypted_security_fail() {
    // 05-3474-23 §4.4.8.1.3 step 4a: no entry in apsDeviceKeyPairSet -> Confirm-Key(FAILURE)
    // SHALL NOT be APS encrypted.
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    let vk = VerifyKeyCommand::for_tclk(DEV_IEEE, &DEV_TCLK);
    let unenc = build_aps_cmd_unsecured(6, true, ApsDeliveryMode::Unicast, &vk.encode());
    let rx = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &unenc,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000).unwrap(),
        HostEvent::TclkVerifyFailed {
            device_ieee: DEV_IEEE
        }
    );
    let tx = host.tick(10_000);
    let (aps_hdr, confirm) = find_confirm_key_in_tx(&tx, &NWK_KEY_1, None)
        .expect("Confirm-Key(SECURITY_FAIL) must be emitted unencrypted");
    assert!(!aps_hdr.security);
    assert_eq!(confirm.status, APS_STATUS_SECURITY_FAIL);
    assert_eq!(confirm.key_type, REQUEST_KEY_TYPE_TC_LINK_KEY);
    assert_eq!(confirm.dst_ieee, DEV_IEEE);
}

#[test]
fn pro_4_4_1_3_table4_7_non_unicast_update_device_request_key_verify_key_rejected() {
    let mut host = new_host();
    host.set_tclk_rng_seed([0xCC; 32]);
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    host.permit_join(60, 1_000);

    // 1. Broadcast Update-Device -> InvalidDeliveryMode
    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let upd_bcast = build_aps_cmd_secured(
        1,
        false,
        ApsDeliveryMode::Broadcast,
        1,
        ROUTER_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ROUTER_TCLK,
        &upd.encode(),
    );
    let rx_upd = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        ROUTER_SHORT,
        NWK_BROADCAST_RX_ON_IDLE,
        ROUTER_IEEE,
        Some(ROUTER_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &upd_bcast,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_upd, 2_000),
        Err(HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(_)))
    ));

    // 2. Broadcast Request-Key -> InvalidDeliveryMode
    let req = RequestKeyCommand::trust_center_link_key().encode();
    let req_bcast = build_aps_cmd_secured(
        2,
        false,
        ApsDeliveryMode::Broadcast,
        2,
        ROUTER_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ROUTER_TCLK,
        &req,
    );
    let rx_req = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        ROUTER_SHORT,
        NWK_BROADCAST_RX_ON_IDLE,
        ROUTER_IEEE,
        Some(ROUTER_IEEE),
        &NWK_KEY_1,
        0,
        2,
        2,
        &req_bcast,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_req, 3_000),
        Err(HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(_)))
    ));

    // 3. Broadcast Verify-Key (05-3474-23 §4.4.7.2.3 step 1) -> InvalidDeliveryMode
    let vk = VerifyKeyCommand::for_tclk(ROUTER_IEEE, &ROUTER_TCLK);
    let vk_bcast = build_aps_cmd_unsecured(3, false, ApsDeliveryMode::Broadcast, &vk.encode());
    let rx_vk = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        ROUTER_SHORT,
        NWK_BROADCAST_RX_ON_IDLE,
        ROUTER_IEEE,
        Some(ROUTER_IEEE),
        &NWK_KEY_1,
        0,
        3,
        3,
        &vk_bcast,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_vk, 4_000),
        Err(HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(_)))
    ));
}

#[test]
fn pro_4_4_1_3_table4_7_aps_cmd_rejects_nwk_key_type_in_aps_aux() {
    let aps = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        COORD_IEEE,
        true,
        ZigbeeKeyType::NetworkKey,
        &NWK_KEY_1,
        &[APS_CMD_REQUEST_KEY, REQUEST_KEY_TYPE_TC_LINK_KEY],
    );
    let (_, hdr_len) = ApsHeader::parse(&aps).unwrap();
    assert_eq!(
        decrypt_aps_command_payload(&aps, hdr_len, &NWK_KEY_1, Some(COORD_IEEE)),
        Err(ApsZclError::Nwk(NwkError::InvalidKeyType(
            ZigbeeKeyType::NetworkKey as u8
        )))
    );
}

// ============================================================================
// SECTION B: 05-3474-23 §4.4.11 APS Security Command Wire Formats & Edge Cases
// ============================================================================

#[test]
fn pro_4_4_11_1_transport_key_standard_nwk_wire_layout_35_bytes() {
    for seq in [0x00u8, 0x01, 0x7F, 0xFF] {
        let cmd = TransportKeyCommand {
            network_key: NWK_KEY_1,
            key_seq_num: seq,
            dst_ieee: DEV_IEEE,
            src_ieee: COORD_IEEE,
        };
        let raw = cmd.encode();
        assert_eq!(raw.len(), 35);
        assert_eq!(raw[0], APS_CMD_TRANSPORT_KEY);
        assert_eq!(raw[1], TRANSPORT_KEY_TYPE_STANDARD_NWK);
        assert_eq!(&raw[2..18], &NWK_KEY_1);
        assert_eq!(raw[18], seq);
        assert_eq!(&raw[19..27], &DEV_IEEE.to_le_bytes());
        assert_eq!(&raw[27..35], &COORD_IEEE.to_le_bytes());
        assert_eq!(TransportKeyCommand::parse(&raw).unwrap(), cmd);
    }
}

#[test]
fn pro_4_4_11_1_transport_key_tclk_wire_layout_34_bytes() {
    let cmd = TransportLinkKeyCommand {
        link_key: DEV_TCLK,
        dst_ieee: DEV_IEEE,
        src_ieee: COORD_IEEE,
    };
    let raw = cmd.encode();
    assert_eq!(raw.len(), 34);
    assert_eq!(raw[0], APS_CMD_TRANSPORT_KEY);
    assert_eq!(raw[1], TRANSPORT_KEY_TYPE_TC_LINK_KEY);
    assert_eq!(&raw[2..18], &DEV_TCLK);
    assert_eq!(&raw[18..26], &DEV_IEEE.to_le_bytes());
    assert_eq!(&raw[26..34], &COORD_IEEE.to_le_bytes());
    assert_eq!(TransportLinkKeyCommand::parse(&raw).unwrap(), cmd);
}

#[test]
fn pro_4_4_11_1_transport_key_key_types_0x00_to_0x05_and_reserved_0xb0_0xff() {
    let mut nwk_raw = TransportKeyCommand {
        network_key: NWK_KEY_1,
        key_seq_num: 1,
        dst_ieee: DEV_IEEE,
        src_ieee: COORD_IEEE,
    }
    .encode();
    let mut tclk_raw = TransportLinkKeyCommand {
        link_key: DEV_TCLK,
        dst_ieee: DEV_IEEE,
        src_ieee: COORD_IEEE,
    }
    .encode();

    for kt in [0x00u8, 0x02, 0x03, 0x04, 0x05, 0xB0, 0xFF] {
        nwk_raw[1] = kt;
        assert_eq!(
            TransportKeyCommand::parse(&nwk_raw),
            Err(ApsZclError::InvalidCommand(kt))
        );
    }
    for kt in [0x00u8, 0x01, 0x02, 0x03, 0x05, 0xB0, 0xFF] {
        tclk_raw[1] = kt;
        assert_eq!(
            TransportLinkKeyCommand::parse(&tclk_raw),
            Err(ApsZclError::InvalidCommand(kt))
        );
    }
    // Wrong command ID
    nwk_raw[1] = TRANSPORT_KEY_TYPE_STANDARD_NWK;
    nwk_raw[0] = APS_CMD_SWITCH_KEY;
    assert_eq!(
        TransportKeyCommand::parse(&nwk_raw),
        Err(ApsZclError::InvalidCommand(APS_CMD_SWITCH_KEY))
    );
    tclk_raw[1] = TRANSPORT_KEY_TYPE_TC_LINK_KEY;
    tclk_raw[0] = APS_CMD_REMOVE_DEVICE;
    assert_eq!(
        TransportLinkKeyCommand::parse(&tclk_raw),
        Err(ApsZclError::InvalidCommand(APS_CMD_REMOVE_DEVICE))
    );
    // Truncated buffers
    for len in 0..35 {
        assert_eq!(
            TransportKeyCommand::parse(&nwk_raw[..len]),
            Err(ApsZclError::TooShort)
        );
    }
    for len in 0..34 {
        assert_eq!(
            TransportLinkKeyCommand::parse(&tclk_raw[..len]),
            Err(ApsZclError::TooShort)
        );
    }
}

#[test]
fn pro_4_4_11_1_transport_key_aps_parse_rejects_wrong_frame_type_and_unencrypted() {
    let nwk_cmd = TransportKeyCommand {
        network_key: NWK_KEY_1,
        key_seq_num: 1,
        dst_ieee: DEV_IEEE,
        src_ieee: COORD_IEEE,
    };
    let tclk_cmd = TransportLinkKeyCommand {
        link_key: DEV_TCLK,
        dst_ieee: DEV_IEEE,
        src_ieee: COORD_IEEE,
    };
    // Unencrypted APS command
    let unenc_nwk = build_aps_cmd_unsecured(1, false, ApsDeliveryMode::Unicast, &nwk_cmd.encode());
    assert_eq!(
        parse_transport_key_aps(&unenc_nwk, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE)),
        Err(ApsZclError::SecurityNotEnabled)
    );
    let unenc_tclk = build_aps_cmd_unsecured(1, true, ApsDeliveryMode::Unicast, &tclk_cmd.encode());
    assert_eq!(
        parse_transport_link_key_aps(&unenc_tclk, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE)),
        Err(ApsZclError::SecurityNotEnabled)
    );

    // Wrong APS frame type (Data instead of Command)
    let mut data_hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false);
    data_hdr.security = true;
    let data_bytes = data_hdr.encode();
    assert_eq!(
        parse_transport_key_aps(&data_bytes, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE)),
        Err(ApsZclError::InvalidFrameType(ApsFrameType::Data as u8))
    );
    assert_eq!(
        parse_transport_link_key_aps(&data_bytes, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE)),
        Err(ApsZclError::InvalidFrameType(ApsFrameType::Data as u8))
    );

    // Swapped key types: KLK frame passed to parse_transport_key_aps, KTK frame to parse_transport_link_key_aps.
    let klk_frame = build_transport_link_key_aps(&tclk_cmd, 1, 1, &ZIGBEE_ALLIANCE_09_KEY).unwrap();
    assert_eq!(
        parse_transport_key_aps(&klk_frame, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE)),
        Err(ApsZclError::Nwk(NwkError::InvalidKeyType(
            ZigbeeKeyType::KeyLoadKey as u8
        )))
    );
    let ktk_frame = build_transport_key_aps(&nwk_cmd, 1, 1, &ZIGBEE_ALLIANCE_09_KEY).unwrap();
    assert_eq!(
        parse_transport_link_key_aps(&ktk_frame, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE)),
        Err(ApsZclError::Nwk(NwkError::InvalidKeyType(
            ZigbeeKeyType::KeyTransportKey as u8
        )))
    );
}

#[test]
fn pro_4_4_11_1_transport_key_aps_fallback_tc_ieee_and_mismatch() {
    let nwk_cmd = TransportKeyCommand {
        network_key: NWK_KEY_1,
        key_seq_num: 2,
        dst_ieee: DEV_IEEE,
        src_ieee: COORD_IEEE,
    };
    let ktk = derive_key_transport_key(&ZIGBEE_ALLIANCE_09_KEY);
    // Compact APS aux (extended_nonce = false) -> requires fallback_tc_ieee.
    let compact = build_aps_cmd_secured(
        7,
        false,
        ApsDeliveryMode::Unicast,
        12,
        COORD_IEEE,
        false,
        ZigbeeKeyType::KeyTransportKey,
        &ktk,
        &nwk_cmd.encode(),
    );
    assert_eq!(
        parse_transport_key_aps(&compact, &ZIGBEE_ALLIANCE_09_KEY, None),
        Err(ApsZclError::MissingSourceIeee)
    );
    let (_, fc, parsed) =
        parse_transport_key_aps(&compact, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE)).unwrap();
    assert_eq!(fc, 12);
    assert_eq!(parsed, nwk_cmd);

    // Extended nonce present, but fallback_tc_ieee mismatches aux.source_ieee -> AuthFailed.
    let full = build_transport_key_aps(&nwk_cmd, 8, 13, &ZIGBEE_ALLIANCE_09_KEY).unwrap();
    assert_eq!(
        parse_transport_key_aps(&full, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE ^ 1)),
        Err(ApsZclError::Crypto(CcmError::AuthFailed))
    );
}

#[test]
fn pro_4_4_11_1_direct_transport_key_spinel_nwk_unsecured_with_both_ieees() {
    let mut host = new_host();
    let sp = host
        .build_transport_key_spinel(DEV_SHORT, DEV_IEEE, 3, &ZIGBEE_ALLIANCE_09_KEY)
        .unwrap();
    let psdu = extract_psdu_spinel(&sp);
    let mac = parse_frame(psdu).unwrap();
    assert_eq!(mac.prefix.dst_addr, Addr::Extended(DEV_IEEE));
    let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, None).unwrap();
    assert!(!nwk.header.frame_ctrl.security);
    assert_eq!(nwk.aux_sec, None);
    assert_eq!(nwk.header.dst_addr, DEV_SHORT);
    assert_eq!(nwk.header.dst_ieee, Some(DEV_IEEE));
    assert_eq!(nwk.header.src_ieee, Some(COORD_IEEE));
    assert_eq!(nwk.header.radius, 1);

    let (aps, fc, tk) =
        parse_transport_key_aps(&nwk.payload, &ZIGBEE_ALLIANCE_09_KEY, None).unwrap();
    assert!(aps.security);
    assert!(!aps.ack_request);
    assert_eq!(fc, 3);
    assert_eq!(tk.network_key, NWK_KEY_1);
    assert_eq!(tk.dst_ieee, DEV_IEEE);
    assert_eq!(tk.src_ieee, COORD_IEEE);
}

#[test]
fn pro_4_4_11_2_update_device_wire_layout_12_bytes_all_4_statuses() {
    let statuses = [
        (0x00u8, UpdateDeviceStatus::StandardSecuredRejoin),
        (0x01u8, UpdateDeviceStatus::StandardUnsecuredJoin),
        (0x02u8, UpdateDeviceStatus::DeviceLeft),
        (0x03u8, UpdateDeviceStatus::TrustCenterRejoin),
    ];
    for (byte, status) in statuses {
        assert_eq!(UpdateDeviceStatus::from_u8(byte), Ok(status));
        let cmd = UpdateDeviceCommand {
            device_ieee: DEV_IEEE,
            device_short: DEV_SHORT,
            status,
        };
        let raw = cmd.encode();
        assert_eq!(raw.len(), 12);
        assert_eq!(raw[0], APS_CMD_UPDATE_DEVICE);
        assert_eq!(&raw[1..9], &DEV_IEEE.to_le_bytes());
        assert_eq!(&raw[9..11], &DEV_SHORT.to_le_bytes());
        assert_eq!(raw[11], byte);
        assert_eq!(UpdateDeviceCommand::parse(&raw).unwrap(), cmd);
    }
    for bad in 0x04u8..=0xFF {
        assert_eq!(
            UpdateDeviceStatus::from_u8(bad),
            Err(ApsZclError::InvalidStatus(bad))
        );
    }
    let mut bad_cmd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::DeviceLeft,
    }
    .encode();
    bad_cmd[0] = APS_CMD_REMOVE_DEVICE;
    assert_eq!(
        UpdateDeviceCommand::parse(&bad_cmd),
        Err(ApsZclError::InvalidCommand(APS_CMD_REMOVE_DEVICE))
    );
    for len in 0..12 {
        assert_eq!(
            UpdateDeviceCommand::parse(&bad_cmd[..len]),
            Err(ApsZclError::TooShort)
        );
    }
}

#[test]
fn pro_4_4_11_2_update_device_invalid_device_ieee_and_short_ignored() {
    let mut host = new_host();
    host.permit_join(60, 1_000);
    let bad_ieees = [0u64, u64::MAX, COORD_IEEE];
    let bad_shorts = [0x0000u16, 0xFFF8, 0xFFFC, 0xFFFD, 0xFFFF];
    for status in [
        UpdateDeviceStatus::StandardSecuredRejoin,
        UpdateDeviceStatus::StandardUnsecuredJoin,
        UpdateDeviceStatus::DeviceLeft,
        UpdateDeviceStatus::TrustCenterRejoin,
    ] {
        for &ieee in &bad_ieees {
            let ev = host
                .handle_update_device(
                    ROUTER_SHORT,
                    UpdateDeviceCommand {
                        device_ieee: ieee,
                        device_short: DEV_SHORT,
                        status,
                    },
                    2_000,
                )
                .unwrap();
            assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
        }
        for &short in &bad_shorts {
            let ev = host
                .handle_update_device(
                    ROUTER_SHORT,
                    UpdateDeviceCommand {
                        device_ieee: DEV_IEEE,
                        device_short: short,
                        status,
                    },
                    2_000,
                )
                .unwrap();
            assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
        }
    }
}

#[test]
fn pro_4_4_11_2_update_device_unsecured_join_parent_coordinator_vs_router() {
    // Direct join (parent_short == 0x0000) -> NWK-unsecured Transport-Key.
    let mut host_direct = new_host();
    host_direct.permit_join(60, 1_000);
    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    assert_eq!(
        host_direct
            .handle_update_device(0x0000, upd, 2_000)
            .unwrap(),
        HostEvent::UpdateDevice {
            parent_short: 0x0000,
            cmd: upd
        }
    );
    let tx_direct = host_direct.tick(2_000);
    assert_eq!(tx_direct.len(), 1);
    let mac_d = parse_frame(extract_psdu_spinel(&tx_direct[0])).unwrap();
    let nwk_d = decrypt_nwk_frame(mac_d.payload, &NWK_KEY_1, None).unwrap();
    assert!(!nwk_d.header.frame_ctrl.security);
    assert!(parse_transport_key_aps(&nwk_d.payload, &ZIGBEE_ALLIANCE_09_KEY, None).is_ok());

    // Router-mediated join (parent_short == ROUTER_SHORT) -> NWK-secured Tunnel-Data(Transport-Key).
    let mut host_router = new_host();
    host_router.permit_join(60, 1_000);
    assert_eq!(
        host_router
            .handle_update_device(ROUTER_SHORT, upd, 2_000)
            .unwrap(),
        HostEvent::UpdateDevice {
            parent_short: ROUTER_SHORT,
            cmd: upd
        }
    );
    let tx_router = host_router.tick(2_000);
    assert_eq!(tx_router.len(), 1);
    let mac_r = parse_frame(extract_psdu_spinel(&tx_router[0])).unwrap();
    let nwk_r = decrypt_nwk_frame(mac_r.payload, &NWK_KEY_1, Some(COORD_IEEE)).unwrap();
    assert!(nwk_r.header.frame_ctrl.security);
    assert_eq!(nwk_r.header.dst_addr, ROUTER_SHORT);
    let (outer_aps, outer_len) = ApsHeader::parse(&nwk_r.payload).unwrap();
    assert!(!outer_aps.security);
    let tunnel = parse_aps_tunnel_data(&nwk_r.payload[outer_len..]).unwrap();
    assert_eq!(tunnel.dst_ieee, DEV_IEEE);
    assert!(
        parse_transport_key_aps(&tunnel.inner_aps_frame, &ZIGBEE_ALLIANCE_09_KEY, None).is_ok()
    );
}

#[test]
fn pro_4_4_11_2_update_device_unsecured_join_closed_permit_join_ignored() {
    let mut host = new_host();
    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let ev = host.handle_update_device(ROUTER_SHORT, upd, 5_000).unwrap();
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
    assert!(host.tick(5_000).is_empty());
}

#[test]
fn pro_4_4_11_2_update_device_secured_rejoin_known_vs_unknown_device() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    host.import_backup_device(0x4000, DEV_IEEE + 99, Some(DEV_TCLK_2));

    // Unknown device with permit_join closed -> ignored.
    let unknown_upd = UpdateDeviceCommand {
        device_ieee: 0x0015_8D00_9999_9999,
        device_short: 0x4567,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    };
    assert_eq!(
        host.handle_update_device(ROUTER_SHORT, unknown_upd, 2_000)
            .unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );

    // Known device attempting to claim another verified-TCLK device's short (0x4000) -> ignored.
    let collide_upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: 0x4000,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    };
    assert_eq!(
        host.handle_update_device(ROUTER_SHORT, collide_upd, 3_000)
            .unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert_eq!(host.short_to_ieee(0x4000), Some(DEV_IEEE + 99));
    // Drain the NWK_STATUS(ADDRESS_CONFLICT) emitted on short-address collision before testing ok_upd.
    let _ = host.tick(3_000);

    // Known device updating to free short 0x3099 -> accepted, no Transport-Key queued, TCLK preserved.
    let ok_upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: 0x3099,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    };
    assert_eq!(
        host.handle_update_device(ROUTER_SHORT, ok_upd, 4_000)
            .unwrap(),
        HostEvent::UpdateDevice {
            parent_short: ROUTER_SHORT,
            cmd: ok_upd
        }
    );
    assert_eq!(host.ieee_to_short(DEV_IEEE), Some(0x3099));
    assert_eq!(host.device_link_key(DEV_IEEE), DEV_TCLK);
    assert!(host.tick(4_000).is_empty());
}

#[test]
fn pro_4_4_11_2_update_device_device_left_unverified_purges_vs_verified_preserves_tclk() {
    let mut host = new_host();
    host.import_backup_device(0x3100, DEV_IEEE, None);
    host.import_backup_device(0x3200, DEV_IEEE + 1, Some(DEV_TCLK));

    // Unverified device -> purged completely.
    let ev1 = host
        .handle_update_device(
            ROUTER_SHORT,
            UpdateDeviceCommand {
                device_ieee: DEV_IEEE,
                device_short: 0x3100,
                status: UpdateDeviceStatus::DeviceLeft,
            },
            2_000,
        )
        .unwrap();
    assert_eq!(
        ev1,
        HostEvent::DeviceLeft {
            short_addr: 0x3100,
            ieee: DEV_IEEE,
            rejoin: false
        }
    );
    assert_eq!(host.short_to_ieee(0x3100), None);

    // Verified-TCLK device with WRONG short -> ignored.
    let ev_bad = host
        .handle_update_device(
            ROUTER_SHORT,
            UpdateDeviceCommand {
                device_ieee: DEV_IEEE + 1,
                device_short: 0x3299,
                status: UpdateDeviceStatus::DeviceLeft,
            },
            3_000,
        )
        .unwrap();
    assert_eq!(ev_bad, HostEvent::IgnoredMacFrame(FrameType::Data));

    // Verified-TCLK device with matching short -> emits DeviceLeft AND preserves verified TCLK.
    let ev2 = host
        .handle_update_device(
            ROUTER_SHORT,
            UpdateDeviceCommand {
                device_ieee: DEV_IEEE + 1,
                device_short: 0x3200,
                status: UpdateDeviceStatus::DeviceLeft,
            },
            4_000,
        )
        .unwrap();
    assert_eq!(
        ev2,
        HostEvent::DeviceLeft {
            short_addr: 0x3200,
            ieee: DEV_IEEE + 1,
            rejoin: false
        }
    );
    assert!(host.has_verified_tclk(DEV_IEEE + 1));
    assert_eq!(host.device_link_key(DEV_IEEE + 1), DEV_TCLK);
}

#[test]
fn pro_4_4_11_2_update_device_device_left_for_router_neighbor_ignored() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    // Send a Link Status from ROUTER_SHORT so it is recorded as a DeviceType::Router neighbor.
    let ls_payload = zigbee_host::nwk::build_link_status_cmd(&[], true, true);
    let mut fcf = NwkFrameControl::command_secured();
    fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: 0xFFFC,
        src_addr: ROUTER_SHORT,
        radius: 1,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(ROUTER_IEEE),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(1, ROUTER_IEEE, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &ls_payload, &NWK_KEY_1).unwrap();
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Short,
        },
        seq_num: Some(1),
        dst_pan_id: Some(PAN_ID),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::Short(ROUTER_SHORT),
        aux_security: None,
        header_ies: &[],
        payload: &enc_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    let _ = host
        .handle_spinel_rx(&wrap_psdu_spinel(&psdu[..len]), 1_000)
        .unwrap();

    // Third-party Update-Device(DeviceLeft) targeting ROUTER_SHORT must be ignored.
    let ev = host
        .handle_update_device(
            0x2001,
            UpdateDeviceCommand {
                device_ieee: ROUTER_IEEE,
                device_short: ROUTER_SHORT,
                status: UpdateDeviceStatus::DeviceLeft,
            },
            2_000,
        )
        .unwrap();
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
}

#[test]
fn pro_4_4_11_2_update_device_tc_rejoin_policy_matrix() {
    // Case 1: Known HA 1.2 device (no unique TCLK), permit_join closed,
    // allow_rejoins_with_well_known_key = false (default per 05-3474-23 §4.7.3 Table 4-42) -> ignored.
    let mut host = new_host();
    assert!(!host.allow_rejoins_with_well_known_key());
    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    assert_eq!(
        host.handle_update_device(ROUTER_SHORT, upd, 2_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );

    // Case 2: Enable allow_rejoins_with_well_known_key = true -> accepted, Transport-Key uses ZigBeeAlliance09.
    host.set_allow_rejoins_with_well_known_key(true);
    assert!(host.allow_rejoins_with_well_known_key());
    assert_eq!(
        host.handle_update_device(ROUTER_SHORT, upd, 3_000).unwrap(),
        HostEvent::UpdateDevice {
            parent_short: ROUTER_SHORT,
            cmd: upd
        }
    );
    let tx = host.tick(3_000);
    assert_eq!(tx.len(), 1);
    let mac = parse_frame(extract_psdu_spinel(&tx[0])).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, Some(COORD_IEEE)).unwrap();
    let (_, outer_len) = ApsHeader::parse(&nwk.payload).unwrap();
    let tunnel = parse_aps_tunnel_data(&nwk.payload[outer_len..]).unwrap();
    assert!(
        parse_transport_key_aps(&tunnel.inner_aps_frame, &ZIGBEE_ALLIANCE_09_KEY, None).is_ok()
    );

    // Case 3: Verified-TCLK device with permit_join closed & allow_rejoins_with_well_known_key = false ->
    // accepted, Transport-Key encrypted under device's unique DEV_TCLK!
    let mut host2 = new_host();
    host2.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    assert_eq!(
        host2
            .handle_update_device(ROUTER_SHORT, upd, 4_000)
            .unwrap(),
        HostEvent::UpdateDevice {
            parent_short: ROUTER_SHORT,
            cmd: upd
        }
    );
    let tx2 = host2.tick(4_000);
    let mac2 = parse_frame(extract_psdu_spinel(&tx2[0])).unwrap();
    let nwk2 = decrypt_nwk_frame(mac2.payload, &NWK_KEY_1, Some(COORD_IEEE)).unwrap();
    let (_, outer_len2) = ApsHeader::parse(&nwk2.payload).unwrap();
    let tunnel2 = parse_aps_tunnel_data(&nwk2.payload[outer_len2..]).unwrap();
    assert!(parse_transport_key_aps(&tunnel2.inner_aps_frame, &DEV_TCLK, None).is_ok());
    assert!(
        parse_transport_key_aps(&tunnel2.inner_aps_frame, &ZIGBEE_ALLIANCE_09_KEY, None).is_err()
    );
}

#[test]
fn pro_4_4_11_3_remove_device_wire_layout_9_bytes_and_aps_roundtrip() {
    let cmd = RemoveDeviceCommand {
        target_ieee: DEV_IEEE,
    };
    let raw = cmd.encode();
    assert_eq!(raw.len(), 9);
    assert_eq!(raw[0], APS_CMD_REMOVE_DEVICE);
    assert_eq!(&raw[1..9], &DEV_IEEE.to_le_bytes());
    assert_eq!(RemoveDeviceCommand::parse(&raw).unwrap(), cmd);

    for len in 0..9 {
        assert_eq!(
            RemoveDeviceCommand::parse(&raw[..len]),
            Err(ApsZclError::TooShort)
        );
    }
    let mut bad = raw;
    bad[0] = APS_CMD_UPDATE_DEVICE;
    assert_eq!(
        RemoveDeviceCommand::parse(&bad),
        Err(ApsZclError::InvalidCommand(APS_CMD_UPDATE_DEVICE))
    );

    let aps = build_remove_device_aps(&cmd, 0x44, 17, COORD_IEEE, &ROUTER_TCLK).unwrap();
    let (hdr, fc, parsed) = parse_remove_device_aps(&aps, &ROUTER_TCLK, None).unwrap();
    assert_eq!(hdr.aps_counter, 0x44);
    assert!(hdr.security);
    assert!(hdr.ack_request);
    assert_eq!(fc, 17);
    assert_eq!(parsed, cmd);

    let mut tampered = aps.clone();
    *tampered.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        parse_remove_device_aps(&tampered, &ROUTER_TCLK, None),
        Err(ApsZclError::Crypto(CcmError::AuthFailed))
    );
}

#[test]
fn pro_4_4_11_3_remove_device_spinel_uses_parent_unique_link_key_or_global() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    let f1 = host
        .build_remove_device_spinel(ROUTER_SHORT, ROUTER_IEEE, DEV_IEEE)
        .unwrap();
    let nwk1 = decrypt_nwk_frame(
        parse_frame(extract_psdu_spinel(&f1)).unwrap().payload,
        &NWK_KEY_1,
        Some(COORD_IEEE),
    )
    .unwrap();
    let (_, _, rm1) = parse_remove_device_aps(&nwk1.payload, &ROUTER_TCLK, None).unwrap();
    assert_eq!(rm1.target_ieee, DEV_IEEE);
    assert!(parse_remove_device_aps(&nwk1.payload, &ZIGBEE_ALLIANCE_09_KEY, None).is_err());

    // Parent without unique TCLK -> encrypted under ZIGBEE_ALLIANCE_09_KEY.
    let f2 = host
        .build_remove_device_spinel(0x2002, ROUTER_IEEE + 2, DEV_IEEE)
        .unwrap();
    let nwk2 = decrypt_nwk_frame(
        parse_frame(extract_psdu_spinel(&f2)).unwrap().payload,
        &NWK_KEY_1,
        Some(COORD_IEEE),
    )
    .unwrap();
    let (_, _, rm2) =
        parse_remove_device_aps(&nwk2.payload, &ZIGBEE_ALLIANCE_09_KEY, None).unwrap();
    assert_eq!(rm2.target_ieee, DEV_IEEE);
}

#[test]
fn pro_4_4_11_4_request_key_wire_layout_all_key_types_and_truncation() {
    // TCLK request (0x04): 2 bytes, partner_ieee = None.
    let tclk_req = RequestKeyCommand::trust_center_link_key();
    let raw_tclk = tclk_req.encode();
    assert_eq!(
        raw_tclk,
        vec![APS_CMD_REQUEST_KEY, REQUEST_KEY_TYPE_TC_LINK_KEY]
    );
    assert_eq!(RequestKeyCommand::parse(&raw_tclk).unwrap(), tclk_req);

    // App Link Key request (0x02): 10 bytes, partner_ieee = Some.
    let app_req = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_APP_LINK_KEY,
        partner_ieee: Some(ROUTER_IEEE),
    };
    let raw_app = app_req.encode();
    assert_eq!(raw_app.len(), 10);
    assert_eq!(raw_app[0], APS_CMD_REQUEST_KEY);
    assert_eq!(raw_app[1], REQUEST_KEY_TYPE_APP_LINK_KEY);
    assert_eq!(&raw_app[2..10], &ROUTER_IEEE.to_le_bytes());
    assert_eq!(RequestKeyCommand::parse(&raw_app).unwrap(), app_req);

    // App Link Key request truncated (< 10 bytes) -> TooShort.
    for len in 2..10 {
        assert_eq!(
            RequestKeyCommand::parse(&raw_app[..len]),
            Err(ApsZclError::TooShort)
        );
    }

    // Other key types (0x00, 0x01, 0x03, 0x05, 0xFF): 2 bytes, partner_ieee = None.
    for kt in [0x00u8, 0x01, 0x03, 0x05, 0xFF] {
        let parsed = RequestKeyCommand::parse(&[APS_CMD_REQUEST_KEY, kt]).unwrap();
        assert_eq!(parsed.key_type, kt);
        assert_eq!(parsed.partner_ieee, None);
    }

    // < 2 bytes -> TooShort; wrong cmd_id -> InvalidCommand.
    assert_eq!(RequestKeyCommand::parse(&[]), Err(ApsZclError::TooShort));
    assert_eq!(
        RequestKeyCommand::parse(&[APS_CMD_REQUEST_KEY]),
        Err(ApsZclError::TooShort)
    );
    assert_eq!(
        RequestKeyCommand::parse(&[APS_CMD_VERIFY_KEY, 0x04]),
        Err(ApsZclError::InvalidCommand(APS_CMD_VERIFY_KEY))
    );
}

#[test]
fn pro_4_4_11_4_request_key_non_tclk_key_types_ignored_on_rx() {
    let mut host = new_host();
    host.set_tclk_rng_seed([0xDD; 32]);
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));

    let cmds = [
        RequestKeyCommand {
            key_type: 0x01,
            partner_ieee: None,
        },
        RequestKeyCommand {
            key_type: REQUEST_KEY_TYPE_APP_LINK_KEY,
            partner_ieee: Some(ROUTER_IEEE),
        },
        RequestKeyCommand {
            key_type: 0x03,
            partner_ieee: None,
        },
        RequestKeyCommand {
            key_type: 0xFF,
            partner_ieee: None,
        },
    ];
    for (i, cmd) in cmds.iter().enumerate() {
        let aps = build_aps_cmd_secured(
            1 + i as u8,
            true,
            ApsDeliveryMode::Unicast,
            1 + i as u32,
            DEV_IEEE,
            true,
            ZigbeeKeyType::DataKey,
            &DEV_TCLK,
            &cmd.encode(),
        );
        let rx = build_nwk_data_spinel_full(
            DEV_SHORT,
            DEV_SHORT,
            0x0000,
            DEV_IEEE,
            Some(DEV_IEEE),
            &NWK_KEY_1,
            0,
            1 + i as u32,
            1 + i as u8,
            &aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx, 1_000 + i as u64 * 1_000)
                .unwrap(),
            HostEvent::IgnoredMacFrame(FrameType::Data)
        );
    }
    assert!(host.tick(10_000).is_empty());
}

#[test]
fn pro_4_4_11_5_switch_key_wire_layout_2_bytes_and_spinel_broadcast() {
    for seq in [0x00u8, 0x01, 0xFE, 0xFF] {
        let cmd = SwitchKeyCommand { key_seq_num: seq };
        let raw = cmd.encode();
        assert_eq!(raw, [APS_CMD_SWITCH_KEY, seq]);
        assert_eq!(SwitchKeyCommand::parse(&raw).unwrap(), cmd);
    }
    assert_eq!(SwitchKeyCommand::parse(&[]), Err(ApsZclError::TooShort));
    assert_eq!(
        SwitchKeyCommand::parse(&[APS_CMD_SWITCH_KEY]),
        Err(ApsZclError::TooShort)
    );
    assert_eq!(
        SwitchKeyCommand::parse(&[APS_CMD_REMOVE_DEVICE, 1]),
        Err(ApsZclError::InvalidCommand(APS_CMD_REMOVE_DEVICE))
    );

    let mut host = new_host();
    let sp = host.build_switch_key_broadcast_spinel(0x2A).unwrap();
    let mac = parse_frame(extract_psdu_spinel(&sp)).unwrap();
    assert_eq!(mac.prefix.dst_addr, Addr::Short(0xFFFF));
    let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, Some(COORD_IEEE)).unwrap();
    assert!(nwk.header.frame_ctrl.security);
    assert_eq!(nwk.header.dst_addr, NWK_BROADCAST_RX_ON_IDLE);
    let (aps, aps_len) = ApsHeader::parse(&nwk.payload).unwrap();
    assert_eq!(aps.frame_type, ApsFrameType::Command);
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Broadcast);
    assert!(!aps.security);
    assert!(!aps.ack_request);
    assert_eq!(
        SwitchKeyCommand::parse(&nwk.payload[aps_len..]).unwrap(),
        SwitchKeyCommand { key_seq_num: 0x2A }
    );
}

#[test]
fn pro_4_4_11_6_tunnel_data_wire_layout_and_empty_inner_payload() {
    let inner = vec![0xDE, 0xAD, 0xBE, 0xEF];
    let raw = build_aps_tunnel_data(DEV_IEEE, &inner);
    assert_eq!(raw[0], APS_CMD_TUNNEL_DATA);
    assert_eq!(&raw[1..9], &DEV_IEEE.to_le_bytes());
    assert_eq!(&raw[9..], &inner[..]);
    let parsed = parse_aps_tunnel_data(&raw).unwrap();
    assert_eq!(
        parsed,
        ApsTunnelData {
            dst_ieee: DEV_IEEE,
            inner_aps_frame: inner,
        }
    );

    // Empty inner payload (exactly 9 bytes) is valid at the framing layer.
    let empty = ApsTunnelData {
        dst_ieee: DEV_IEEE,
        inner_aps_frame: Vec::new(),
    };
    assert_eq!(ApsTunnelData::parse(&empty.encode()).unwrap(), empty);

    for len in 0..9 {
        assert_eq!(
            parse_aps_tunnel_data(&raw[..len]),
            Err(ApsZclError::TooShort)
        );
    }
    let mut bad = raw;
    bad[0] = APS_CMD_SWITCH_KEY;
    assert_eq!(
        parse_aps_tunnel_data(&bad),
        Err(ApsZclError::InvalidCommand(APS_CMD_SWITCH_KEY))
    );
}

#[test]
fn pro_4_4_11_7_verify_key_wire_layout_26_bytes_and_ct_eq() {
    let vk = VerifyKeyCommand::for_tclk(DEV_IEEE, &DEV_TCLK);
    assert_eq!(vk.key_type, REQUEST_KEY_TYPE_TC_LINK_KEY);
    assert_eq!(vk.src_ieee, DEV_IEEE);
    assert_eq!(vk.initiator_hash, derive_key_verify_hash(&DEV_TCLK));

    let raw = vk.encode();
    assert_eq!(raw.len(), 26);
    assert_eq!(raw[0], APS_CMD_VERIFY_KEY);
    assert_eq!(raw[1], REQUEST_KEY_TYPE_TC_LINK_KEY);
    assert_eq!(&raw[2..10], &DEV_IEEE.to_le_bytes());
    assert_eq!(&raw[10..26], &vk.initiator_hash);
    assert_eq!(VerifyKeyCommand::parse(&raw).unwrap(), vk);

    for len in 0..26 {
        assert_eq!(
            VerifyKeyCommand::parse(&raw[..len]),
            Err(ApsZclError::TooShort)
        );
    }
    let mut bad = raw;
    bad[0] = APS_CMD_CONFIRM_KEY;
    assert_eq!(
        VerifyKeyCommand::parse(&bad),
        Err(ApsZclError::InvalidCommand(APS_CMD_CONFIRM_KEY))
    );
}

#[test]
fn pro_4_4_11_8_confirm_key_wire_layout_11_bytes_all_status_codes() {
    for status in [
        APS_STATUS_SUCCESS,
        APS_STATUS_ILLEGAL_REQUEST,
        APS_STATUS_NOT_SUPPORTED,
        APS_STATUS_SECURITY_FAIL,
    ] {
        let ck = ConfirmKeyCommand {
            status,
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            dst_ieee: DEV_IEEE,
        };
        let raw = ck.encode();
        assert_eq!(raw.len(), 11);
        assert_eq!(raw[0], APS_CMD_CONFIRM_KEY);
        assert_eq!(raw[1], status);
        assert_eq!(raw[2], REQUEST_KEY_TYPE_TC_LINK_KEY);
        assert_eq!(&raw[3..11], &DEV_IEEE.to_le_bytes());
        assert_eq!(ConfirmKeyCommand::parse(&raw).unwrap(), ck);
    }

    let ck = ConfirmKeyCommand {
        status: APS_STATUS_SUCCESS,
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        dst_ieee: DEV_IEEE,
    };
    let aps = build_confirm_key_aps(&ck, 0x55, 21, COORD_IEEE, &DEV_TCLK).unwrap();
    let (hdr, hdr_len) = ApsHeader::parse(&aps).unwrap();
    assert_eq!(hdr.frame_type, ApsFrameType::Command);
    assert!(hdr.security);
    assert!(hdr.ack_request);
    assert_eq!(hdr.aps_counter, 0x55);
    let (aux, _) = NwkAuxSecHeader::parse(&aps[hdr_len..]).unwrap();
    assert_eq!(aux.key_type, ZigbeeKeyType::DataKey);
    assert!(aux.extended_nonce);
    assert_eq!(aux.source_ieee, Some(COORD_IEEE));
    let (fc, pt) = decrypt_aps_command_payload(&aps, hdr_len, &DEV_TCLK, None).unwrap();
    assert_eq!(fc, 21);
    assert_eq!(ConfirmKeyCommand::parse(&pt).unwrap(), ck);

    let raw = ck.encode();
    for len in 0..11 {
        assert_eq!(
            ConfirmKeyCommand::parse(&raw[..len]),
            Err(ApsZclError::TooShort)
        );
    }
    let mut bad = raw;
    bad[0] = APS_CMD_VERIFY_KEY;
    assert_eq!(
        ConfirmKeyCommand::parse(&bad),
        Err(ApsZclError::InvalidCommand(APS_CMD_VERIFY_KEY))
    );
}

// ============================================================================
// SECTION C: 05-3474-23 §4.4.7–§4.4.8 Verify-Key & Confirm-Key Deep Conformance
// ============================================================================

#[test]
fn pro_4_4_7_2_3_verify_key_status_0x00_success_promotes_pending_and_resets_aps_fc() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    host.restore_incoming_aps_frame_counters(&[(DEV_IEEE, 42)]);
    host.register_pending_tclk(DEV_IEEE, DEV_TCLK_2);

    // Before Verify-Key, active key is still DEV_TCLK.
    assert_eq!(host.device_link_key(DEV_IEEE), DEV_TCLK);

    let vk = VerifyKeyCommand::for_tclk(DEV_IEEE, &DEV_TCLK_2);
    let aps = build_aps_cmd_unsecured(1, true, ApsDeliveryMode::Unicast, &vk.encode());
    let rx = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: DEV_IEEE
        }
    );
    // Promoted to DEV_TCLK_2 and incoming_aps_fc reset to 0 (§4.4.8.1.3 step 7).
    assert_eq!(host.device_link_key(DEV_IEEE), DEV_TCLK_2);
    assert!(host
        .export_incoming_aps_frame_counters()
        .into_iter()
        .all(|(ieee, _)| ieee != DEV_IEEE));
    let tx = host.tick(10_000);
    let (hdr, confirm) = find_confirm_key_in_tx(&tx, &NWK_KEY_1, Some(&DEV_TCLK_2))
        .expect("Confirm-Key encrypted under newly promoted DEV_TCLK_2");
    assert!(hdr.security);
    assert_eq!(confirm.status, APS_STATUS_SUCCESS);
}

#[test]
fn pro_4_4_7_2_3_verify_key_status_0xad_wrong_hash_keeps_pending_unpromoted() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    host.register_pending_tclk(DEV_IEEE, DEV_TCLK);

    let bad_vk = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: DEV_IEEE,
        initiator_hash: [0xEE; 16],
    };
    let aps_bad = build_aps_cmd_unsecured(1, true, ApsDeliveryMode::Unicast, &bad_vk.encode());
    let rx_bad = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &aps_bad,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_bad, 10_000).unwrap(),
        HostEvent::TclkVerifyFailed {
            device_ieee: DEV_IEEE
        }
    );
    assert!(!host.has_verified_tclk(DEV_IEEE));
    assert_eq!(host.device_link_key(DEV_IEEE), ZIGBEE_ALLIANCE_09_KEY);
    let tx = host.tick(10_000);
    let (_, confirm) = find_confirm_key_in_tx(&tx, &NWK_KEY_1, Some(&ZIGBEE_ALLIANCE_09_KEY))
        .expect("Confirm-Key(SECURITY_FAIL) emitted");
    assert_eq!(confirm.status, APS_STATUS_SECURITY_FAIL);

    // Subsequent valid Verify-Key still promotes pending DEV_TCLK!
    let good_vk = VerifyKeyCommand::for_tclk(DEV_IEEE, &DEV_TCLK);
    let aps_good = build_aps_cmd_unsecured(2, true, ApsDeliveryMode::Unicast, &good_vk.encode());
    let rx_good = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        2,
        2,
        &aps_good,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_good, 20_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: DEV_IEEE
        }
    );
    assert!(host.has_verified_tclk(DEV_IEEE));
    assert_eq!(host.device_link_key(DEV_IEEE), DEV_TCLK);
}

#[test]
fn pro_4_4_7_2_3_verify_key_status_0xad_wrong_hash_with_existing_verified_tclk() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    let bad_vk = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: DEV_IEEE,
        initiator_hash: [0x12; 16],
    };
    let aps = build_aps_cmd_unsecured(1, true, ApsDeliveryMode::Unicast, &bad_vk.encode());
    let rx = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000).unwrap(),
        HostEvent::TclkVerifyFailed {
            device_ieee: DEV_IEEE
        }
    );
    assert_eq!(host.device_link_key(DEV_IEEE), DEV_TCLK);
    let tx = host.tick(10_000);
    let (hdr, confirm) = find_confirm_key_in_tx(&tx, &NWK_KEY_1, Some(&DEV_TCLK))
        .expect("Confirm-Key(0xAD) encrypted under existing verified DEV_TCLK");
    assert!(hdr.security);
    assert_eq!(confirm.status, APS_STATUS_SECURITY_FAIL);
}

#[test]
fn pro_4_4_7_2_3_verify_key_status_0xa3_app_link_key_on_tc_unencrypted_confirm() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    let vk = VerifyKeyCommand {
        key_type: STANDARD_KEY_TYPE_APP_LINK_KEY,
        src_ieee: DEV_IEEE,
        initiator_hash: derive_key_verify_hash(&DEV_TCLK),
    };
    let aps = build_aps_cmd_unsecured(1, true, ApsDeliveryMode::Unicast, &vk.encode());
    let rx = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000).unwrap(),
        HostEvent::TclkVerifyFailed {
            device_ieee: DEV_IEEE
        }
    );
    let tx = host.tick(10_000);
    let (hdr, confirm) = find_confirm_key_in_tx(&tx, &NWK_KEY_1, None)
        .expect("Confirm-Key(0xA3 ILLEGAL_REQUEST) emitted unencrypted");
    assert!(!hdr.security);
    assert_eq!(confirm.status, APS_STATUS_ILLEGAL_REQUEST);
    assert_eq!(confirm.key_type, STANDARD_KEY_TYPE_APP_LINK_KEY);
    assert_eq!(confirm.dst_ieee, DEV_IEEE);
}

#[test]
fn pro_4_4_7_2_3_verify_key_status_0xaa_all_unsupported_key_types() {
    for (i, kt) in [0x00u8, 0x01, 0x02, 0x05, 0xB0, 0xFF]
        .into_iter()
        .enumerate()
    {
        let mut host = new_host();
        host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
        let vk = VerifyKeyCommand {
            key_type: kt,
            src_ieee: DEV_IEEE,
            initiator_hash: [0x55; 16],
        };
        let aps =
            build_aps_cmd_unsecured(1 + i as u8, true, ApsDeliveryMode::Unicast, &vk.encode());
        let rx = build_nwk_data_spinel_full(
            DEV_SHORT,
            DEV_SHORT,
            0x0000,
            DEV_IEEE,
            Some(DEV_IEEE),
            &NWK_KEY_1,
            0,
            1,
            1,
            &aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx, 10_000).unwrap(),
            HostEvent::TclkVerifyFailed {
                device_ieee: DEV_IEEE
            }
        );
        let tx = host.tick(10_000);
        let (hdr, confirm) = find_confirm_key_in_tx(&tx, &NWK_KEY_1, None)
            .expect("Confirm-Key(0xAA NOT_SUPPORTED) emitted");
        assert!(!hdr.security);
        assert_eq!(confirm.status, APS_STATUS_NOT_SUPPORTED);
        assert_eq!(confirm.key_type, kt);
    }
}

#[test]
fn pro_4_4_7_2_3_verify_key_src_ieee_spoof_mismatch_returns_0xad_unencrypted() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, None);
    host.register_pending_tclk(DEV_IEEE, DEV_TCLK);

    // Attacker (ROUTER_IEEE) sends Verify-Key claiming src_ieee = DEV_IEEE with valid DEV_TCLK hash.
    let spoof = VerifyKeyCommand::for_tclk(DEV_IEEE, &DEV_TCLK);
    let aps = build_aps_cmd_unsecured(1, true, ApsDeliveryMode::Unicast, &spoof.encode());
    let rx = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        ROUTER_SHORT,
        0x0000,
        ROUTER_IEEE,
        Some(ROUTER_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000).unwrap(),
        HostEvent::TclkVerifyFailed {
            device_ieee: DEV_IEEE
        }
    );
    // Victim's pending TCLK must NOT be promoted.
    assert!(!host.has_verified_tclk(DEV_IEEE));
    let tx = host.tick(10_000);
    let (hdr, confirm) = find_confirm_key_in_tx(&tx, &NWK_KEY_1, None)
        .expect("Unencrypted Confirm-Key(0xAD) emitted to spoof sender");
    assert!(!hdr.security);
    assert_eq!(confirm.status, APS_STATUS_SECURITY_FAIL);
}

#[test]
fn pro_4_4_7_2_3_verify_key_aps_encrypted_under_pending_tclk_promoted_and_records_fc() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    host.register_pending_tclk(DEV_IEEE, DEV_TCLK);

    let vk = VerifyKeyCommand::for_tclk(DEV_IEEE, &DEV_TCLK);
    let aps = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        7,
        DEV_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &DEV_TCLK,
        &vk.encode(),
    );
    let rx = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: DEV_IEEE
        }
    );
    assert!(host.has_verified_tclk(DEV_IEEE));
    assert_eq!(host.device_link_key(DEV_IEEE), DEV_TCLK);

    // incoming_aps_fc must be recorded as 7 -> replay with aps_fc <= 7 must be rejected!
    let replay_req = build_aps_cmd_secured(
        2,
        true,
        ApsDeliveryMode::Unicast,
        7,
        DEV_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &DEV_TCLK,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let rx_replay = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        2,
        2,
        &replay_req,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_replay, 20_000),
        Err(HostError::ApsZcl(ApsZclError::ReplayDetected))
    );
}

#[test]
fn pro_4_4_7_2_3_non_verify_key_cmd_encrypted_under_pending_tclk_rejected() {
    let mut host = new_host();
    host.set_tclk_rng_seed([0xEF; 32]);
    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    host.register_pending_tclk(DEV_IEEE, DEV_TCLK);
    host.permit_join(60, 1_000);

    // Request-Key encrypted under UNVERIFIED pending_tclk_keys must be rejected (AuthFailed).
    let req_aps = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        DEV_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &DEV_TCLK,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let rx = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &req_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000),
        Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)))
    );
}

#[test]
fn pro_4_4_7_2_3_verify_key_retry_within_grace_window_re_emits_confirm_key() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    host.register_pending_tclk(DEV_IEEE, DEV_TCLK);

    let vk = VerifyKeyCommand::for_tclk(DEV_IEEE, &DEV_TCLK);
    let aps = build_aps_cmd_unsecured(0x42, true, ApsDeliveryMode::Unicast, &vk.encode());
    let rx1 = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx1, 10_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: DEV_IEEE
        }
    );
    let _ = host.tick(10_000);

    // Retry with SAME aps_counter (0x42) 1.6 s later (within 6 s VERIFY_KEY_RETRY_GRACE_US)
    // must NOT be dropped as DuplicateApsFrame; must re-emit Confirm-Key(SUCCESS).
    let rx2 = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        2,
        2,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx2, 1_610_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: DEV_IEEE
        }
    );
    let tx2 = host.tick(1_610_000);
    let (_, confirm) = find_confirm_key_in_tx(&tx2, &NWK_KEY_1, Some(&DEV_TCLK))
        .expect("Confirm-Key must be re-emitted on Verify-Key retry within grace window");
    assert_eq!(confirm.status, APS_STATUS_SUCCESS);
}

#[test]
fn pro_4_4_7_2_3_verify_key_fail_reply_rate_limit_per_ieee_and_global() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);

    let bad_vk = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: DEV_IEEE,
        initiator_hash: [0xFF; 16],
    };
    // 1st failed Verify-Key at t = 10_000 -> emits Confirm-Key(0xAD).
    let aps1 = build_aps_cmd_unsecured(1, false, ApsDeliveryMode::Unicast, &bad_vk.encode());
    let rx1 = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &aps1,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx1, 10_000).unwrap(),
        HostEvent::TclkVerifyFailed {
            device_ieee: DEV_IEEE
        }
    );
    let tx1 = host.tick(10_000);
    assert!(find_confirm_key_in_tx(&tx1, &NWK_KEY_1, None).is_some());

    // 2nd failed Verify-Key from SAME IEEE 100 ms later (< 500 ms cooldown) -> no Confirm-Key emitted.
    let aps2 = build_aps_cmd_unsecured(2, false, ApsDeliveryMode::Unicast, &bad_vk.encode());
    let rx2 = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        2,
        2,
        &aps2,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx2, 110_000).unwrap(),
        HostEvent::TclkVerifyFailed {
            device_ieee: DEV_IEEE
        }
    );
    let tx2 = host.tick(110_000);
    assert!(find_confirm_key_in_tx(&tx2, &NWK_KEY_1, None).is_none());

    // 3rd failed Verify-Key from SAME IEEE 600 ms later (>= 500 ms cooldown) -> Confirm-Key emitted again.
    let aps3 = build_aps_cmd_unsecured(3, false, ApsDeliveryMode::Unicast, &bad_vk.encode());
    let rx3 = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        3,
        3,
        &aps3,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx3, 610_000).unwrap(),
        HostEvent::TclkVerifyFailed {
            device_ieee: DEV_IEEE
        }
    );
    let tx3 = host.tick(610_000);
    assert!(find_confirm_key_in_tx(&tx3, &NWK_KEY_1, None).is_some());
}

// ============================================================================
// SECTION D: 05-3474-23 §4.5.1 Aux Security Header, Key Derivation, CCM*, FC
// ============================================================================

#[test]
fn pro_4_5_1_1_aux_sec_header_all_key_types_and_bit_layout() {
    for (kt_val, kt) in [
        (0u8, ZigbeeKeyType::DataKey),
        (1, ZigbeeKeyType::NetworkKey),
        (2, ZigbeeKeyType::KeyTransportKey),
        (3, ZigbeeKeyType::KeyLoadKey),
    ] {
        assert_eq!(ZigbeeKeyType::from_u8(kt_val), Ok(kt));
        for ext in [false, true] {
            for upper in [0x00u8, 0x40, 0x80, 0xC0] {
                let aux = NwkAuxSecHeader {
                    key_type: kt,
                    extended_nonce: ext,
                    sec_ctrl_upper: upper,
                    frame_counter: 0x1234_5678,
                    source_ieee: if ext { Some(COORD_IEEE) } else { None },
                    key_seq_num: if kt == ZigbeeKeyType::NetworkKey {
                        Some(0x09)
                    } else {
                        None
                    },
                };
                let expected_wire_sc = (kt_val << 3) | (u8::from(ext) << 5) | upper;
                assert_eq!(aux.sec_ctrl_wire(), expected_wire_sc);
                assert_eq!(aux.sec_ctrl_crypto(), expected_wire_sc | 0x05);

                let wire = aux.encode_wire();
                assert_eq!(wire[0], expected_wire_sc);
                assert_eq!(&wire[1..5], &0x1234_5678u32.to_le_bytes());
                let (parsed, consumed) = NwkAuxSecHeader::parse(&wire).unwrap();
                assert_eq!(consumed, wire.len());
                assert_eq!(parsed, aux);
            }
        }
    }
    for bad in 4u8..=255 {
        assert_eq!(
            ZigbeeKeyType::from_u8(bad),
            Err(NwkError::InvalidKeyType(bad))
        );
    }
}

#[test]
fn pro_4_5_1_1_aux_sec_header_encoded_lengths_all_combinations() {
    let cases = [
        (ZigbeeKeyType::DataKey, false, None, 5usize),
        (ZigbeeKeyType::DataKey, true, Some(COORD_IEEE), 13),
        (ZigbeeKeyType::DataKey, true, None, 5), // ext_nonce=true without source_ieee -> wire bit=0
        (ZigbeeKeyType::NetworkKey, false, None, 6),
        (ZigbeeKeyType::NetworkKey, true, Some(COORD_IEEE), 14),
        (ZigbeeKeyType::NetworkKey, true, None, 6),
        (ZigbeeKeyType::KeyTransportKey, false, None, 5),
        (ZigbeeKeyType::KeyTransportKey, true, Some(COORD_IEEE), 13),
        (ZigbeeKeyType::KeyLoadKey, false, None, 5),
        (ZigbeeKeyType::KeyLoadKey, true, Some(COORD_IEEE), 13),
    ];
    for (kt, ext, src, expected_len) in cases {
        let aux = NwkAuxSecHeader {
            key_type: kt,
            extended_nonce: ext,
            sec_ctrl_upper: 0,
            frame_counter: 1,
            source_ieee: src,
            key_seq_num: if kt == ZigbeeKeyType::NetworkKey {
                Some(0)
            } else {
                None
            },
        };
        assert_eq!(aux.encoded_len(), expected_len);
        assert_eq!(aux.encode_wire().len(), expected_len);
        assert_eq!(aux.encode_crypto().len(), expected_len);
    }
}

#[test]
fn pro_4_5_1_1_aux_sec_header_parse_truncation_all_boundaries() {
    // < 5 bytes always TooShort.
    for len in 0..5 {
        assert_eq!(
            NwkAuxSecHeader::parse(&[0u8; 4][..len]),
            Err(NwkError::TooShort)
        );
    }
    // NetworkKey compact needs 6 bytes -> 5 bytes is TooShort.
    let nwk_compact = [0x08u8, 1, 0, 0, 0];
    assert_eq!(
        NwkAuxSecHeader::parse(&nwk_compact),
        Err(NwkError::TooShort)
    );

    // DataKey ext_nonce=1 needs 13 bytes -> 5..=12 bytes is TooShort.
    let data_ext = [0x20u8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for len in 5..13 {
        assert_eq!(
            NwkAuxSecHeader::parse(&data_ext[..len]),
            Err(NwkError::TooShort)
        );
    }

    // NetworkKey ext_nonce=1 needs 14 bytes -> 5..=13 bytes is TooShort.
    let nwk_ext = [0x28u8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for len in 5..14 {
        assert_eq!(
            NwkAuxSecHeader::parse(&nwk_ext[..len]),
            Err(NwkError::TooShort)
        );
    }
}

#[test]
fn pro_4_5_1_1_aux_sec_header_try_encode_into_buffer_too_small() {
    let aux = NwkAuxSecHeader::network_key(42, COORD_IEEE, 1);
    assert_eq!(aux.encoded_len(), 14);
    let mut small = [0u8; 13];
    assert_eq!(
        aux.try_encode_into(aux.sec_ctrl_wire(), &mut small),
        Err(NwkError::BufferTooSmall)
    );
    let mut exact = [0u8; 14];
    assert_eq!(aux.try_encode_into(aux.sec_ctrl_wire(), &mut exact), Ok(14));
}

#[test]
fn pro_4_5_1_1_nwk_aux_req_verified_fc_bit6_preserved_in_ccm_aad_and_nonce() {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: DEV_SHORT,
        src_addr: 0x0000,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let mut aux = NwkAuxSecHeader::network_key(99, COORD_IEEE, 0);
    aux.sec_ctrl_upper = 0x40; // R22/R23 bit 6 reqVerifiedFc
    let mut enc = encrypt_nwk_frame(&hdr, &aux, b"payload", &NWK_KEY_1).unwrap();
    let dec = decrypt_nwk_frame(&enc, &NWK_KEY_1, None).unwrap();
    assert_eq!(dec.aux_sec.unwrap().sec_ctrl_upper, 0x40);
    assert_eq!(dec.payload, b"payload");

    // Clearing bit 6 on wire tampers AAD & nonce -> AuthFailed.
    let hdr_len = hdr.encoded_len();
    enc[hdr_len] &= !0x40;
    assert_eq!(
        decrypt_nwk_frame(&enc, &NWK_KEY_1, None),
        Err(NwkError::Crypto(CcmError::AuthFailed))
    );
}

#[test]
fn pro_4_5_1_1_nwk_compact_aux_header_encrypt_decrypt_and_fallback_ieee() {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: DEV_SHORT,
        src_addr: 0x0000,
        radius: 10,
        seq_num: 3,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key_compact(123, COORD_IEEE, 0);
    assert_eq!(aux.encoded_len(), 6);
    let enc = encrypt_nwk_frame(&hdr, &aux, b"compact-nwk", &NWK_KEY_1).unwrap();

    // Without fallback_src_ieee and without header.src_ieee -> MissingSourceIeee.
    assert_eq!(
        decrypt_nwk_frame(&enc, &NWK_KEY_1, None),
        Err(NwkError::MissingSourceIeee)
    );
    // With wrong fallback_src_ieee -> AuthFailed.
    assert_eq!(
        decrypt_nwk_frame(&enc, &NWK_KEY_1, Some(COORD_IEEE ^ 1)),
        Err(NwkError::Crypto(CcmError::AuthFailed))
    );
    // With correct fallback_src_ieee -> Ok!
    let dec = decrypt_nwk_frame(&enc, &NWK_KEY_1, Some(COORD_IEEE)).unwrap();
    assert_eq!(dec.payload, b"compact-nwk");
    assert!(!dec.aux_sec.unwrap().extended_nonce);
    assert_eq!(dec.aux_sec.unwrap().source_ieee, None);
}

#[test]
fn pro_4_5_1_1_nwk_encrypt_rejects_security_disabled_and_missing_src_ieee() {
    let mut hdr_no_sec = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: DEV_SHORT,
        src_addr: 0x0000,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    hdr_no_sec.frame_ctrl.security = false;
    let aux_ok = NwkAuxSecHeader::network_key(1, COORD_IEEE, 0);
    assert_eq!(
        encrypt_nwk_frame(&hdr_no_sec, &aux_ok, b"x", &NWK_KEY_1),
        Err(NwkError::SecurityNotEnabled)
    );
    let mut out = [0u8; MAX_PSDU_LEN];
    assert_eq!(
        encrypt_nwk_frame_into(
            &hdr_no_sec,
            &aux_ok,
            b"x",
            &Aes128::new(&NWK_KEY_1),
            &mut out
        ),
        Err(NwkError::SecurityNotEnabled)
    );

    // Security enabled, but neither aux.source_ieee nor header.src_ieee is set -> MissingSourceIeee.
    let hdr_sec = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: DEV_SHORT,
        src_addr: 0x0000,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux_no_ieee = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::NetworkKey,
        extended_nonce: false,
        sec_ctrl_upper: 0,
        frame_counter: 1,
        source_ieee: None,
        key_seq_num: Some(0),
    };
    assert_eq!(
        encrypt_nwk_frame(&hdr_sec, &aux_no_ieee, b"x", &NWK_KEY_1),
        Err(NwkError::MissingSourceIeee)
    );
}

#[test]
fn pro_4_5_1_1_nwk_decrypt_rejects_non_network_key_types_in_aux() {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: DEV_SHORT,
        src_addr: 0x0000,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    for bad_kt in [
        ZigbeeKeyType::DataKey,
        ZigbeeKeyType::KeyTransportKey,
        ZigbeeKeyType::KeyLoadKey,
    ] {
        let aux = NwkAuxSecHeader {
            key_type: bad_kt,
            extended_nonce: true,
            sec_ctrl_upper: 0,
            frame_counter: 5,
            source_ieee: Some(COORD_IEEE),
            key_seq_num: None,
        };
        let enc = encrypt_nwk_frame(&hdr, &aux, b"abc", &NWK_KEY_1).unwrap();
        assert_eq!(
            decrypt_nwk_frame(&enc, &NWK_KEY_1, None),
            Err(NwkError::InvalidKeyType(bad_kt as u8))
        );
    }
}

#[test]
fn pro_4_5_1_1_nwk_decrypt_unsecured_passthrough() {
    let mut fcf = NwkFrameControl::data_secured();
    fcf.security = false;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: DEV_SHORT,
        src_addr: 0x0000,
        radius: 1,
        seq_num: 7,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let mut raw = hdr.encode();
    raw.extend_from_slice(b"cleartext-aps");
    let dec = decrypt_nwk_frame(&raw, &NWK_KEY_1, None).unwrap();
    assert_eq!(dec.header, hdr);
    assert_eq!(dec.aux_sec, None);
    assert_eq!(dec.payload, b"cleartext-aps");
}

#[test]
fn pro_4_5_1_1_nwk_large_aad_with_source_route_and_both_ieees() {
    let mut fcf = NwkFrameControl::data_secured();
    fcf.dst_ieee = true;
    fcf.src_ieee = true;
    fcf.source_route = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: DEV_SHORT,
        src_addr: 0x0000,
        radius: 15,
        seq_num: 9,
        dst_ieee: Some(DEV_IEEE),
        src_ieee: Some(COORD_IEEE),
        multicast_ctrl: None,
        source_route: Some(SourceRouteSubframe {
            relay_index: 2,
            relays: vec![0x1001, 0x1002, 0x1003],
        }),
    };
    let aux = NwkAuxSecHeader::network_key(50, COORD_IEEE, 0);
    // hdr_len = 8 + 8 + 8 + 8 = 32, aux_len = 14 => AAD = 46 bytes (> 32 byte fast-path).
    assert!(hdr.encoded_len() + aux.encoded_len() > 32);
    let mut enc = encrypt_nwk_frame(&hdr, &aux, b"large-aad-test", &NWK_KEY_1).unwrap();
    let dec = decrypt_nwk_frame(&enc, &NWK_KEY_1, None).unwrap();
    assert_eq!(dec.header, hdr);
    assert_eq!(dec.payload, b"large-aad-test");

    // Flipping a bit in the source route relay list (AAD) -> AuthFailed.
    enc[26] ^= 0x01;
    assert_eq!(
        decrypt_nwk_frame(&enc, &NWK_KEY_1, None),
        Err(NwkError::Crypto(CcmError::AuthFailed))
    );
}

#[test]
fn pro_4_5_1_1_zigbee_nonce_13_byte_layout_little_endian() {
    let nonce = build_zigbee_nonce(0x0123_4567_89AB_CDEF, 0xAABB_CCDD, 0x2D);
    assert_eq!(
        nonce,
        [0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01, 0xDD, 0xCC, 0xBB, 0xAA, 0x2D]
    );
}

#[test]
fn pro_4_5_1_1_2_hmac_aes_mmo_tags_0x00_0x02_0x03_match_reference_rfc2104() {
    let test_keys = [
        [0x00u8; 16],
        [0xFFu8; 16],
        ZIGBEE_ALLIANCE_09_KEY,
        DEV_TCLK,
        ROUTER_TCLK,
    ];
    for key in &test_keys {
        let ktk = derive_key_transport_key(key);
        let klk = derive_key_load_key(key);
        let vh = derive_key_verify_hash(key);
        assert_eq!(ktk, reference_hmac_aes_mmo(key, &[0x00]));
        assert_eq!(klk, reference_hmac_aes_mmo(key, &[0x02]));
        assert_eq!(vh, reference_hmac_aes_mmo(key, &[0x03]));
        assert_ne!(ktk, klk);
        assert_ne!(ktk, vh);
        assert_ne!(klk, vh);
    }
}

#[test]
fn pro_4_5_1_1_2_zigbee_alliance_09_precomputed_ktk_and_klk_match_derived() {
    assert_eq!(
        ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY,
        derive_key_transport_key(&ZIGBEE_ALLIANCE_09_KEY)
    );
    assert_eq!(
        *zigbee_alliance_09_key_transport_key(),
        ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY
    );
    assert_eq!(
        ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY,
        derive_key_load_key(&ZIGBEE_ALLIANCE_09_KEY)
    );
    assert_eq!(
        *zigbee_alliance_09_key_load_key(),
        ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY
    );
    assert_ne!(ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY, ZIGBEE_ALLIANCE_09_KEY);
    assert_ne!(ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY, ZIGBEE_ALLIANCE_09_KEY);
}

#[test]
fn pro_annex_b_6_aes_mmo_hash_official_test_vectors_and_block_boundaries() {
    // Official Zigbee PRO 05-3474-23 Annex C.6.1 Test Vector Set 1 (PDF pp. 552-553):
    // Key = 40..4F, M = [0xC0] -> Hash1(Key1 || M) and final HMAC.
    let key16: [u8; 16] = [
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E,
        0x4F,
    ];
    let m1_c61: [u8; 17] = [
        0x76, 0x77, 0x74, 0x75, 0x72, 0x73, 0x70, 0x71, 0x7E, 0x7F, 0x7C, 0x7D, 0x7A, 0x7B, 0x78,
        0x79, 0xC0,
    ];
    assert_eq!(
        aes_mmo_hash(&m1_c61),
        [
            0x3C, 0x3D, 0x53, 0x75, 0x29, 0xA7, 0xA9, 0xA0, 0x3F, 0x66, 0x9D, 0xCD, 0x88, 0x6C,
            0xB5, 0x2C
        ]
    );
    assert_eq!(
        reference_hmac_aes_mmo(&key16, &[0xC0]),
        [
            0x45, 0x12, 0x80, 0x7B, 0xF9, 0x4C, 0xB3, 0x40, 0x0F, 0x0E, 0x2C, 0x25, 0xFB, 0x76,
            0xE9, 0x99
        ]
    );

    // Official Zigbee PRO 05-3474-23 Annex C.6.2 Test Vector Set 2 (PDF p. 553):
    // 32-byte key 40..5F -> Key0 = AES-MMO(Key).
    let key32: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
    assert_eq!(
        aes_mmo_hash(&key32),
        [
            0x22, 0xF4, 0x0C, 0xBE, 0x15, 0x66, 0xAC, 0xCF, 0xEB, 0x77, 0x77, 0xE1, 0xC4, 0xA9,
            0xBB, 0x43
        ]
    );

    // Block-boundary equivalence: aes_mmo_hash_slices split at every offset equals aes_mmo_hash.
    for len in [0usize, 1, 13, 14, 15, 16, 17, 31, 32, 33, 64] {
        let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37)).collect();
        let expected = aes_mmo_hash(&data);
        for split in 0..=len {
            let (a, b) = data.split_at(split);
            assert_eq!(aes_mmo_hash_slices(&[a, b]), expected);
        }
    }
}

#[test]
fn pro_4_3_1_1_nwk_frame_counter_u32_max_exhaustion_encrypt_and_decrypt() {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: DEV_SHORT,
        src_addr: 0x0000,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    // u32::MAX - 1 succeeds.
    let aux_ok = NwkAuxSecHeader::network_key(u32::MAX - 1, COORD_IEEE, 0);
    let enc_ok = encrypt_nwk_frame(&hdr, &aux_ok, b"last-valid", &NWK_KEY_1).unwrap();
    assert_eq!(
        decrypt_nwk_frame(&enc_ok, &NWK_KEY_1, None)
            .unwrap()
            .payload,
        b"last-valid"
    );

    // u32::MAX rejected on encrypt & encrypt_into.
    let aux_max = NwkAuxSecHeader::network_key(u32::MAX, COORD_IEEE, 0);
    assert_eq!(
        encrypt_nwk_frame(&hdr, &aux_max, b"exhausted", &NWK_KEY_1),
        Err(NwkError::FrameCounterExhausted)
    );
    let mut out = [0u8; MAX_PSDU_LEN];
    assert_eq!(
        encrypt_nwk_frame_into(
            &hdr,
            &aux_max,
            b"exhausted",
            &Aes128::new(&NWK_KEY_1),
            &mut out
        ),
        Err(NwkError::FrameCounterExhausted)
    );

    // Manually craft wire frame with aux.frame_counter == u32::MAX -> decrypt rejects FrameCounterExhausted.
    let mut wire = hdr.encode();
    wire.extend_from_slice(&aux_max.encode_wire());
    wire.extend_from_slice(&[0u8; 8]);
    assert_eq!(
        decrypt_nwk_frame(&wire, &NWK_KEY_1, None),
        Err(NwkError::FrameCounterExhausted)
    );
}

#[test]
fn pro_4_4_1_1_aps_frame_counter_u32_max_exhaustion_encrypt_and_decrypt() {
    let tk = TransportKeyCommand {
        network_key: NWK_KEY_1,
        key_seq_num: 0,
        dst_ieee: DEV_IEEE,
        src_ieee: COORD_IEEE,
    };
    let tlk = TransportLinkKeyCommand {
        link_key: DEV_TCLK,
        dst_ieee: DEV_IEEE,
        src_ieee: COORD_IEEE,
    };
    let ck = ConfirmKeyCommand {
        status: APS_STATUS_SUCCESS,
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        dst_ieee: DEV_IEEE,
    };
    let rm = RemoveDeviceCommand {
        target_ieee: DEV_IEEE,
    };

    // u32::MAX - 1 succeeds on all APS builders.
    assert!(build_transport_key_aps(&tk, 1, u32::MAX - 1, &ZIGBEE_ALLIANCE_09_KEY).is_ok());
    assert!(build_transport_link_key_aps(&tlk, 1, u32::MAX - 1, &ZIGBEE_ALLIANCE_09_KEY).is_ok());
    assert!(build_confirm_key_aps(&ck, 1, u32::MAX - 1, COORD_IEEE, &DEV_TCLK).is_ok());
    assert!(build_remove_device_aps(&rm, 1, u32::MAX - 1, COORD_IEEE, &ROUTER_TCLK).is_ok());

    // u32::MAX fails with FrameCounterExhausted on all APS builders.
    let expected = Err(ApsZclError::Nwk(NwkError::FrameCounterExhausted));
    assert_eq!(
        build_transport_key_aps(&tk, 1, u32::MAX, &ZIGBEE_ALLIANCE_09_KEY),
        expected
    );
    assert_eq!(
        build_transport_link_key_aps(&tlk, 1, u32::MAX, &ZIGBEE_ALLIANCE_09_KEY),
        expected
    );
    assert_eq!(
        build_confirm_key_aps(&ck, 1, u32::MAX, COORD_IEEE, &DEV_TCLK),
        expected
    );
    assert_eq!(
        build_remove_device_aps(&rm, 1, u32::MAX, COORD_IEEE, &ROUTER_TCLK),
        expected
    );

    // Crafted APS frame with aux.frame_counter == u32::MAX rejected on decrypt.
    let aps_hdr = ApsHeader::command(1, true, true).encode();
    let aux_max = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: u32::MAX,
        source_ieee: Some(COORD_IEEE),
        key_seq_num: None,
    };
    let mut wire = aps_hdr.clone();
    wire.extend_from_slice(&aux_max.encode_wire());
    wire.extend_from_slice(&[0u8; 8]);
    let mut pt = [0u8; 32];
    assert_eq!(
        decrypt_aps_command_payload_into(&wire, aps_hdr.len(), &DEV_TCLK, None, &mut pt),
        Err(ApsZclError::Nwk(NwkError::FrameCounterExhausted))
    );
}

#[test]
fn pro_4_3_1_1_host_nwk_and_aps_frame_counter_exhaustion_returns_error() {
    let mut host = new_host();
    host.raise_nwk_frame_counter(u32::MAX);
    assert_eq!(host.nwk_frame_counter(), u32::MAX);
    assert_eq!(
        host.next_nwk_frame_counter(),
        Err(HostError::Nwk(NwkError::FrameCounterExhausted))
    );

    host.raise_aps_frame_counter(u32::MAX);
    assert_eq!(host.aps_frame_counter(), u32::MAX);
    assert_eq!(
        host.next_aps_frame_counter(),
        Err(HostError::Nwk(NwkError::FrameCounterExhausted))
    );
    assert_eq!(
        host.build_remove_device_spinel(ROUTER_SHORT, ROUTER_IEEE, DEV_IEEE),
        Err(HostError::Nwk(NwkError::FrameCounterExhausted))
    );
}

#[test]
fn pro_4_4_1_2_aps_fc_rollback_global_key_vs_no_rollback_unique_key() {
    // 1. Global-key device: APS-encrypted Update-Device that is Ignored (permit_join closed)
    //    MUST roll back incoming_aps_fc so a subsequent frame with the same FC is accepted.
    let mut host_global = new_host();
    host_global.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, None);
    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let enc_g1 = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        50,
        ROUTER_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ZIGBEE_ALLIANCE_09_KEY,
        &upd.encode(),
    );
    let rx_g1 = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        ROUTER_SHORT,
        0x0000,
        ROUTER_IEEE,
        Some(ROUTER_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &enc_g1,
    );
    assert_eq!(
        host_global.handle_spinel_rx(&rx_g1, 1_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    // Open permit_join and send with SAME aps_fc = 50 (new aps_counter = 2) -> succeeds because FC rolled back!
    host_global.permit_join(60, 2_000);
    let enc_g2 = build_aps_cmd_secured(
        2,
        true,
        ApsDeliveryMode::Unicast,
        50,
        ROUTER_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ZIGBEE_ALLIANCE_09_KEY,
        &upd.encode(),
    );
    let rx_g2 = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        ROUTER_SHORT,
        0x0000,
        ROUTER_IEEE,
        Some(ROUTER_IEEE),
        &NWK_KEY_1,
        0,
        2,
        2,
        &enc_g2,
    );
    assert!(matches!(
        host_global.handle_spinel_rx(&rx_g2, 3_000).unwrap(),
        HostEvent::UpdateDevice { .. }
    ));

    // 2. Unique-key device: APS-encrypted Update-Device that is Ignored MUST NOT roll back incoming_aps_fc!
    let mut host_uniq = new_host();
    host_uniq.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    let enc_u1 = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        50,
        ROUTER_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ROUTER_TCLK,
        &upd.encode(),
    );
    let rx_u1 = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        ROUTER_SHORT,
        0x0000,
        ROUTER_IEEE,
        Some(ROUTER_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &enc_u1,
    );
    assert_eq!(
        host_uniq.handle_spinel_rx(&rx_u1, 1_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    host_uniq.permit_join(60, 2_000);
    let enc_u2 = build_aps_cmd_secured(
        2,
        true,
        ApsDeliveryMode::Unicast,
        50,
        ROUTER_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ROUTER_TCLK,
        &upd.encode(),
    );
    let rx_u2 = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        ROUTER_SHORT,
        0x0000,
        ROUTER_IEEE,
        Some(ROUTER_IEEE),
        &NWK_KEY_1,
        0,
        2,
        2,
        &enc_u2,
    );
    assert_eq!(
        host_uniq.handle_spinel_rx(&rx_u2, 3_000),
        Err(HostError::ApsZcl(ApsZclError::ReplayDetected))
    );
}

// ============================================================================
// SECTION E: 05-3474-23 §4.7.3.12 Key Rotation, prev_network_key & Anti-Replay
// ============================================================================

#[test]
fn pro_4_7_3_12_5_rotate_network_key_switch_key_encrypted_under_old_key() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    host.raise_nwk_frame_counter(500);
    host.restore_incoming_frame_counters(&[(DEV_IEEE, 77)]);

    let switch_sp = host.rotate_network_key(NWK_KEY_2, 1).unwrap();
    // Switch-Key frame MUST decrypt under OLD key (NWK_KEY_1, seq=0).
    let mac = parse_frame(extract_psdu_spinel(&switch_sp)).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, Some(COORD_IEEE)).unwrap();
    assert_eq!(nwk.aux_sec.unwrap().key_seq_num, Some(0));
    let (_, aps_len) = ApsHeader::parse(&nwk.payload).unwrap();
    assert_eq!(
        SwitchKeyCommand::parse(&nwk.payload[aps_len..]).unwrap(),
        SwitchKeyCommand { key_seq_num: 1 }
    );

    // Host state switched to NWK_KEY_2, seq=1, nwk_frame_counter=1, incoming_nwk_fc reset.
    assert_eq!(host.config().network_key, NWK_KEY_2);
    assert_eq!(host.config().network_key_seq_num, 1);
    assert_eq!(host.nwk_frame_counter(), 1);
    assert_eq!(host.device_incoming_nwk_fc(DEV_SHORT), 0);
}

#[test]
fn pro_4_7_3_12_6_prev_network_key_fallback_decrypts_in_flight_frames_with_own_fc() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    host.restore_incoming_frame_counters(&[(DEV_IEEE, 10)]);
    let _ = host.rotate_network_key(NWK_KEY_2, 1).unwrap();

    // Build an APS Data frame (ZCL OnOff) to test NWK decryption under old & new keys.
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&build_zcl_on_off(1, OnOffCmd::On));

    // Old key with fc <= 10 -> ReplayDetected (prev_nwk_incoming_fc preserved = 10).
    let old_replay = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        10,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&old_replay, 1_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // Old key with fc = 11 -> accepted via prev_network_key fallback!
    let old_ok = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        11,
        2,
        &aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&old_ok, 2_000).unwrap(),
        HostEvent::ZclFrame { .. }
    ));

    // New key with fc = 1 -> accepted in new key space (independent of old key FC = 11)!
    let mut aps2 = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 2, false).encode();
    aps2.extend_from_slice(&build_zcl_on_off(2, OnOffCmd::Off));
    let new_ok = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_2,
        1,
        1,
        3,
        &aps2,
    );
    assert!(matches!(
        host.handle_spinel_rx(&new_ok, 3_000).unwrap(),
        HostEvent::ZclFrame { .. }
    ));
}

#[test]
fn pro_4_7_3_12_6_prev_network_key_never_used_for_outbound_tx() {
    let mut host = new_host();
    let _ = host.rotate_network_key(NWK_KEY_2, 1).unwrap();
    let out = host.build_switch_key_broadcast_spinel(2).unwrap();
    let mac = parse_frame(extract_psdu_spinel(&out)).unwrap();
    assert!(decrypt_nwk_frame(mac.payload, &NWK_KEY_1, Some(COORD_IEEE)).is_err());
    let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY_2, Some(COORD_IEEE)).unwrap();
    assert_eq!(nwk.aux_sec.unwrap().key_seq_num, Some(1));
}

#[test]
fn pro_4_7_3_12_6_clear_previous_network_key_immediately_rejects_old_key_frames() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    let _ = host.rotate_network_key(NWK_KEY_2, 1).unwrap();
    host.clear_previous_network_key();

    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&build_zcl_on_off(1, OnOffCmd::On));
    let old_frame = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        5,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&old_frame, 1_000),
        Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)))
    );
}

#[test]
fn pro_4_7_3_12_6_set_previous_network_key_guards_same_seq_and_zero_key() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    // Active seq is 0; staging seq 0 or zero key must be ignored.
    host.set_previous_network_key(0, NWK_KEY_2);
    host.set_previous_network_key(5, [0u8; 16]);

    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&build_zcl_on_off(1, OnOffCmd::On));
    let rx_seq5 = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &[0u8; 16],
        5,
        1,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_seq5, 1_000),
        Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)))
    );

    // Valid distinct seq=7 and non-zero key works.
    host.set_previous_network_key(7, NWK_KEY_2);
    let rx_seq7 = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_2,
        7,
        1,
        2,
        &aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_seq7, 2_000).unwrap(),
        HostEvent::ZclFrame { .. }
    ));
}

#[test]
fn pro_4_7_3_12_5_rotate_network_key_rejects_zero_active_prev_and_same_seq() {
    let mut host = new_host();
    // Same key_seq_num (0) -> InvalidKeySeqNum(0).
    assert_eq!(
        host.rotate_network_key(NWK_KEY_2, 0),
        Err(HostError::Nwk(NwkError::InvalidKeySeqNum(0)))
    );
    // All-zero key -> AuthFailed.
    assert_eq!(
        host.rotate_network_key([0u8; 16], 1),
        Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)))
    );
    // Equal to active key -> AuthFailed.
    assert_eq!(
        host.rotate_network_key(NWK_KEY_1, 1),
        Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)))
    );
    // Rotate to NWK_KEY_2 (seq=1), then attempt to rotate back to prev key NWK_KEY_1 (seq=2) -> AuthFailed.
    assert!(host.rotate_network_key(NWK_KEY_2, 1).is_ok());
    assert_eq!(
        host.rotate_network_key(NWK_KEY_1, 2),
        Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)))
    );
}

#[test]
fn pro_4_7_3_12_5_rotate_network_key_seq_wrap_255_to_0() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY_1, 15);
    cfg.network_key_seq_num = 0xFF;
    let mut host = ZigbeeHost::new(cfg);
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));

    let sw = host.rotate_network_key(NWK_KEY_2, 0x00).unwrap();
    let mac = parse_frame(extract_psdu_spinel(&sw)).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, Some(COORD_IEEE)).unwrap();
    assert_eq!(nwk.aux_sec.unwrap().key_seq_num, Some(0xFF));
    assert_eq!(host.config().network_key_seq_num, 0x00);

    // In-flight frame under seq 0xFF still decrypts via prev_network_key.
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&build_zcl_on_off(1, OnOffCmd::On));
    let rx_old = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0xFF,
        1,
        1,
        &aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_old, 1_000).unwrap(),
        HostEvent::ZclFrame { .. }
    ));
}

#[test]
fn pro_4_7_3_12_6_unknown_key_seq_num_rejected_even_with_prev_key_staged() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    let _ = host.rotate_network_key(NWK_KEY_2, 1).unwrap();

    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&build_zcl_on_off(1, OnOffCmd::On));
    let rx_seq9 = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_2,
        9,
        1,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_seq9, 1_000),
        Err(HostError::Nwk(NwkError::InvalidKeySeqNum(9)))
    );
}

#[test]
fn pro_4_3_1_2_nwk_incoming_fc_strict_monotonic_and_equal_fc_replay_rejected() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));

    let make_rx = |fc: u32, seq: u8, aps_cnt: u8| {
        let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_cnt, false).encode();
        aps.extend_from_slice(&build_zcl_on_off(aps_cnt, OnOffCmd::On));
        build_nwk_data_spinel_full(
            DEV_SHORT,
            DEV_SHORT,
            0x0000,
            DEV_IEEE,
            Some(DEV_IEEE),
            &NWK_KEY_1,
            0,
            fc,
            seq,
            &aps,
        )
    };
    assert!(matches!(
        host.handle_spinel_rx(&make_rx(10, 1, 1), 1_000).unwrap(),
        HostEvent::ZclFrame { .. }
    ));
    assert_eq!(
        host.handle_spinel_rx(&make_rx(10, 2, 2), 2_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );
    assert_eq!(
        host.handle_spinel_rx(&make_rx(9, 3, 3), 3_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );
    assert!(matches!(
        host.handle_spinel_rx(&make_rx(11, 4, 4), 4_000).unwrap(),
        HostEvent::ZclFrame { .. }
    ));
    assert!(matches!(
        host.handle_spinel_rx(&make_rx(1000, 5, 5), 5_000).unwrap(),
        HostEvent::ZclFrame { .. }
    ));
}

#[test]
fn pro_4_3_1_2_nwk_fc_zero_initial_frame_accepted_then_zero_replayed_rejected() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));

    let mut aps1 = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps1.extend_from_slice(&build_zcl_on_off(1, OnOffCmd::On));
    let rx0 = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        0,
        1,
        &aps1,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx0, 1_000).unwrap(),
        HostEvent::ZclFrame { .. }
    ));

    let mut aps2 = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 2, false).encode();
    aps2.extend_from_slice(&build_zcl_on_off(2, OnOffCmd::Off));
    let rx0_dup = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        0,
        2,
        &aps2,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx0_dup, 2_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );
}

// ============================================================================
// SECTION F: 13-0402-13 BDB §6–§10 Install Codes, Policies, TCLK & Multi-Hop
// ============================================================================

#[test]
fn bdb_10_1_install_code_all_4_valid_lengths_6_8_12_16_bytes() {
    for body_len in [6usize, 8, 12, 16] {
        let body: Vec<u8> = (0..body_len)
            .map(|i| (i as u8).wrapping_mul(17) ^ 0xA5)
            .collect();
        let ic = make_install_code(&body);
        assert_eq!(ic.len(), body_len + 2);
        let derived = derive_install_code_link_key(&ic).unwrap();
        assert_eq!(derived, aes_mmo_hash(&ic));
        assert_ne!(derived, [0u8; 16]);
        assert_ne!(derived, ZIGBEE_ALLIANCE_09_KEY);
    }
}

#[test]
fn bdb_10_1_install_code_official_bdb_annex_vector() {
    // Official Zigbee BDB 13-0402-13 §10.1.1 / Annex test vector:
    let body: [u8; 16] = [
        0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16, 0xD5,
        0x05,
    ];
    let crc = zigbee_install_code_crc16(&body);
    assert_eq!(crc, 0xB5C3);
    let mut full = [0u8; 18];
    full[..16].copy_from_slice(&body);
    full[16..18].copy_from_slice(&[0xC3, 0xB5]);
    let key = derive_install_code_link_key(&full).unwrap();
    assert_eq!(
        key,
        [
            0x66, 0xB6, 0x90, 0x09, 0x81, 0xE1, 0xEE, 0x3C, 0xA4, 0x20, 0x6B, 0x6B, 0x86, 0x1C,
            0x02, 0xBB
        ]
    );
}

#[test]
fn bdb_10_1_install_code_all_invalid_lengths_0_to_32_rejected() {
    for len in 0usize..=32 {
        if matches!(len, 8 | 10 | 14 | 18) {
            continue;
        }
        let buf = vec![0x42u8; len];
        assert_eq!(
            derive_install_code_link_key(&buf),
            Err(ApsZclError::InvalidInstallCodeLength(len))
        );
    }
}

#[test]
fn bdb_10_1_install_code_crc16_big_endian_swap_rejected() {
    let body: [u8; 16] = [
        0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16, 0xD5,
        0x05,
    ];
    let crc = zigbee_install_code_crc16(&body);
    assert_ne!(crc.to_le_bytes(), crc.to_be_bytes());
    let mut swapped = body.to_vec();
    swapped.extend_from_slice(&crc.to_be_bytes());
    assert_eq!(
        derive_install_code_link_key(&swapped),
        Err(ApsZclError::InvalidInstallCodeCrc)
    );
}

#[test]
fn bdb_10_1_install_code_all_zeros_and_all_ff_bodies_valid_crc_non_zero_key() {
    let ic_zero = make_install_code(&[0x00; 16]);
    let ic_ff = make_install_code(&[0xFF; 16]);
    let k_zero = derive_install_code_link_key(&ic_zero).unwrap();
    let k_ff = derive_install_code_link_key(&ic_ff).unwrap();
    assert_ne!(k_zero, [0u8; 16]);
    assert_ne!(k_ff, [0u8; 16]);
    assert_ne!(k_zero, k_ff);
    assert_ne!(k_zero, ZIGBEE_ALLIANCE_09_KEY);
    assert_ne!(k_ff, ZIGBEE_ALLIANCE_09_KEY);
}

#[test]
fn bdb_10_1_register_install_code_key_direct_overrides_global_key_and_precedence() {
    let mut host = new_host();
    assert_eq!(host.device_link_key(DEV_IEEE), ZIGBEE_ALLIANCE_09_KEY);
    assert_eq!(host.initial_join_link_key(DEV_IEEE), ZIGBEE_ALLIANCE_09_KEY);

    let ic_key = [0x91u8; 16];
    host.register_install_code_key(DEV_IEEE, ic_key);
    assert_eq!(host.device_link_key(DEV_IEEE), ic_key);
    assert_eq!(host.initial_join_link_key(DEV_IEEE), ic_key);
    assert!(!host.has_verified_tclk(DEV_IEEE));

    // After Verify-Key promotes DEV_TCLK, device_link_key returns DEV_TCLK and the
    // consumed install-code slot is freed so initial_join_link_key reverts to the
    // global fallback key.
    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    host.register_pending_tclk(DEV_IEEE, DEV_TCLK);
    let vk = VerifyKeyCommand::for_tclk(DEV_IEEE, &DEV_TCLK);
    let aps = build_aps_cmd_unsecured(1, true, ApsDeliveryMode::Unicast, &vk.encode());
    let rx = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: DEV_IEEE
        }
    );
    assert!(host.has_verified_tclk(DEV_IEEE));
    assert_eq!(host.device_link_key(DEV_IEEE), DEV_TCLK);
    assert_eq!(host.initial_join_link_key(DEV_IEEE), ZIGBEE_ALLIANCE_09_KEY);
}

#[test]
fn bdb_10_1_install_code_key_used_for_transport_key_nwk_and_request_key_tclk() {
    let mut host = new_host();
    host.set_tclk_rng_seed([0x44; 32]);
    let ic = make_install_code(&[0x11; 16]);
    let ic_key = host.register_install_code(DEV_IEEE, &ic).unwrap();
    host.permit_join(60, 1_000);

    // 1. Update-Device(StandardUnsecuredJoin) -> Transport-Key(NWK) encrypted under KTK(ic_key).
    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    assert!(matches!(
        host.handle_update_device(ROUTER_SHORT, upd, 2_000).unwrap(),
        HostEvent::UpdateDevice { .. }
    ));
    let tx1 = host.tick(2_000);
    assert_eq!(tx1.len(), 1);
    let nwk1 = decrypt_nwk_frame(
        parse_frame(extract_psdu_spinel(&tx1[0])).unwrap().payload,
        &NWK_KEY_1,
        Some(COORD_IEEE),
    )
    .unwrap();
    let (_, outer_len) = ApsHeader::parse(&nwk1.payload).unwrap();
    let tunnel = parse_aps_tunnel_data(&nwk1.payload[outer_len..]).unwrap();
    assert!(parse_transport_key_aps(&tunnel.inner_aps_frame, &ic_key, None).is_ok());
    assert!(
        parse_transport_key_aps(&tunnel.inner_aps_frame, &ZIGBEE_ALLIANCE_09_KEY, None).is_err()
    );

    // 2. Request-Key(TCLK) encrypted under DataKey(ic_key) -> Transport-Key(TCLK) encrypted under KLK(ic_key).
    let req_aps = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        DEV_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ic_key,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let rx_req = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &req_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_req, 3_000).unwrap(),
        HostEvent::TclkRequested {
            src_addr: DEV_SHORT,
            device_ieee: DEV_IEEE
        }
    );
    let tx2 = host.tick(3_000);
    let mut found_tlk = false;
    for f in &tx2 {
        let mac = parse_frame(extract_psdu_spinel(f)).unwrap();
        let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, Some(COORD_IEEE)).unwrap();
        if let Ok((_, _, tlk)) = parse_transport_link_key_aps(&nwk.payload, &ic_key, None) {
            assert_eq!(tlk.dst_ieee, DEV_IEEE);
            assert_ne!(tlk.link_key, *ic_key);
            found_tlk = true;
        }
    }
    assert!(
        found_tlk,
        "Transport-Key(TCLK) must be encrypted under KLK(ic_key)"
    );
}

#[test]
fn bdb_10_1_join_uses_install_code_key_true_blocks_mac_assoc_without_ic() {
    let mut host = new_host();
    host.set_join_uses_install_code_key(true);
    assert!(host.join_uses_install_code_key());
    host.permit_join(60, 1_000);

    // FFD capability = 0x8E (alloc_addr | rx_on_when_idle | mains_power | FFD).
    let assoc = build_assoc_req_spinel(DEV_IEEE, 0x8E, 1);
    let _ = host.handle_spinel_rx(&assoc, 2_000).unwrap();
    // Device polls for Association Response via MAC Data Request.
    let poll = build_data_req_ext_spinel(DEV_IEEE, 2);
    let _ = host.handle_spinel_rx(&poll, 3_000).unwrap();
    let mut tx = host.tick(3_000);
    // ZH-03: FFD Transport-Key(NWK) follow-up is emitted after 60 ms delay.
    tx.extend(host.tick(3_000 + 60_000));
    let mut saw_denied = false;
    for f in &tx {
        let Some(psdu) = try_extract_psdu_spinel(f) else {
            continue;
        };
        let mac = parse_frame(psdu).unwrap();
        if mac.prefix.fcf.frame_type == FrameType::MacCommand
            && mac.payload.first() == Some(&MAC_CMD_ASSOCIATION_RESPONSE)
        {
            assert_eq!(mac.payload[3], MAC_ASSOC_STATUS_PAN_ACCESS_DENIED);
            saw_denied = true;
        }
    }
    assert!(saw_denied, "MAC Assoc Response must deny unregistered IEEE");
}

#[test]
fn bdb_10_1_join_uses_install_code_key_true_allows_mac_assoc_with_ic() {
    let mut host = new_host();
    host.set_join_uses_install_code_key(true);
    let ic = make_install_code(&[0x22; 16]);
    let ic_key = host.register_install_code(DEV_IEEE, &ic).unwrap();
    host.permit_join(60, 1_000);

    let assoc = build_assoc_req_spinel(DEV_IEEE, 0x8E, 1);
    let assigned_short = match host.handle_spinel_rx(&assoc, 2_000).unwrap() {
        HostEvent::AssociationResponded {
            device_ieee,
            assigned_short,
            status,
        } => {
            assert_eq!(device_ieee, DEV_IEEE);
            assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
            assigned_short
        }
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    let init_key = host.initial_join_link_key(DEV_IEEE);
    assert_eq!(init_key, *ic_key);
    let aps_fc = host.next_aps_frame_counter().unwrap();
    let tk_sp = host
        .build_transport_key_spinel(assigned_short, DEV_IEEE, aps_fc, &init_key)
        .unwrap();
    host.enqueue_indirect_or_immediate_for_ieee(DEV_IEEE, assigned_short, tk_sp, 2_000);
    let _ = host.tick(2_000);

    let poll = build_data_req_ext_spinel(DEV_IEEE, 2);
    let _ = host.handle_spinel_rx(&poll, 3_000).unwrap();
    let mut tx = host.tick(3_000);
    // ZH-03: FFD Transport-Key(NWK) follow-up is emitted after 60 ms delay.
    tx.extend(host.tick(3_000 + 60_000));
    let mut saw_success = false;
    let mut saw_tk_ic = false;
    for f in &tx {
        let Some(psdu) = try_extract_psdu_spinel(f) else {
            continue;
        };
        let mac = parse_frame(psdu).unwrap();
        if mac.prefix.fcf.frame_type == FrameType::MacCommand
            && mac.payload.first() == Some(&MAC_CMD_ASSOCIATION_RESPONSE)
        {
            assert_eq!(mac.payload[3], MAC_ASSOC_STATUS_SUCCESS);
            saw_success = true;
        } else if mac.prefix.fcf.frame_type == FrameType::Data {
            if let Ok(nwk) = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, None) {
                if !nwk.header.frame_ctrl.security
                    && parse_transport_key_aps(&nwk.payload, &ic_key, None).is_ok()
                {
                    saw_tk_ic = true;
                }
            }
        }
    }
    assert!(
        saw_success,
        "MAC Assoc Response must succeed for registered IC"
    );
    assert!(saw_tk_ic, "Direct Transport-Key must use KTK(ic_key)");
}

#[test]
fn bdb_10_1_join_uses_install_code_key_true_blocks_update_device_unsecured_join_without_ic() {
    let mut host = new_host();
    host.set_join_uses_install_code_key(true);
    host.permit_join(60, 1_000);

    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    assert_eq!(
        host.handle_update_device(ROUTER_SHORT, upd, 2_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert!(host.tick(2_000).is_empty());

    // After registering install code, same Update-Device succeeds.
    host.register_install_code_key(DEV_IEEE, [0x77; 16]);
    assert_eq!(
        host.handle_update_device(ROUTER_SHORT, upd, 3_000).unwrap(),
        HostEvent::UpdateDevice {
            parent_short: ROUTER_SHORT,
            cmd: upd
        }
    );
}

#[test]
fn bdb_10_1_join_uses_install_code_key_true_blocks_request_key_without_ic() {
    let mut host = new_host();
    host.set_tclk_rng_seed([0x55; 32]);
    host.set_join_uses_install_code_key(true);
    host.permit_join(60, 1_000);

    let req_aps = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        DEV_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ZIGBEE_ALLIANCE_09_KEY,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let rx = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &req_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 2_000),
        Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
    );
}

#[test]
fn bdb_10_2_5_tc_node_join_timeout_exact_boundary_15s_direct_ffd() {
    let mut host = new_host();
    assert!(host.tc_require_key_exchange());
    host.permit_join(60, 1_000);

    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let _ = host.handle_update_device(0x0000, upd, 10_000).unwrap();
    let _ = host.tick(10_000); // drain Transport-Key

    // At t = 10_000 + 14_999_999 us (1 us before 15 s deadline): NOT evicted.
    assert!(host.tick(15_009_999).is_empty());
    assert_eq!(host.short_to_ieee(DEV_SHORT), Some(DEV_IEEE));

    // At t = 10_000 + 15_000_000 us (exact 15 s deadline): NWK Leave(request=true, rejoin=false) emitted & purged!
    let tx = host.tick(15_010_000);
    assert_eq!(host.short_to_ieee(DEV_SHORT), None);
    let mut saw_leave = false;
    for f in &tx {
        let mac = parse_frame(extract_psdu_spinel(f)).unwrap();
        if let Ok(nwk) = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, Some(COORD_IEEE)) {
            if nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
                && nwk.payload.first() == Some(&NWK_CMD_LEAVE)
            {
                let leave = parse_leave_cmd(&nwk.payload).unwrap();
                assert!(leave.request);
                assert!(!leave.rejoin);
                assert!(!leave.remove_children);
                saw_leave = true;
            }
        }
    }
    assert!(
        saw_leave,
        "Direct FFD must receive NWK Leave at 15 s TCLK timeout"
    );
}

#[test]
fn bdb_10_2_5_tc_node_join_timeout_multihop_sends_remove_device_to_parent() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    host.permit_join(60, 1_000);

    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let _ = host
        .handle_update_device(ROUTER_SHORT, upd, 10_000)
        .unwrap();
    let _ = host.tick(10_000);
    let _ = host.tick(720_000); // drain 700 ms Tunnel-Data retry

    // At 15 s deadline: APS Remove-Device(DEV_IEEE) encrypted under ROUTER_TCLK sent to ROUTER_SHORT.
    let tx = host.tick(15_010_000);
    assert_eq!(host.short_to_ieee(DEV_SHORT), None);
    let mut saw_remove = false;
    for f in &tx {
        let mac = parse_frame(extract_psdu_spinel(f)).unwrap();
        if let Ok(nwk) = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, Some(COORD_IEEE)) {
            if nwk.header.dst_addr == ROUTER_SHORT {
                if let Ok((_, _, rm)) = parse_remove_device_aps(&nwk.payload, &ROUTER_TCLK, None) {
                    assert_eq!(rm.target_ieee, DEV_IEEE);
                    saw_remove = true;
                }
            }
        }
    }
    assert!(
        saw_remove,
        "Multi-hop join timeout must send APS Remove-Device to parent router"
    );
}

#[test]
fn bdb_10_2_5_tc_node_join_timeout_cancelled_when_verify_key_succeeds_before_15s() {
    let mut host = new_host();
    host.permit_join(60, 1_000);
    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let _ = host.handle_update_device(0x0000, upd, 10_000).unwrap();
    let _ = host.tick(10_000);

    // Stage pending TCLK and verify at t = 14.9 s (before 15 s deadline).
    host.register_pending_tclk(DEV_IEEE, DEV_TCLK);
    let vk = VerifyKeyCommand::for_tclk(DEV_IEEE, &DEV_TCLK);
    let aps = build_aps_cmd_unsecured(1, true, ApsDeliveryMode::Unicast, &vk.encode());
    let rx = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 14_900_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: DEV_IEEE
        }
    );
    let _ = host.tick(14_900_000);

    // Tick well past 15 s -> device retained, no NWK Leave emitted.
    let tx_after = host.tick(20_000_000);
    assert_eq!(host.short_to_ieee(DEV_SHORT), Some(DEV_IEEE));
    assert!(host.has_verified_tclk(DEV_IEEE));
    for f in &tx_after {
        let mac = parse_frame(extract_psdu_spinel(f)).unwrap();
        if let Ok(nwk) = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, Some(COORD_IEEE)) {
            assert_ne!(nwk.payload.first(), Some(&NWK_CMD_LEAVE));
        }
    }
}

#[test]
fn bdb_10_2_5_tc_require_key_exchange_false_retains_ha12_device_past_15s() {
    let mut host = new_host();
    host.set_tc_require_key_exchange(false);
    assert!(!host.tc_require_key_exchange());
    host.permit_join(60, 1_000);

    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let _ = host.handle_update_device(0x0000, upd, 10_000).unwrap();
    let _ = host.tick(10_000);

    let tx = host.tick(20_000_000);
    assert!(tx.is_empty());
    assert_eq!(host.short_to_ieee(DEV_SHORT), Some(DEV_IEEE));
}

#[test]
fn bdb_10_2_5_pending_tclk_expires_at_15s_verify_key_rejected_after_expiry() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    host.sync_clock(10_000);
    host.register_pending_tclk(DEV_IEEE, DEV_TCLK);

    // Tick at t = 10_000 + 15_000_000 -> pending TCLK purged.
    let _ = host.tick(15_010_000);

    let vk = VerifyKeyCommand::for_tclk(DEV_IEEE, &DEV_TCLK);
    let aps = build_aps_cmd_unsecured(1, true, ApsDeliveryMode::Unicast, &vk.encode());
    let rx = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 15_020_000).unwrap(),
        HostEvent::TclkVerifyFailed {
            device_ieee: DEV_IEEE
        }
    );
    assert!(!host.has_verified_tclk(DEV_IEEE));
}

#[test]
fn bdb_10_3_2_request_key_missing_pending_and_no_rng_seed_returns_error() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    host.permit_join(60, 1_000);

    let req_aps = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        DEV_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ZIGBEE_ALLIANCE_09_KEY,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let rx = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &req_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 2_000),
        Err(HostError::MissingPendingTclk(DEV_IEEE))
    );
}

#[test]
fn bdb_10_3_2_handle_tclk_request_key_rejects_zero_wellknown_and_same_key() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    let expected = Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)));
    assert_eq!(
        host.handle_tclk_request_key_with_new_key(DEV_SHORT, DEV_IEEE, [0u8; 16]),
        expected
    );
    assert_eq!(
        host.handle_tclk_request_key_with_new_key(DEV_SHORT, DEV_IEEE, ZIGBEE_ALLIANCE_09_KEY),
        expected
    );
    assert_eq!(
        host.handle_tclk_request_key_with_new_key(DEV_SHORT, DEV_IEEE, DEV_TCLK),
        expected
    );
    assert!(host
        .handle_tclk_request_key_with_new_key(DEV_SHORT, DEV_IEEE, DEV_TCLK_2)
        .is_ok());
}

#[test]
fn bdb_10_3_2_tclk_rng_seed_auto_generates_unique_keys_per_device_and_rotation() {
    let mut host = new_host();
    host.set_tclk_rng_seed([0x66; 32]);
    host.permit_join(60, 1_000);

    let extract_tlk = |tx: &[Vec<u8>], cur_key: &[u8; 16]| -> [u8; 16] {
        for f in tx {
            let mac = parse_frame(extract_psdu_spinel(f)).unwrap();
            let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, Some(COORD_IEEE)).unwrap();
            if let Ok((_, _, tlk)) = parse_transport_link_key_aps(&nwk.payload, cur_key, None) {
                return tlk.link_key;
            }
        }
        panic!("Expected Transport-Key(TCLK) frame");
    };

    // Device 1 Request-Key
    let dev1 = DEV_IEEE;
    let dev2 = DEV_IEEE + 1;
    let req1 = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        dev1,
        true,
        ZigbeeKeyType::DataKey,
        &ZIGBEE_ALLIANCE_09_KEY,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let _ = host
        .handle_spinel_rx(
            &build_nwk_data_spinel_full(
                0x3001,
                0x3001,
                0x0000,
                dev1,
                Some(dev1),
                &NWK_KEY_1,
                0,
                1,
                1,
                &req1,
            ),
            2_000,
        )
        .unwrap();
    let k1 = extract_tlk(&host.tick(2_000), &ZIGBEE_ALLIANCE_09_KEY);

    // Device 2 Request-Key
    let req2 = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        dev2,
        true,
        ZigbeeKeyType::DataKey,
        &ZIGBEE_ALLIANCE_09_KEY,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let _ = host
        .handle_spinel_rx(
            &build_nwk_data_spinel_full(
                0x3002,
                0x3002,
                0x0000,
                dev2,
                Some(dev2),
                &NWK_KEY_1,
                0,
                1,
                2,
                &req2,
            ),
            3_000,
        )
        .unwrap();
    let k2 = extract_tlk(&host.tick(3_000), &ZIGBEE_ALLIANCE_09_KEY);
    assert_ne!(k1, k2);
    assert_ne!(k1, [0u8; 16]);
    assert_ne!(k2, [0u8; 16]);
    assert_ne!(k1, ZIGBEE_ALLIANCE_09_KEY);

    // Verify k1 for dev1, then request TCLK rotation -> k1_rot must differ from k1.
    let vk1 = VerifyKeyCommand::for_tclk(dev1, &k1);
    let _ = host
        .handle_spinel_rx(
            &build_nwk_data_spinel_full(
                0x3001,
                0x3001,
                0x0000,
                dev1,
                Some(dev1),
                &NWK_KEY_1,
                0,
                2,
                3,
                &build_aps_cmd_unsecured(2, true, ApsDeliveryMode::Unicast, &vk1.encode()),
            ),
            10_000,
        )
        .unwrap();
    let _ = host.tick(10_000);
    assert_eq!(host.device_link_key(dev1), k1);

    let req1_rot = build_aps_cmd_secured(
        3,
        true,
        ApsDeliveryMode::Unicast,
        1,
        dev1,
        true,
        ZigbeeKeyType::DataKey,
        &k1,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let _ = host
        .handle_spinel_rx(
            &build_nwk_data_spinel_full(
                0x3001,
                0x3001,
                0x0000,
                dev1,
                Some(dev1),
                &NWK_KEY_1,
                0,
                3,
                4,
                &req1_rot,
            ),
            1_000_000,
        )
        .unwrap();
    let k1_rot = extract_tlk(&host.tick(1_000_000), &k1);
    assert_ne!(k1_rot, k1);
}

#[test]
fn bdb_10_3_3_factory_reset_re_pairing_via_router_preserves_old_tclk_until_verify() {
    let mut host = new_host();
    host.set_tclk_rng_seed([0x88; 32]);
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    host.permit_join(60, 1_000);

    // 1. Factory-reset device rejoins via router (Update-Device StandardUnsecuredJoin).
    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let _ = host.handle_update_device(ROUTER_SHORT, upd, 2_000).unwrap();
    let _ = host.tick(2_000);
    // Old verified TCLK MUST still be preserved before Verify-Key!
    assert_eq!(host.device_link_key(DEV_IEEE), DEV_TCLK);

    // 2. Factory-reset device sends Request-Key encrypted under ZigBeeAlliance09 (initial join key).
    let req_aps = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        DEV_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ZIGBEE_ALLIANCE_09_KEY,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let rx_req = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &req_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_req, 10_000).unwrap(),
        HostEvent::TclkRequested {
            src_addr: DEV_SHORT,
            device_ieee: DEV_IEEE
        }
    );
    // Transport-Key(TCLK) MUST be encrypted under KLK(ZigBeeAlliance09), NOT KLK(old DEV_TCLK)!
    let tx_req = host.tick(10_000);
    let mut new_tclk = None;
    for f in &tx_req {
        let mac = parse_frame(extract_psdu_spinel(f)).unwrap();
        let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, Some(COORD_IEEE)).unwrap();
        if let Ok((_, _, tlk)) =
            parse_transport_link_key_aps(&nwk.payload, &ZIGBEE_ALLIANCE_09_KEY, None)
        {
            new_tclk = Some(tlk.link_key);
        }
    }
    let new_tclk = new_tclk.expect("Transport-Key(TCLK) must use KLK(ZigBeeAlliance09)");
    assert_eq!(host.device_link_key(DEV_IEEE), DEV_TCLK); // still old key until Verify-Key!

    // 3. Verify-Key with new_tclk promotes new_tclk!
    let vk = VerifyKeyCommand::for_tclk(DEV_IEEE, &new_tclk);
    let rx_vk = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        2,
        2,
        &build_aps_cmd_unsecured(2, true, ApsDeliveryMode::Unicast, &vk.encode()),
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_vk, 20_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: DEV_IEEE
        }
    );
    assert_eq!(host.device_link_key(DEV_IEEE), new_tclk);
}

#[test]
fn bdb_10_3_3_factory_reset_re_pairing_with_install_code_uses_ic_not_global() {
    let mut host = new_host();
    host.set_tclk_rng_seed([0x99; 32]);
    let ic_key = [0xA5u8; 16];
    host.register_install_code_key(DEV_IEEE, ic_key);
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    host.permit_join(60, 1_000);

    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let _ = host.handle_update_device(ROUTER_SHORT, upd, 2_000).unwrap();
    let _ = host.tick(2_000);

    // Request-Key under ZigBeeAlliance09 MUST fail (device has registered install code!).
    let req_global = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        DEV_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ZIGBEE_ALLIANCE_09_KEY,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let rx_global = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &req_global,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_global, 5_000),
        Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)))
    );

    // Request-Key under ic_key succeeds!
    let req_ic = build_aps_cmd_secured(
        2,
        true,
        ApsDeliveryMode::Unicast,
        1,
        DEV_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ic_key,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let rx_ic = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        2,
        2,
        &req_ic,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_ic, 6_000).unwrap(),
        HostEvent::TclkRequested {
            src_addr: DEV_SHORT,
            device_ieee: DEV_IEEE
        }
    );
}

#[test]
fn bdb_10_3_3_factory_reset_initial_key_fallback_blocked_on_tc_rejoin() {
    let mut host = new_host();
    host.set_tclk_rng_seed([0xAA; 32]);
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    host.permit_join(60, 1_000);

    // TrustCenterRejoin does NOT arm pending_join_timeouts for a verified-TCLK device.
    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let _ = host.handle_update_device(ROUTER_SHORT, upd, 2_000).unwrap();
    let _ = host.tick(2_000);

    // Attacker attempting Request-Key under ZigBeeAlliance09 MUST fail (no downgrade)!
    let req_global = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        DEV_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ZIGBEE_ALLIANCE_09_KEY,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let rx = build_nwk_data_spinel_full(
        ROUTER_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        1,
        1,
        &req_global,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 5_000),
        Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)))
    );
}

#[test]
fn bdb_10_3_multihop_tclk_tunnel_retry_at_700ms_and_cancel_on_request_key() {
    // 1. Without Request-Key: Tunnel-Data retry fires at t + 700 ms.
    let mut host1 = new_host();
    host1.permit_join(60, 1_000);
    let upd = UpdateDeviceCommand {
        device_ieee: DEV_IEEE,
        device_short: DEV_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let _ = host1
        .handle_update_device(ROUTER_SHORT, upd, 10_000)
        .unwrap();
    let tx0 = host1.tick(10_000);
    assert_eq!(tx0.len(), 1);
    assert!(host1.tick(709_999).is_empty());
    let tx_retry = host1.tick(710_000);
    assert_eq!(tx_retry.len(), 1);
    let nwk_r = decrypt_nwk_frame(
        parse_frame(extract_psdu_spinel(&tx_retry[0]))
            .unwrap()
            .payload,
        &NWK_KEY_1,
        Some(COORD_IEEE),
    )
    .unwrap();
    let (_, outer_len) = ApsHeader::parse(&nwk_r.payload).unwrap();
    assert_eq!(
        parse_aps_tunnel_data(&nwk_r.payload[outer_len..])
            .unwrap()
            .dst_ieee,
        DEV_IEEE
    );
    // Single bounded retry only -> nothing at +1400 ms.
    assert!(host1.tick(1_500_000).is_empty());

    // 2. Receiving Request-Key before 700 ms cancels the Tunnel-Data retry.
    let mut host2 = new_host();
    host2.set_tclk_rng_seed([0xBB; 32]);
    host2.permit_join(60, 1_000);
    let _ = host2
        .handle_update_device(ROUTER_SHORT, upd, 10_000)
        .unwrap();
    let _ = host2.tick(10_000);
    let req = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        DEV_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ZIGBEE_ALLIANCE_09_KEY,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let _ = host2
        .handle_spinel_rx(
            &build_nwk_data_spinel_full(
                ROUTER_SHORT,
                DEV_SHORT,
                0x0000,
                DEV_IEEE,
                Some(DEV_IEEE),
                &NWK_KEY_1,
                0,
                1,
                1,
                &req,
            ),
            200_000,
        )
        .unwrap();
    let _ = host2.tick(200_000);
    // At 710_000 (before 800 ms TCLK cmd retry at 1_000_000): no Tunnel-Data retry emitted!
    assert!(host2.tick(710_000).is_empty());
}

#[test]
fn bdb_10_3_tclk_cmd_aps_retry_at_800ms_and_cancel_on_aps_ack() {
    let mut host = new_host();
    host.set_tclk_rng_seed([0xCC; 32]);
    host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
    host.permit_join(60, 1_000);

    let req = build_aps_cmd_secured(
        1,
        true,
        ApsDeliveryMode::Unicast,
        1,
        DEV_IEEE,
        true,
        ZigbeeKeyType::DataKey,
        &ZIGBEE_ALLIANCE_09_KEY,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let _ = host
        .handle_spinel_rx(
            &build_nwk_data_spinel_full(
                DEV_SHORT,
                DEV_SHORT,
                0x0000,
                DEV_IEEE,
                Some(DEV_IEEE),
                &NWK_KEY_1,
                0,
                1,
                1,
                &req,
            ),
            100_000,
        )
        .unwrap();
    let tx0 = host.tick(100_000);
    // Find Transport-Key(TCLK) frame and record its NWK FC and APS header/bytes.
    let mut orig_nwk_fc = None;
    let mut orig_aps_hdr = None;
    let mut orig_aps_bytes = None;
    for f in &tx0 {
        let mac = parse_frame(extract_psdu_spinel(f)).unwrap();
        let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY_1, Some(COORD_IEEE)).unwrap();
        if let Ok((aps_hdr, _, _)) =
            parse_transport_link_key_aps(&nwk.payload, &ZIGBEE_ALLIANCE_09_KEY, None)
        {
            orig_nwk_fc = Some(nwk.aux_sec.unwrap().frame_counter);
            orig_aps_hdr = Some(aps_hdr);
            orig_aps_bytes = Some(nwk.payload);
        }
    }
    let orig_nwk_fc = orig_nwk_fc.expect("Initial Transport-Key(TCLK) emitted");
    let orig_aps_hdr = orig_aps_hdr.unwrap();
    let orig_aps_bytes = orig_aps_bytes.unwrap();

    // Before 800 ms -> no retry.
    assert!(host.tick(899_999).is_empty());

    // At 100_000 + 800_000 = 900_000 -> 1st retry with FRESH NWK FC and IDENTICAL APS bytes!
    let tx1 = host.tick(900_000);
    assert_eq!(tx1.len(), 1);
    let nwk1 = decrypt_nwk_frame(
        parse_frame(extract_psdu_spinel(&tx1[0])).unwrap().payload,
        &NWK_KEY_1,
        Some(COORD_IEEE),
    )
    .unwrap();
    assert!(nwk1.aux_sec.unwrap().frame_counter > orig_nwk_fc);
    assert_eq!(nwk1.payload, orig_aps_bytes);

    // Device sends APS ACK for orig_aps_hdr -> cancels 2nd retry at 1_700_000!
    let ack_bytes = build_aps_ack(&orig_aps_hdr);
    let rx_ack = build_nwk_data_spinel_full(
        DEV_SHORT,
        DEV_SHORT,
        0x0000,
        DEV_IEEE,
        Some(DEV_IEEE),
        &NWK_KEY_1,
        0,
        2,
        2,
        &ack_bytes,
    );
    let _ = host.handle_spinel_rx(&rx_ack, 950_000).unwrap();
    assert!(host.tick(1_700_000).is_empty());
}

#[test]
fn bdb_6_3_and_6_9_persist_snapshot_roundtrip_preserves_tclk_and_fc_safety_jump() {
    let mut host = new_host();
    host.import_backup_device(DEV_SHORT, DEV_IEEE, Some(DEV_TCLK));
    host.raise_nwk_frame_counter(200);
    host.raise_aps_frame_counter(300);
    host.restore_incoming_frame_counters(&[(DEV_IEEE, 44)]);
    host.restore_incoming_aps_frame_counters(&[(DEV_IEEE, 55)]);

    let snap = host.export_snapshot();
    let encoded = encode_snapshot(&snap);
    let decoded = decode_snapshot(&encoded).unwrap();

    let mut host2 = new_host();
    host2.restore_snapshot(&decoded);
    assert!(host2.has_verified_tclk(DEV_IEEE));
    assert_eq!(host2.device_link_key(DEV_IEEE), DEV_TCLK);
    assert_eq!(host2.short_to_ieee(DEV_SHORT), Some(DEV_IEEE));
    assert!(host2.nwk_frame_counter() >= 200 + SNAPSHOT_FC_SAFETY_JUMP);
    assert!(host2.aps_frame_counter() >= 300 + SNAPSHOT_FC_SAFETY_JUMP);
    assert_eq!(host2.device_incoming_nwk_fc(DEV_SHORT), 44);
    assert_eq!(
        host2.export_incoming_aps_frame_counters(),
        vec![(DEV_IEEE, 55)]
    );
}

#[test]
fn bdb_8_2_and_8_4_permit_join_window_0_closes_255_indefinite_1_to_254_timed() {
    let mut host = new_host();
    assert!(!host.is_permit_join_open(0));

    // Timed: 60 s window opens at t=1_000, open at +59_999_999, closed at +60_000_000.
    host.permit_join(60, 1_000);
    assert!(host.is_permit_join_open(1_000));
    assert!(host.is_permit_join_open(60_000_999));
    assert!(!host.is_permit_join_open(60_001_000));

    // Duration 0 closes immediately.
    host.permit_join(120, 100_000);
    assert!(host.is_permit_join_open(100_000));
    host.permit_join(0, 101_000);
    assert!(!host.is_permit_join_open(101_000));

    // Duration 255 is clamped to 254 s per Zigbee 3.0 BDB 13-0402-13 §8.2 / §8.3
    // (permanent permit-join is forbidden in Zigbee 3.0).
    host.permit_join(255, 200_000);
    assert!(host.is_permit_join_open(200_000));
    assert!(host.is_permit_join_open(200_000 + 253_999_999));
    assert!(!host.is_permit_join_open(200_000 + 254_000_000));
}
