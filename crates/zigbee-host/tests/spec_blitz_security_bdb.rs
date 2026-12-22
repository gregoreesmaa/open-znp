// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spec Test Blitz -- Zigbee PRO Chapter 4 Security (`05-3474-23` R23.1) & BDB §10 TCLK (`13-0402-13`).
//!
//! Pure spec-first conformance & edge-of-edge-case test suite covering:
//! 1. AES-128-CCM*, AES-MMO, HMAC-AES-MMO (`05-3474-23` Annex A, B, C & §4.3.1):
//!    official Zigbee test vectors (C.3, C.4, C.5.1–C.5.6, C.6.1–C.6.2), exhaustive
//!    bit-flip tampering across AAD/ciphertext/MIC/NWK-header/aux-header, security level 5
//!    enforcement, extended vs compact nonce, and `u32::MAX - 1` / `u32::MAX` FC exhaustion.
//! 2. NWK key rotation & `Switch-Key` (`0x09`) (`05-3474-23` §4.4.9.5 & §4.7.3.12):
//!    `key_seq_num` wrap `0xFF -> 0x00`, previous-key monotonic RX fallback, anti-replay
//!    across key switch, and clearing previous key.
//! 3. APS Security Commands (`05-3474-23` Table 4-7 & §4.4.1–§4.4.9):
//!    `Transport-Key` (`0x05`, NWK/TCLK), `Update-Device` (`0x06`, all 4 statuses `0x00..=0x03`,
//!    all 252 reserved `0x04..=0xFF`, unique-key vs Global-Link-Key HA 1.2 routers, Z3.0 child
//!    TCLK preservation), `Remove-Device` (`0x07`), `Request-Key` (`0x08`), `Verify-Key` (`0x0F`)
//!    & `Confirm-Key` (`0x10`) for `UNVERIFIED_KEY`, `VERIFIED_KEY`, missing entry (`0xAD`
//!    unencrypted), wrong hash (`0xAD`), `StandardKeyType == 0x03` (`0xA3`), unsupported key
//!    types (`0xAA`), NWK broadcast drop, and APS-encrypted vs unencrypted per §4.4.8.1.3 & Table 4-7.
//! 4. BDB §10 TCLK & Install Codes (`13-0402-13` §6.4 & §10.1–§10.3):
//!    CRC-16 validation on all 4 install-code lengths (6/8/12/16 B + 2B CRC), invalid lengths,
//!    every-bit-flip detection, `bdbJoinUsesInstallCodeKey = true/false`,
//!    `bdbTrustCenterRequireKeyExchange = true/false`, full multi-hop join, factory-reset
//!    re-pairing (§10.3.3), TC Rejoin with new short address, static `Verify-Key` replay
//!    resistance, non-zero/non-identical generated TCLK (§10.3.2), and snapshot persistence.

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]
#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{
    build_nonce, ccm_star_decrypt, ccm_star_encrypt, Aes128, CcmError, SecurityLevel,
};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    aes_mmo_hash, aes_mmo_hash_slices, build_aps_tunnel_data, build_confirm_key_aps,
    build_remove_device_aps, build_switch_key_aps, build_transport_key_aps,
    build_transport_link_key_aps, build_zcl_report_attributes, decrypt_aps_command_payload,
    derive_install_code_link_key, derive_key_load_key, derive_key_transport_key,
    derive_key_verify_hash, parse_aps_tunnel_data, parse_remove_device_aps,
    parse_transport_key_aps, parse_transport_link_key_aps, zigbee_alliance_09_key_load_key,
    zigbee_alliance_09_key_transport_key, zigbee_install_code_crc16, ConfirmKeyCommand,
    RemoveDeviceCommand, RequestKeyCommand, SwitchKeyCommand, TransportKeyCommand,
    TransportLinkKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand,
    APS_CMD_CONFIRM_KEY, APS_CMD_REMOVE_DEVICE, APS_CMD_REQUEST_KEY, APS_CMD_SWITCH_KEY,
    APS_CMD_TRANSPORT_KEY, APS_CMD_TUNNEL_DATA, APS_CMD_UPDATE_DEVICE, APS_CMD_VERIFY_KEY,
    APS_STATUS_ILLEGAL_REQUEST, APS_STATUS_NOT_SUPPORTED, APS_STATUS_SECURITY_FAIL,
    APS_STATUS_SUCCESS, REQUEST_KEY_TYPE_APP_LINK_KEY, REQUEST_KEY_TYPE_TC_LINK_KEY,
    STANDARD_KEY_TYPE_APP_LINK_KEY, TRANSPORT_KEY_TYPE_STANDARD_NWK,
    TRANSPORT_KEY_TYPE_TC_LINK_KEY, ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY,
    ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY,
};
use zigbee_host::{
    build_zigbee_nonce, decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType,
    ApsHeader, AttributeReport, HostError, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
    ZclValue, ZigbeeHost, ZigbeeHostConfig, ZigbeeKeyType, CLUSTER_ON_OFF, SNAPSHOT_FC_SAFETY_JUMP,
    ZIGBEE_ALLIANCE_09_KEY,
};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const NWK_KEY_0: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const NWK_KEY_1: [u8; 16] = [
    0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90,
];
const NWK_KEY_2: [u8; 16] = [
    0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
];

const ROUTER_SHORT: u16 = 0x1234;
const ROUTER_IEEE: u64 = 0x0015_8D00_0100_0001;
const ROUTER2_SHORT: u16 = 0x2345;
const ROUTER2_IEEE: u64 = 0x0015_8D00_0100_0002;
const CHILD_SHORT: u16 = 0x4567;
const CHILD_NEW_SHORT: u16 = 0x789A;
const CHILD_IEEE: u64 = 0x0015_8D00_0200_0001;
const CHILD2_SHORT: u16 = 0x5678;
const CHILD2_IEEE: u64 = 0x0015_8D00_0200_0002;
const ROUTER_TCLK: [u8; 16] = [
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01,
];
const CHILD_TCLK: [u8; 16] = [
    0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00,
];
const CHILD_TCLK_2: [u8; 16] = [
    0x22, 0x44, 0x66, 0x88, 0xAA, 0xCC, 0xEE, 0x01, 0x13, 0x35, 0x57, 0x79, 0x9B, 0xBD, 0xDF, 0xF2,
];

// ---------------------------------------------------------------------------
// Test Helpers
// ---------------------------------------------------------------------------

fn new_host() -> ZigbeeHost {
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(
        PAN_ID, COORD_IEEE, NWK_KEY_0, CHANNEL,
    ));
    host.set_tclk_rng_seed([0x5A; 32]);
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
    .expect("Spinel encode");
    sp_buf[..sp_len].to_vec()
}

fn extract_psdu_from_spinel(sp: &[u8]) -> Vec<u8> {
    let f = decode_spinel_frame(sp).expect("Spinel decode");
    assert_eq!(f.header.iid, Iid::Zigbee);
    assert_eq!(f.prop, Some(SpinelProp::StreamRaw));
    f.payload.to_vec()
}

fn build_mac_data_psdu(src_short: u16, dst_short: u16, seq: u8, nwk_bytes: &[u8]) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: dst_short != 0xFFFF,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(dst_short),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: nwk_bytes,
        },
        &mut psdu,
    )
    .expect("MAC frame build");
    psdu[..len].to_vec()
}

#[allow(clippy::too_many_arguments)]
fn build_nwk_data_spinel(
    src_short: u16,
    src_ieee: u64,
    dst_short: u16,
    mac_dst: u16,
    nwk_key: &[u8; 16],
    key_seq_num: u8,
    nwk_fc: u32,
    aps_payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: dst_short,
        src_addr: src_short,
        radius: 10,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, key_seq_num);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, aps_payload, nwk_key).expect("NWK encrypt");
    let psdu = build_mac_data_psdu(src_short, mac_dst, (nwk_fc & 0xFF) as u8, &enc_nwk);
    wrap_psdu_in_spinel(&psdu)
}

/// Build a raw NWK Data Spinel frame with an arbitrary `nwk_fc` (including `u32::MAX`)
/// bypassing `encrypt_nwk_frame`'s TX exhaustion guard so we can test RX rejection of `0xFFFFFFFF`.
#[allow(clippy::too_many_arguments)]
fn build_raw_nwk_data_spinel_arbitrary_fc(
    src_short: u16,
    src_ieee: u64,
    dst_short: u16,
    mac_dst: u16,
    nwk_key: &[u8; 16],
    key_seq_num: u8,
    nwk_fc: u32,
    aps_payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: dst_short,
        src_addr: src_short,
        radius: 10,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let mut hdr_buf = [0u8; 32];
    let hdr_len = nwk_hdr.try_encode_into(&mut hdr_buf).expect("nwk hdr");

    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, key_seq_num);
    let mut aux_crypto = [0u8; 14];
    let aux_len = aux.encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto);
    let mut aux_wire = [0u8; 14];
    let _ = aux.encode_into(aux.sec_ctrl_wire(), &mut aux_wire);

    let mut aad = Vec::with_capacity(hdr_len + aux_len);
    aad.extend_from_slice(&hdr_buf[..hdr_len]);
    aad.extend_from_slice(&aux_crypto[..aux_len]);

    let nonce = build_zigbee_nonce(src_ieee, nwk_fc, aux.sec_ctrl_crypto());
    let mut ct = aps_payload.to_vec();
    let mut mic = [0u8; 4];
    let mic_len = ccm_star_encrypt(
        nwk_key,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .expect("raw CCM* encrypt");

    let mut nwk_frame = Vec::with_capacity(hdr_len + aux_len + ct.len() + mic_len);
    nwk_frame.extend_from_slice(&hdr_buf[..hdr_len]);
    nwk_frame.extend_from_slice(&aux_wire[..aux_len]);
    nwk_frame.extend_from_slice(&ct);
    nwk_frame.extend_from_slice(&mic[..mic_len]);

    let psdu = build_mac_data_psdu(src_short, mac_dst, (nwk_fc & 0xFF) as u8, &nwk_frame);
    wrap_psdu_in_spinel(&psdu)
}

/// Build an APS Command frame (unencrypted or APS-encrypted with `DataKey` = `0x00`).
fn build_aps_cmd_frame(
    cmd_payload: &[u8],
    aps_counter: u8,
    encrypt_with: Option<(&[u8; 16], u32, u64)>,
) -> Vec<u8> {
    let aps_hdr = ApsHeader::command(aps_counter, encrypt_with.is_some(), false);
    let mut hdr_buf = [0u8; 16];
    let hdr_len = aps_hdr
        .try_encode_into(&mut hdr_buf)
        .expect("APS hdr encode");
    let mut out = hdr_buf[..hdr_len].to_vec();

    if let Some((link_key, aps_fc, src_ieee)) = encrypt_with {
        let aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::DataKey,
            extended_nonce: true,
            sec_ctrl_upper: 0,
            frame_counter: aps_fc,
            source_ieee: Some(src_ieee),
            key_seq_num: None,
        };
        let mut aux_crypto = [0u8; 14];
        let aux_len = aux.encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto);
        let mut aux_wire = [0u8; 14];
        let _ = aux.encode_into(aux.sec_ctrl_wire(), &mut aux_wire);

        let mut aad = Vec::with_capacity(hdr_len + aux_len);
        aad.extend_from_slice(&hdr_buf[..hdr_len]);
        aad.extend_from_slice(&aux_crypto[..aux_len]);

        let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_crypto());
        let mut ct = cmd_payload.to_vec();
        let mut mic = [0u8; 4];
        let mic_len = ccm_star_encrypt(
            link_key,
            &nonce,
            &aad,
            &mut ct,
            SecurityLevel::EncMic32,
            &mut mic,
        )
        .expect("APS CCM* encrypt");

        out.extend_from_slice(&aux_wire[..aux_len]);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&mic[..mic_len]);
    } else {
        out.extend_from_slice(cmd_payload);
    }
    out
}

/// Build an APS ZCL On/Off ReportAttributes frame for testing NWK decryption & anti-replay.
fn build_onoff_report_aps(aps_counter: u8, tsn: u8, on: bool) -> Vec<u8> {
    let zcl = build_zcl_report_attributes(
        tsn,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(on),
        }],
    );
    let aps_hdr = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        ext_hdr: None,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(0x0104),
        src_endpoint: Some(1),
        aps_counter,
    };
    let mut hdr_buf = [0u8; 16];
    let hdr_len = aps_hdr.try_encode_into(&mut hdr_buf).expect("APS hdr");
    let mut out = hdr_buf[..hdr_len].to_vec();
    out.extend_from_slice(&zcl);
    out
}

/// Decrypt a Spinel TX frame emitted by `ZigbeeHost` at the NWK layer.
fn decode_tx_nwk(sp: &[u8], nwk_key: &[u8; 16]) -> (NwkHeader, NwkAuxSecHeader, Vec<u8>) {
    let psdu = extract_psdu_from_spinel(sp);
    let mac = parse_frame(&psdu).expect("MAC parse");
    let dec = decrypt_nwk_frame(mac.payload, nwk_key, Some(COORD_IEEE)).expect("NWK decrypt");
    let aux = dec.aux_sec.expect("NWK aux sec");
    (dec.header, aux, dec.payload)
}

/// Reference HMAC-AES-MMO per Zigbee PRO `05-3474-23` §B.1.4 (used to verify Annex C.6 vectors
/// and cross-check `zigbee-host` key derivation functions).
fn reference_hmac_aes_mmo(key: &[u8], msg: &[u8]) -> [u8; 16] {
    let k0: [u8; 16] = if key.len() == 16 {
        let mut arr = [0u8; 16];
        arr.copy_from_slice(key);
        arr
    } else if key.len() > 16 {
        aes_mmo_hash(key)
    } else {
        let mut arr = [0u8; 16];
        arr[..key.len()].copy_from_slice(key);
        arr
    };
    let mut k_ipad = [0u8; 16];
    let mut k_opad = [0u8; 16];
    for i in 0..16 {
        k_ipad[i] = k0[i] ^ 0x36;
        k_opad[i] = k0[i] ^ 0x5C;
    }
    let h1 = aes_mmo_hash_slices(&[&k_ipad, msg]);
    aes_mmo_hash_slices(&[&k_opad, &h1])
}

/// Build an install code of `body_len` bytes with valid Zigbee CRC-16 appended in LE order.
fn make_install_code(body: &[u8]) -> Vec<u8> {
    let crc = zigbee_install_code_crc16(body);
    let mut out = body.to_vec();
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Decode a `Confirm-Key` APS frame (either encrypted with `link_key` or unencrypted).
fn decode_confirm_key_aps(
    aps_bytes: &[u8],
    link_key: Option<&[u8; 16]>,
) -> (ApsHeader, ConfirmKeyCommand) {
    let (hdr, hdr_len) = ApsHeader::parse(aps_bytes).expect("APS header parse");
    assert_eq!(hdr.frame_type, ApsFrameType::Command);
    let cmd_bytes = if hdr.security {
        let key = link_key.expect("Confirm-Key was APS-encrypted but no key provided");
        let (_fc, pt) = decrypt_aps_command_payload(aps_bytes, hdr_len, key, Some(COORD_IEEE))
            .expect("APS decrypt");
        pt
    } else {
        aps_bytes[hdr_len..].to_vec()
    };
    let cmd = ConfirmKeyCommand::parse(&cmd_bytes).expect("ConfirmKeyCommand parse");
    (hdr, cmd)
}

// ===========================================================================
// SECTION 1: AES-128-CCM* & AES-MMO / HMAC-AES-MMO (`05-3474-23` Annex A/B/C)
// ===========================================================================

/// `05-3474-23` Annex C.3 & C.4 (pp. 543–547): Official CCM* test vector (M = 8 / EncMic64).
#[test]
fn s1_c3_c4_official_zigbee_ccm_star_encrypt_and_decrypt_vector() {
    let key: [u8; 16] = [
        0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE,
        0xCF,
    ];
    let nonce: [u8; 13] = [
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0x03, 0x02, 0x01, 0x00, 0x06,
    ];
    let plaintext: [u8; 23] = [
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
        0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
    ];
    let aad: [u8; 8] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    let expected_ct: [u8; 23] = [
        0x1A, 0x55, 0xA3, 0x6A, 0xBB, 0x6C, 0x61, 0x0D, 0x06, 0x6B, 0x33, 0x75, 0x64, 0x9C, 0xEF,
        0x10, 0xD4, 0x66, 0x4E, 0xCA, 0xD8, 0x54, 0xA8,
    ];
    let expected_mic: [u8; 8] = [0x0A, 0x89, 0x5C, 0xC1, 0xD8, 0xFF, 0x94, 0x69];

    let mut payload = plaintext;
    let mut mic = [0u8; 8];
    let mic_len = ccm_star_encrypt(
        &key,
        &nonce,
        &aad,
        &mut payload,
        SecurityLevel::EncMic64,
        &mut mic,
    )
    .expect("C.3 encrypt");
    assert_eq!(mic_len, 8);
    assert_eq!(payload, expected_ct);
    assert_eq!(mic, expected_mic);

    // C.4 decryption & tag verification
    ccm_star_decrypt(
        &key,
        &nonce,
        &aad,
        &mut payload,
        &mic,
        SecurityLevel::EncMic64,
    )
    .expect("C.4 decrypt");
    assert_eq!(payload, plaintext);
}

/// `05-3474-23` Annex A Table A-1: Matrix over all 8 CCM* security levels (0..=7) x payload
/// sizes x AAD sizes, verifying round-trip, MIC length, and ciphertext confidentiality.
#[test]
fn s1_ccm_star_all_8_security_levels_x_lengths_matrix() {
    let levels = [
        (SecurityLevel::None, 0usize, false),
        (SecurityLevel::Mic32, 4, false),
        (SecurityLevel::Mic64, 8, false),
        (SecurityLevel::Mic128, 16, false),
        (SecurityLevel::Enc, 0, true),
        (SecurityLevel::EncMic32, 4, true),
        (SecurityLevel::EncMic64, 8, true),
        (SecurityLevel::EncMic128, 16, true),
    ];
    let key = NWK_KEY_0;
    let payload_lens = [0usize, 1, 15, 16, 17, 31, 32, 64, 100];
    let aad_lens = [0usize, 1, 14, 15, 16, 32];

    for (lvl, mic_len, encrypted) in levels {
        assert_eq!(lvl.is_encrypted(), encrypted);
        let nonce = build_nonce(COORD_IEEE, 0x0102_0304, lvl);
        for &plen in &payload_lens {
            let pt: Vec<u8> = (0..plen)
                .map(|i| (i.wrapping_mul(37) ^ 0xA5) as u8)
                .collect();
            for &alen in &aad_lens {
                let aad: Vec<u8> = (0..alen)
                    .map(|i| (i.wrapping_mul(13) ^ 0x3C) as u8)
                    .collect();
                let mut buf = pt.clone();
                let mut mic = [0u8; 16];
                let out_mic_len = ccm_star_encrypt(&key, &nonce, &aad, &mut buf, lvl, &mut mic)
                    .expect("CCM* encrypt");
                assert_eq!(out_mic_len, mic_len);

                if !encrypted {
                    assert_eq!(buf, pt);
                } else if plen >= 4 {
                    assert_ne!(buf, pt);
                }

                ccm_star_decrypt(&key, &nonce, &aad, &mut buf, &mic[..mic_len], lvl)
                    .expect("CCM* decrypt");
                assert_eq!(buf, pt);
            }
        }
    }
}

/// `05-3474-23` Annex A.2: Flip EVERY bit of EVERY byte in AAD, ciphertext, MIC, nonce, and key
/// for `EncMic32` (Zigbee standard security level 5) and `EncMic64`; 100% must fail auth and
/// zeroize the output buffer!
#[test]
fn s1_ccm_star_exhaustive_bitflip_tamper_aad_ciphertext_mic_nonce_key() {
    let key = NWK_KEY_0;
    let nonce = build_nonce(ROUTER_IEEE, 0x1122_3344, SecurityLevel::EncMic32);
    let aad: [u8; 22] = core::array::from_fn(|i| (i as u8).wrapping_mul(7) ^ 0x19);
    let pt: [u8; 27] = core::array::from_fn(|i| (i as u8).wrapping_mul(11) ^ 0x83);

    for (lvl, mic_len) in [
        (SecurityLevel::EncMic32, 4usize),
        (SecurityLevel::EncMic64, 8usize),
    ] {
        let mut ct = pt;
        let mut mic = [0u8; 16];
        let got_ml = ccm_star_encrypt(&key, &nonce, &aad, &mut ct, lvl, &mut mic).expect("enc");
        assert_eq!(got_ml, mic_len);

        // 1. Every bit in AAD
        for byte_idx in 0..aad.len() {
            for bit in 0..8u8 {
                let mut bad_aad = aad;
                bad_aad[byte_idx] ^= 1 << bit;
                let mut dec = ct;
                let res = ccm_star_decrypt(&key, &nonce, &bad_aad, &mut dec, &mic[..mic_len], lvl);
                assert_eq!(
                    res,
                    Err(CcmError::AuthFailed),
                    "AAD byte={byte_idx} bit={bit}"
                );
                assert_eq!(dec, [0u8; 27], "failed decrypt must zeroize buffer");
            }
        }
        // 2. Every bit in Ciphertext
        for byte_idx in 0..ct.len() {
            for bit in 0..8u8 {
                let mut dec = ct;
                dec[byte_idx] ^= 1 << bit;
                let res = ccm_star_decrypt(&key, &nonce, &aad, &mut dec, &mic[..mic_len], lvl);
                assert_eq!(
                    res,
                    Err(CcmError::AuthFailed),
                    "CT byte={byte_idx} bit={bit}"
                );
            }
        }
        // 3. Every bit in MIC
        for byte_idx in 0..mic_len {
            for bit in 0..8u8 {
                let mut bad_mic = mic;
                bad_mic[byte_idx] ^= 1 << bit;
                let mut dec = ct;
                let res = ccm_star_decrypt(&key, &nonce, &aad, &mut dec, &bad_mic[..mic_len], lvl);
                assert_eq!(
                    res,
                    Err(CcmError::AuthFailed),
                    "MIC byte={byte_idx} bit={bit}"
                );
            }
        }
        // 4. Every bit in Nonce
        for byte_idx in 0..nonce.len() {
            for bit in 0..8u8 {
                let mut bad_nonce = nonce;
                bad_nonce[byte_idx] ^= 1 << bit;
                let mut dec = ct;
                let res = ccm_star_decrypt(&key, &bad_nonce, &aad, &mut dec, &mic[..mic_len], lvl);
                assert_eq!(
                    res,
                    Err(CcmError::AuthFailed),
                    "Nonce byte={byte_idx} bit={bit}"
                );
            }
        }
        // 5. Every bit in Key
        for byte_idx in 0..key.len() {
            for bit in 0..8u8 {
                let mut bad_key = key;
                bad_key[byte_idx] ^= 1 << bit;
                let mut dec = ct;
                let res = ccm_star_decrypt(&bad_key, &nonce, &aad, &mut dec, &mic[..mic_len], lvl);
                assert_eq!(
                    res,
                    Err(CcmError::AuthFailed),
                    "Key byte={byte_idx} bit={bit}"
                );
            }
        }
    }
}

/// `05-3474-23` §4.3.1.1 / §4.3.1.2: Tamper EVERY byte (NWK header, aux header, ciphertext, MIC)
/// of an encrypted NWK frame and verify `decrypt_nwk_frame` rejects 100% of tampers.
#[test]
fn s1_nwk_frame_exhaustive_byte_tamper_header_aux_ciphertext_mic() {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: COORD_SHORT,
        src_addr: ROUTER_SHORT,
        radius: 15,
        seq_num: 0x42,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(0x0000_0123, ROUTER_IEEE, 0x07);
    let aps_payload = [
        0x40, 0x01, 0x06, 0x00, 0x04, 0x01, 0x01, 0x11, 0x18, 0x01, 0x0A,
    ];
    let frame = encrypt_nwk_frame(&hdr, &aux, &aps_payload, &NWK_KEY_0).expect("encrypt NWK");

    let dec = decrypt_nwk_frame(&frame, &NWK_KEY_0, Some(ROUTER_IEEE)).expect("baseline decrypt");
    assert_eq!(dec.payload, aps_payload);

    for byte_idx in 0..frame.len() {
        for &mask in &[0x01u8, 0x08, 0x40, 0x80] {
            // Byte 8 is NWK aux sec_ctrl; bits 0..2 are overwritten with nwkSecurityLevel=5 per §4.3.1.2
            if byte_idx == 8 && (mask & 0x07) != 0 {
                continue;
            }
            let mut tampered = frame.clone();
            tampered[byte_idx] ^= mask;
            assert!(
                decrypt_nwk_frame(&tampered, &NWK_KEY_0, Some(ROUTER_IEEE)).is_err(),
                "NWK tamper MUST fail at byte={byte_idx} mask=0x{mask:02X}"
            );
        }
    }
}

/// `05-3474-23` §4.3.1.1 step 8 (p. 420) & §4.3.1.2 step 1 (p. 420):
/// - Outgoing NWK aux security control byte MUST have its 3-bit security level cleared (`0b000`).
/// - Crypto AAD & nonce MUST use `nwkSecurityLevel = 5` (`0x05`).
/// - Incoming NWK security processing overwrites the 3-bit security level subfield with `0x05`.
#[test]
fn s1_nwk_security_level_5_wire_stripping_and_rx_override() {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: COORD_SHORT,
        src_addr: ROUTER_SHORT,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(42, ROUTER_IEEE, 0);
    assert_eq!(aux.sec_ctrl_wire() & 0x07, 0x00, "wire sec_level must be 0");
    assert_eq!(
        aux.sec_ctrl_crypto() & 0x07,
        0x05,
        "crypto sec_level must be 5 (ENC-MIC-32)"
    );

    let frame = encrypt_nwk_frame(&hdr, &aux, b"hello zigbee", &NWK_KEY_0).expect("encrypt");
    assert_eq!(
        frame[8] & 0x07,
        0x00,
        "on-wire NWK aux sec_ctrl bits 0..2 MUST be 000"
    );

    // §4.3.1.2 step 1: receiver overwrites wire bits 0..2 with nwkSecurityLevel (5)
    let mut legacy_wire_lvl5 = frame.clone();
    legacy_wire_lvl5[8] |= 0x05;
    let dec = decrypt_nwk_frame(&legacy_wire_lvl5, &NWK_KEY_0, Some(ROUTER_IEEE))
        .expect("§4.3.1.2 step 1 overwrites wire sec_level with nwkSecurityLevel=5");
    assert_eq!(dec.payload, b"hello zigbee");
}

/// `05-3474-23` §4.5.1.1: Extended nonce (`extended_nonce = true`, 14B aux) vs compact nonce
/// (`extended_nonce = false`, 6B aux with fallback IEEE), plus `sec_ctrl_upper` (`0x40`).
#[test]
fn s1_nwk_extended_nonce_vs_compact_nonce_and_upper_bits_matrix() {
    let payload = b"compact-vs-extended-nonce-test";

    let hdr_basic = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: COORD_SHORT,
        src_addr: ROUTER_SHORT,
        radius: 10,
        seq_num: 9,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux_ext = NwkAuxSecHeader::network_key(100, ROUTER_IEEE, 3);
    let enc_ext = encrypt_nwk_frame(&hdr_basic, &aux_ext, payload, &NWK_KEY_0).expect("enc ext");
    let dec_ext = decrypt_nwk_frame(&enc_ext, &NWK_KEY_0, None).expect("dec ext without fallback");
    assert_eq!(dec_ext.payload, payload);
    assert_eq!(dec_ext.aux_sec.unwrap().source_ieee, Some(ROUTER_IEEE));

    // Compact nonce (6B aux header: extended_nonce = false, source_ieee fed into CCM* nonce)
    let aux_compact = NwkAuxSecHeader::network_key_compact(101, ROUTER_IEEE, 3);
    let enc_compact =
        encrypt_nwk_frame(&hdr_basic, &aux_compact, payload, &NWK_KEY_0).expect("enc cmp");
    // Compact aux header is 8 bytes shorter than extended aux header
    assert_eq!(enc_compact.len() + 8, enc_ext.len());
    // Decryption with fallback_src_ieee = Some(ROUTER_IEEE) succeeds
    let dec_compact = decrypt_nwk_frame(&enc_compact, &NWK_KEY_0, Some(ROUTER_IEEE))
        .expect("dec compact using fallback_src_ieee");
    assert_eq!(dec_compact.payload, payload);
    assert!(!dec_compact.aux_sec.unwrap().extended_nonce);

    // Compact nonce decrypted WITHOUT fallback_src_ieee AND without NWK header src_ieee MUST fail
    assert!(
        decrypt_nwk_frame(&enc_compact, &NWK_KEY_0, None).is_err(),
        "compact nonce without NWK src_ieee or fallback must fail decryption"
    );

    // Compact nonce with NWK header src_ieee succeeds even with fallback = None
    let mut hdr_with_src_ieee = hdr_basic.clone();
    hdr_with_src_ieee.frame_ctrl.src_ieee = true;
    hdr_with_src_ieee.src_ieee = Some(ROUTER_IEEE);
    let enc_compact_hdr = encrypt_nwk_frame(&hdr_with_src_ieee, &aux_compact, payload, &NWK_KEY_0)
        .expect("enc cmp hdr");
    let dec_compact_hdr = decrypt_nwk_frame(&enc_compact_hdr, &NWK_KEY_0, None)
        .expect("dec compact using NWK hdr src_ieee");
    assert_eq!(dec_compact_hdr.payload, payload);

    // Wrong key fails compact nonce decryption
    assert!(decrypt_nwk_frame(&enc_compact, &NWK_KEY_1, Some(ROUTER_IEEE)).is_err());

    // Zigbee PRO r22/r23 bit 6 (`reqVerifiedFc = 0x40`) preserved in AAD/nonce
    let mut aux_upper = NwkAuxSecHeader::network_key(102, ROUTER_IEEE, 3);
    aux_upper.sec_ctrl_upper = 0x40;
    let enc_upper =
        encrypt_nwk_frame(&hdr_basic, &aux_upper, payload, &NWK_KEY_0).expect("enc upper");
    let dec_upper = decrypt_nwk_frame(&enc_upper, &NWK_KEY_0, None).expect("dec upper");
    assert_eq!(dec_upper.payload, payload);
    assert_eq!(dec_upper.aux_sec.unwrap().sec_ctrl_upper, 0x40);
}

/// `05-3474-23` §4.3.1.1 / §4.3.1.2 / §4.4.1.1:
/// - Outgoing FC `u32::MAX - 1` (`0xFFFFFFFE`) is usable.
/// - Outgoing FC `u32::MAX` (`0xFFFFFFFF`) MUST NOT be used (exhaustion error, never wraps to 0!).
/// - Incoming NWK frame with `ReceivedFrameCounter == 0xFFFFFFFF` MUST be rejected (§4.3.1.2 step 1).
#[test]
fn s1_frame_counter_exhaustion_u32_max_minus_1_and_u32_max() {
    let mut host = new_host();

    host.raise_nwk_frame_counter(u32::MAX - 2);
    assert_eq!(host.next_nwk_frame_counter(), Ok(u32::MAX - 2));
    assert_eq!(host.next_nwk_frame_counter(), Ok(u32::MAX - 1));
    assert!(
        host.next_nwk_frame_counter().is_err(),
        "NWK FC 0xFFFFFFFF MUST fail per 05-3474-23 §4.3.1.1"
    );
    assert!(host.next_nwk_frame_counter().is_err());
    assert_eq!(host.nwk_frame_counter(), u32::MAX);

    host.raise_aps_frame_counter(u32::MAX - 2);
    assert_eq!(host.next_aps_frame_counter(), Ok(u32::MAX - 2));
    assert_eq!(host.next_aps_frame_counter(), Ok(u32::MAX - 1));
    assert!(
        host.next_aps_frame_counter().is_err(),
        "APS FC 0xFFFFFFFF MUST fail per 05-3474-23 §4.4.1.1"
    );
    assert!(host.next_aps_frame_counter().is_err());
    assert_eq!(host.aps_frame_counter(), u32::MAX);

    // Low-level encrypt_nwk_frame MUST also reject u32::MAX with FrameCounterExhausted
    let hdr_max = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: COORD_SHORT,
        src_addr: ROUTER_SHORT,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux_max = NwkAuxSecHeader::network_key(u32::MAX, ROUTER_IEEE, 0);
    assert_eq!(
        encrypt_nwk_frame(&hdr_max, &aux_max, b"exhausted", &NWK_KEY_0),
        Err(zigbee_host::NwkError::FrameCounterExhausted)
    );

    // Incoming NWK frame with ReceivedFrameCounter == 0xFFFFFFFF MUST be rejected (§4.3.1.2 step 1)
    let mut rx_host = new_host();
    rx_host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));

    let aps = build_onoff_report_aps(1, 1, true);
    let sp_max = build_raw_nwk_data_spinel_arbitrary_fc(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        u32::MAX,
        &aps,
    );
    let res_max = rx_host.handle_spinel_rx(&sp_max, 1_000_000);
    assert!(
        res_max.is_err(),
        "Incoming NWK FC == 0xFFFFFFFF MUST be rejected per 05-3474-23 §4.3.1.2 step 1, got {res_max:?}"
    );

    // Incoming NWK frame with u32::MAX - 1 IS valid
    let sp_max_m1 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        u32::MAX - 1,
        &aps,
    );
    let res_m1 = rx_host.handle_spinel_rx(&sp_max_m1, 2_000_000);
    assert!(
        res_m1.is_ok(),
        "Incoming NWK FC == u32::MAX - 1 should be accepted, got {res_m1:?}"
    );
    assert!(
        rx_host.handle_spinel_rx(&sp_max_m1, 3_000_000).is_err(),
        "Replay of u32::MAX - 1 must fail"
    );
    assert!(
        rx_host.handle_spinel_rx(&sp_max, 4_000_000).is_err(),
        "0xFFFFFFFF after u32::MAX - 1 must fail"
    );
}

/// `05-3474-23` Annex C.5.1 & C.5.2 (pp. 547–548): Official AES-MMO hash test vectors 1 & 2.
#[test]
fn s1_c5_1_and_c5_2_official_aes_mmo_vectors() {
    assert_eq!(
        aes_mmo_hash(&[0xC0]),
        [
            0xAE, 0x3A, 0x10, 0x2A, 0x28, 0xD4, 0x3E, 0xE0, 0xD4, 0xA0, 0x9E, 0x22, 0x78, 0x8B,
            0x20, 0x6C,
        ]
    );

    let m2: [u8; 16] = [
        0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE,
        0xCF,
    ];
    assert_eq!(
        aes_mmo_hash(&m2),
        [
            0xA7, 0x97, 0x7E, 0x88, 0xBC, 0x0B, 0x61, 0xE8, 0x21, 0x08, 0x27, 0x10, 0x9A, 0x22,
            0x8F, 0x2D,
        ]
    );
}

/// `05-3474-23` Annex C.5.3, C.5.4, C.5.5, C.5.6 (pp. 548–552): Official AES-MMO test vectors
/// straddling the 2^16-bit (8192-byte) padding boundary!
#[test]
fn s1_c5_3_to_c5_6_official_aes_mmo_65536_bit_boundary_vectors() {
    let make_seq = |len: usize| -> Vec<u8> { (0..len).map(|i| (i & 0xFF) as u8).collect() };

    assert_eq!(
        aes_mmo_hash(&make_seq(8191)),
        [
            0x24, 0xEC, 0x2F, 0xE7, 0x5B, 0xBF, 0xFC, 0xB3, 0x47, 0x89, 0xBC, 0x06, 0x10, 0xE7,
            0xF1, 0x65,
        ],
        "Annex C.5.3 (8191 bytes / 65528 bits)"
    );

    assert_eq!(
        aes_mmo_hash(&make_seq(8192)),
        [
            0xDC, 0x6B, 0x06, 0x87, 0xF0, 0x9F, 0x86, 0x07, 0x13, 0x1C, 0x17, 0x0B, 0x3B, 0xD3,
            0x15, 0x91,
        ],
        "Annex C.5.4 (8192 bytes / 65536 bits)"
    );

    assert_eq!(
        aes_mmo_hash(&make_seq(8201)),
        [
            0x72, 0xC9, 0xB1, 0x5E, 0x17, 0x8A, 0xA8, 0x43, 0xE4, 0xA1, 0x6C, 0x58, 0xE3, 0x36,
            0x43, 0xA3,
        ],
        "Annex C.5.5 (8201 bytes / 65608 bits)"
    );

    assert_eq!(
        aes_mmo_hash(&make_seq(8202)),
        [
            0xBC, 0x98, 0x28, 0xD5, 0x9B, 0x2A, 0xA3, 0x23, 0xDA, 0xF2, 0x0B, 0xE5, 0xF2, 0xE6,
            0x65, 0x11,
        ],
        "Annex C.5.6 (8202 bytes / 65616 bits)"
    );
}

/// Verify `aes_mmo_hash_slices` streaming equivalence across all block-boundary lengths.
#[test]
fn s1_aes_mmo_slices_streaming_equivalence_matrix() {
    for len in [
        0usize, 1, 13, 14, 15, 16, 17, 30, 31, 32, 33, 47, 48, 64, 128,
    ] {
        let data: Vec<u8> = (0..len)
            .map(|i| (i.wrapping_mul(29) ^ 0x55) as u8)
            .collect();
        let expected = aes_mmo_hash(&data);
        for split in 0..=len {
            let (a, b) = data.split_at(split);
            assert_eq!(
                aes_mmo_hash_slices(&[a, b]),
                expected,
                "2-way split len={len} split={split}"
            );
        }
        let single_slices: Vec<&[u8]> = data.chunks(1).collect();
        assert_eq!(
            aes_mmo_hash_slices(&single_slices),
            expected,
            "1-byte chunks len={len}"
        );
    }
}

/// `05-3474-23` Annex C.6.1 & C.6.2 (pp. 552–553) & §B.1.4: Official HMAC-AES-MMO test vectors
/// and Zigbee key derivations (`KeyTransportKey`, `KeyLoadKey`, `VerifyKeyHash`).
#[test]
fn s1_c6_1_c6_2_official_hmac_aes_mmo_and_key_derivations() {
    let k1: [u8; 16] = [
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E,
        0x4F,
    ];
    assert_eq!(
        reference_hmac_aes_mmo(&k1, &[0xC0]),
        [
            0x45, 0x12, 0x80, 0x7B, 0xF9, 0x4C, 0xB3, 0x40, 0x0F, 0x0E, 0x2C, 0x25, 0xFB, 0x76,
            0xE9, 0x99,
        ]
    );

    let k2: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
    let m2: [u8; 16] = core::array::from_fn(|i| 0xC0 + i as u8);
    assert_eq!(
        reference_hmac_aes_mmo(&k2, &m2),
        [
            0xA3, 0xB0, 0x07, 0x99, 0x84, 0xBF, 0x15, 0x57, 0xF7, 0x4A, 0x0D, 0x63, 0x87, 0xE0,
            0xA1, 0x1A,
        ]
    );

    assert_eq!(
        derive_key_transport_key(&ZIGBEE_ALLIANCE_09_KEY),
        reference_hmac_aes_mmo(&ZIGBEE_ALLIANCE_09_KEY, &[0x00])
    );
    assert_eq!(
        derive_key_load_key(&ZIGBEE_ALLIANCE_09_KEY),
        reference_hmac_aes_mmo(&ZIGBEE_ALLIANCE_09_KEY, &[0x02])
    );
    assert_eq!(
        derive_key_verify_hash(&ZIGBEE_ALLIANCE_09_KEY),
        reference_hmac_aes_mmo(&ZIGBEE_ALLIANCE_09_KEY, &[0x03])
    );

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

    let kt = derive_key_transport_key(&CHILD_TCLK);
    let kl = derive_key_load_key(&CHILD_TCLK);
    let kv = derive_key_verify_hash(&CHILD_TCLK);
    assert_ne!(kt, kl);
    assert_ne!(kt, kv);
    assert_ne!(kl, kv);
    assert_ne!(kt, CHILD_TCLK);
}

/// `05-3474-23` §4.5.1: `NwkAuxSecHeader` encode/parse matrix across all 4 `ZigbeeKeyType`
/// values, extended vs compact nonce, and every truncation length `0..len`.
#[test]
fn s1_nwk_aux_sec_header_all_key_types_and_truncations() {
    let cases = [
        (ZigbeeKeyType::DataKey, false, None, 5usize),
        (ZigbeeKeyType::DataKey, true, None, 13),
        (ZigbeeKeyType::NetworkKey, false, Some(0xAA), 6),
        (ZigbeeKeyType::NetworkKey, true, Some(0x55), 14),
        (ZigbeeKeyType::KeyTransportKey, false, None, 5),
        (ZigbeeKeyType::KeyTransportKey, true, None, 13),
        (ZigbeeKeyType::KeyLoadKey, false, None, 5),
        (ZigbeeKeyType::KeyLoadKey, true, None, 13),
    ];

    for (key_type, ext_nonce, key_seq, expected_len) in cases {
        let aux = NwkAuxSecHeader {
            key_type,
            extended_nonce: ext_nonce,
            sec_ctrl_upper: 0,
            frame_counter: 0x1234_5678,
            source_ieee: if ext_nonce { Some(ROUTER_IEEE) } else { None },
            key_seq_num: key_seq,
        };
        let encoded = aux.encode_with_sec_ctrl(aux.sec_ctrl_wire());
        assert_eq!(encoded.len(), expected_len);

        let (parsed, consumed) = NwkAuxSecHeader::parse(&encoded).expect("aux parse");
        assert_eq!(consumed, expected_len);
        assert_eq!(parsed.key_type, key_type);
        assert_eq!(parsed.extended_nonce, ext_nonce);
        assert_eq!(parsed.frame_counter, 0x1234_5678);
        assert_eq!(parsed.source_ieee, aux.source_ieee);
        assert_eq!(parsed.key_seq_num, key_seq);

        for trunc in 0..expected_len {
            assert!(
                NwkAuxSecHeader::parse(&encoded[..trunc]).is_err(),
                "trunc={trunc} of {expected_len} must fail"
            );
        }
    }

    for bad in 4..=255u8 {
        assert!(ZigbeeKeyType::from_u8(bad).is_err());
    }
}

/// `05-3474-23` §4.3.1.2 / §4.4.1.2: Verify `Aes128` cached key cipher produces byte-identical
/// results to oneshot `ccm_star_encrypt` / `ccm_star_decrypt` and `matches_key` works cleanly.
#[test]
fn s1_aes128_cached_cipher_matches_oneshot_and_raw_key() {
    let cipher = Aes128::new(&NWK_KEY_0);
    assert_eq!(cipher.raw_key(), NWK_KEY_0);
    assert!(cipher.matches_key(&NWK_KEY_0));
    assert!(!cipher.matches_key(&NWK_KEY_1));

    let nonce = build_nonce(COORD_IEEE, 0xDEAD_BEEF, SecurityLevel::EncMic32);
    let aad = [0x08, 0x02, 0x00, 0x00, 0x34, 0x12, 0x1E, 0x01];
    let pt = *b"cached-cipher-consistency-check!";

    let mut ct1 = pt;
    let mut mic1 = [0u8; 4];
    let l1 = ccm_star_encrypt(
        &NWK_KEY_0,
        &nonce,
        &aad,
        &mut ct1,
        SecurityLevel::EncMic32,
        &mut mic1,
    )
    .expect("oneshot");

    let mut ct2 = pt;
    let mut mic2 = [0u8; 4];
    let l2 = cipher
        .ccm_star_encrypt(&nonce, &aad, &mut ct2, SecurityLevel::EncMic32, &mut mic2)
        .expect("cached");
    assert_eq!(l1, l2);
    assert_eq!(ct1, ct2);
    assert_eq!(mic1, mic2);

    cipher
        .ccm_star_decrypt(&nonce, &aad, &mut ct2, &mic2, SecurityLevel::EncMic32)
        .expect("cached decrypt");
    assert_eq!(ct2, pt);
}

/// `05-3474-23` §4.3.1.2: Unsecured NWK Data frame rejected when coordinator operates in secured
/// network (`nwkSecurityLevel = 5`); `HostError::Nwk` returned, never dispatched to APS/ZCL!
#[test]
fn s1_unsecured_nwk_data_frame_rejected_on_secured_network() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));

    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: zigbee_host::NwkFrameType::Data,
            protocol_version: 2,
            discover_route: zigbee_host::NwkDiscoverRoute::Suppress,
            multicast: false,
            security: false,
            source_route: false,
            dst_ieee: false,
            src_ieee: false,
            end_device_initiator: false,
        },
        dst_addr: COORD_SHORT,
        src_addr: ROUTER_SHORT,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk_buf = [0u8; 64];
    let nwk_len = nwk_hdr.try_encode_into(&mut nwk_buf).expect("nwk hdr");
    let aps = build_onoff_report_aps(1, 1, true);
    let mut frame = nwk_buf[..nwk_len].to_vec();
    frame.extend_from_slice(&aps);

    let psdu = build_mac_data_psdu(ROUTER_SHORT, COORD_SHORT, 1, &frame);
    let sp = wrap_psdu_in_spinel(&psdu);
    let res = host.handle_spinel_rx(&sp, 1_000_000);
    assert!(
        matches!(res, Err(HostError::Nwk(_))),
        "Unsecured NWK Data frame MUST be rejected on secured Zigbee network, got {res:?}"
    );
}

// ===========================================================================
// SECTION 2: NWK Key Rotation & `Switch-Key` (`0x09`) (`05-3474-23` §4.4.9.5 / §4.7.3.12)
// ===========================================================================

/// `05-3474-23` §4.4.9.5 & Table 4-7: `Switch-Key` (`0x09`) codec across all 256 sequence
/// numbers (`0x00..=0xFF`), verifying APS encryption is NEVER set (`aps.security == false`).
#[test]
fn s2_switch_key_codec_all_256_seq_nums_and_table_4_7_unencrypted() {
    for seq in 0u8..=255 {
        let cmd = SwitchKeyCommand { key_seq_num: seq };
        let enc = cmd.encode();
        assert_eq!(enc, [APS_CMD_SWITCH_KEY, seq]);
        assert_eq!(SwitchKeyCommand::parse(&enc), Ok(cmd));

        for broadcast in [false, true] {
            let aps = build_switch_key_aps(&cmd, seq.wrapping_add(1), broadcast);
            let (hdr, hdr_len) = ApsHeader::parse(&aps).expect("APS hdr");
            assert_eq!(hdr.frame_type, ApsFrameType::Command);
            assert!(
                !hdr.security,
                "Table 4-7: Switch-Key APS encryption SHALL NOT be used"
            );
            assert_eq!(
                hdr.delivery_mode,
                if broadcast {
                    ApsDeliveryMode::Broadcast
                } else {
                    ApsDeliveryMode::Unicast
                }
            );
            assert_eq!(SwitchKeyCommand::parse(&aps[hdr_len..]), Ok(cmd));
        }
    }

    assert!(SwitchKeyCommand::parse(&[]).is_err());
    assert!(SwitchKeyCommand::parse(&[APS_CMD_SWITCH_KEY]).is_err());
    assert!(SwitchKeyCommand::parse(&[APS_CMD_TRANSPORT_KEY, 0x01]).is_err());
}

/// `05-3474-23` §4.3.4 & §4.7.3.12: NWK key rotation across the `0xFF -> 0x00` wrap boundary:
/// - `key_seq_num` wraps `0xFE -> 0xFF -> 0x00`.
/// - Outgoing NWK frame counter resets to 0 on key rotation.
/// - `Switch-Key` broadcast carries the new wrapped `key_seq_num` and is APS-unencrypted.
#[test]
fn s2_nwk_key_rotation_seq_wrap_0xff_to_0x00() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY_0, CHANNEL);
    cfg.network_key_seq_num = 0xFE;
    let mut host = ZigbeeHost::new(cfg);
    host.raise_nwk_frame_counter(500);

    let switch_to_ff = host
        .rotate_network_key(NWK_KEY_1, 0xFF)
        .expect("rotate 0xFE -> 0xFF");
    // Returned Switch-Key broadcast is encrypted under OLD key (NWK_KEY_0, seq 0xFE)
    let (_nh_old, na_old, sk_old_aps) = decode_tx_nwk(&switch_to_ff, &NWK_KEY_0);
    assert_eq!(na_old.key_seq_num, Some(0xFE));
    let (ah_old, alen_old) = ApsHeader::parse(&sk_old_aps).expect("APS hdr");
    assert!(!ah_old.security, "Switch-Key MUST NOT be APS encrypted");
    assert_eq!(
        SwitchKeyCommand::parse(&sk_old_aps[alen_old..]),
        Ok(SwitchKeyCommand { key_seq_num: 0xFF })
    );

    assert_eq!(host.config().network_key_seq_num, 0xFF);
    assert!(
        host.nwk_frame_counter() <= 1,
        "NWK outgoing FC resets on key switch, got {}",
        host.nwk_frame_counter()
    );
    assert!(host.nwk_cipher().matches_key(&NWK_KEY_1));

    let sk_ff = host
        .build_switch_key_broadcast_spinel(0xFF)
        .expect("Switch-Key 0xFF");
    let (_nwk_hdr, nwk_aux, aps_bytes) = decode_tx_nwk(&sk_ff, &NWK_KEY_1);
    assert_eq!(nwk_aux.key_seq_num, Some(0xFF));
    let (aps_hdr, aps_len) = ApsHeader::parse(&aps_bytes).expect("APS hdr");
    assert!(!aps_hdr.security, "Switch-Key MUST NOT be APS encrypted");
    assert_eq!(
        SwitchKeyCommand::parse(&aps_bytes[aps_len..]),
        Ok(SwitchKeyCommand { key_seq_num: 0xFF })
    );

    host.raise_nwk_frame_counter(999);
    let switch_to_00 = host
        .rotate_network_key(NWK_KEY_2, 0x00)
        .expect("rotate 0xFF -> 0x00");
    let (_nh_ff, na_ff, sk_ff_aps) = decode_tx_nwk(&switch_to_00, &NWK_KEY_1);
    assert_eq!(na_ff.key_seq_num, Some(0xFF));
    let (ah_ff, alen_ff) = ApsHeader::parse(&sk_ff_aps).expect("APS hdr");
    assert!(!ah_ff.security);
    assert_eq!(
        SwitchKeyCommand::parse(&sk_ff_aps[alen_ff..]),
        Ok(SwitchKeyCommand { key_seq_num: 0x00 })
    );

    assert_eq!(host.config().network_key_seq_num, 0x00);
    assert!(host.nwk_frame_counter() <= 1);
    assert!(host.nwk_cipher().matches_key(&NWK_KEY_2));

    let sk_00 = host
        .build_switch_key_broadcast_spinel(0x00)
        .expect("Switch-Key 0x00");
    let (_nwk_hdr0, nwk_aux0, aps_bytes0) = decode_tx_nwk(&sk_00, &NWK_KEY_2);
    assert_eq!(nwk_aux0.key_seq_num, Some(0x00));
    let (aps_hdr0, aps_len0) = ApsHeader::parse(&aps_bytes0).expect("APS hdr 0x00");
    assert!(!aps_hdr0.security);
    assert_eq!(
        SwitchKeyCommand::parse(&aps_bytes0[aps_len0..]),
        Ok(SwitchKeyCommand { key_seq_num: 0x00 })
    );
}

/// `05-3474-23` §4.3.1.2 & §4.7.3.12.6: Previous-key RX fallback enforces monotonic incoming FC
/// (accepts strictly increasing FC on previous key, rejects equal or lower FC replays).
#[test]
fn s2_nwk_key_rotation_previous_key_monotonic_rx_fallback() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY_0, CHANNEL);
    cfg.network_key_seq_num = 5;
    let mut host = ZigbeeHost::new(cfg);
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));

    let sp10 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        5,
        10,
        &build_onoff_report_aps(1, 1, true),
    );
    assert!(host.handle_spinel_rx(&sp10, 1_000_000).is_ok());

    let _ = host
        .rotate_network_key(NWK_KEY_1, 6)
        .expect("rotate 5 -> 6");

    let sp11 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        5,
        11,
        &build_onoff_report_aps(2, 2, false),
    );
    assert!(
        host.handle_spinel_rx(&sp11, 2_000_000).is_ok(),
        "Higher FC on previous key MUST be accepted"
    );

    assert!(
        host.handle_spinel_rx(&sp11, 3_000_000).is_err(),
        "Replay of equal FC on previous key MUST be rejected"
    );

    let sp9 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        5,
        9,
        &build_onoff_report_aps(3, 3, true),
    );
    assert!(
        host.handle_spinel_rx(&sp9, 4_000_000).is_err(),
        "Lower FC on previous key MUST be rejected"
    );
}

/// `05-3474-23` §4.7.3.12: Previous-key fallback across the `0xFF -> 0x00` wrap boundary,
/// while rejecting any third unrelated key_seq_num (`0xFE`, `0x01`, `0x7F`).
#[test]
fn s2_nwk_key_rotation_previous_key_wrap_0xff_to_0x00_fallback() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY_0, CHANNEL);
    cfg.network_key_seq_num = 0xFF;
    let mut host = ZigbeeHost::new(cfg);
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));

    let _ = host
        .rotate_network_key(NWK_KEY_1, 0x00)
        .expect("rotate 0xFF -> 0x00");

    let sp_prev = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0xFF,
        5,
        &build_onoff_report_aps(1, 1, true),
    );
    assert!(host.handle_spinel_rx(&sp_prev, 1_000_000).is_ok());

    for bad_seq in [0x01u8, 0x02, 0x7F, 0xFE] {
        let sp_bad = build_nwk_data_spinel(
            ROUTER_SHORT,
            ROUTER_IEEE,
            COORD_SHORT,
            COORD_SHORT,
            &NWK_KEY_0,
            bad_seq,
            50 + bad_seq as u32,
            &build_onoff_report_aps(bad_seq, bad_seq, false),
        );
        assert!(
            host.handle_spinel_rx(&sp_bad, 2_000_000).is_err(),
            "Unrelated key_seq_num 0x{bad_seq:02X} must be rejected"
        );
    }

    let sp_active = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_1,
        0x00,
        1,
        &build_onoff_report_aps(10, 10, true),
    );
    assert!(
        host.handle_spinel_rx(&sp_active, 3_000_000).is_ok(),
        "New active key 0x00 with fresh FC=1 must be accepted"
    );
}

/// `05-3474-23` §4.3.1.2 & §4.3.4: Anti-replay across key switch:
/// - Device sends FC=50 on old key `seq=1`.
/// - Coordinator rotates to `seq=2`.
/// - Device switches to `seq=2` and sends FC=1 (MUST be accepted -- new key resets FC).
/// - Replay of FC=1 on `seq=2` MUST be rejected.
/// - Attacker replaying old-key FC=50 or FC=49 on `seq=1` MUST be rejected.
#[test]
fn s2_nwk_key_rotation_anti_replay_across_key_switch() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY_0, CHANNEL);
    cfg.network_key_seq_num = 1;
    let mut host = ZigbeeHost::new(cfg);
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));

    let sp_old_50 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        1,
        50,
        &build_onoff_report_aps(1, 1, true),
    );
    assert!(host.handle_spinel_rx(&sp_old_50, 1_000_000).is_ok());

    let _ = host
        .rotate_network_key(NWK_KEY_1, 2)
        .expect("rotate 1 -> 2");

    let sp_new_1 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_1,
        2,
        1,
        &build_onoff_report_aps(2, 2, false),
    );
    assert!(
        host.handle_spinel_rx(&sp_new_1, 2_000_000).is_ok(),
        "Fresh FC=1 on new key seq=2 MUST be accepted"
    );

    assert!(
        host.handle_spinel_rx(&sp_new_1, 3_000_000).is_err(),
        "Replay of FC=1 on new key seq=2 MUST be rejected"
    );

    assert!(
        host.handle_spinel_rx(&sp_old_50, 4_000_000).is_err(),
        "Replay of old-key FC=50 after key switch MUST be rejected"
    );

    let sp_old_49 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        1,
        49,
        &build_onoff_report_aps(3, 3, true),
    );
    assert!(
        host.handle_spinel_rx(&sp_old_49, 5_000_000).is_err(),
        "Lower old-key FC=49 MUST be rejected"
    );
}

/// `clear_previous_network_key()` immediately revokes previous-key RX fallback.
#[test]
fn s2_nwk_key_rotation_clear_previous_key_revokes_fallback() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    let _ = host
        .rotate_network_key(NWK_KEY_1, 1)
        .expect("rotate 0 -> 1");

    let sp_old = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        5,
        &build_onoff_report_aps(1, 1, true),
    );
    assert!(host.handle_spinel_rx(&sp_old, 1_000_000).is_ok());

    host.clear_previous_network_key();

    let sp_old_6 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        6,
        &build_onoff_report_aps(2, 2, false),
    );
    assert!(
        host.handle_spinel_rx(&sp_old_6, 2_000_000).is_err(),
        "Old key seq=0 MUST fail after clear_previous_network_key()"
    );
}

// ===========================================================================
// SECTION 3: APS Security Commands (`05-3474-23` Table 4-7 & §4.4.1–§4.4.9)
// ===========================================================================

/// `05-3474-23` §4.4.9.1: `Transport-Key` (`0x05`, Standard NWK Key `0x01`) uses
/// `KeyTransportKey = HMAC-AES-MMO(LinkKey, 0x00)` with `ZigbeeKeyType::KeyTransportKey` (`0x02`).
#[test]
fn s3_transport_key_nwk_codec_and_key_transport_key_ccm_tamper() {
    let cmd = TransportKeyCommand {
        network_key: NWK_KEY_0,
        key_seq_num: 0x05,
        dst_ieee: CHILD_IEEE,
        src_ieee: COORD_IEEE,
    };
    let raw = cmd.encode();
    assert_eq!(raw.len(), 35);
    assert_eq!(raw[0], APS_CMD_TRANSPORT_KEY);
    assert_eq!(raw[1], TRANSPORT_KEY_TYPE_STANDARD_NWK);
    assert_eq!(TransportKeyCommand::parse(&raw), Ok(cmd.clone()));

    for bad_kt in [0x00u8, 0x02, 0x03, 0x04, 0xFF] {
        let mut bad = raw;
        bad[1] = bad_kt;
        assert!(TransportKeyCommand::parse(&bad).is_err());
    }
    for trunc in 0..35 {
        assert!(TransportKeyCommand::parse(&raw[..trunc]).is_err());
    }

    let aps = build_transport_key_aps(&cmd, 0x11, 0x0000_0007, &CHILD_TCLK)
        .expect("build Transport-Key(NWK)");
    let (hdr, hdr_len) = ApsHeader::parse(&aps).expect("APS hdr");
    assert_eq!(hdr.frame_type, ApsFrameType::Command);
    assert!(hdr.security);
    assert!(!hdr.ack_request);

    let (aux, _) = NwkAuxSecHeader::parse(&aps[hdr_len..]).expect("aux");
    assert_eq!(aux.key_type, ZigbeeKeyType::KeyTransportKey);

    let (_parsed_hdr, fc, parsed) = parse_transport_key_aps(&aps, &CHILD_TCLK, Some(COORD_IEEE))
        .expect("parse Transport-Key(NWK)");
    assert_eq!(parsed, cmd);
    assert_eq!(fc, 7);

    assert!(parse_transport_key_aps(&aps, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE)).is_err());

    for i in 0..aps.len() {
        // Aux sec_ctrl byte low 3 bits are overwritten on RX per spec
        if i == hdr_len {
            continue;
        }
        let mut bad = aps.clone();
        bad[i] ^= 0x80;
        assert!(
            parse_transport_key_aps(&bad, &CHILD_TCLK, Some(COORD_IEEE)).is_err(),
            "Transport-Key(NWK) tamper byte {i} must fail"
        );
    }
}

/// `05-3474-23` §4.4.9.1: `Transport-Key` (`0x05`, Trust Center Link Key `0x04`) uses
/// `KeyLoadKey = HMAC-AES-MMO(LinkKey, 0x02)` with `ZigbeeKeyType::KeyLoadKey` (`0x03`).
#[test]
fn s3_transport_key_tclk_codec_and_key_load_key_ccm_tamper() {
    let cmd = TransportLinkKeyCommand {
        link_key: CHILD_TCLK,
        dst_ieee: CHILD_IEEE,
        src_ieee: COORD_IEEE,
    };
    let raw = cmd.encode();
    assert_eq!(raw.len(), 34);
    assert_eq!(raw[0], APS_CMD_TRANSPORT_KEY);
    assert_eq!(raw[1], TRANSPORT_KEY_TYPE_TC_LINK_KEY);
    assert_eq!(TransportLinkKeyCommand::parse(&raw), Ok(cmd.clone()));

    for bad_kt in [0x00u8, 0x01, 0x02, 0x03, 0xFF] {
        let mut bad = raw;
        bad[1] = bad_kt;
        assert!(TransportLinkKeyCommand::parse(&bad).is_err());
    }
    for trunc in 0..34 {
        assert!(TransportLinkKeyCommand::parse(&raw[..trunc]).is_err());
    }

    let aps = build_transport_link_key_aps(&cmd, 0x22, 99, &ZIGBEE_ALLIANCE_09_KEY)
        .expect("build Transport-Key(TCLK)");
    let (_hdr, hdr_len) = ApsHeader::parse(&aps).expect("APS hdr");
    let (aux, _) = NwkAuxSecHeader::parse(&aps[hdr_len..]).expect("aux");
    assert_eq!(aux.key_type, ZigbeeKeyType::KeyLoadKey);

    let (_parsed_hdr, fc, parsed) =
        parse_transport_link_key_aps(&aps, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
            .expect("parse Transport-Key(TCLK)");
    assert_eq!(parsed, cmd);
    assert_eq!(fc, 99);

    assert!(parse_transport_link_key_aps(&aps, &CHILD_TCLK, Some(COORD_IEEE)).is_err());
}

/// `05-3474-23` Table 4-7 & §4.4.9.6: `Tunnel-Data` (`0x0E`) outer APS header MUST have
/// `aps.security == false` and `ack_request == false`, wrapping inner APS-encrypted `Transport-Key`.
#[test]
fn s3_tunnel_data_outer_unencrypted_wrapping_inner_transport_key() {
    let mut host = new_host();
    let sp = host
        .build_transport_key_via_router_spinel(
            ROUTER_SHORT,
            CHILD_IEEE,
            12,
            &ZIGBEE_ALLIANCE_09_KEY,
        )
        .expect("build tunneled Transport-Key");

    let (nwk_hdr, _nwk_aux, outer_aps) = decode_tx_nwk(&sp, &NWK_KEY_0);
    assert_eq!(nwk_hdr.dst_addr, ROUTER_SHORT);

    let (outer_hdr, outer_len) = ApsHeader::parse(&outer_aps).expect("outer APS hdr");
    assert_eq!(outer_hdr.frame_type, ApsFrameType::Command);
    assert!(
        !outer_hdr.security,
        "Table 4-7: Tunnel-Data outer APS encryption SHALL NOT be used"
    );
    assert!(!outer_hdr.ack_request);

    let tunnel = parse_aps_tunnel_data(&outer_aps[outer_len..]).expect("Tunnel-Data parse");
    assert_eq!(tunnel.dst_ieee, CHILD_IEEE);

    let (_inner_hdr, inner_fc, inner_tk) = parse_transport_key_aps(
        &tunnel.inner_aps_frame,
        &ZIGBEE_ALLIANCE_09_KEY,
        Some(COORD_IEEE),
    )
    .expect("inner Transport-Key parse");
    assert_eq!(inner_fc, 12);
    assert_eq!(inner_tk.network_key, NWK_KEY_0);
    assert_eq!(inner_tk.dst_ieee, CHILD_IEEE);
    assert_eq!(inner_tk.src_ieee, COORD_IEEE);

    let td = build_aps_tunnel_data(CHILD_IEEE, &[0xDE, 0xAD]);
    assert_eq!(td[0], APS_CMD_TUNNEL_DATA);
    assert_eq!(parse_aps_tunnel_data(&td).unwrap().dst_ieee, CHILD_IEEE);
    for trunc in 0..9 {
        assert!(parse_aps_tunnel_data(&td[..trunc]).is_err());
    }
}

/// `05-3474-23` Table 4-14: `Update-Device` (`0x06`) accepts all 4 valid statuses (`0x00..=0x03`)
/// and rejects ALL 252 reserved values (`0x04..=0xFF`).
#[test]
fn s3_update_device_all_4_valid_and_252_reserved_status_values() {
    let valid = [
        (0x00u8, UpdateDeviceStatus::StandardSecuredRejoin),
        (0x01, UpdateDeviceStatus::StandardUnsecuredJoin),
        (0x02, UpdateDeviceStatus::DeviceLeft),
        (0x03, UpdateDeviceStatus::TrustCenterRejoin),
    ];
    for (raw_status, expected) in valid {
        assert_eq!(UpdateDeviceStatus::from_u8(raw_status), Ok(expected));
        let cmd = UpdateDeviceCommand {
            device_ieee: CHILD_IEEE,
            device_short: CHILD_SHORT,
            status: expected,
        };
        let enc = cmd.encode();
        assert_eq!(enc.len(), 12);
        assert_eq!(enc[0], APS_CMD_UPDATE_DEVICE);
        assert_eq!(enc[11], raw_status);
        assert_eq!(UpdateDeviceCommand::parse(&enc), Ok(cmd));
    }

    let base = UpdateDeviceCommand {
        device_ieee: CHILD_IEEE,
        device_short: CHILD_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    }
    .encode();
    for reserved in 0x04u8..=0xFF {
        assert!(
            UpdateDeviceStatus::from_u8(reserved).is_err(),
            "UpdateDeviceStatus::from_u8(0x{reserved:02X}) must fail"
        );
        let mut raw = base;
        raw[11] = reserved;
        assert!(
            UpdateDeviceCommand::parse(&raw).is_err(),
            "UpdateDeviceCommand::parse with reserved status 0x{reserved:02X} must fail"
        );
    }

    for trunc in 0..12 {
        assert!(UpdateDeviceCommand::parse(&base[..trunc]).is_err());
    }
}

/// `05-3474-23` Table 4-7 (p. 429): For a parent router with a **Unique Trust Center Link Key**,
/// `Update-Device` (`0x06`) SHALL be APS-encrypted; an unencrypted `Update-Device` MUST be dropped!
#[test]
fn s3_update_device_unique_key_router_requires_aps_encryption_per_table_4_7() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    assert!(host.has_verified_tclk(ROUTER_IEEE));
    host.permit_join(60, 1_000_000);

    let upd = UpdateDeviceCommand {
        device_ieee: CHILD_IEEE,
        device_short: CHILD_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };

    // 1. Unencrypted Update-Device from unique-TCLK router MUST be dropped!
    let unenc_aps = build_aps_cmd_frame(&upd.encode(), 1, None);
    let sp_unenc = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        10,
        &unenc_aps,
    );
    let res = host.handle_spinel_rx(&sp_unenc, 1_100_000);
    let tx_after_unenc = host.tick(1_200_000);
    assert!(
        res.is_err() || tx_after_unenc.is_empty(),
        "Table 4-7: unencrypted Update-Device from unique-TCLK router MUST NOT trigger Transport-Key (res={res:?}, tx={})",
        tx_after_unenc.len()
    );

    // 2. APS-encrypted Update-Device with router's unique TCLK MUST be accepted!
    let enc_aps = build_aps_cmd_frame(&upd.encode(), 2, Some((&ROUTER_TCLK, 1, ROUTER_IEEE)));
    let sp_enc = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        11,
        &enc_aps,
    );
    let ev = host
        .handle_spinel_rx(&sp_enc, 1_300_000)
        .expect("APS-encrypted Update-Device from unique-TCLK router must succeed");
    assert!(matches!(
        ev,
        HostEvent::UpdateDevice {
            parent_short: ROUTER_SHORT,
            ..
        }
    ));
    let tx = host.tick(1_400_000);
    assert!(
        !tx.is_empty(),
        "TC must emit tunneled Transport-Key(NWK) after valid Update-Device"
    );
}

/// `05-3474-23` Table 4-7 & §4.4.1.4 (pp. 429–430): Legacy HA 1.2 parent router using the
/// **Global Trust Center Link Key** (`ZigBeeAlliance09`) sending `Update-Device` either
/// APS-encrypted with `ZigBeeAlliance09` OR unencrypted (conditional encryption).
#[test]
fn s3_update_device_global_link_key_ha12_router_encrypted_and_unencrypted() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, None);
    assert!(!host.has_verified_tclk(ROUTER_IEEE));
    host.permit_join(60, 1_000_000);

    let upd1 = UpdateDeviceCommand {
        device_ieee: CHILD_IEEE,
        device_short: CHILD_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let enc_aps = build_aps_cmd_frame(
        &upd1.encode(),
        1,
        Some((&ZIGBEE_ALLIANCE_09_KEY, 1, ROUTER_IEEE)),
    );
    let sp1 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        10,
        &enc_aps,
    );
    let ev1 = host
        .handle_spinel_rx(&sp1, 1_100_000)
        .expect("HA 1.2 router APS-encrypted Update-Device must succeed");
    assert!(matches!(ev1, HostEvent::UpdateDevice { .. }));
    assert!(!host.tick(1_200_000).is_empty());

    let upd2 = UpdateDeviceCommand {
        device_ieee: CHILD2_IEEE,
        device_short: CHILD2_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let unenc_aps = build_aps_cmd_frame(&upd2.encode(), 2, None);
    let sp2 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        11,
        &unenc_aps,
    );
    let ev2 = host
        .handle_spinel_rx(&sp2, 1_300_000)
        .expect("HA 1.2 router unencrypted Update-Device (conditional) must succeed");
    assert!(matches!(ev2, HostEvent::UpdateDevice { .. }));
    assert!(!host.tick(1_400_000).is_empty());
}

/// `05-3474-23` §4.4.3.2.3 & §4.7.3: End-to-end matrix over all 4 `Update-Device` statuses
/// (`0x00` SecuredRejoin, `0x01` UnsecuredJoin open/closed, `0x02` DeviceLeft, `0x03` TCRejoin).
#[test]
fn s3_update_device_all_4_statuses_end_to_end_matrix() {
    // Case A: StandardSecuredRejoin (0x00)
    {
        let mut host = new_host();
        host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
        host.import_backup_device(CHILD_SHORT, CHILD_IEEE, Some(CHILD_TCLK));
        let upd = UpdateDeviceCommand {
            device_ieee: CHILD_IEEE,
            device_short: CHILD_NEW_SHORT,
            status: UpdateDeviceStatus::StandardSecuredRejoin,
        };
        let ev = host
            .handle_update_device(ROUTER_SHORT, upd, 1_000_000)
            .expect("SecuredRejoin");
        assert!(matches!(ev, HostEvent::UpdateDevice { .. }));
        assert_eq!(host.ieee_to_short(CHILD_IEEE), Some(CHILD_NEW_SHORT));
        assert!(
            host.tick(1_100_000).is_empty(),
            "StandardSecuredRejoin already has NWK key; must NOT send Transport-Key"
        );
    }

    // Case B: StandardUnsecuredJoin (0x01) with permit_join CLOSED
    {
        let mut host = new_host();
        host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
        assert!(!host.is_permit_join_open(1_000_000));
        let upd = UpdateDeviceCommand {
            device_ieee: CHILD_IEEE,
            device_short: CHILD_SHORT,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        let _ = host.handle_update_device(ROUTER_SHORT, upd, 1_000_000);
        let txs = host.tick(1_100_000);
        for sp in &txs {
            let (_hdr, _aux, aps) = decode_tx_nwk(sp, &NWK_KEY_0);
            let (ah, alen) = ApsHeader::parse(&aps).expect("APS hdr");
            if !ah.security && aps.len() > alen {
                assert_ne!(
                    aps[alen], APS_CMD_TUNNEL_DATA,
                    "MUST NOT tunnel Transport-Key(NWK) when permit_join is closed!"
                );
            }
        }
    }

    // Case C: DeviceLeft (0x02)
    {
        let mut host = new_host();
        host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
        host.import_backup_device(CHILD_SHORT, CHILD_IEEE, Some(CHILD_TCLK));
        let upd = UpdateDeviceCommand {
            device_ieee: CHILD_IEEE,
            device_short: CHILD_SHORT,
            status: UpdateDeviceStatus::DeviceLeft,
        };
        let ev = host
            .handle_update_device(ROUTER_SHORT, upd, 1_000_000)
            .expect("DeviceLeft");
        assert!(matches!(
            ev,
            HostEvent::DeviceLeft {
                ieee: CHILD_IEEE,
                ..
            }
        ));
        assert!(host.tick(1_100_000).is_empty());
    }

    // Case D: TrustCenterRejoin (0x03) with permit_join CLOSED for known Z3.0 device
    {
        let mut host = new_host();
        host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
        host.import_backup_device(CHILD_SHORT, CHILD_IEEE, Some(CHILD_TCLK));
        assert!(!host.is_permit_join_open(1_000_000));

        let upd = UpdateDeviceCommand {
            device_ieee: CHILD_IEEE,
            device_short: CHILD_NEW_SHORT,
            status: UpdateDeviceStatus::TrustCenterRejoin,
        };
        let _ = host
            .handle_update_device(ROUTER_SHORT, upd, 1_000_000)
            .expect("TC Rejoin");
        let txs = host.tick(1_100_000);
        assert_eq!(
            txs.len(),
            1,
            "TC Rejoin must emit tunneled Transport-Key(NWK)"
        );
        let (_nh, _na, outer_aps) = decode_tx_nwk(&txs[0], &NWK_KEY_0);
        let (_oh, olen) = ApsHeader::parse(&outer_aps).expect("outer APS");
        let td = parse_aps_tunnel_data(&outer_aps[olen..]).expect("Tunnel-Data");
        let (_, _, tk) =
            parse_transport_key_aps(&td.inner_aps_frame, &CHILD_TCLK, Some(COORD_IEEE))
                .expect("TC Rejoin Transport-Key MUST be encrypted with child's unique TCLK");
        assert_eq!(tk.network_key, NWK_KEY_0);
        assert_eq!(tk.dst_ieee, CHILD_IEEE);
        assert!(host.has_verified_tclk(CHILD_IEEE));
    }
}

/// `05-3474-23` §4.7.3 Table 4-42: `allow_rejoins_with_well_known_key = false` rejects TC Rejoin
/// for a legacy device that only has the well-known key, while STILL allowing a Z3.0 device with
/// a verified unique TCLK to TC Rejoin!
#[test]
fn s3_update_device_allow_rejoins_with_well_known_key_policy() {
    let mut host = new_host();
    host.set_allow_rejoins_with_well_known_key(false);
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    host.import_backup_device(CHILD_SHORT, CHILD_IEEE, Some(CHILD_TCLK));
    host.import_backup_device(CHILD2_SHORT, CHILD2_IEEE, None);

    let upd_legacy = UpdateDeviceCommand {
        device_ieee: CHILD2_IEEE,
        device_short: CHILD2_SHORT,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let _ = host.handle_update_device(ROUTER_SHORT, upd_legacy, 1_000_000);
    let txs_legacy = host.tick(1_100_000);
    for sp in &txs_legacy {
        let (_nh, _na, aps) = decode_tx_nwk(sp, &NWK_KEY_0);
        let (ah, alen) = ApsHeader::parse(&aps).expect("APS");
        if !ah.security && aps.len() > alen {
            assert_ne!(
                aps[alen], APS_CMD_TUNNEL_DATA,
                "Well-known-key TC Rejoin MUST NOT send NWK key when allow_rejoins_with_well_known_key=false"
            );
        }
    }

    let upd_z30 = UpdateDeviceCommand {
        device_ieee: CHILD_IEEE,
        device_short: CHILD_SHORT,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    host.handle_update_device(ROUTER_SHORT, upd_z30, 1_200_000)
        .expect("Z3.0 TC Rejoin");
    let txs_z30 = host.tick(1_300_000);
    assert_eq!(txs_z30.len(), 1);
    let (_nh, _na, outer_aps) = decode_tx_nwk(&txs_z30[0], &NWK_KEY_0);
    let (_oh, olen) = ApsHeader::parse(&outer_aps).expect("outer APS");
    let td = parse_aps_tunnel_data(&outer_aps[olen..]).expect("Tunnel-Data");
    assert!(
        parse_transport_key_aps(&td.inner_aps_frame, &CHILD_TCLK, Some(COORD_IEEE)).is_ok(),
        "Z3.0 TC Rejoin must encrypt NWK key with child's unique TCLK"
    );
}

/// `05-3474-23` §4.4.4 & Table 4-7: `Remove-Device` (`0x07`) MUST be APS-encrypted with the
/// parent router's link key (unique TCLK if verified, else `ZigBeeAlliance09`).
#[test]
fn s3_remove_device_codec_and_aps_encryption_enforcement() {
    let cmd = RemoveDeviceCommand {
        target_ieee: CHILD_IEEE,
    };
    let raw = cmd.encode();
    assert_eq!(raw.len(), 9);
    assert_eq!(raw[0], APS_CMD_REMOVE_DEVICE);
    assert_eq!(RemoveDeviceCommand::parse(&raw), Ok(cmd));
    for trunc in 0..9 {
        assert!(RemoveDeviceCommand::parse(&raw[..trunc]).is_err());
    }

    let aps = build_remove_device_aps(&cmd, 0x33, 77, COORD_IEEE, &ROUTER_TCLK)
        .expect("build Remove-Device");
    let (hdr, hdr_len) = ApsHeader::parse(&aps).expect("APS hdr");
    assert!(
        hdr.security,
        "Table 4-7: Remove-Device SHALL be APS encrypted"
    );
    let (aux, _) = NwkAuxSecHeader::parse(&aps[hdr_len..]).expect("aux");
    assert_eq!(aux.key_type, ZigbeeKeyType::DataKey);

    let (_phdr, fc, parsed) =
        parse_remove_device_aps(&aps, &ROUTER_TCLK, Some(COORD_IEEE)).expect("parse Remove-Device");
    assert_eq!(parsed, cmd);
    assert_eq!(fc, 77);
    assert!(parse_remove_device_aps(&aps, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE)).is_err());

    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    host.import_backup_device(ROUTER2_SHORT, ROUTER2_IEEE, None);

    let sp1 = host
        .build_remove_device_spinel(ROUTER_SHORT, ROUTER_IEEE, CHILD_IEEE)
        .expect("remove child via Z3.0 router");
    let (nh1, _, aps1) = decode_tx_nwk(&sp1, &NWK_KEY_0);
    assert_eq!(nh1.dst_addr, ROUTER_SHORT);
    let (_, _, p1) = parse_remove_device_aps(&aps1, &ROUTER_TCLK, Some(COORD_IEEE))
        .expect("encrypted with ROUTER_TCLK");
    assert_eq!(p1.target_ieee, CHILD_IEEE);

    let sp2 = host
        .build_remove_device_spinel(ROUTER2_SHORT, ROUTER2_IEEE, ROUTER2_IEEE)
        .expect("self-remove HA 1.2 router");
    let (nh2, _, aps2) = decode_tx_nwk(&sp2, &NWK_KEY_0);
    assert_eq!(nh2.dst_addr, ROUTER2_SHORT);
    let (_, _, p2) = parse_remove_device_aps(&aps2, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
        .expect("encrypted with ZigBeeAlliance09");
    assert_eq!(p2.target_ieee, ROUTER2_IEEE);
}

/// `05-3474-23` §4.4.5, Table 4-7 & §4.7.3.8 step 1 (p. 520):
/// - `Request-Key` (`0x08`) codec for `0x02` (App Link Key + 8B partner IEEE) and `0x04` (TCLK).
/// - Unencrypted `Request-Key` MUST be dropped by Trust Center!
/// - APS-encrypted `Request-Key(0x04)` triggers `Transport-Key(TCLK)` encrypted with `KeyLoadKey`.
#[test]
fn s3_request_key_codec_all_types_and_aps_encryption_enforcement() {
    let rk_tclk = RequestKeyCommand::trust_center_link_key();
    let enc_tclk = rk_tclk.encode();
    assert_eq!(
        enc_tclk,
        vec![APS_CMD_REQUEST_KEY, REQUEST_KEY_TYPE_TC_LINK_KEY]
    );
    assert_eq!(RequestKeyCommand::parse(&enc_tclk), Ok(rk_tclk));

    let rk_app = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_APP_LINK_KEY,
        partner_ieee: Some(ROUTER2_IEEE),
    };
    let enc_app = rk_app.encode();
    assert_eq!(enc_app.len(), 10);
    assert_eq!(enc_app[0], APS_CMD_REQUEST_KEY);
    assert_eq!(enc_app[1], REQUEST_KEY_TYPE_APP_LINK_KEY);
    assert_eq!(RequestKeyCommand::parse(&enc_app), Ok(rk_app));
    for trunc in 0..10 {
        assert!(RequestKeyCommand::parse(&enc_app[..trunc]).is_err());
    }

    let mut host = new_host();
    host.permit_join(60, 0);
    host.import_backup_device(CHILD_SHORT, CHILD_IEEE, None);

    let unenc_rk = build_aps_cmd_frame(&enc_tclk, 1, None);
    let sp_unenc = build_nwk_data_spinel(
        CHILD_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        10,
        &unenc_rk,
    );
    let res_unenc = host.handle_spinel_rx(&sp_unenc, 1_000_000);
    let txs_unenc = host.tick(1_100_000);
    assert!(
        res_unenc.is_err() || txs_unenc.is_empty(),
        "§4.7.3.8 step 1: unencrypted Request-Key MUST be dropped! res={res_unenc:?}, txs={}",
        txs_unenc.len()
    );

    let enc_rk = build_aps_cmd_frame(&enc_tclk, 2, Some((&ZIGBEE_ALLIANCE_09_KEY, 1, CHILD_IEEE)));
    let sp_enc = build_nwk_data_spinel(
        CHILD_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        11,
        &enc_rk,
    );
    let ev = host
        .handle_spinel_rx(&sp_enc, 1_200_000)
        .expect("APS-encrypted Request-Key(0x04) must succeed");
    assert_eq!(
        ev,
        HostEvent::TclkRequested {
            src_addr: CHILD_SHORT,
            device_ieee: CHILD_IEEE,
        }
    );
    let txs = host.tick(1_300_000);
    assert_eq!(txs.len(), 1);
    let (_nh, _na, tk_aps) = decode_tx_nwk(&txs[0], &NWK_KEY_0);
    let (_hdr, _fc, tk_cmd) =
        parse_transport_link_key_aps(&tk_aps, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
            .expect("Transport-Key(TCLK) must be encrypted with KeyLoadKey(ZigBeeAlliance09)");
    assert_eq!(tk_cmd.dst_ieee, CHILD_IEEE);
    assert_ne!(tk_cmd.link_key, [0u8; 16]);
    assert_ne!(tk_cmd.link_key, ZIGBEE_ALLIANCE_09_KEY);
}

/// `05-3474-23` §4.4.7.2.3 & §4.4.8.1.3: `Verify-Key` (`0x0F`) for `UNVERIFIED_KEY` (pending TCLK)
/// with valid `HMAC-AES-MMO(TCLK, 0x03)` transitions to `VERIFIED_KEY` and sends **APS-encrypted**
/// `Confirm-Key(0x00 SUCCESS)` encrypted with the new TCLK!
#[test]
fn s3_verify_key_unverified_transitions_to_verified_and_sends_aps_encrypted_confirm_key() {
    let mut host = new_host();
    host.permit_join(60, 0);
    host.import_backup_device(CHILD_SHORT, CHILD_IEEE, None);
    host.register_pending_tclk(CHILD_IEEE, CHILD_TCLK);
    assert!(!host.has_verified_tclk(CHILD_IEEE));

    let vk = VerifyKeyCommand::for_tclk(CHILD_IEEE, &CHILD_TCLK);
    let enc_vk = vk.encode();
    assert_eq!(enc_vk[0], APS_CMD_VERIFY_KEY);
    let vk_aps = build_aps_cmd_frame(&enc_vk, 5, None);
    let sp = build_nwk_data_spinel(
        CHILD_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        20,
        &vk_aps,
    );
    let ev = host
        .handle_spinel_rx(&sp, 1_000_000)
        .expect("Verify-Key must succeed");
    assert_eq!(
        ev,
        HostEvent::TclkVerified {
            device_ieee: CHILD_IEEE,
        }
    );
    assert!(host.has_verified_tclk(CHILD_IEEE));
    assert_eq!(host.device_link_key(CHILD_IEEE), CHILD_TCLK);

    let txs = host.tick(1_100_000);
    assert_eq!(txs.len(), 1);
    let (nh, _, ck_aps) = decode_tx_nwk(&txs[0], &NWK_KEY_0);
    assert_eq!(nh.dst_addr, CHILD_SHORT);
    let (ck_hdr, ck_cmd) = decode_confirm_key_aps(&ck_aps, Some(&CHILD_TCLK));
    assert!(
        ck_hdr.security,
        "§4.4.8.1.3 step 5: Confirm-Key for TCLK SHALL be APS encrypted"
    );
    assert_eq!(ck_cmd.status, APS_STATUS_SUCCESS);
    assert_eq!(ck_cmd.key_type, REQUEST_KEY_TYPE_TC_LINK_KEY);
    assert_eq!(ck_cmd.dst_ieee, CHILD_IEEE);
}

/// `05-3474-23` §4.4.7.2.3 step 6 (p. 449): `Verify-Key` for an already `VERIFIED_KEY` entry
/// with valid hash MUST also succeed with `Confirm-Key(0x00 SUCCESS)` (APS-encrypted).
#[test]
fn s3_verify_key_already_verified_key_succeeds_with_aps_encrypted_confirm_key() {
    let mut host = new_host();
    host.import_backup_device(CHILD_SHORT, CHILD_IEEE, Some(CHILD_TCLK));
    assert!(host.has_verified_tclk(CHILD_IEEE));

    let vk = VerifyKeyCommand::for_tclk(CHILD_IEEE, &CHILD_TCLK);
    let vk_aps = build_aps_cmd_frame(&vk.encode(), 6, None);
    let sp = build_nwk_data_spinel(
        CHILD_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        21,
        &vk_aps,
    );
    let ev = host
        .handle_spinel_rx(&sp, 1_000_000)
        .expect("Verify-Key for VERIFIED_KEY must succeed");
    assert_eq!(
        ev,
        HostEvent::TclkVerified {
            device_ieee: CHILD_IEEE,
        }
    );
    assert!(host.has_verified_tclk(CHILD_IEEE));

    let txs = host.tick(1_100_000);
    assert_eq!(txs.len(), 1);
    let (_, _, ck_aps) = decode_tx_nwk(&txs[0], &NWK_KEY_0);
    let (ck_hdr, ck_cmd) = decode_confirm_key_aps(&ck_aps, Some(&CHILD_TCLK));
    assert!(ck_hdr.security);
    assert_eq!(ck_cmd.status, APS_STATUS_SUCCESS);
    assert_eq!(ck_cmd.key_type, REQUEST_KEY_TYPE_TC_LINK_KEY);
    assert_eq!(ck_cmd.dst_ieee, CHILD_IEEE);
}

/// `05-3474-23` §4.4.7.2.3 step 6b (p. 449) & §4.4.8.1.3 step 4a (p. 450):
/// `Verify-Key` for a device with NO matching `UNVERIFIED_KEY`/`VERIFIED_KEY` entry MUST return
/// `Confirm-Key` with status `0xAD` (`SECURITY_FAILURE`) and **NOT APS-encrypted**!
#[test]
fn s3_verify_key_missing_key_entry_returns_0xad_unencrypted() {
    let mut host = new_host();
    let vk = VerifyKeyCommand::for_tclk(CHILD_IEEE, &CHILD_TCLK);
    let vk_aps = build_aps_cmd_frame(&vk.encode(), 7, None);
    let sp = build_nwk_data_spinel(
        CHILD_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        22,
        &vk_aps,
    );
    let ev = host
        .handle_spinel_rx(&sp, 1_000_000)
        .expect("Verify-Key missing entry should emit Confirm-Key(0xAD)");
    assert_eq!(
        ev,
        HostEvent::TclkVerifyFailed {
            device_ieee: CHILD_IEEE,
        }
    );
    assert!(!host.has_verified_tclk(CHILD_IEEE));

    let txs = host.tick(1_100_000);
    assert_eq!(txs.len(), 1);
    let (_, _, ck_aps) = decode_tx_nwk(&txs[0], &NWK_KEY_0);
    let (ck_hdr, ck_cmd) = decode_confirm_key_aps(&ck_aps, None);
    assert!(
        !ck_hdr.security,
        "§4.4.8.1.3 step 4a: Confirm-Key when no apsDeviceKeyPairSet entry exists SHALL NOT be APS encrypted"
    );
    assert_eq!(ck_cmd.status, APS_STATUS_SECURITY_FAIL);
    assert_eq!(ck_cmd.key_type, REQUEST_KEY_TYPE_TC_LINK_KEY);
    assert_eq!(ck_cmd.dst_ieee, CHILD_IEEE);
}

/// `05-3474-23` §4.4.7.2.3 step 7b (p. 449): `Verify-Key` with wrong hash (even 1 bit flipped)
/// MUST return `Confirm-Key(0xAD SECURITY_FAILURE)` and MUST NOT promote `UNVERIFIED_KEY`!
#[test]
fn s3_verify_key_wrong_hash_single_bit_flip_returns_0xad_and_does_not_promote() {
    let mut host = new_host();
    host.permit_join(60, 0);
    host.import_backup_device(CHILD_SHORT, CHILD_IEEE, None);
    host.register_pending_tclk(CHILD_IEEE, CHILD_TCLK);

    let mut bad_vk = VerifyKeyCommand::for_tclk(CHILD_IEEE, &CHILD_TCLK);
    bad_vk.initiator_hash[15] ^= 0x01;

    let vk_aps = build_aps_cmd_frame(&bad_vk.encode(), 8, None);
    let sp = build_nwk_data_spinel(
        CHILD_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        23,
        &vk_aps,
    );
    let ev = host
        .handle_spinel_rx(&sp, 1_000_000)
        .expect("Wrong hash Verify-Key should respond");
    assert_eq!(
        ev,
        HostEvent::TclkVerifyFailed {
            device_ieee: CHILD_IEEE,
        }
    );
    assert!(
        !host.has_verified_tclk(CHILD_IEEE),
        "Wrong hash MUST NOT promote UNVERIFIED_KEY to VERIFIED_KEY"
    );

    let txs = host.tick(1_100_000);
    assert_eq!(txs.len(), 1);
    let (_, _, ck_aps) = decode_tx_nwk(&txs[0], &NWK_KEY_0);
    let (ck_hdr, ck_hdr_len) = ApsHeader::parse(&ck_aps).expect("APS hdr");
    let ck_cmd = if ck_hdr.security {
        let (_, pt) =
            decrypt_aps_command_payload(&ck_aps, ck_hdr_len, &CHILD_TCLK, Some(COORD_IEEE))
                .or_else(|_| {
                    decrypt_aps_command_payload(
                        &ck_aps,
                        ck_hdr_len,
                        &ZIGBEE_ALLIANCE_09_KEY,
                        Some(COORD_IEEE),
                    )
                })
                .expect("decrypt Confirm-Key");
        ConfirmKeyCommand::parse(&pt).expect("parse Confirm-Key")
    } else {
        decode_confirm_key_aps(&ck_aps, None).1
    };
    assert_eq!(ck_cmd.status, APS_STATUS_SECURITY_FAIL);
    assert_eq!(ck_cmd.dst_ieee, CHILD_IEEE);
}

/// `05-3474-23` §4.4.7.2.3 step 2 (p. 448): `Verify-Key` with `StandardKeyType == 0x03`
/// (Application Link Key) received by the Trust Center MUST return `Confirm-Key` with
/// status `0xA3` (`ILLEGAL_REQUEST`)!
#[test]
fn s3_verify_key_standard_key_type_0x03_returns_0xa3_illegal_request() {
    let mut host = new_host();
    host.import_backup_device(CHILD_SHORT, CHILD_IEEE, Some(CHILD_TCLK));

    let vk = VerifyKeyCommand {
        key_type: STANDARD_KEY_TYPE_APP_LINK_KEY,
        src_ieee: CHILD_IEEE,
        initiator_hash: derive_key_verify_hash(&CHILD_TCLK),
    };
    let vk_aps = build_aps_cmd_frame(&vk.encode(), 9, None);
    let sp = build_nwk_data_spinel(
        CHILD_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        24,
        &vk_aps,
    );
    let ev = host
        .handle_spinel_rx(&sp, 1_000_000)
        .expect("Verify-Key(0x03) should respond with Confirm-Key(0xA3)");
    assert_eq!(
        ev,
        HostEvent::TclkVerifyFailed {
            device_ieee: CHILD_IEEE,
        }
    );

    let txs = host.tick(1_100_000);
    assert_eq!(txs.len(), 1);
    let (_, _, ck_aps) = decode_tx_nwk(&txs[0], &NWK_KEY_0);
    let (ck_hdr, ck_hdr_len) = ApsHeader::parse(&ck_aps).expect("APS hdr");
    let ck_cmd = if ck_hdr.security {
        let (_, pt) =
            decrypt_aps_command_payload(&ck_aps, ck_hdr_len, &CHILD_TCLK, Some(COORD_IEEE))
                .expect("decrypt");
        ConfirmKeyCommand::parse(&pt).expect("parse")
    } else {
        decode_confirm_key_aps(&ck_aps, None).1
    };
    assert_eq!(
        ck_cmd.status, APS_STATUS_ILLEGAL_REQUEST,
        "§4.4.7.2.3 step 2: StandardKeyType==0x03 on TC MUST return 0xA3 (ILLEGAL_REQUEST)"
    );
    assert_eq!(ck_cmd.key_type, STANDARD_KEY_TYPE_APP_LINK_KEY);
    assert_eq!(ck_cmd.dst_ieee, CHILD_IEEE);
}

/// `05-3474-23` §4.4.7.2.3 step 3 (p. 448): `Verify-Key` with any `StandardKeyType` outside
/// `{0x03, 0x04}` MUST return `Confirm-Key` with status `0xAA` (`NOT_SUPPORTED`)!
#[test]
fn s3_verify_key_unsupported_key_types_matrix_returns_0xaa_not_supported() {
    let unsupported_types = [0x00u8, 0x01, 0x02, 0x05, 0x06, 0x7F, 0xFE, 0xFF];
    for (idx, &bad_kt) in unsupported_types.iter().enumerate() {
        let mut host = new_host();
        host.import_backup_device(CHILD_SHORT, CHILD_IEEE, Some(CHILD_TCLK));

        let vk = VerifyKeyCommand {
            key_type: bad_kt,
            src_ieee: CHILD_IEEE,
            initiator_hash: derive_key_verify_hash(&CHILD_TCLK),
        };
        let (ok, ck_sp) = host
            .handle_tclk_verify_key(CHILD_SHORT, &vk)
            .expect("unsupported key_type should produce Confirm-Key(0xAA)");
        assert!(!ok, "key_type 0x{bad_kt:02X} must not verify");

        let (_, _, ck_aps) = decode_tx_nwk(&ck_sp, &NWK_KEY_0);
        let (ck_hdr, ck_hdr_len) = ApsHeader::parse(&ck_aps).expect("APS hdr");
        let ck_cmd = if ck_hdr.security {
            let (_, pt) =
                decrypt_aps_command_payload(&ck_aps, ck_hdr_len, &CHILD_TCLK, Some(COORD_IEEE))
                    .expect("decrypt");
            ConfirmKeyCommand::parse(&pt).expect("parse")
        } else {
            decode_confirm_key_aps(&ck_aps, None).1
        };
        assert_eq!(
            ck_cmd.status, APS_STATUS_NOT_SUPPORTED,
            "case {idx}: key_type 0x{bad_kt:02X} MUST return 0xAA (NOT_SUPPORTED)"
        );
        assert_eq!(ck_cmd.key_type, bad_kt);
    }
}

/// `05-3474-23` §4.4.7.2.3 step 1 (p. 448): `Verify-Key` delivered as a NWK broadcast
/// (`0xFFFF`, `0xFFFD`, `0xFFFC`) SHALL be dropped with no further processing (no `Confirm-Key`).
#[test]
fn s3_verify_key_nwk_broadcast_dropped_silently() {
    for &bcast_dst in &[0xFFFFu16, 0xFFFD, 0xFFFC] {
        let mut host = new_host();
        host.import_backup_device(CHILD_SHORT, CHILD_IEEE, None);
        host.register_pending_tclk(CHILD_IEEE, CHILD_TCLK);

        let vk = VerifyKeyCommand::for_tclk(CHILD_IEEE, &CHILD_TCLK);
        let vk_aps = build_aps_cmd_frame(&vk.encode(), 11, None);
        let sp = build_nwk_data_spinel(
            CHILD_SHORT,
            CHILD_IEEE,
            bcast_dst,
            0xFFFF,
            &NWK_KEY_0,
            0,
            30,
            &vk_aps,
        );
        let res = host.handle_spinel_rx(&sp, 1_000_000);
        assert!(
            res.is_err(),
            "Broadcast Verify-Key (0x{bcast_dst:04X}) MUST be rejected at APS layer"
        );
        assert!(
            !host.has_verified_tclk(CHILD_IEEE),
            "Broadcast Verify-Key (0x{bcast_dst:04X}) MUST NOT verify TCLK"
        );
        let txs = host.tick(1_100_000);
        for tx in &txs {
            let (nh, _, aps_bytes) = decode_tx_nwk(tx, &NWK_KEY_0);
            assert_ne!(
                nh.dst_addr, CHILD_SHORT,
                "Broadcast Verify-Key (0x{bcast_dst:04X}) MUST NOT emit unicast Confirm-Key"
            );
            if let Ok((ah, alen)) = ApsHeader::parse(&aps_bytes) {
                if ah.frame_type == ApsFrameType::Command {
                    assert_ne!(
                        aps_bytes.get(alen).copied(),
                        Some(APS_CMD_CONFIRM_KEY),
                        "Broadcast Verify-Key (0x{bcast_dst:04X}) MUST NOT emit Confirm-Key"
                    );
                }
            }
        }
    }
}

/// `05-3474-23` p. 429 (Table 4-7 legacy rule): "If APS encryption is not required for the
/// command but the received message has APS encryption, the receiving device SHALL accept and
/// process the message." Verify `Verify-Key` is accepted when APS-encrypted!
#[test]
fn s3_verify_key_aps_encrypted_accepted_per_table_4_7_legacy_rule() {
    let mut host = new_host();
    host.permit_join(60, 0);
    host.import_backup_device(CHILD_SHORT, CHILD_IEEE, None);
    host.register_pending_tclk(CHILD_IEEE, CHILD_TCLK);

    let vk = VerifyKeyCommand::for_tclk(CHILD_IEEE, &CHILD_TCLK);
    let vk_aps_enc = build_aps_cmd_frame(&vk.encode(), 12, Some((&CHILD_TCLK, 1, CHILD_IEEE)));
    let sp = build_nwk_data_spinel(
        CHILD_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        31,
        &vk_aps_enc,
    );
    let ev = host
        .handle_spinel_rx(&sp, 1_000_000)
        .expect("Table 4-7 legacy rule: APS-encrypted Verify-Key MUST be accepted");
    assert_eq!(
        ev,
        HostEvent::TclkVerified {
            device_ieee: CHILD_IEEE,
        }
    );
    assert!(host.has_verified_tclk(CHILD_IEEE));
}

/// `05-3474-23` §4.4.8.1.3: `Confirm-Key` (`0x10`) APS builder & codec tests.
#[test]
fn s3_confirm_key_codec_and_encrypted_builder() {
    let cmd = ConfirmKeyCommand {
        status: APS_STATUS_SUCCESS,
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        dst_ieee: CHILD_IEEE,
    };
    let raw = cmd.encode();
    assert_eq!(raw.len(), 11);
    assert_eq!(raw[0], APS_CMD_CONFIRM_KEY);
    assert_eq!(ConfirmKeyCommand::parse(&raw), Ok(cmd));
    for trunc in 0..11 {
        assert!(ConfirmKeyCommand::parse(&raw[..trunc]).is_err());
    }

    let enc =
        build_confirm_key_aps(&cmd, 0x44, 55, COORD_IEEE, &CHILD_TCLK).expect("build Confirm-Key");
    let (h1, c1) = decode_confirm_key_aps(&enc, Some(&CHILD_TCLK));
    assert!(h1.security);
    assert_eq!(c1, cmd);

    // Wrong key fails
    let (_, hlen) = ApsHeader::parse(&enc).expect("hdr");
    assert!(
        decrypt_aps_command_payload(&enc, hlen, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE)).is_err()
    );
}

/// `05-3474-23` §4.4.1.2: `decrypt_aps_command_payload` rejects truncated frames,
/// unencrypted frames, and wrong keys.
#[test]
fn s3_decrypt_aps_command_payload_error_matrix() {
    assert!(decrypt_aps_command_payload(&[], 0, &CHILD_TCLK, Some(COORD_IEEE)).is_err());
    assert!(decrypt_aps_command_payload(&[0x21, 0x01], 2, &CHILD_TCLK, Some(COORD_IEEE)).is_err());

    let unenc = build_aps_cmd_frame(&[APS_CMD_SWITCH_KEY, 0x01], 1, None);
    let (_, hlen) = ApsHeader::parse(&unenc).expect("hdr");
    assert!(
        decrypt_aps_command_payload(&unenc, hlen, &CHILD_TCLK, Some(COORD_IEEE)).is_err(),
        "Unencrypted frame to decrypt_aps_command_payload must fail"
    );
}

// ===========================================================================
// SECTION 4: BDB §10 TCLK & Install Codes (`13-0402-13` §6.4 & §10.1–§10.3)
// ===========================================================================

/// BDB `13-0402-13` §10.1.1 & §10.1.2 (pp. 74–75): Official install-code CRC-16 & MMO key
/// derivation test vector!
#[test]
fn s4_bdb_10_1_official_install_code_crc16_and_mmo_vector() {
    let code_body: [u8; 16] = [
        0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16, 0xD5,
        0x05,
    ];
    let crc = zigbee_install_code_crc16(&code_body);
    assert_eq!(crc, 0xB5C3);

    let mut full_code = [0u8; 18];
    full_code[..16].copy_from_slice(&code_body);
    full_code[16] = 0xC3;
    full_code[17] = 0xB5;

    let derived = derive_install_code_link_key(&full_code).expect("official BDB vector");
    assert_eq!(
        derived,
        [
            0x66, 0xB6, 0x90, 0x09, 0x81, 0xE1, 0xEE, 0x3C, 0xA4, 0x20, 0x6B, 0x6B, 0x86, 0x1C,
            0x02, 0xBB,
        ]
    );
}

/// BDB `13-0402-13` §10.1 & Zigbee SE/Z3.0: All 4 valid install-code lengths (6, 8, 12, 16 bytes
/// + 2-byte CRC = 8, 10, 14, 18 bytes) MUST succeed and equal `aes_mmo_hash(code_with_crc)`.
#[test]
fn s4_bdb_10_1_install_code_all_4_valid_lengths_6_8_12_16_plus_crc() {
    for &body_len in &[6usize, 8, 12, 16] {
        let body: Vec<u8> = (0..body_len)
            .map(|i| (i as u8).wrapping_mul(0x37).wrapping_add(0x11))
            .collect();
        let full = make_install_code(&body);
        assert_eq!(full.len(), body_len + 2);

        let key = derive_install_code_link_key(&full)
            .unwrap_or_else(|e| panic!("length {body_len}+2 must succeed: {e:?}"));
        assert_eq!(key, aes_mmo_hash(&full));
    }
}

/// BDB `13-0402-13` §10.1: Every invalid install-code length `0..=32` outside `{8, 10, 14, 18}`
/// MUST be rejected (even with a syntactically valid CRC-16 appended!).
#[test]
fn s4_bdb_10_1_install_code_invalid_lengths_rejected_matrix() {
    for total_len in 0usize..=32 {
        if matches!(total_len, 8 | 10 | 14 | 18) {
            continue;
        }
        let buf = if total_len >= 2 {
            let body: Vec<u8> = (0..(total_len - 2)).map(|i| i as u8).collect();
            make_install_code(&body)
        } else {
            vec![0xAA; total_len]
        };
        assert!(
            derive_install_code_link_key(&buf).is_err(),
            "Invalid install-code total length {total_len} MUST be rejected"
        );
    }
}

/// BDB `13-0402-13` §10.1.1: Flip EVERY single bit in the body and CRC of all 4 valid
/// install-code lengths (8, 10, 14, 18 bytes); 100% MUST be rejected with CRC error!
#[test]
fn s4_bdb_10_1_install_code_crc16_every_bit_flip_detected() {
    for &body_len in &[6usize, 8, 12, 16] {
        let body: Vec<u8> = (0..body_len).map(|i| (i as u8) ^ 0x5A).collect();
        let valid = make_install_code(&body);
        assert!(derive_install_code_link_key(&valid).is_ok());

        for byte_idx in 0..valid.len() {
            for bit in 0..8u8 {
                let mut corrupted = valid.clone();
                corrupted[byte_idx] ^= 1 << bit;
                assert!(
                    derive_install_code_link_key(&corrupted).is_err(),
                    "Install code len={} flip byte={byte_idx} bit={bit} MUST fail CRC",
                    valid.len()
                );
            }
        }
    }
}

/// BDB `13-0402-13` §10.3.2 step 4 (p. 83): When `bdbJoinUsesInstallCodeKey == true`:
/// - A joining device WITHOUT a registered install code MUST NOT receive the NWK key!
/// - A joining device WITH a registered install code DOES receive `Transport-Key(NWK)` encrypted
///   with its install-code-derived link key!
#[test]
fn s4_bdb_10_3_join_uses_install_code_key_true_policy() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    host.set_join_uses_install_code_key(true);
    assert!(host.join_uses_install_code_key());
    host.permit_join(60, 1_000_000);

    let ic = make_install_code(&[
        0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16, 0xD5,
        0x05,
    ]);
    let ic_key = host
        .register_install_code(CHILD_IEEE, &ic)
        .expect("register install code");

    let upd_unreg = UpdateDeviceCommand {
        device_ieee: CHILD2_IEEE,
        device_short: CHILD2_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let _ = host.handle_update_device(ROUTER_SHORT, upd_unreg, 1_100_000);
    let txs_unreg = host.tick(1_200_000);
    for sp in &txs_unreg {
        let (_nh, _na, aps) = decode_tx_nwk(sp, &NWK_KEY_0);
        let (ah, alen) = ApsHeader::parse(&aps).expect("APS");
        if !ah.security && aps.len() > alen {
            assert_ne!(
                aps[alen], APS_CMD_TUNNEL_DATA,
                "bdbJoinUsesInstallCodeKey=true: unregistered device MUST NOT receive NWK key"
            );
        }
    }

    let upd_reg = UpdateDeviceCommand {
        device_ieee: CHILD_IEEE,
        device_short: CHILD_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    host.handle_update_device(ROUTER_SHORT, upd_reg, 1_300_000)
        .expect("registered install-code join");
    let txs_reg = host.tick(1_400_000);
    assert_eq!(txs_reg.len(), 1);
    let (_nh, _na, outer_aps) = decode_tx_nwk(&txs_reg[0], &NWK_KEY_0);
    let (_oh, olen) = ApsHeader::parse(&outer_aps).expect("outer APS");
    let td = parse_aps_tunnel_data(&outer_aps[olen..]).expect("Tunnel-Data");
    let (_, _, tk) = parse_transport_key_aps(&td.inner_aps_frame, &ic_key, Some(COORD_IEEE))
        .expect("Transport-Key(NWK) MUST be encrypted with install-code link key");
    assert_eq!(tk.network_key, NWK_KEY_0);
    assert!(parse_transport_key_aps(
        &td.inner_aps_frame,
        &ZIGBEE_ALLIANCE_09_KEY,
        Some(COORD_IEEE)
    )
    .is_err());
}

/// BDB `13-0402-13` §10.3.2 step 5 (p. 83): When `bdbJoinUsesInstallCodeKey == false`:
/// - Device WITH install code uses its install-code key.
/// - Device WITHOUT install code falls back to `ZigBeeAlliance09`.
#[test]
fn s4_bdb_10_3_join_uses_install_code_key_false_fallback_to_global() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    host.set_join_uses_install_code_key(false);
    assert!(!host.join_uses_install_code_key());
    host.permit_join(60, 1_000_000);

    let ic = make_install_code(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    let ic_key = host.register_install_code(CHILD_IEEE, &ic).expect("ic");

    assert_eq!(host.initial_join_link_key(CHILD_IEEE), *ic_key);
    assert_eq!(
        host.initial_join_link_key(CHILD2_IEEE),
        ZIGBEE_ALLIANCE_09_KEY
    );

    let upd = UpdateDeviceCommand {
        device_ieee: CHILD2_IEEE,
        device_short: CHILD2_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    host.handle_update_device(ROUTER_SHORT, upd, 1_100_000)
        .expect("global key join");
    let txs = host.tick(1_200_000);
    assert_eq!(txs.len(), 1);
    let (_nh, _na, outer_aps) = decode_tx_nwk(&txs[0], &NWK_KEY_0);
    let (_oh, olen) = ApsHeader::parse(&outer_aps).expect("outer APS");
    let td = parse_aps_tunnel_data(&outer_aps[olen..]).expect("Tunnel-Data");
    assert!(parse_transport_key_aps(
        &td.inner_aps_frame,
        &ZIGBEE_ALLIANCE_09_KEY,
        Some(COORD_IEEE)
    )
    .is_ok());
}

/// BDB `13-0402-13` §10.3.2 steps 7, 10, 11 (pp. 83–84): `bdbTrustCenterRequireKeyExchange`:
/// - When `true`: joining child that fails to complete TCLK exchange within
///   `bdbTrustCenterNodeJoinTimeout` (15 s) is evicted via `Remove-Device`!
/// - When `false`: joining child is NOT evicted after timeout!
#[test]
fn s4_bdb_10_3_tc_require_key_exchange_true_evicts_vs_false_retains() {
    {
        let mut host = new_host();
        host.set_tc_require_key_exchange(true);
        assert!(host.tc_require_key_exchange());
        host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
        host.permit_join(60, 1_000_000);

        let upd = UpdateDeviceCommand {
            device_ieee: CHILD_IEEE,
            device_short: CHILD_SHORT,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        host.handle_update_device(ROUTER_SHORT, upd, 1_000_000)
            .expect("join");
        let _tk = host.tick(1_100_000);

        let evict_txs = host.tick(21_000_000);
        let found_remove = evict_txs.iter().any(|sp| {
            let (_nh, _na, aps) = decode_tx_nwk(sp, &NWK_KEY_0);
            parse_remove_device_aps(&aps, &ROUTER_TCLK, Some(COORD_IEEE))
                .map(|(_, _, cmd)| cmd.target_ieee == CHILD_IEEE)
                .unwrap_or(false)
        });
        assert!(
            found_remove,
            "bdbTrustCenterRequireKeyExchange=true MUST emit APS-encrypted Remove-Device after timeout"
        );
    }

    {
        let mut host = new_host();
        host.set_tc_require_key_exchange(false);
        assert!(!host.tc_require_key_exchange());
        host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
        host.permit_join(60, 1_000_000);

        let upd = UpdateDeviceCommand {
            device_ieee: CHILD_IEEE,
            device_short: CHILD_SHORT,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        host.handle_update_device(ROUTER_SHORT, upd, 1_000_000)
            .expect("join");
        let _tk = host.tick(1_100_000);

        let after_txs = host.tick(21_000_000);
        let found_remove = after_txs.iter().any(|sp| {
            let (_nh, _na, aps) = decode_tx_nwk(sp, &NWK_KEY_0);
            parse_remove_device_aps(&aps, &ROUTER_TCLK, Some(COORD_IEEE)).is_ok()
        });
        assert!(
            !found_remove,
            "bdbTrustCenterRequireKeyExchange=false MUST NOT evict device on TCLK timeout"
        );
    }
}

/// BDB `13-0402-13` §10.3.2: Complete multi-hop join + TCLK exchange end-to-end:
/// 1. Parent router sends APS-encrypted `Update-Device(StandardUnsecuredJoin)` -> TC sends
///    tunneled `Transport-Key(NWK)`.
/// 2. Child sends APS-encrypted `Request-Key(0x04)` -> TC sends `Transport-Key(TCLK)`.
/// 3. Child sends `Verify-Key(0x04, HMAC(new_tclk, 0x03))` -> TC sends APS-encrypted
///    `Confirm-Key(0x00 SUCCESS)` and marks `has_verified_tclk == true`.
/// 4. Past join timeout (25 s), child is NOT evicted because TCLK was verified!
#[test]
fn s4_bdb_10_3_full_multihop_join_and_tclk_exchange_end_to_end() {
    let mut host = new_host();
    host.set_tc_require_key_exchange(true);
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    host.permit_join(60, 1_000_000);

    let upd = UpdateDeviceCommand {
        device_ieee: CHILD_IEEE,
        device_short: CHILD_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let upd_aps = build_aps_cmd_frame(&upd.encode(), 1, Some((&ROUTER_TCLK, 1, ROUTER_IEEE)));
    let sp_upd = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        10,
        &upd_aps,
    );
    host.handle_spinel_rx(&sp_upd, 1_000_000)
        .expect("Update-Device");
    let txs1 = host.tick(1_100_000);
    assert_eq!(txs1.len(), 1);
    let (_nh1, _, outer1) = decode_tx_nwk(&txs1[0], &NWK_KEY_0);
    let (_oh1, olen1) = ApsHeader::parse(&outer1).expect("outer1");
    let td1 = parse_aps_tunnel_data(&outer1[olen1..]).expect("tunnel1");
    let (_, _, tk_nwk) = parse_transport_key_aps(
        &td1.inner_aps_frame,
        &ZIGBEE_ALLIANCE_09_KEY,
        Some(COORD_IEEE),
    )
    .expect("child decrypts NWK key with ZigBeeAlliance09");
    assert_eq!(tk_nwk.network_key, NWK_KEY_0);

    let rk = RequestKeyCommand::trust_center_link_key();
    let rk_aps = build_aps_cmd_frame(
        &rk.encode(),
        2,
        Some((&ZIGBEE_ALLIANCE_09_KEY, 1, CHILD_IEEE)),
    );
    let sp_rk = build_nwk_data_spinel(
        CHILD_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &tk_nwk.network_key,
        tk_nwk.key_seq_num,
        1,
        &rk_aps,
    );
    let ev_rk = host
        .handle_spinel_rx(&sp_rk, 2_000_000)
        .expect("Request-Key");
    assert_eq!(
        ev_rk,
        HostEvent::TclkRequested {
            src_addr: CHILD_SHORT,
            device_ieee: CHILD_IEEE,
        }
    );
    let txs2 = host.tick(2_100_000);
    assert_eq!(txs2.len(), 1);
    let (_nh2, _, tk_tclk_aps) = decode_tx_nwk(&txs2[0], &NWK_KEY_0);
    let (_, _, tk_tclk) =
        parse_transport_link_key_aps(&tk_tclk_aps, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
            .expect("child decrypts new TCLK");
    let new_tclk = tk_tclk.link_key;
    assert_ne!(new_tclk, [0u8; 16]);
    assert_ne!(new_tclk, ZIGBEE_ALLIANCE_09_KEY);
    assert!(!host.has_verified_tclk(CHILD_IEEE));

    let vk = VerifyKeyCommand::for_tclk(CHILD_IEEE, &new_tclk);
    let vk_aps = build_aps_cmd_frame(&vk.encode(), 3, None);
    let sp_vk = build_nwk_data_spinel(
        CHILD_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &tk_nwk.network_key,
        tk_nwk.key_seq_num,
        2,
        &vk_aps,
    );
    let ev_vk = host
        .handle_spinel_rx(&sp_vk, 3_000_000)
        .expect("Verify-Key");
    assert_eq!(
        ev_vk,
        HostEvent::TclkVerified {
            device_ieee: CHILD_IEEE,
        }
    );
    assert!(host.has_verified_tclk(CHILD_IEEE));
    assert_eq!(host.device_link_key(CHILD_IEEE), new_tclk);

    let txs3 = host.tick(3_100_000);
    assert_eq!(txs3.len(), 1);
    let (_nh3, _, ck_aps) = decode_tx_nwk(&txs3[0], &NWK_KEY_0);
    let (ck_hdr, ck_cmd) = decode_confirm_key_aps(&ck_aps, Some(&new_tclk));
    assert!(ck_hdr.security);
    assert_eq!(ck_cmd.status, APS_STATUS_SUCCESS);

    let txs_later = host.tick(25_000_000);
    let any_remove = txs_later.iter().any(|sp| {
        let (_nh, _, aps) = decode_tx_nwk(sp, &NWK_KEY_0);
        parse_remove_device_aps(&aps, &ROUTER_TCLK, Some(COORD_IEEE)).is_ok()
    });
    assert!(
        !any_remove,
        "Verified device MUST NOT be evicted on timeout"
    );
}

/// BDB `13-0402-13` §10.3.3 (pp. 84–85): Factory-reset re-pairing of a known device that already
/// has a `VERIFIED_KEY` entry:
/// - On `Update-Device(StandardUnsecuredJoin)` while `permit_join` is open, TC MUST transport
///   the NWK key encrypted with the **initial link key** (`ZigBeeAlliance09` or install code),
///   NOT the old forgotten unique TCLK!
/// - Device can then complete a fresh `Request-Key` -> `Verify-Key` -> `Confirm-Key` exchange.
#[test]
fn s4_bdb_10_3_3_factory_reset_re_pairing_known_verified_device() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    host.import_backup_device(CHILD_SHORT, CHILD_IEEE, Some(CHILD_TCLK));
    assert!(host.has_verified_tclk(CHILD_IEEE));
    host.permit_join(60, 1_000_000);

    let upd = UpdateDeviceCommand {
        device_ieee: CHILD_IEEE,
        device_short: CHILD_NEW_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    host.handle_update_device(ROUTER_SHORT, upd, 1_000_000)
        .expect("factory-reset re-join");
    let txs = host.tick(1_100_000);
    assert_eq!(txs.len(), 1);
    let (_nh, _, outer_aps) = decode_tx_nwk(&txs[0], &NWK_KEY_0);
    let (_oh, olen) = ApsHeader::parse(&outer_aps).expect("outer APS");
    let td = parse_aps_tunnel_data(&outer_aps[olen..]).expect("Tunnel-Data");

    let (_, _, tk) = parse_transport_key_aps(
        &td.inner_aps_frame,
        &ZIGBEE_ALLIANCE_09_KEY,
        Some(COORD_IEEE),
    )
    .expect("BDB §10.3.3: factory-reset re-pairing MUST use initial link key");
    assert_eq!(tk.network_key, NWK_KEY_0);
    assert!(parse_transport_key_aps(&td.inner_aps_frame, &CHILD_TCLK, Some(COORD_IEEE)).is_err());

    let rk_aps = build_aps_cmd_frame(
        &RequestKeyCommand::trust_center_link_key().encode(),
        1,
        Some((&ZIGBEE_ALLIANCE_09_KEY, 1, CHILD_IEEE)),
    );
    let sp_rk = build_nwk_data_spinel(
        CHILD_NEW_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        1,
        &rk_aps,
    );
    let ev_rk = host
        .handle_spinel_rx(&sp_rk, 2_000_000)
        .expect("Request-Key after factory-reset re-pair must succeed");
    assert_eq!(
        ev_rk,
        HostEvent::TclkRequested {
            src_addr: CHILD_NEW_SHORT,
            device_ieee: CHILD_IEEE,
        }
    );
    let txs_rk = host.tick(2_100_000);
    assert_eq!(txs_rk.len(), 1);
    let (_nh2, _, tk2_aps) = decode_tx_nwk(&txs_rk[0], &NWK_KEY_0);
    let (_, _, tk2) =
        parse_transport_link_key_aps(&tk2_aps, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
            .expect("new TCLK encrypted with KeyLoadKey(ZigBeeAlliance09)");

    let vk = VerifyKeyCommand::for_tclk(CHILD_IEEE, &tk2.link_key);
    let sp_vk = build_nwk_data_spinel(
        CHILD_NEW_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        2,
        &build_aps_cmd_frame(&vk.encode(), 2, None),
    );
    assert_eq!(
        host.handle_spinel_rx(&sp_vk, 3_000_000)
            .expect("Verify-Key"),
        HostEvent::TclkVerified {
            device_ieee: CHILD_IEEE,
        }
    );
    assert!(host.has_verified_tclk(CHILD_IEEE));
    assert_eq!(host.device_link_key(CHILD_IEEE), tk2.link_key);
}

/// BDB `13-0402-13` §10.3 & `05-3474-23` §4.7.3.2: TC Rejoin via a different parent router with
/// a **new short address** preserves the verified unique TCLK, updates `ieee <-> short`, and
/// resets `incoming_nwk_fc` so the rejoined device's fresh NWK frames are accepted!
#[test]
fn s4_bdb_10_3_tc_rejoin_new_short_addr_preserves_tclk_and_resets_nwk_fc() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    host.import_backup_device(ROUTER2_SHORT, ROUTER2_IEEE, Some(ROUTER_TCLK));
    host.import_backup_device(CHILD_SHORT, CHILD_IEEE, Some(CHILD_TCLK));

    let sp_old = build_nwk_data_spinel(
        CHILD_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        500,
        &build_onoff_report_aps(1, 1, true),
    );
    host.handle_spinel_rx(&sp_old, 1_000_000)
        .expect("old FC=500");
    assert!(host.device_incoming_nwk_fc(CHILD_SHORT) >= 500);

    let upd = UpdateDeviceCommand {
        device_ieee: CHILD_IEEE,
        device_short: CHILD_NEW_SHORT,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    host.handle_update_device(ROUTER2_SHORT, upd, 2_000_000)
        .expect("TC Rejoin");
    // X11-1 / NN3-2: Unverified Update-Device alone preserves TCLK and defers short-addr
    // promotion until the device proves itself via Device_annce or APS CCM*.
    assert!(host.has_verified_tclk(CHILD_IEEE));
    assert_eq!(host.device_link_key(CHILD_IEEE), CHILD_TCLK);

    let txs = host.tick(2_100_000);
    assert_eq!(txs.len(), 1);
    let (nh, _, outer_aps) = decode_tx_nwk(&txs[0], &NWK_KEY_0);
    assert_eq!(nh.dst_addr, ROUTER2_SHORT);
    let (_oh, olen) = ApsHeader::parse(&outer_aps).expect("outer");
    let td = parse_aps_tunnel_data(&outer_aps[olen..]).expect("tunnel");
    assert!(
        parse_transport_key_aps(&td.inner_aps_frame, &CHILD_TCLK, Some(COORD_IEEE)).is_ok(),
        "TC Rejoin must preserve and use CHILD_TCLK"
    );

    // Device proves TCLK possession via an APS-encrypted Request-Key(TCLK) relayed by ROUTER2
    // from its new short address -> promotes short address and resets CHILD_IEEE's incoming NWK FC!
    let rk = RequestKeyCommand::trust_center_link_key();
    let rk_aps = build_aps_cmd_frame(&rk.encode(), 1, Some((&CHILD_TCLK, 1, CHILD_IEEE)));
    let sp_rk = build_nwk_data_spinel(
        CHILD_NEW_SHORT,
        ROUTER2_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        1,
        &rk_aps,
    );
    host.handle_spinel_rx(&sp_rk, 2_500_000).expect(
        "APS-authenticated Request-Key relayed by ROUTER2 must promote new short and reset NWK FC",
    );
    assert_eq!(host.ieee_to_short(CHILD_IEEE), Some(CHILD_NEW_SHORT));
    assert_eq!(host.short_to_ieee(CHILD_NEW_SHORT), Some(CHILD_IEEE));
    assert!(host.has_verified_tclk(CHILD_IEEE));
    assert_eq!(host.device_link_key(CHILD_IEEE), CHILD_TCLK);

    let sp_fresh = build_nwk_data_spinel(
        CHILD_NEW_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        2,
        &build_onoff_report_aps(2, 2, false),
    );
    assert!(
        host.handle_spinel_rx(&sp_fresh, 3_000_000).is_ok(),
        "Incoming NWK FC must be reset on authenticated TC Rejoin"
    );
}

/// BDB §10.3 & `05-3474-23` §4.4.7.2.3: Static `Verify-Key` replay & spoofing resistance:
/// - Replaying an old TCLK's static `Verify-Key` hash after key update returns `0xAD` (never `0x00`).
/// - A spoofed `Verify-Key` where NWK sender IEEE != `VerifyKeyCommand::src_ieee` MUST NOT
///   verify or corrupt the victim's TCLK!
#[test]
fn s4_bdb_10_3_verify_key_static_hash_replay_and_sender_spoof_resistance() {
    let mut host = new_host();
    host.import_backup_device(CHILD_SHORT, CHILD_IEEE, Some(CHILD_TCLK));
    host.import_backup_device(CHILD2_SHORT, CHILD2_IEEE, Some(ROUTER_TCLK));

    host.register_pending_tclk(CHILD_IEEE, CHILD_TCLK_2);
    let vk_new = VerifyKeyCommand::for_tclk(CHILD_IEEE, &CHILD_TCLK_2);
    let (ok, _) = host
        .handle_tclk_verify_key(CHILD_SHORT, &vk_new)
        .expect("verify new TCLK");
    assert!(ok);
    assert_eq!(host.device_link_key(CHILD_IEEE), CHILD_TCLK_2);

    let vk_old_replay = VerifyKeyCommand::for_tclk(CHILD_IEEE, &CHILD_TCLK);
    let (ok_replay, sp_replay) = host
        .handle_tclk_verify_key(CHILD_SHORT, &vk_old_replay)
        .expect("old hash replay returns Confirm-Key(0xAD)");
    assert!(!ok_replay, "Replaying old Verify-Key hash MUST fail");
    let (_, _, ck_aps) = decode_tx_nwk(&sp_replay, &NWK_KEY_0);
    let (ck_hdr, ck_hdr_len) = ApsHeader::parse(&ck_aps).expect("APS hdr");
    let ck_cmd = if ck_hdr.security {
        let (_, pt) =
            decrypt_aps_command_payload(&ck_aps, ck_hdr_len, &CHILD_TCLK_2, Some(COORD_IEEE))
                .expect("dec");
        ConfirmKeyCommand::parse(&pt).expect("parse")
    } else {
        decode_confirm_key_aps(&ck_aps, None).1
    };
    assert_eq!(ck_cmd.status, APS_STATUS_SECURITY_FAIL);
    assert_eq!(host.device_link_key(CHILD_IEEE), CHILD_TCLK_2);

    // Spoofed NWK sender (CHILD2_IEEE) sending Verify-Key claiming src_ieee == CHILD_IEEE
    let mut host2 = new_host();
    host2.import_backup_device(CHILD_SHORT, CHILD_IEEE, None);
    host2.import_backup_device(CHILD2_SHORT, CHILD2_IEEE, Some(ROUTER_TCLK));
    host2.register_pending_tclk(CHILD_IEEE, CHILD_TCLK);

    let spoofed_vk = VerifyKeyCommand::for_tclk(CHILD_IEEE, &CHILD_TCLK);
    let sp_spoof = build_nwk_data_spinel(
        CHILD2_SHORT,
        CHILD2_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        10,
        &build_aps_cmd_frame(&spoofed_vk.encode(), 5, None),
    );
    let _ = host2.handle_spinel_rx(&sp_spoof, 1_000_000);
    assert!(
        !host2.has_verified_tclk(CHILD_IEEE),
        "Spoofed Verify-Key from different NWK sender IEEE MUST NOT verify victim's pending TCLK"
    );
}

/// BDB `13-0402-13` §10.3.2 step 8 (p. 83): Generated TCLK SHALL NOT be all zeros, SHALL NOT
/// equal the device's current/initial link key, and MUST be distinct across devices.
#[test]
fn s4_bdb_10_3_2_generated_tclk_non_zero_distinct_and_never_equals_initial_key() {
    let mut host = new_host();
    host.set_periodic_link_status(false);
    host.set_periodic_mtorr_us(None);
    host.permit_join(255, 0);
    let mut seen = std::collections::BTreeSet::new();

    for i in 0u64..64 {
        let ieee = 0x0015_8D00_0300_0000 + i;
        let short = 0x3000 + i as u16;
        host.import_backup_device(short, ieee, None);

        let rk_aps = build_aps_cmd_frame(
            &RequestKeyCommand::trust_center_link_key().encode(),
            (i & 0xFF) as u8,
            Some((&ZIGBEE_ALLIANCE_09_KEY, 1, ieee)),
        );
        let sp = build_nwk_data_spinel(
            short,
            ieee,
            COORD_SHORT,
            COORD_SHORT,
            &NWK_KEY_0,
            0,
            1,
            &rk_aps,
        );
        host.handle_spinel_rx(&sp, 1_000_000 + i * 1_000_000)
            .expect("Request-Key");
        let txs = host.tick(1_500_000 + i * 1_000_000);
        let tk = txs
            .iter()
            .find_map(|sp| {
                let (_, _, tk_aps) = decode_tx_nwk(sp, &NWK_KEY_0);
                parse_transport_link_key_aps(&tk_aps, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
                    .ok()
                    .map(|(_, _, cmd)| cmd)
                    .filter(|cmd| cmd.dst_ieee == ieee)
            })
            .unwrap_or_else(|| panic!("Request-Key must emit Transport-Key(TCLK) for i={i}"));
        assert_ne!(tk.link_key, [0u8; 16], "TCLK must never be all-zeros");
        assert_ne!(
            tk.link_key, ZIGBEE_ALLIANCE_09_KEY,
            "TCLK must never equal initial link key"
        );
        assert!(
            seen.insert(tk.link_key),
            "TCLK must be unique per device (collision at i={i})"
        );
        // Complete Verify-Key so pending_tclk slot is freed for subsequent devices
        let vk = VerifyKeyCommand::for_tclk(ieee, &tk.link_key);
        let _ = host.handle_tclk_verify_key(short, &vk);
    }
}

/// `05-3474-23` §4.3.4: Persistence snapshot round-trip preserves verified TCLKs, applies
/// `SNAPSHOT_FC_SAFETY_JUMP` to outgoing NWK/APS FCs, and preserves incoming NWK/APS FCs so
/// pre-reboot frames cannot be replayed after reboot!
#[test]
fn s4_persist_snapshot_preserves_tclk_and_monotonic_fc_anti_replay() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    host.raise_nwk_frame_counter(1_000);
    host.raise_aps_frame_counter(200);

    let sp42 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        42,
        &build_onoff_report_aps(1, 1, true),
    );
    host.handle_spinel_rx(&sp42, 1_000_000).expect("rx FC=42");

    let snap = host.export_snapshot();
    let bytes = zigbee_host::encode_snapshot(&snap);
    let decoded = zigbee_host::decode_snapshot(&bytes).expect("decode snapshot");

    let mut restored = new_host();
    restored.restore_snapshot(&decoded);

    assert!(restored.has_verified_tclk(ROUTER_IEEE));
    assert_eq!(restored.device_link_key(ROUTER_IEEE), ROUTER_TCLK);

    assert!(restored.nwk_frame_counter() >= 1_000 + SNAPSHOT_FC_SAFETY_JUMP);
    assert!(restored.aps_frame_counter() >= 200 + SNAPSHOT_FC_SAFETY_JUMP);

    assert!(
        restored.handle_spinel_rx(&sp42, 2_000_000).is_err(),
        "Pre-reboot NWK FC=42 replay MUST be rejected after snapshot restore"
    );

    let sp43 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        43,
        &build_onoff_report_aps(2, 2, false),
    );
    assert!(restored.handle_spinel_rx(&sp43, 3_000_000).is_ok());
}

/// `05-3474-23` §4.7.3.12: `rotate_network_key` rejects all-zero keys, active/previous key
/// reuse, and duplicate `key_seq_num` without mutating coordinator state.
#[test]
fn s2_nwk_key_rotation_rejects_zero_duplicate_and_same_seq() {
    let mut host = new_host();
    assert!(host.rotate_network_key([0u8; 16], 1).is_err());
    assert!(host.rotate_network_key(NWK_KEY_0, 1).is_err());
    assert!(host.rotate_network_key(NWK_KEY_1, 0).is_err());
    assert_eq!(host.config().network_key_seq_num, 0);

    let _ = host.rotate_network_key(NWK_KEY_1, 1).expect("valid rotate");
    // Reusing previous key NWK_KEY_0 must be rejected
    assert!(host.rotate_network_key(NWK_KEY_0, 2).is_err());
    assert_eq!(host.config().network_key_seq_num, 1);
}

/// `05-3474-23` §4.7.3.8 step 4c (`allowTrustCenterLinkKeyRequests`): `Request-Key(0x04)` from
/// an unknown / non-joining device while `permit_join` is closed MUST be rejected (no TCLK issued).
#[test]
fn s3_request_key_rejected_for_unknown_device_when_permit_join_closed() {
    let mut host = new_host();
    assert!(!host.is_permit_join_open(1_000_000));

    let rk_aps = build_aps_cmd_frame(
        &RequestKeyCommand::trust_center_link_key().encode(),
        1,
        Some((&ZIGBEE_ALLIANCE_09_KEY, 1, CHILD_IEEE)),
    );
    let sp = build_nwk_data_spinel(
        CHILD_SHORT,
        CHILD_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        1,
        &rk_aps,
    );
    let res = host.handle_spinel_rx(&sp, 1_000_000);
    assert!(
        res.is_err(),
        "Request-Key from unknown device when permit_join is closed MUST be rejected, got {res:?}"
    );
    assert!(host.tick(1_100_000).is_empty());
}

/// `05-3474-23` §4.4.1.2: APS incoming frame counter anti-replay on APS-encrypted commands
/// (`Update-Device` from unique-TCLK router): equal or lower APS FC MUST be rejected even when
/// carried inside a fresh NWK frame with a higher NWK FC!
#[test]
fn s3_aps_frame_counter_anti_replay_on_encrypted_aps_commands() {
    let mut host = new_host();
    host.import_backup_device(ROUTER_SHORT, ROUTER_IEEE, Some(ROUTER_TCLK));
    host.permit_join(60, 1_000_000);

    let upd1 = UpdateDeviceCommand {
        device_ieee: CHILD_IEEE,
        device_short: CHILD_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    // First APS-encrypted Update-Device with APS FC = 50
    let aps_fc50 = build_aps_cmd_frame(&upd1.encode(), 1, Some((&ROUTER_TCLK, 50, ROUTER_IEEE)));
    let sp1 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        10,
        &aps_fc50,
    );
    host.handle_spinel_rx(&sp1, 1_000_000)
        .expect("initial APS FC=50");
    let _ = host.tick(1_100_000);

    // Replayed APS FC = 50 inside fresh NWK FC = 11 -> MUST fail!
    let sp_replay_50 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        11,
        &aps_fc50,
    );
    assert!(
        host.handle_spinel_rx(&sp_replay_50, 1_200_000).is_err(),
        "Replayed APS FC=50 MUST be rejected even with fresh NWK FC"
    );

    // Lower APS FC = 49 inside fresh NWK FC = 12 -> MUST fail!
    let aps_fc49 = build_aps_cmd_frame(&upd1.encode(), 2, Some((&ROUTER_TCLK, 49, ROUTER_IEEE)));
    let sp_lower_49 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        12,
        &aps_fc49,
    );
    assert!(
        host.handle_spinel_rx(&sp_lower_49, 1_300_000).is_err(),
        "Lower APS FC=49 MUST be rejected"
    );

    // Higher APS FC = 51 inside fresh NWK FC = 13 -> MUST succeed!
    let upd2 = UpdateDeviceCommand {
        device_ieee: CHILD2_IEEE,
        device_short: CHILD2_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let aps_fc51 = build_aps_cmd_frame(&upd2.encode(), 3, Some((&ROUTER_TCLK, 51, ROUTER_IEEE)));
    let sp_51 = build_nwk_data_spinel(
        ROUTER_SHORT,
        ROUTER_IEEE,
        COORD_SHORT,
        COORD_SHORT,
        &NWK_KEY_0,
        0,
        13,
        &aps_fc51,
    );
    assert!(host.handle_spinel_rx(&sp_51, 1_400_000).is_ok());
}

/// BDB `13-0402-13` §10.1: `ZigbeeHost::register_install_code` rejects corrupted CRC and invalid
/// lengths without polluting the device's initial link key state.
#[test]
fn s4_bdb_10_1_install_code_register_rejects_corrupted_crc_and_preserves_state() {
    let mut host = new_host();
    let mut bad_ic = make_install_code(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    bad_ic[9] ^= 0x01; // corrupt CRC
    assert!(host.register_install_code(CHILD_IEEE, &bad_ic).is_err());
    assert_eq!(
        host.initial_join_link_key(CHILD_IEEE),
        ZIGBEE_ALLIANCE_09_KEY,
        "Rejected install code must not register a key"
    );

    // Invalid length
    assert!(host
        .register_install_code(CHILD_IEEE, &[0x01, 0x02, 0x03, 0x04])
        .is_err());
    assert_eq!(
        host.initial_join_link_key(CHILD_IEEE),
        ZIGBEE_ALLIANCE_09_KEY
    );
}
