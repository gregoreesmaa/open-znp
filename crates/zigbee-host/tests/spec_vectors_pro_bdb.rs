// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent golden Known-Answer Test (KAT) vectors for:
//! - IEEE 802.15.4-2015 AES-128-CCM* (security levels 1, 3, 5, 7 + Annex C.2.1-C.2.3 end-to-end)
//! - RFC 3610 Section 8 Packet Vectors #7, #8, #9 (L = 2, M = 8, 12-byte AAD)
//! - Zigbee PRO `05-3474-23` Annex B.6 AES-MMO-128 & HMAC-AES-MMO key derivations
//! - Zigbee BDB `13-0402` Section 10.1.1 official Install Code TCLK derivation
//! - Zigbee LE CCM* nonce vs IEEE 802.15.4 BE CCM* nonce
//! - APS-layer wire `sec_level = 0` stripping on TX and RX acceptance of wire `0` and legacy `5`
//! - APS Extended Header (`05-3474-23` Section 2.2.5.1.8) raw-byte wire KATs & rejections
//! - Consolidated raw-byte golden wire KAT table for all 7 NWK command families

use ieee802154_core::aes_ccm::{
    build_nonce, ccm_star_decrypt, ccm_star_encrypt, CcmError, SecurityLevel,
};
use ieee802154_core::frame::{parse_frame, Addr, FrameType};
use zigbee_host::aps_zcl::{
    aes_mmo_hash, aes_mmo_hash_slices, build_aps_ack_into, build_aps_frag_ack_into,
    build_confirm_key_aps, build_transport_key_aps, build_transport_link_key_aps,
    decrypt_aps_command_payload, decrypt_aps_command_payload_into, derive_install_code_link_key,
    derive_key_load_key, derive_key_transport_key, derive_key_verify_hash, parse_transport_key_aps,
    parse_transport_link_key_aps, ApsDeliveryMode, ApsExtendedHeader, ApsFrameType, ApsHeader,
    ApsZclError, ConfirmKeyCommand, TransportKeyCommand, TransportLinkKeyCommand,
    APS_STATUS_SUCCESS, PROFILE_HA, REQUEST_KEY_TYPE_TC_LINK_KEY, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_end_device_timeout_rsp_cmd, build_leave_cmd,
    build_link_status_cmd, build_mtorr_cmd, build_network_update_cmd, build_rejoin_request_cmd,
    build_rejoin_response_cmd, build_zigbee_nonce, parse_end_device_timeout_req_cmd,
    parse_end_device_timeout_rsp_cmd, parse_leave_cmd, parse_link_status_cmd,
    parse_network_update_cmd, parse_rejoin_request_cmd, parse_rejoin_response_cmd,
    parse_route_record_cmd, parse_route_record_cmd_into, parse_route_request_cmd,
    EndDeviceTimeoutReqCmd, EndDeviceTimeoutRspCmd, LeaveCmd, LinkStatusEntry, NetworkUpdateCmd,
    RejoinRequestCmd, RejoinResponseCmd, ZigbeeKeyType,
    ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE, ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE,
    ED_TIMEOUT_STATUS_SUCCESS, MAX_SOURCE_ROUTE_HOPS, NWK_CMD_END_DEVICE_TIMEOUT_REQ,
    NWK_CMD_END_DEVICE_TIMEOUT_RSP, NWK_CMD_LEAVE, NWK_CMD_LINK_STATUS, NWK_CMD_NETWORK_UPDATE,
    NWK_CMD_REJOIN_REQUEST, NWK_CMD_REJOIN_RESPONSE, NWK_CMD_ROUTE_RECORD, NWK_CMD_ROUTE_REQUEST,
    NWK_UPDATE_TYPE_PAN_ID_UPDATE,
};

const RFC_AND_154_KEY: [u8; 16] = [
    0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
];

/// Official Zigbee BDB `13-0402` Section 10.1.1 derived Trust Center Link Key.
const BDB_OFFICIAL_TCLK: [u8; 16] = [
    0x66, 0xB6, 0x90, 0x09, 0x81, 0xE1, 0xEE, 0x3C, 0xA4, 0x20, 0x6B, 0x6B, 0x86, 0x1C, 0x02, 0xBB,
];

#[test]
fn ccm_star_security_levels_mic32_encmic32_mic128_encmic128_kats() {
    struct CcmKat {
        level: SecurityLevel,
        expected_ct: [u8; 4],
        expected_mic: &'static [u8],
    }

    let cases = [
        CcmKat {
            level: SecurityLevel::Mic32,
            expected_ct: [0x61, 0x62, 0x63, 0x64],
            expected_mic: &[0xF0, 0x3F, 0x38, 0x43],
        },
        CcmKat {
            level: SecurityLevel::EncMic32,
            expected_ct: [0x35, 0x66, 0xBD, 0x72],
            expected_mic: &[0x1B, 0x0C, 0x6E, 0x27],
        },
        CcmKat {
            level: SecurityLevel::Mic128,
            expected_ct: [0x61, 0x62, 0x63, 0x64],
            expected_mic: &[
                0x98, 0xBD, 0xDC, 0x1A, 0x26, 0x3B, 0x14, 0x79, 0xB4, 0x94, 0xB4, 0x8B, 0xC7, 0x84,
                0x42, 0x32,
            ],
        },
        CcmKat {
            level: SecurityLevel::EncMic128,
            expected_ct: [0x4E, 0x8B, 0x60, 0xDA],
            expected_mic: &[
                0x3D, 0x80, 0xEE, 0xBD, 0x89, 0x44, 0xCB, 0x78, 0x18, 0xEB, 0x3E, 0x5E, 0x08, 0x63,
                0xF8, 0xE6,
            ],
        },
    ];

    for case in &cases {
        let nonce = build_nonce(0xACDE_4800_0000_0001, 5, case.level);
        let aad = [
            0x69,
            0xDC,
            0x84,
            0x21,
            0x43,
            0x02,
            0x00,
            0x00,
            0x00,
            0x00,
            0x48,
            0xDE,
            0xAC,
            0x01,
            0x00,
            0x00,
            0x00,
            0x00,
            0x48,
            0xDE,
            0xAC,
            case.level as u8,
            0x05,
            0x00,
            0x00,
            0x00,
        ];
        let mut payload = [0x61, 0x62, 0x63, 0x64];
        let mut mic = [0u8; 16];
        let mic_len = ccm_star_encrypt(
            &RFC_AND_154_KEY,
            &nonce,
            &aad,
            &mut payload,
            case.level,
            &mut mic,
        )
        .unwrap();

        assert_eq!(mic_len, case.expected_mic.len());
        assert_eq!(payload, case.expected_ct);
        assert_eq!(&mic[..mic_len], case.expected_mic);

        // Tamper 1 bit in MIC -> AuthFailed
        let mut bad_mic = mic;
        bad_mic[0] ^= 0x01;
        let mut tampered_payload = payload;
        assert_eq!(
            ccm_star_decrypt(
                &RFC_AND_154_KEY,
                &nonce,
                &aad,
                &mut tampered_payload,
                &bad_mic[..mic_len],
                case.level,
            ),
            Err(CcmError::AuthFailed)
        );

        // Valid decrypt restores original plaintext
        ccm_star_decrypt(
            &RFC_AND_154_KEY,
            &nonce,
            &aad,
            &mut payload,
            &mic[..mic_len],
            case.level,
        )
        .unwrap();
        assert_eq!(payload, [0x61, 0x62, 0x63, 0x64]);
    }
}

#[test]
fn rfc_3610_section_8_packet_vectors_7_to_9() {
    // RFC 3610 Section 8 Packet Vectors #7, #8, #9 (L = 2, M = 8, 12-byte AAD).
    let aad: [u8; 12] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
    ];

    struct RfcVector<'a> {
        nonce: [u8; 13],
        pt: &'a [u8],
        ct: &'a [u8],
        mic: [u8; 8],
    }

    let vectors = [
        // Packet Vector #7 (19-byte plaintext)
        RfcVector {
            nonce: [
                0x00, 0x00, 0x00, 0x09, 0x08, 0x07, 0x06, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
            ],
            pt: &[
                0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
                0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
            ],
            ct: &[
                0x05, 0x31, 0xD5, 0xB6, 0xD5, 0x43, 0x5D, 0xC9, 0xD5, 0xD0, 0xFA, 0xC5, 0x89, 0xDD,
                0x6A, 0xB4, 0x0D, 0x4A, 0x9D,
            ],
            mic: [0xFF, 0x8F, 0xBE, 0x7F, 0x60, 0x4B, 0x4E, 0xF3],
        },
        // Packet Vector #8 (20-byte plaintext)
        RfcVector {
            nonce: [
                0x00, 0x00, 0x00, 0x0A, 0x09, 0x08, 0x07, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
            ],
            pt: &[
                0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
                0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
            ],
            ct: &[
                0x7F, 0x71, 0x3D, 0x9E, 0xDC, 0x9F, 0x01, 0xCE, 0xF4, 0xBF, 0xD3, 0x5C, 0x75, 0xAE,
                0xF1, 0x83, 0x68, 0xAA, 0x6F, 0x68,
            ],
            mic: [0x6E, 0x47, 0x0D, 0x64, 0xE6, 0x70, 0x63, 0xA5],
        },
        // Packet Vector #9 (21-byte plaintext)
        RfcVector {
            nonce: [
                0x00, 0x00, 0x00, 0x0B, 0x0A, 0x09, 0x08, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
            ],
            pt: &[
                0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
                0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
            ],
            ct: &[
                0x86, 0x57, 0x1E, 0x64, 0xD0, 0x38, 0x88, 0x46, 0x4F, 0x86, 0x7D, 0x1C, 0x16, 0xB9,
                0xC4, 0x41, 0xF6, 0x18, 0xE3, 0xFD, 0x8B,
            ],
            mic: [0xFB, 0xD3, 0x90, 0xB3, 0x9C, 0x0F, 0xAC, 0x3E],
        },
    ];

    for v in &vectors {
        let mut buf = [0u8; 24];
        buf[..v.pt.len()].copy_from_slice(v.pt);
        let mut mic = [0u8; 8];

        let mic_len = ccm_star_encrypt(
            &RFC_AND_154_KEY,
            &v.nonce,
            &aad,
            &mut buf[..v.pt.len()],
            SecurityLevel::EncMic64,
            &mut mic,
        )
        .unwrap();
        assert_eq!(mic_len, 8);
        assert_eq!(&buf[..v.pt.len()], v.ct);
        assert_eq!(mic, v.mic);

        ccm_star_decrypt(
            &RFC_AND_154_KEY,
            &v.nonce,
            &aad,
            &mut buf[..v.pt.len()],
            &mic,
            SecurityLevel::EncMic64,
        )
        .unwrap();
        assert_eq!(&buf[..v.pt.len()], v.pt);
    }
}

#[test]
fn ieee802154_annex_c21_to_c23_end_to_end_frame_parse_and_decrypt() {
    // Annex C.2.1.1: Secured Data frame (ENC-only, level 4) + trailing 2-byte FCS.
    let c21_frame: [u8; 32] = [
        0x69, 0xDC, 0x84, 0x21, 0x43, 0x02, 0x00, 0x00, 0x00, 0x00, 0x48, 0xDE, 0xAC, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x48, 0xDE, 0xAC, 0x04, 0x05, 0x00, 0x00, 0x00, 0xD4, 0x3E, 0x02, 0x2B,
        0xE0, 0x18,
    ];
    let p1 = parse_frame(&c21_frame).unwrap();
    assert_eq!(p1.prefix.fcf.frame_type, FrameType::Data);
    assert_eq!(p1.prefix.src_addr, Addr::Extended(0xACDE_4800_0000_0001));
    let aux1 = p1.aux_security.unwrap();
    assert_eq!(aux1.sec_level, SecurityLevel::Enc);
    assert_eq!(aux1.frame_counter, Some(5));
    assert_eq!(p1.mhr_len, 26);
    assert_eq!(p1.mic.len(), 0);
    let Addr::Extended(src1) = p1.prefix.src_addr else {
        panic!("expected extended source address");
    };
    let nonce1 = build_nonce(src1, aux1.frame_counter.unwrap(), aux1.sec_level);
    let mut pt1 = p1.payload.to_vec();
    ccm_star_decrypt(
        &RFC_AND_154_KEY,
        &nonce1,
        &c21_frame[..p1.mhr_len],
        &mut pt1,
        p1.mic,
        aux1.sec_level,
    )
    .unwrap();
    assert_eq!(pt1, [0x61, 0x62, 0x63, 0x64]);

    // Annex C.2.2.1: Secured Beacon frame (MIC-64, level 2) + trailing 2-byte FCS.
    let c22_frame: [u8; 36] = [
        0x08, 0xD0, 0x84, 0x21, 0x43, 0x01, 0x00, 0x00, 0x00, 0x00, 0x48, 0xDE, 0xAC, 0x02, 0x05,
        0x00, 0x00, 0x00, 0x55, 0xCF, 0x00, 0x00, 0x51, 0x52, 0x53, 0x54, 0x22, 0x3B, 0xC1, 0xEC,
        0x84, 0x1A, 0xB5, 0x53, 0xFA, 0xA7,
    ];
    let p2 = parse_frame(&c22_frame).unwrap();
    assert_eq!(p2.prefix.fcf.frame_type, FrameType::Beacon);
    assert_eq!(p2.prefix.src_addr, Addr::Extended(0xACDE_4800_0000_0001));
    let aux2 = p2.aux_security.unwrap();
    assert_eq!(aux2.sec_level, SecurityLevel::Mic64);
    assert_eq!(aux2.frame_counter, Some(5));
    assert_eq!(p2.mhr_len, 18);
    assert_eq!(p2.mic, [0x22, 0x3B, 0xC1, 0xEC, 0x84, 0x1A, 0xB5, 0x53]);
    let Addr::Extended(src2) = p2.prefix.src_addr else {
        panic!("expected extended source address");
    };
    let nonce2 = build_nonce(src2, aux2.frame_counter.unwrap(), aux2.sec_level);
    let mut pt2 = p2.payload.to_vec();
    ccm_star_decrypt(
        &RFC_AND_154_KEY,
        &nonce2,
        &c22_frame[..p2.mhr_len],
        &mut pt2,
        p2.mic,
        aux2.sec_level,
    )
    .unwrap();
    assert_eq!(pt2, [0x55, 0xCF, 0x00, 0x00, 0x51, 0x52, 0x53, 0x54]);

    // Annex C.2.3.1: Secured MAC Command frame (ENC-MIC-64, level 6) + trailing 2-byte FCS.
    // Per IEEE 802.15.4-2015 Section 9.2.4, the 1-byte Command Frame Identifier (0x01) is
    // authenticated in AAD (`&frame[..mhr_len + 1]`) while the remaining payload is encrypted.
    let c23_frame: [u8; 40] = [
        0x2B, 0xDC, 0x84, 0x21, 0x43, 0x02, 0x00, 0x00, 0x00, 0x00, 0x48, 0xDE, 0xAC, 0xFF, 0xFF,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x48, 0xDE, 0xAC, 0x06, 0x05, 0x00, 0x00, 0x00, 0x01, 0xD8,
        0x4F, 0xDE, 0x52, 0x90, 0x61, 0xF9, 0xC6, 0xF1, 0xE4, 0x4F,
    ];
    let p3 = parse_frame(&c23_frame).unwrap();
    assert_eq!(p3.prefix.fcf.frame_type, FrameType::MacCommand);
    assert_eq!(p3.prefix.src_addr, Addr::Extended(0xACDE_4800_0000_0001));
    let aux3 = p3.aux_security.unwrap();
    assert_eq!(aux3.sec_level, SecurityLevel::EncMic64);
    assert_eq!(aux3.frame_counter, Some(5));
    assert_eq!(p3.mhr_len, 28);
    assert_eq!(p3.payload, [0x01, 0xD8]);
    assert_eq!(p3.mic, [0x4F, 0xDE, 0x52, 0x90, 0x61, 0xF9, 0xC6, 0xF1]);
    let Addr::Extended(src3) = p3.prefix.src_addr else {
        panic!("expected extended source address");
    };
    let nonce3 = build_nonce(src3, aux3.frame_counter.unwrap(), aux3.sec_level);
    let mut pt3 = p3.payload[1..].to_vec();
    ccm_star_decrypt(
        &RFC_AND_154_KEY,
        &nonce3,
        &c23_frame[..p3.mhr_len + 1],
        &mut pt3,
        p3.mic,
        aux3.sec_level,
    )
    .unwrap();
    assert_eq!(pt3, [0xCE]);
}

#[test]
fn aes_mmo_empty_and_block_boundary_spillover_kats() {
    // 0-byte empty input: single padded block [0x80, 0x00..0x00, 0x00, 0x00].
    assert_eq!(
        aes_mmo_hash(&[]),
        [
            0xBA, 0xD7, 0x8E, 0x72, 0x6C, 0x1E, 0xC0, 0x2B, 0x7E, 0xBF, 0xE9, 0x2B, 0x23, 0xD9,
            0xEC, 0x34,
        ]
    );

    // 13-byte input (fits in 1 block: 13 data + 0x80 + 2B length = 16B).
    let d13: [u8; 13] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let h13 = [
        0x3E, 0xF0, 0x2C, 0x34, 0x4C, 0xB8, 0x36, 0xF7, 0x6A, 0xBC, 0xFA, 0xCD, 0xC8, 0x0C, 0x5E,
        0xD4,
    ];
    assert_eq!(aes_mmo_hash(&d13), h13);
    assert_eq!(aes_mmo_hash_slices(&[&d13[..5], &d13[5..]]), h13);

    // 14-byte input (14 data + 0x80 = 15 > 14 -> spills length trailer into block 2).
    let d14: [u8; 14] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
    let h14 = [
        0xD2, 0xD9, 0x87, 0xAF, 0x39, 0x2A, 0x74, 0xAA, 0x23, 0x50, 0xBE, 0x20, 0x25, 0x3B, 0x9E,
        0x18,
    ];
    assert_eq!(aes_mmo_hash(&d14), h14);
    assert_eq!(aes_mmo_hash_slices(&[&d14[..7], &d14[7..]]), h14);

    // 15-byte input (15 data + 0x80 fills block 1 completely -> spills length into block 2).
    let d15: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    let h15 = [
        0xF6, 0x88, 0xBE, 0x42, 0x20, 0xFB, 0x74, 0x77, 0x74, 0xFA, 0xDF, 0x5F, 0x71, 0xCC, 0x0D,
        0xB2,
    ];
    assert_eq!(aes_mmo_hash(&d15), h15);
    assert_eq!(aes_mmo_hash_slices(&[&d15[..9], &d15[9..]]), h15);

    // 16-byte exact block (block 1 full data; block 2 = [0x80, 0..0, 0x00, 0x80]).
    let d16: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let h16 = [
        0xA8, 0x5C, 0x38, 0x15, 0xC2, 0x09, 0x17, 0x1C, 0x85, 0x4B, 0x4C, 0x3F, 0xC2, 0x1A, 0xF5,
        0x5B,
    ];
    assert_eq!(aes_mmo_hash(&d16), h16);
    assert_eq!(aes_mmo_hash_slices(&[&d16[..8], &d16[8..]]), h16);
}

#[test]
fn bdb_tclk_and_zigbee_alliance_09_hmac_mmo_kats() {
    // Official BDB `13-0402` Section 10.1.1 Install Code (16B code + 2B LE CRC-16).
    let bdb_install_code: [u8; 18] = [
        0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16, 0xD5,
        0x05, 0xC3, 0xB5,
    ];
    assert_eq!(
        derive_install_code_link_key(&bdb_install_code).unwrap(),
        BDB_OFFICIAL_TCLK
    );

    // Hardcoded `derive_key_verify_hash(&ZIGBEE_ALLIANCE_09_KEY)` = HMAC-AES-MMO(ZA09, 0x03).
    assert_eq!(
        derive_key_verify_hash(&ZIGBEE_ALLIANCE_09_KEY),
        [
            0x1A, 0xB1, 0x28, 0xDF, 0x16, 0x39, 0xA1, 0x24, 0x6A, 0xAB, 0xA7, 0x2A, 0x6A, 0x55,
            0x91, 0x24,
        ]
    );

    // Hardcoded Key-Transport Key (tag 0x00), Key-Load Key (tag 0x02), and Verify-Key hash
    // (tag 0x03) derived from the official BDB TCLK.
    assert_eq!(
        derive_key_transport_key(&BDB_OFFICIAL_TCLK),
        [
            0x3C, 0x6C, 0xCA, 0x89, 0x77, 0xEB, 0x18, 0x9E, 0xFD, 0x16, 0x14, 0xC3, 0xE7, 0xF7,
            0x59, 0x89,
        ]
    );
    assert_eq!(
        derive_key_load_key(&BDB_OFFICIAL_TCLK),
        [
            0x11, 0x77, 0xA0, 0xEE, 0x26, 0x00, 0xD0, 0x02, 0x0D, 0xBA, 0x82, 0xD7, 0x04, 0x9F,
            0x53, 0xBC,
        ]
    );
    assert_eq!(
        derive_key_verify_hash(&BDB_OFFICIAL_TCLK),
        [
            0x62, 0x16, 0x1E, 0x9B, 0xE4, 0xC0, 0x97, 0x28, 0x95, 0x86, 0x0A, 0xD5, 0x68, 0xFA,
            0x8F, 0xDD,
        ]
    );
}

#[test]
fn zigbee_le_nonce_contrasts_with_ieee802154_be_nonce() {
    let src_ieee: u64 = 0x0012_4B00_14A5_0001;
    let frame_counter: u32 = 0x1234_5678;

    // Zigbee PRO `05-3474-23` Section 4.5.2.2:
    // SrcIEEE (8B LE) || FrameCounter (4B LE) || SecCtrl (1B, e.g. 0x2D = NetworkKey|ExtNonce|EncMic32).
    let zb_nonce = build_zigbee_nonce(src_ieee, frame_counter, 0x2D);
    assert_eq!(
        zb_nonce,
        [0x01, 0x00, 0xA5, 0x14, 0x00, 0x4B, 0x12, 0x00, 0x78, 0x56, 0x34, 0x12, 0x2D]
    );

    // IEEE 802.15.4-2015 Section 9.3.2.1:
    // SrcExtAddr (8B BE) || FrameCounter (4B BE) || SecLevel (1B, 0x05 = EncMic32).
    let mac_nonce = build_nonce(src_ieee, frame_counter, SecurityLevel::EncMic32);
    assert_eq!(
        mac_nonce,
        [0x00, 0x12, 0x4B, 0x00, 0x14, 0xA5, 0x00, 0x01, 0x12, 0x34, 0x56, 0x78, 0x05]
    );

    // First 8 bytes and next 4 bytes are exact byte-order reversals of each other.
    let mut rev_ieee: [u8; 8] = zb_nonce[0..8].try_into().unwrap();
    rev_ieee.reverse();
    assert_eq!(rev_ieee, mac_nonce[0..8]);
    let mut rev_fc: [u8; 4] = zb_nonce[8..12].try_into().unwrap();
    rev_fc.reverse();
    assert_eq!(rev_fc, mac_nonce[8..12]);
    assert_ne!(zb_nonce[12], mac_nonce[12]);
}

#[test]
fn aps_wire_sec_level_zero_tx_stripping_and_rx_legacy_sec_level_five_acceptance() {
    let tc_ieee: u64 = 0x0012_4B00_14A5_0001;
    let dev_ieee: u64 = 0x0015_8D00_0234_5678;
    let nwk_key: [u8; 16] = [
        0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C,
        0x0D,
    ];

    // 1. KeyTransportKey (0x02): Transport-Key (NWK)
    let tk_cmd = TransportKeyCommand {
        network_key: nwk_key,
        key_seq_num: 0,
        dst_ieee: dev_ieee,
        src_ieee: tc_ieee,
    };
    let tk_wire0 = build_transport_key_aps(&tk_cmd, 0x11, 0x0000_0005, &BDB_OFFICIAL_TCLK).unwrap();
    // APS command header is 2 bytes; aux sec_ctrl is at index 2.
    // KeyTransportKey (2 << 3 = 0x10) | ExtNonce (1 << 5 = 0x20) | sec_level=0 => 0x30.
    assert_eq!(tk_wire0[2] & 0x07, 0x00);
    assert_eq!(
        tk_wire0[2],
        ((ZigbeeKeyType::KeyTransportKey as u8) << 3) | (1 << 5)
    );
    let (_, fc0, parsed0) = parse_transport_key_aps(&tk_wire0, &BDB_OFFICIAL_TCLK, None).unwrap();
    assert_eq!(fc0, 5);
    assert_eq!(parsed0, tk_cmd);

    // Mutate wire sec_ctrl to legacy sec_level = 5 (0x35) -> must still decrypt cleanly!
    let mut tk_wire5 = tk_wire0.clone();
    tk_wire5[2] |= SecurityLevel::EncMic32 as u8;
    assert_eq!(tk_wire5[2] & 0x07, 0x05);
    let (_, fc5, parsed5) = parse_transport_key_aps(&tk_wire5, &BDB_OFFICIAL_TCLK, None).unwrap();
    assert_eq!(fc5, 5);
    assert_eq!(parsed5, tk_cmd);

    // 2. KeyLoadKey (0x03): Transport-Key (TCLK)
    let tlk_cmd = TransportLinkKeyCommand {
        link_key: [0xAB; 16],
        dst_ieee: dev_ieee,
        src_ieee: tc_ieee,
    };
    let tlk_wire0 =
        build_transport_link_key_aps(&tlk_cmd, 0x22, 0x0000_0006, &BDB_OFFICIAL_TCLK).unwrap();
    // KeyLoadKey (3 << 3 = 0x18) | ExtNonce (0x20) | sec_level=0 => 0x38.
    assert_eq!(tlk_wire0[2] & 0x07, 0x00);
    assert_eq!(
        tlk_wire0[2],
        ((ZigbeeKeyType::KeyLoadKey as u8) << 3) | (1 << 5)
    );
    let (_, tlk_fc0, tlk_p0) =
        parse_transport_link_key_aps(&tlk_wire0, &BDB_OFFICIAL_TCLK, None).unwrap();
    assert_eq!(tlk_fc0, 6);
    assert_eq!(tlk_p0, tlk_cmd);

    let mut tlk_wire5 = tlk_wire0.clone();
    tlk_wire5[2] |= SecurityLevel::EncMic32 as u8;
    assert_eq!(tlk_wire5[2] & 0x07, 0x05);
    let (_, tlk_fc5, tlk_p5) =
        parse_transport_link_key_aps(&tlk_wire5, &BDB_OFFICIAL_TCLK, None).unwrap();
    assert_eq!(tlk_fc5, 6);
    assert_eq!(tlk_p5, tlk_cmd);

    // 3. DataKey (0x00): Confirm-Key
    let ck_cmd = ConfirmKeyCommand {
        status: APS_STATUS_SUCCESS,
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        dst_ieee: dev_ieee,
    };
    let ck_wire0 =
        build_confirm_key_aps(&ck_cmd, 0x33, 0x0000_0007, tc_ieee, &BDB_OFFICIAL_TCLK).unwrap();
    // DataKey (0 << 3 = 0x00) | ExtNonce (0x20) | sec_level=0 => 0x20.
    assert_eq!(ck_wire0[2] & 0x07, 0x00);
    assert_eq!(
        ck_wire0[2],
        ((ZigbeeKeyType::DataKey as u8) << 3) | (1 << 5)
    );
    let (ck_fc0, ck_pt0) =
        decrypt_aps_command_payload(&ck_wire0, 2, &BDB_OFFICIAL_TCLK, None).unwrap();
    assert_eq!(ck_fc0, 7);
    assert_eq!(ConfirmKeyCommand::parse(&ck_pt0).unwrap(), ck_cmd);

    let mut ck_wire5 = ck_wire0.clone();
    ck_wire5[2] |= SecurityLevel::EncMic32 as u8;
    assert_eq!(ck_wire5[2] & 0x07, 0x05);
    let mut pt_buf = [0u8; 32];
    let (ck_fc5, ck_len5) =
        decrypt_aps_command_payload_into(&ck_wire5, 2, &BDB_OFFICIAL_TCLK, None, &mut pt_buf)
            .unwrap();
    assert_eq!(ck_fc5, 7);
    assert_eq!(
        ConfirmKeyCommand::parse(&pt_buf[..ck_len5]).unwrap(),
        ck_cmd
    );
}

#[test]
fn aps_header_extended_header_raw_wire_kats_and_rejections() {
    // 1. Unfragmented Data with extended header (ext_fc = 0x00): 9 bytes.
    // FCF = 0xC0 (Data=0, Unicast=0, ack_req=1<<6, ext_hdr=1<<7).
    let raw_unfrag_data: [u8; 9] = [0xC0, 0x01, 0x06, 0x00, 0x04, 0x01, 0x02, 0x42, 0x00];
    let (hdr_unfrag, len) = ApsHeader::parse(&raw_unfrag_data).unwrap();
    assert_eq!(len, 9);
    assert_eq!(hdr_unfrag.frame_type, ApsFrameType::Data);
    assert!(hdr_unfrag.extended_header);
    assert_eq!(
        hdr_unfrag.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0x00,
            block_number: None,
            ack_bitfield: None,
        })
    );
    assert_eq!(hdr_unfrag.encode().as_slice(), &raw_unfrag_data);

    // Unfragmented ACK echoes ext_fc = 0x00 and swaps src/dst endpoints.
    let mut ack_buf = [0u8; 12];
    let ack_len = build_aps_ack_into(&hdr_unfrag, &mut ack_buf);
    let expected_unfrag_ack: [u8; 9] = [0x82, 0x02, 0x06, 0x00, 0x04, 0x01, 0x01, 0x42, 0x00];
    assert_eq!(ack_len, 9);
    assert_eq!(&ack_buf[..ack_len], &expected_unfrag_ack);

    // 2. First fragment Data (ext_fc = 0x01, block_number = 0x00): 10 bytes.
    let raw_frag1: [u8; 10] = [0xC0, 0x01, 0x06, 0x00, 0x04, 0x01, 0x02, 0x43, 0x01, 0x00];
    let (hdr_frag1, len1) = ApsHeader::parse(&raw_frag1).unwrap();
    assert_eq!(len1, 10);
    assert_eq!(
        hdr_frag1.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0x01,
            block_number: Some(0x00),
            ack_bitfield: None,
        })
    );
    assert_eq!(hdr_frag1.encode().as_slice(), &raw_frag1);

    // 3. Subsequent fragment Data (ext_fc = 0x02, block_number = 0x01): 10 bytes.
    let raw_frag2: [u8; 10] = [0xC0, 0x01, 0x06, 0x00, 0x04, 0x01, 0x02, 0x43, 0x02, 0x01];
    let (hdr_frag2, len2) = ApsHeader::parse(&raw_frag2).unwrap();
    assert_eq!(len2, 10);
    assert_eq!(
        hdr_frag2.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0x02,
            block_number: Some(0x01),
            ack_bitfield: None,
        })
    );
    assert_eq!(hdr_frag2.encode().as_slice(), &raw_frag2);

    // 4. Fragmented ACK (ext_fc = 0x01, block = 0x00, bitfield = 0x01): 11 bytes.
    let raw_frag_ack: [u8; 11] = [
        0x82, 0x02, 0x06, 0x00, 0x04, 0x01, 0x01, 0x43, 0x01, 0x00, 0x01,
    ];
    let (hdr_fack, fack_len) = ApsHeader::parse(&raw_frag_ack).unwrap();
    assert_eq!(fack_len, 11);
    assert_eq!(hdr_fack.frame_type, ApsFrameType::Ack);
    assert!(!hdr_fack.ack_format);
    assert!(hdr_fack.extended_header);
    assert_eq!(
        hdr_fack.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0x01,
            block_number: Some(0x00),
            ack_bitfield: Some(0x01),
        })
    );
    assert_eq!(hdr_fack.encode().as_slice(), &raw_frag_ack);

    // 5. Reserved fragmentation value 0x03 -> UnsupportedExtendedHeader.
    let raw_reserved_frag: [u8; 10] = [0xC0, 0x01, 0x06, 0x00, 0x04, 0x01, 0x02, 0x44, 0x03, 0x00];
    assert_eq!(
        ApsHeader::parse(&raw_reserved_frag),
        Err(ApsZclError::UnsupportedExtendedHeader)
    );

    // 6. Reserved upper bits in extended FCF (0x04) -> UnsupportedExtendedHeader.
    let raw_reserved_upper: [u8; 9] = [0xC0, 0x01, 0x06, 0x00, 0x04, 0x01, 0x02, 0x44, 0x04];
    assert_eq!(
        ApsHeader::parse(&raw_reserved_upper),
        Err(ApsZclError::UnsupportedExtendedHeader)
    );

    // 7. Command-format ACK (`ack_format = true && extended_header = true`, FCF = 0x92)
    // must be rejected per 05-3474-23 Section 2.2.5.1.1 & Section 2.2.8.4.5.
    let raw_cmd_ack_ext: [u8; 3] = [0x92, 0x55, 0x00];
    assert_eq!(
        ApsHeader::parse(&raw_cmd_ack_ext),
        Err(ApsZclError::UnsupportedExtendedHeader)
    );
    let raw_cmd_ack_ext_frag: [u8; 5] = [0x92, 0x55, 0x01, 0x00, 0x01];
    assert_eq!(
        ApsHeader::parse(&raw_cmd_ack_ext_frag),
        Err(ApsZclError::UnsupportedExtendedHeader)
    );
}

#[test]
fn aps_fragmented_ack_windowed_bitfield_matrix_kats() {
    let rx_data_hdr = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: true,
        extended_header: true,
        dst_endpoint: Some(0x01),
        group_id: None,
        cluster_id: Some(0x0006),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(0x0A),
        aps_counter: 0x7E,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 0x01,
            block_number: Some(0x00),
            ack_bitfield: None,
        }),
    };

    struct BitfieldCase {
        block_number: u8,
        ack_bitfield: u8,
        expected_ext_fc: u8,
        expected_wire: [u8; 11],
    }

    let matrix = [
        // Window of 2 blocks both ACKed (bitfield = 0x03), starting at block 0 (ext_fc = 0x01).
        BitfieldCase {
            block_number: 0x00,
            ack_bitfield: 0x03,
            expected_ext_fc: 0x01,
            expected_wire: [
                0x82, 0x0A, 0x06, 0x00, 0x04, 0x01, 0x01, 0x7E, 0x01, 0x00, 0x03,
            ],
        },
        // Selective gap (bitfield = 0x05: blocks 2 & 4 received, block 3 missing), ext_fc = 0x02.
        BitfieldCase {
            block_number: 0x02,
            ack_bitfield: 0x05,
            expected_ext_fc: 0x02,
            expected_wire: [
                0x82, 0x0A, 0x06, 0x00, 0x04, 0x01, 0x01, 0x7E, 0x02, 0x02, 0x05,
            ],
        },
        // NACK (bitfield = 0x00: no blocks in window received), block 1 (ext_fc = 0x02).
        BitfieldCase {
            block_number: 0x01,
            ack_bitfield: 0x00,
            expected_ext_fc: 0x02,
            expected_wire: [
                0x82, 0x0A, 0x06, 0x00, 0x04, 0x01, 0x01, 0x7E, 0x02, 0x01, 0x00,
            ],
        },
    ];

    for case in &matrix {
        let mut buf = [0u8; 12];
        let written =
            build_aps_frag_ack_into(&rx_data_hdr, case.block_number, case.ack_bitfield, &mut buf);
        assert_eq!(written, 11);
        assert_eq!(&buf[..written], &case.expected_wire);

        let (parsed, consumed) = ApsHeader::parse(&case.expected_wire).unwrap();
        assert_eq!(consumed, 11);
        assert_eq!(parsed.frame_type, ApsFrameType::Ack);
        assert_eq!(parsed.dst_endpoint, Some(0x0A));
        assert_eq!(parsed.src_endpoint, Some(0x01));
        assert_eq!(parsed.aps_counter, 0x7E);
        assert_eq!(
            parsed.ext_hdr,
            Some(ApsExtendedHeader {
                fragmentation: case.expected_ext_fc,
                block_number: Some(case.block_number),
                ack_bitfield: Some(case.ack_bitfield),
            })
        );
    }
}

#[test]
fn nwk_commands_consolidated_raw_byte_golden_wire_kat_table() {
    // 1. Link Status (0x08): first=true, last=true, 2 entries:
    //    (0x1000, in=1, out=2 -> cost=0x21), (0x2000, in=3, out=5 -> cost=0x53).
    //    opts = 0x02 | (1<<5) | (1<<6) = 0x62.
    let ls_entries = [
        LinkStatusEntry {
            neighbor_addr: 0x1000,
            incoming_cost: 1,
            outgoing_cost: 2,
        },
        LinkStatusEntry {
            neighbor_addr: 0x2000,
            incoming_cost: 3,
            outgoing_cost: 5,
        },
    ];
    let ls_wire: [u8; 8] = [
        NWK_CMD_LINK_STATUS,
        0x62,
        0x00,
        0x10,
        0x21,
        0x00,
        0x20,
        0x53,
    ];
    assert_eq!(
        build_link_status_cmd(&ls_entries, true, true).as_slice(),
        &ls_wire
    );
    let (ls_first, ls_last, ls_parsed) = parse_link_status_cmd(&ls_wire).unwrap();
    assert!(ls_first && ls_last);
    assert_eq!(ls_parsed.as_slice(), &ls_entries);

    // 2. MTORR (Route Request 0x01): req_id=0x2A, dst=0xFFFC (LE: FC FF), path_cost=0.
    //    with_route_record_table=true => opts = 0x08; false => opts = 0x10.
    let mtorr_rr_wire: [u8; 6] = [NWK_CMD_ROUTE_REQUEST, 0x08, 0x2A, 0xFC, 0xFF, 0x00];
    assert_eq!(build_mtorr_cmd(0x2A, true).as_slice(), &mtorr_rr_wire);
    let mtorr_rr = parse_route_request_cmd(&mtorr_rr_wire).unwrap();
    assert_eq!(mtorr_rr.options, 0x08);
    assert_eq!(mtorr_rr.route_req_id, 0x2A);
    assert_eq!(mtorr_rr.dst_addr, 0xFFFC);
    assert_eq!(mtorr_rr.path_cost, 0);
    assert_eq!(mtorr_rr.dst_ieee, None);

    let mtorr_norr_wire: [u8; 6] = [NWK_CMD_ROUTE_REQUEST, 0x10, 0x2B, 0xFC, 0xFF, 0x00];
    assert_eq!(build_mtorr_cmd(0x2B, false).as_slice(), &mtorr_norr_wire);

    // 3. Route Record (0x05): 2 relays [0x1234, 0x5678] (LE: 34 12 78 56).
    let rr_wire: [u8; 6] = [NWK_CMD_ROUTE_RECORD, 0x02, 0x34, 0x12, 0x78, 0x56];
    assert_eq!(parse_route_record_cmd(&rr_wire).unwrap(), [0x1234, 0x5678]);
    let mut rr_buf = [0u16; MAX_SOURCE_ROUTE_HOPS];
    let rr_count = parse_route_record_cmd_into(&rr_wire, &mut rr_buf).unwrap();
    assert_eq!(&rr_buf[..rr_count], &[0x1234, 0x5678]);

    // 4. NWK Update (0x0A): PAN ID update (type=0, count=1 => opts=0x01),
    //    epid=0x0012_4B00_14A5_0001 (LE), update_id=0x04, new_pan_id=0x1A62 (LE: 62 1A).
    let nwk_upd = NetworkUpdateCmd {
        update_type: NWK_UPDATE_TYPE_PAN_ID_UPDATE,
        epid: 0x0012_4B00_14A5_0001,
        update_id: 0x04,
        new_pan_id: 0x1A62,
    };
    let nwk_upd_wire: [u8; 13] = [
        NWK_CMD_NETWORK_UPDATE,
        0x01,
        0x01,
        0x00,
        0xA5,
        0x14,
        0x00,
        0x4B,
        0x12,
        0x00,
        0x04,
        0x62,
        0x1A,
    ];
    assert_eq!(build_network_update_cmd(&nwk_upd).as_slice(), &nwk_upd_wire);
    assert_eq!(parse_network_update_cmd(&nwk_upd_wire).unwrap(), nwk_upd);

    // 5. Rejoin Request (0x06) & Rejoin Response (0x07):
    //    Req: capability=0x8E (allocate_addr | rx_on_when_idle | mains | FFD).
    //    Rsp: network_addr=0x3456 (LE: 56 34), status=0x00 (Success).
    let rejoin_req = RejoinRequestCmd { capability: 0x8E };
    let rejoin_req_wire: [u8; 2] = [NWK_CMD_REJOIN_REQUEST, 0x8E];
    assert_eq!(build_rejoin_request_cmd(&rejoin_req), rejoin_req_wire);
    assert_eq!(
        parse_rejoin_request_cmd(&rejoin_req_wire).unwrap(),
        rejoin_req
    );
    assert!(rejoin_req.is_ffd());

    let rejoin_rsp = RejoinResponseCmd {
        network_addr: 0x3456,
        status: 0x00,
    };
    let rejoin_rsp_wire: [u8; 4] = [NWK_CMD_REJOIN_RESPONSE, 0x56, 0x34, 0x00];
    assert_eq!(build_rejoin_response_cmd(&rejoin_rsp), rejoin_rsp_wire);
    assert_eq!(
        parse_rejoin_response_cmd(&rejoin_rsp_wire).unwrap(),
        rejoin_rsp
    );

    // 6. Leave (0x04): remove_children=true (bit 7), request=true (bit 6), rejoin=false (bit 5)
    //    => opts = 0xC0.
    let leave = LeaveCmd {
        remove_children: true,
        request: true,
        rejoin: false,
    };
    let leave_wire: [u8; 2] = [NWK_CMD_LEAVE, 0xC0];
    assert_eq!(build_leave_cmd(&leave), leave_wire);
    assert_eq!(parse_leave_cmd(&leave_wire).unwrap(), leave);

    // 7. End Device Timeout Request (0x0B) & Response (0x0C):
    //    Req: requested_timeout=8 (256 min), end_device_config=0x00.
    //    Rsp: status=0x00 (Success), parent_info=0x03 (MAC Data Poll + ED Timeout Req).
    let ed_req = EndDeviceTimeoutReqCmd {
        requested_timeout: 8,
        end_device_config: 0x00,
    };
    let ed_req_wire: [u8; 3] = [NWK_CMD_END_DEVICE_TIMEOUT_REQ, 0x08, 0x00];
    assert_eq!(build_end_device_timeout_req_cmd(&ed_req), ed_req_wire);
    assert_eq!(
        parse_end_device_timeout_req_cmd(&ed_req_wire).unwrap(),
        ed_req
    );

    let ed_rsp = EndDeviceTimeoutRspCmd {
        status: ED_TIMEOUT_STATUS_SUCCESS,
        parent_info: ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE
            | ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE,
    };
    let ed_rsp_wire: [u8; 3] = [NWK_CMD_END_DEVICE_TIMEOUT_RSP, 0x00, 0x03];
    assert_eq!(build_end_device_timeout_rsp_cmd(&ed_rsp), ed_rsp_wire);
    assert_eq!(
        parse_end_device_timeout_rsp_cmd(&ed_rsp_wire).unwrap(),
        ed_rsp
    );
}
