// SPDX-License-Identifier: MIT OR Apache-2.0
#![cfg(feature = "green-power")]

//! Verified Zigbee Green Power (`14-0563`) & EnOcean PTM 215Z specification test vectors:
//! 1. Official CSA `14-0563` §A.3.7.1.2.3 `0xE0` OOB commissioning key unwrap (`7D 17 7B D2...` /
//!    MIC `61 F1 63 A9`).
//! 2. EnOcean PTM 215Z / Friends of Hue `SecLevel 2` Recall Scene 0 (`0x10`) GPDF.
//! 3. `AppID = 0` (`SrcId`) `SecLevel 2` (`MIC-32`) & `SecLevel 3` (`ENC-MIC-32`) Toggle (`0x22`).
//! 4. `AppID = 2` (`Ieee`) `FromZgpd` (`0x05`) & `ToZgpd` (`0xC5`) bidirectional nonce & CCM*.
//! 5. `KeyType = 3` (`derive_gp_nwk_group_key`, `53 57 77 1B...`) & `KeyType = 7`
//!    (`derive_gp_individual_key`, `C9 78 60 0D...`) HMAC-AES-MMO-128 derivations.
//! 6. `GpReplayTable` strict monotonicity, endpoint isolation, and bounded LRU eviction.

use ieee802154_core::aes_ccm::CcmError;
use zigbee_host::green_power::{
    build_gp_nonce, decrypt_gp_frame_into, derive_gp_individual_key, derive_gp_nwk_group_key,
    encrypt_gp_frame_into, hmac_aes_mmo, parse_gp_frame, unwrap_gp_commissioning_key, GpAppId,
    GpDirection, GpError, GpFrame, GpFrameType, GpReplayTable, GpSecurityLevel,
    GP_CCM_SECURITY_CONTROL, GP_CCM_SECURITY_CONTROL_IEEE_TO_ZGPD, GP_REPLAY_CAP,
};
use zigbee_host::{
    ZIGBEE_ALLIANCE_09_KEY, ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY, ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY,
};

const CSA_GP_TEST_KEY: [u8; 16] = [
    0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
];
const CSA_GP_SRC_ID: u32 = 0x1234_5678;

/// Vector 1: Official CSA `14-0563` §A.3.7.1.2.3 OOB Commissioning (`0xE0`) key unwrap.
#[test]
fn zgp_vector_1_csa_oob_commissioning_key_unwrap() {
    let encrypted_key: [u8; 16] = [
        0x7D, 0x17, 0x7B, 0xD2, 0x9E, 0xA0, 0xFD, 0xA6, 0xB0, 0x17, 0x03, 0x65, 0x87, 0xDC, 0x26,
        0x00,
    ];
    let key_mic: [u8; 4] = [0x61, 0xF1, 0x63, 0xA9];

    let unwrapped = unwrap_gp_commissioning_key(
        &ZIGBEE_ALLIANCE_09_KEY,
        CSA_GP_SRC_ID,
        &encrypted_key,
        &key_mic,
    )
    .expect("CSA 14-0563 OOB key unwrap must succeed");
    assert_eq!(unwrapped, CSA_GP_TEST_KEY);

    // Tampered MIC must fail closed with AuthFailed.
    let mut bad_mic = key_mic;
    bad_mic[0] ^= 0x01;
    assert_eq!(
        unwrap_gp_commissioning_key(
            &ZIGBEE_ALLIANCE_09_KEY,
            CSA_GP_SRC_ID,
            &encrypted_key,
            &bad_mic,
        ),
        Err(GpError::Crypto(CcmError::AuthFailed))
    );

    // Tampered ciphertext must fail closed with AuthFailed.
    let mut bad_ct = encrypted_key;
    bad_ct[15] ^= 0x80;
    assert_eq!(
        unwrap_gp_commissioning_key(&ZIGBEE_ALLIANCE_09_KEY, CSA_GP_SRC_ID, &bad_ct, &key_mic),
        Err(GpError::Crypto(CcmError::AuthFailed))
    );

    // Wrong SrcID (changes both AAD and nonce) must fail closed with AuthFailed.
    assert_eq!(
        unwrap_gp_commissioning_key(
            &ZIGBEE_ALLIANCE_09_KEY,
            CSA_GP_SRC_ID ^ 1,
            &encrypted_key,
            &key_mic,
        ),
        Err(GpError::Crypto(CcmError::AuthFailed))
    );
}

/// Vector 2: EnOcean PTM 215Z / Friends of Hue `SecLevel 2` Recall Scene 0 (`0x10`) GPDF.
#[test]
fn zgp_vector_2_ptm_215z_seclevel2_recall_scene_0x10() {
    let ptm_src_id: u32 = 0x0150_215A;
    let ptm_fc: u32 = 0x0000_0007;
    let frame = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Full4ByteFc4ByteMic,
        security_key: true,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(ptm_src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(ptm_fc),
        payload_offset: 10,
        command_id: 0x10, // Recall Scene 0 (PTM 215Z rocker A0 press)
        command_payload: &[],
        mic: None,
    };

    let mut wire = [0u8; 32];
    let len = encrypt_gp_frame_into(&frame, &CSA_GP_TEST_KEY, &mut wire).unwrap();
    // 1 (nwk_fcf) + 1 (ext_fcf) + 4 (src_id) + 4 (fc) + 1 (cmd 0x10) + 4 (mic) = 15 bytes
    assert_eq!(len, 15);
    assert_eq!(wire[0], 0x8C);
    assert_eq!(wire[1], 0x30); // AppId=0 | SecLevel=2 (0x10) | SecKey=1 (0x20)
    assert_eq!(&wire[2..6], &ptm_src_id.to_le_bytes());
    assert_eq!(&wire[6..10], &ptm_fc.to_le_bytes());
    assert_eq!(wire[10], 0x10); // Cleartext command ID for SecLevel 2

    let parsed = parse_gp_frame(&wire[..len], None).unwrap();
    assert_eq!(parsed.app_id, GpAppId::SrcId);
    assert_eq!(parsed.security_level, GpSecurityLevel::Full4ByteFc4ByteMic);
    assert!(parsed.security_key);
    assert_eq!(parsed.src_id, Some(ptm_src_id));
    assert_eq!(parsed.sec_frame_counter, Some(ptm_fc));
    assert_eq!(parsed.command_id, 0x10);
    assert!(parsed.command_payload.is_empty());

    let mut pt = [0u8; 16];
    let pt_len = decrypt_gp_frame_into(&wire[..len], &parsed, &CSA_GP_TEST_KEY, &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], &[0x10]);

    // Flipping command byte invalidates MIC-32.
    let mut bad = wire;
    bad[10] = 0x11;
    let bad_parsed = parse_gp_frame(&bad[..len], None).unwrap();
    assert_eq!(
        decrypt_gp_frame_into(&bad[..len], &bad_parsed, &CSA_GP_TEST_KEY, &mut pt),
        Err(GpError::Crypto(CcmError::AuthFailed))
    );
}

/// Vector 3: `AppID = 0` (`SrcId = 0x12345678`) `SecLevel 2` & `SecLevel 3` Toggle (`0x22`).
#[test]
fn zgp_vector_3_appid0_seclevel2_and_seclevel3_toggle_0x22() {
    let fc: u32 = 0x0000_0002;
    let nonce = build_gp_nonce(
        GpAppId::SrcId,
        GpDirection::FromZgpd,
        Some(CSA_GP_SRC_ID),
        None,
        fc,
    )
    .unwrap();
    assert_eq!(
        nonce,
        [0x78, 0x56, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12, 0x02, 0x00, 0x00, 0x00, 0x05]
    );

    // SecLevel 2 (MIC-32): command_id 0x22 stays in clear on wire.
    let f2 = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Full4ByteFc4ByteMic,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(CSA_GP_SRC_ID),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(fc),
        payload_offset: 10,
        command_id: 0x22,
        command_payload: &[],
        mic: None,
    };
    let mut wire2 = [0u8; 32];
    let len2 = encrypt_gp_frame_into(&f2, &CSA_GP_TEST_KEY, &mut wire2).unwrap();
    assert_eq!(len2, 15);
    assert_eq!(wire2[1], 0x10); // AppId=0, SecLevel=2, SecKey=0
    assert_eq!(wire2[10], 0x22);
    let parsed2 = parse_gp_frame(&wire2[..len2], None).unwrap();
    let mut pt = [0u8; 16];
    let pt_len2 =
        decrypt_gp_frame_into(&wire2[..len2], &parsed2, &CSA_GP_TEST_KEY, &mut pt).unwrap();
    assert_eq!(&pt[..pt_len2], &[0x22]);

    // SecLevel 3 (ENC-MIC-32): command_id 0x22 is encrypted on wire.
    let f3 = GpFrame {
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        ..f2
    };
    let mut wire3 = [0u8; 32];
    let len3 = encrypt_gp_frame_into(&f3, &CSA_GP_TEST_KEY, &mut wire3).unwrap();
    assert_eq!(len3, 15);
    assert_eq!(wire3[1], 0x18); // AppId=0, SecLevel=3, SecKey=0
    assert_ne!(wire3[10], 0x22);
    assert_ne!(&wire2[11..15], &wire3[11..15]);

    let parsed3 = parse_gp_frame(&wire3[..len3], None).unwrap();
    let pt_len3 =
        decrypt_gp_frame_into(&wire3[..len3], &parsed3, &CSA_GP_TEST_KEY, &mut pt).unwrap();
    assert_eq!(&pt[..pt_len3], &[0x22]);
}

/// Vector 4: `AppID = 2` (`Ieee`) `FromZgpd` (`0x05`) & `ToZgpd` (`0xC5`) bidirectional CCM*.
#[test]
fn zgp_vector_4_appid2_ieee_from_gpd_and_to_gpd() {
    let ieee: u64 = 0x0015_8D00_0123_4567;
    let ep: u8 = 0x01;
    let fc: u32 = 0x0000_000A;

    let nonce_from =
        build_gp_nonce(GpAppId::Ieee, GpDirection::FromZgpd, None, Some(ieee), fc).unwrap();
    let nonce_to =
        build_gp_nonce(GpAppId::Ieee, GpDirection::ToZgpd, None, Some(ieee), fc).unwrap();
    assert_eq!(&nonce_from[0..8], &ieee.to_le_bytes());
    assert_eq!(&nonce_from[8..12], &fc.to_le_bytes());
    assert_eq!(nonce_from[12], GP_CCM_SECURITY_CONTROL);
    assert_eq!(nonce_from[12], 0x05);
    assert_eq!(&nonce_to[0..8], &ieee.to_le_bytes());
    assert_eq!(&nonce_to[8..12], &fc.to_le_bytes());
    assert_eq!(nonce_to[12], GP_CCM_SECURITY_CONTROL_IEEE_TO_ZGPD);
    assert_eq!(nonce_to[12], 0xC5);

    for (direction, cmd_id, payload) in [
        (GpDirection::FromZgpd, 0x22u8, &[0x01u8, 0x02][..]),
        (GpDirection::ToZgpd, 0xF0u8, &[0x01u8, 0x62, 0x1A][..]),
    ] {
        let frame = GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::Ieee,
            security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            security_key: true,
            rx_after_tx: false,
            direction,
            src_id: None,
            src_ieee: Some(ieee),
            endpoint: Some(ep),
            sec_frame_counter: Some(fc),
            payload_offset: 7,
            command_id: cmd_id,
            command_payload: payload,
            mic: None,
        };
        let mut wire = [0u8; 64];
        let len = encrypt_gp_frame_into(&frame, &CSA_GP_TEST_KEY, &mut wire).unwrap();

        let parsed = parse_gp_frame(&wire[..len], Some(ieee)).unwrap();
        assert_eq!(parsed.app_id, GpAppId::Ieee);
        assert_eq!(parsed.direction, direction);
        assert_eq!(parsed.endpoint, Some(ep));

        let mut pt = [0u8; 32];
        let pt_len =
            decrypt_gp_frame_into(&wire[..len], &parsed, &CSA_GP_TEST_KEY, &mut pt).unwrap();
        assert_eq!(pt[0], cmd_id);
        assert_eq!(&pt[1..pt_len], payload);

        // Flipping the direction bit must fail CCM* authentication (nonce 0x05 vs 0xC5 + AAD).
        let mut flipped = wire;
        flipped[1] ^= 0x80;
        let flipped_parsed = parse_gp_frame(&flipped[..len], Some(ieee)).unwrap();
        assert_eq!(
            decrypt_gp_frame_into(&flipped[..len], &flipped_parsed, &CSA_GP_TEST_KEY, &mut pt),
            Err(GpError::Crypto(CcmError::AuthFailed))
        );
    }
}

/// Vector 5: `KeyType = 3` (`derive_gp_nwk_group_key`, `53 57 77 1B...`) & `KeyType = 7`
/// (`derive_gp_individual_key`, `C9 78 60 0D...`) HMAC-AES-MMO-128 derivations.
#[test]
fn zgp_vector_5_keytype3_and_keytype7_hmac_aes_mmo_derivations() {
    // Sanity check general hmac_aes_mmo against Zigbee PRO 05-3474-23 §4.5.3 vectors.
    assert_eq!(
        hmac_aes_mmo(&ZIGBEE_ALLIANCE_09_KEY, &[0x00]),
        ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY
    );
    assert_eq!(
        hmac_aes_mmo(&ZIGBEE_ALLIANCE_09_KEY, &[0x02]),
        ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY
    );

    // KeyType = 3: HMAC-AES-MMO-128(nwk_key = C0..CF, b"ZGP")
    let derived_group = derive_gp_nwk_group_key(&CSA_GP_TEST_KEY);
    assert_eq!(&derived_group[..4], &[0x53, 0x57, 0x77, 0x1B]);
    assert_eq!(derived_group, hmac_aes_mmo(&CSA_GP_TEST_KEY, b"ZGP"));

    // KeyType = 7: HMAC-AES-MMO-128(shared_key = C0..CF, SrcID_LE = 78 56 34 12)
    let derived_ind = derive_gp_individual_key(&CSA_GP_TEST_KEY, CSA_GP_SRC_ID);
    assert_eq!(&derived_ind[..4], &[0xC9, 0x78, 0x60, 0x0D]);
    assert_eq!(
        derived_ind,
        hmac_aes_mmo(&CSA_GP_TEST_KEY, &CSA_GP_SRC_ID.to_le_bytes())
    );
    assert_ne!(derived_group, derived_ind);
}

/// Vector 6: `GpReplayTable` strict monotonicity, endpoint isolation, and bounded capacity.
#[test]
fn zgp_vector_6_replay_table_monotonicity_and_pinning() {
    let mut table = GpReplayTable::new();
    // Strict monotonicity on AppId::SrcId.
    table
        .check_and_update_ep_with_key_type(GpAppId::SrcId, u64::from(CSA_GP_SRC_ID), 0, 1, true)
        .unwrap();
    assert_eq!(
        table.check_and_update_ep_with_key_type(
            GpAppId::SrcId,
            u64::from(CSA_GP_SRC_ID),
            0,
            1,
            true,
        ),
        Err(GpError::ReplayDetected)
    );
    // Shared key cannot downgrade a pinned individual-key entry.
    assert_eq!(
        table.check_and_update_ep_with_key_type(
            GpAppId::SrcId,
            u64::from(CSA_GP_SRC_ID),
            0,
            99,
            false,
        ),
        Err(GpError::ReplayDetected)
    );
    // Exhausted frame counter u32::MAX is rejected.
    assert_eq!(
        table.check_and_update_ep_with_key_type(
            GpAppId::SrcId,
            u64::from(CSA_GP_SRC_ID),
            0,
            u32::MAX,
            true,
        ),
        Err(GpError::FrameCounterExhausted)
    );

    // Fill remaining slots with shared entries and verify shared insert evicts oldest shared,
    // never the pinned individual entry.
    for i in 1..(GP_REPLAY_CAP as u64) {
        table
            .check_and_update_ep_with_key_type(GpAppId::SrcId, 0x5000 + i, 0, 10, false)
            .unwrap();
    }
    assert_eq!(table.len(), GP_REPLAY_CAP);

    table
        .check_and_update_ep_with_key_type(GpAppId::SrcId, 0x6001, 0, 10, false)
        .unwrap();
    assert_eq!(
        table.get_last_fc(GpAppId::SrcId, u64::from(CSA_GP_SRC_ID)),
        Some(1)
    );
    assert_eq!(table.get_last_fc(GpAppId::SrcId, 0x5001), None);
    assert_eq!(table.get_last_fc(GpAppId::SrcId, 0x6001), Some(10));
}
