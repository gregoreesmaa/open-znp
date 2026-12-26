// SPDX-License-Identifier: MIT OR Apache-2.0

//! Comprehensive unit and dual-client (`zigpy-znp 1.1.2` + `zigbee-herdsman`) regression
//! tests covering all P0 and P1 compatibility fixes.

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType, ApsHeader,
    NwkAuxSecHeader, NwkFrameControl, NwkHeader, CLUSTER_GREEN_POWER, ENDPOINT_GREEN_POWER,
    PROFILE_GP, PROFILE_HA, PROFILE_ZDO, SNAPSHOT_FC_SAFETY_JUMP,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, sys_cmd, util_cmd, zdo_cmd, AfDataConfirm, AfDataRequest, AfDataRequestExt,
    AfIncomingMsgExt, AfRegisterReq, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysNvReadReq,
    SysNvReadRsp, SysNvWriteReq, SysOsalNvDeleteReq, SysOsalNvLengthReq, SysOsalNvReadReq,
    SysOsalNvWriteExtReq, SysOsalNvWriteReq, SysResetReq, SysSetExtAddrReq, SysSetTxPowerReq,
    UtilAssocFindDeviceReq, UtilAssocFindDeviceRsp, ZdoMsgCbIncoming, ZdoMsgCbRegisterReq,
    ZnpServer, ZnpStatus, EX_ADDRMGR, EX_LEGACY_ZNP, EX_TCLK_TABLE, NV_APS_LINK_KEY_TABLE,
    NV_BCAST_DELIVERY_TIME, NV_BDBNODEISONANETWORK, NV_CONCENTRATOR_DISCOVERY,
    NV_CONCENTRATOR_ENABLE, NV_CONCENTRATOR_RC, NV_EXTADDR, NV_LOGICAL_TYPE, NV_NIB,
    NV_NWK_CHILD_AGE_ENABLE, NV_PANID, NV_PRECFGKEY, NV_SRC_RTG_EXPIRY_TIME, NV_STARTUP_OPTION,
    NV_SYS_ID_ZSTACK, NV_TCLK_SEED, NV_ZDO_DIRECT_CB,
};

const COORD_IEEE: u64 = 0x0012_4B00_2500_0001;
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        for &b in raw {
            if let Some(f) = dec.push_byte(b) {
                out.push(f);
            }
        }
    }
    out
}

fn send_znp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp(&ncp.drain_znp_tx())
}

fn form_ncp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, now_us: u64) {
    let _ = send_znp(
        ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 15,
        }
        .to_frame(),
        now_us,
    );
    let _ = send_znp(
        ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        now_us + 100,
    );
    let _ = ncp.drain_spinel_tx();
}

fn new_formed_ncp(now_us: u64) -> ZigbeeNcp<InMemoryNvStore> {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp(&mut ncp, now_us);
    ncp
}

fn extract_ota_aps(
    spinel_raw: &[u8],
    nwk_key: &[u8; 16],
) -> Option<(NwkHeader, ApsHeader, Vec<u8>)> {
    let sp = decode_spinel_frame(spinel_raw).ok()?;
    if sp.cmd != SpinelCmd::PropValueSet || sp.prop != Some(SpinelProp::StreamRaw) {
        return None;
    }
    let mac = parse_frame(sp.payload).ok()?;
    let dec = decrypt_nwk_frame(mac.payload, nwk_key, Some(COORD_IEEE)).ok()?;
    let (aps, aps_len) = ApsHeader::parse(&dec.payload).ok()?;
    Some((dec.header, aps, dec.payload[aps_len..].to_vec()))
}

// ===========================================================================
// P0-1: SYS.OSALNVWriteExt supports 16-bit LE len (zigpy-znp) + 8-bit legacy
// ===========================================================================

#[test]
fn p0_1_osal_nv_write_ext_16bit_and_legacy_8bit_wire_formats() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());

    // 1. zigpy-znp / TI Z-Stack 3.x 16-bit LE len: Id(2) + Offset(2) + Len(2 LE) + Value
    let mut p16 = Vec::new();
    p16.extend_from_slice(&0x0410u16.to_le_bytes());
    p16.extend_from_slice(&0x0002u16.to_le_bytes());
    p16.extend_from_slice(&4u16.to_le_bytes());
    p16.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let out16 = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Sys,
        sys_cmd::OSAL_NV_WRITE_EXT,
        p16.clone(),
    ));
    assert_eq!(out16.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        server.nv().get_osal(0x0410).as_deref(),
        Some(&[0, 0, 0xDE, 0xAD, 0xBE, 0xEF][..])
    );
    let dec16 = SysOsalNvWriteExtReq::decode(&p16).unwrap();
    assert_eq!(dec16.id, 0x0410);
    assert_eq!(dec16.offset, 2);
    assert_eq!(dec16.value, vec![0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(dec16.to_frame().payload, p16);

    // 2. Legacy 8-bit len: Id(2) + Offset(2) + Len(1) + Value
    let mut p8 = Vec::new();
    p8.extend_from_slice(&0x0411u16.to_le_bytes());
    p8.extend_from_slice(&0x0000u16.to_le_bytes());
    p8.push(3u8);
    p8.extend_from_slice(&[0x11, 0x22, 0x33]);
    let out8 = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Sys,
        sys_cmd::OSAL_NV_WRITE_EXT,
        p8.clone(),
    ));
    assert_eq!(out8.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        server.nv().get_osal(0x0411).as_deref(),
        Some(&[0x11, 0x22, 0x33][..])
    );
    assert_eq!(
        SysOsalNvWriteExtReq::decode(&p8).unwrap().value,
        vec![0x11, 0x22, 0x33]
    );

    // 3. Malformed length mismatch -> InvalidParam
    let bad = MtFrame::sreq(
        MtSubsys::Sys,
        sys_cmd::OSAL_NV_WRITE_EXT,
        vec![0x10, 0x04, 0x00, 0x00, 0x09, 0x00, 0xAA],
    );
    let out_bad = server.handle_frame(&bad);
    assert_eq!(
        out_bad.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
}

// ===========================================================================
// P0-2: 9 OSAL NV defaults exist on blank NVS and survive clear_config/state
// ===========================================================================

#[test]
fn p0_2_nine_osal_nv_defaults_present_writable_and_survive_clear() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());
    let expected = [
        (NV_STARTUP_OPTION, 0x00u8),
        (NV_BCAST_DELIVERY_TIME, 30u8),
        (NV_CONCENTRATOR_ENABLE, 0x01u8),
        (NV_CONCENTRATOR_DISCOVERY, 120u8),
        (NV_CONCENTRATOR_RC, 0x01u8),
        (NV_SRC_RTG_EXPIRY_TIME, 10u8),
        (NV_NWK_CHILD_AGE_ENABLE, 0x01u8),
        (NV_LOGICAL_TYPE, 0x00u8),
        (NV_ZDO_DIRECT_CB, 0x01u8),
    ];

    // All 9 readable via OSAL_NV_LENGTH + OSAL_NV_READ + SYS_NV_READ(EX_LEGACY_ZNP)
    // and writable via SYS_NV_WRITE (create=False) on blank NVS.
    for &(id, def_val) in &expected {
        let len_out = server.handle_frame(&SysOsalNvLengthReq { id }.to_frame());
        assert_eq!(
            len_out.responses[0].payload,
            1u16.to_le_bytes(),
            "id=0x{id:04X}"
        );

        let rd_out = server.handle_frame(&SysOsalNvReadReq { id, offset: 0 }.to_frame());
        assert_eq!(
            rd_out.responses[0].payload,
            vec![ZnpStatus::Success.as_u8(), 1, def_val],
            "OSAL_NV_READ id=0x{id:04X}"
        );

        let ex_rd = server.handle_frame(
            &SysNvReadReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_LEGACY_ZNP,
                sub_id: id,
                offset: 0,
                len: 1,
            }
            .to_frame(),
        );
        let parsed = SysNvReadRsp::decode(&ex_rd.responses[0].payload).unwrap();
        assert_eq!(parsed.status, ZnpStatus::Success.as_u8());
        assert_eq!(parsed.value, vec![def_val]);

        // zigpy-znp writes with create=False via SYS_NV_WRITE (EX_LEGACY_ZNP)
        let wr_out = server.handle_frame(
            &SysNvWriteReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_LEGACY_ZNP,
                sub_id: id,
                offset: 0,
                value: vec![def_val],
            }
            .to_frame(),
        );
        assert_eq!(
            wr_out.responses[0].payload,
            vec![ZnpStatus::Success.as_u8()],
            "SYS_NV_WRITE(create=False) id=0x{id:04X}"
        );
    }

    // Trigger clear_config | clear_state (0x03) + SYS_RESET_REQ
    let _ = server.handle_frame(
        &SysOsalNvWriteReq {
            id: NV_STARTUP_OPTION,
            offset: 0,
            value: vec![0x03],
        }
        .to_frame(),
    );
    let _ = server.handle_frame(&SysResetReq { reset_type: 1 }.to_frame());

    // All 9 defaults must still be readable and writable after clear_config + clear_state!
    for &(id, def_val) in &expected {
        let rd_out = server.handle_frame(&SysOsalNvReadReq { id, offset: 0 }.to_frame());
        assert_eq!(
            rd_out.responses[0].payload,
            vec![ZnpStatus::Success.as_u8(), 1, def_val],
            "post-clear OSAL_NV_READ id=0x{id:04X}"
        );
    }
}

// ===========================================================================
// P0-3: TCLK_SEED (0x0101) & LOGICAL_TYPE (0x0087) mirrored on form & load
// ===========================================================================

#[test]
fn p0_3_tclk_seed_and_logical_type_mirrored_on_form_and_startup_load() {
    // 1. Fresh blank NVS: NV_TCLK_SEED must NOT be pre-seeded before formation.
    let blank_ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    assert_eq!(blank_ncp.server().nv().get_osal(NV_TCLK_SEED), None);

    // 2. Network formation populates NV_TCLK_SEED (16 non-zero bytes) & NV_LOGICAL_TYPE (0x00).
    let ncp = new_formed_ncp(1_000);
    let seed = ncp
        .server()
        .nv()
        .get_osal(NV_TCLK_SEED)
        .expect("NV_TCLK_SEED must exist after formation");
    assert_eq!(seed.len(), 16);
    assert_ne!(seed.as_slice(), &[0u8; 16]);
    assert_eq!(
        ncp.server().nv().get_osal(NV_LOGICAL_TYPE).as_deref(),
        Some(&[0x00][..])
    );

    // 3. Startup load on an already-formed NVS (Z2M->ZHA migration without NV_TCLK_SEED):
    //    mirrors NV_TCLK_SEED automatically.
    let mut migrated_nv = ncp.server().nv().clone();
    migrated_nv.delete_osal(NV_TCLK_SEED);
    assert_eq!(
        migrated_nv.get_osal(NV_BDBNODEISONANETWORK).as_deref(),
        Some(&[0x01][..])
    );
    let loaded_ncp = ZigbeeNcp::new(migrated_nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    let mirrored = loaded_ncp
        .server()
        .nv()
        .get_osal(NV_TCLK_SEED)
        .expect("NV_TCLK_SEED must be mirrored on formed startup load");
    assert_eq!(mirrored, seed);
}

// ===========================================================================
// P0-4: EXTADDR (0x0001) reset reconciliation after osal_delete + SYS.ResetReq
// ===========================================================================

#[test]
fn p0_4_extaddr_reseeded_from_hardware_ieee_after_delete_and_reset() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());
    let custom_ieee = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22];

    // Write custom IEEE, verify reset WITHOUT delete preserves custom IEEE.
    let _ = server.handle_frame(
        &SysSetExtAddrReq {
            ext_addr: custom_ieee,
        }
        .to_frame(),
    );
    let _ = server.handle_frame(&SysResetReq { reset_type: 1 }.to_frame());
    assert_eq!(server.ieee_addr(), custom_ieee);

    // zigpy-znp deletes NV_EXTADDR then sends SYS.ResetReq -> hardware IEEE must be re-seeded!
    let del = server.handle_frame(
        &SysOsalNvDeleteReq {
            id: NV_EXTADDR,
            item_len: 8,
        }
        .to_frame(),
    );
    assert_eq!(del.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.nv().get_osal(NV_EXTADDR), None);

    let _ = server.handle_frame(&SysResetReq { reset_type: 1 }.to_frame());
    assert_eq!(server.ieee_addr(), COORD_IEEE.to_le_bytes());
    assert_eq!(
        server.nv().get_osal(NV_EXTADDR).as_deref(),
        Some(&COORD_IEEE.to_le_bytes()[..])
    );
}

// ===========================================================================
// P0-5: EX_TCLK_TABLE exact TI Z-Stack byte layout
// ===========================================================================

#[test]
fn p0_5_ex_tclk_table_uses_exact_ti_byte_layout() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let seed = [0x33u8; 16];
    nv.set_osal(NV_TCLK_SEED, &seed);

    let dev_ieee: u64 = 0x0015_8D00_0102_0304;
    let dev_short: u16 = 0x2345;
    let tx_fc: u32 = 88_000;
    let rx_fc: u32 = 12_345;
    let seed_shift: u8 = 5;

    let mut addrmgr = [0u8; 11];
    addrmgr[0] = 0x03; // Assoc | Security
    addrmgr[1..3].copy_from_slice(&dev_short.to_le_bytes());
    addrmgr[3..11].copy_from_slice(&dev_ieee.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0, &addrmgr);

    // TI Z-Stack APSME_TCLKDevEntry_t:
    // [0..4]=txFrmCntr, [4..8]=rxFrmCntr, [8..16]=extAddr, [16]=keyAttributes, [17]=keyType, [18]=SeedShift_IcIndex
    let mut tclk = [0u8; 19];
    tclk[0..4].copy_from_slice(&tx_fc.to_le_bytes());
    tclk[4..8].copy_from_slice(&rx_fc.to_le_bytes());
    tclk[8..16].copy_from_slice(&dev_ieee.to_le_bytes());
    tclk[16] = 0x02; // verified
    tclk[17] = 0x01; // unique (seed-derived)
    tclk[18] = seed_shift;
    nv.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0, &tclk);

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp(&mut ncp, 1_000);

    let host = ncp.host().unwrap();
    let ext_le = dev_ieee.to_le_bytes();
    let mut expected_key = [0u8; 16];
    for j in 0..16 {
        expected_key[j] = seed[(j + usize::from(seed_shift)) % 16] ^ ext_le[j % 8];
    }
    assert!(host.has_verified_tclk(dev_ieee));
    assert_eq!(host.device_link_key(dev_ieee), expected_key);
    assert!(host.aps_frame_counter() >= tx_fc + SNAPSHOT_FC_SAFETY_JUMP);
    let rx_fcs = host.export_incoming_aps_frame_counters();
    assert!(rx_fcs.contains(&(dev_ieee, rx_fc)));
}

// ===========================================================================
// P1-1: SYS.SetTxPower returns ZnpStatus::Success (0x00)
// ===========================================================================

#[test]
fn p1_1_sys_set_tx_power_returns_success_and_forwards_clamped_power() {
    let mut ncp = new_formed_ncp(1_000);
    for req_dbm in [-20i8, 0, 5, 20, 25] {
        let rsps = send_znp(
            &mut ncp,
            &SysSetTxPowerReq { tx_power: req_dbm }.to_frame(),
            2_000,
        );
        assert_eq!(rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);
        let sp = ncp.drain_spinel_tx();
        let pwr = sp
            .iter()
            .filter_map(|f| decode_spinel_frame(f).ok())
            .find(|s| s.prop == Some(SpinelProp::PhyTxPower))
            .expect("PhyTxPower");
        assert_eq!(pwr.payload[0] as i8, req_dbm.clamp(-20, 20));
    }
}

// ===========================================================================
// P1-2: NV_APS_LINK_KEY_TABLE authOpt=0x01 & EX_ADDRMGR Security bit (0x02)
// ===========================================================================

#[test]
fn p1_2_aps_link_key_auth_opt_and_addrmgr_security_bit() {
    let mut ncp = new_formed_ncp(1_000);
    let router_ieee = 0x0015_8D00_0000_0001u64;
    let child_ieee = 0x0015_8D00_0000_0002u64;
    let keyless_ieee = 0x0015_8D00_0000_0003u64;

    {
        let host = ncp.host_mut().unwrap();
        host.import_backup_device(0x1111, router_ieee, Some([0xAA; 16]));
        host.import_backup_device(0x2222, child_ieee, Some([0xBB; 16]));
        host.mark_backup_end_device(0x2222, false);
        host.import_backup_device(0x3333, keyless_ieee, None);
    }

    // EX_ADDRMGR[0] = router with key -> 0x02 (Security only)
    // EX_ADDRMGR[1] = direct ED child with key -> 0x03 (Assoc | Security)
    // EX_ADDRMGR[2] = keyless router -> 0x02 (Security fallback; Assoc 0x01 only for direct ED children)
    for (sub_id, expected_type) in [(0u16, 0x02u8), (1u16, 0x03u8), (2u16, 0x02u8)] {
        let rsps = send_znp(
            &mut ncp,
            &SysNvReadReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_ADDRMGR,
                sub_id,
                offset: 0,
                len: 11,
            }
            .to_frame(),
            2_000,
        );
        let rd = SysNvReadRsp::decode(&rsps[0].payload).unwrap();
        assert_eq!(rd.value[0], expected_type, "EX_ADDRMGR[{sub_id}] type");
    }

    // NV_APS_LINK_KEY_TABLE active slots must have authOpt = 0x01 (AuthenticatedCBCK)
    let rsps = send_znp(
        &mut ncp,
        &SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_LEGACY_ZNP,
            sub_id: NV_APS_LINK_KEY_TABLE,
            offset: 0,
            len: 2 + 3 * 5,
        }
        .to_frame(),
        3_000,
    );
    let rd = SysNvReadRsp::decode(&rsps[0].payload).unwrap();
    assert_eq!(rd.value[2 + 4], 0x01, "slot 0 authOpt must be 0x01");
    assert_eq!(rd.value[2 + 5 + 4], 0x01, "slot 1 authOpt must be 0x01");
    assert_eq!(&rd.value[2 + 10..2 + 15], &[0xFE, 0xFF, 0xFF, 0xFF, 0x00]);
}

// ===========================================================================
// P1-3: Wildcard PANID (0xFFFF / 0x0000) resolves to valid 0x0001..=0xFFF7
// ===========================================================================

#[test]
fn p1_3_wildcard_pan_id_resolved_and_persisted() {
    for wildcard in [0xFFFFu16, 0x0000u16] {
        let mut nv = InMemoryNvStore::new();
        nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
        nv.set_osal(NV_PANID, &wildcard.to_le_bytes());
        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
        form_ncp(&mut ncp, 1_000);

        let formed_pan = ncp.host().unwrap().config().pan_id;
        assert!(
            (0x0001..=0xFFF7).contains(&formed_pan),
            "wildcard 0x{wildcard:04X} resolved to invalid PAN 0x{formed_pan:04X}"
        );
        assert_eq!(ncp.server().pan_id(), formed_pan);
        assert_eq!(
            ncp.server().nv().get_osal(NV_PANID).as_deref(),
            Some(&formed_pan.to_le_bytes()[..])
        );
        let nib = ncp.server().nv().get_osal(NV_NIB).unwrap();
        assert_eq!(&nib[33..35], &formed_pan.to_le_bytes());
    }
}

// ===========================================================================
// P1-4: UTIL.AssocGetWithAddress = 29 bytes (ctrl=0), ASSOC_FIND_DEVICE = 28 B
// ===========================================================================

#[test]
fn p1_4_assoc_get_with_address_29_bytes_and_find_device_28_bytes() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());
    let dev_ieee = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    server.register_device_addr(dev_ieee, 0x1234);

    // ASSOC_FIND_DEVICE stays 28 bytes (align_structs = False)
    let find_out = server.handle_frame(&UtilAssocFindDeviceReq { number: 0 }.to_frame());
    assert_eq!(find_out.responses[0].payload.len(), 28);
    assert_eq!(
        UtilAssocFindDeviceRsp::decode(&find_out.responses[0].payload)
            .unwrap()
            .short_addr,
        0x1234
    );

    // ASSOC_GET_WITH_ADDRESS is 29 bytes with trailing ctrl = 0x00
    let mut req_payload = Vec::with_capacity(10);
    req_payload.extend_from_slice(&dev_ieee);
    req_payload.extend_from_slice(&0x1234u16.to_le_bytes());
    let get_out = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Util,
        util_cmd::ASSOC_GET_WITH_ADDRESS,
        req_payload,
    ));
    assert_eq!(get_out.responses[0].payload.len(), 29);
    assert_eq!(get_out.responses[0].payload[28], 0x00);
    assert_eq!(
        UtilAssocFindDeviceRsp::decode(&get_out.responses[0].payload)
            .unwrap()
            .short_addr,
        0x1234
    );
}

// ===========================================================================
// P0-6 & P1-5: AF.DataRequestExt ep=0 uses PROFILE_ZDO & suppresses confirm;
//              non-ZDO Z2M traffic (including GP cluster 0x0021) is preserved
// ===========================================================================

#[test]
fn p0_6_and_p1_5_ep0_uses_profile_zdo_suppresses_confirm_and_preserves_z2m() {
    let mut ncp = new_formed_ncp(1_000);
    let remote_short = 0x3456u16;
    let remote_ieee = 0x0015_8D00_1111_2222u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(remote_short, remote_ieee, None);

    // 1. Remote unicast ZDO Bind_req (cluster 0x0021 – collides with CLUSTER_GREEN_POWER!)
    //    via AF.DataRequestExt with ep=0 -> MUST use PROFILE_ZDO and emit NO AF_DATA_CONFIRM!
    let mut dst_addr = [0u8; 8];
    dst_addr[0..2].copy_from_slice(&remote_short.to_le_bytes());
    let zdo_bind_req = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr,
        dst_endpoint: 0,
        dst_pan_id: 0,
        src_endpoint: 0,
        cluster_id: 0x0021, // ZDO Bind_req (same numeric ID as CLUSTER_GREEN_POWER)
        trans_id: 0x11,
        options: 0x10, // ACK_REQUEST
        radius: 30,
        data: vec![0x42, 0x01, 0x02, 0x03],
    };
    let rsps = send_znp(&mut ncp, &zdo_bind_req.to_frame(), 2_000);
    assert_eq!(rsps.len(), 1, "SRSP only, NO AF_DATA_CONFIRM for ep=0 ZDO");
    assert_eq!(rsps[0].cmd_type, MtCmdType::Srsp);
    assert_eq!(rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let sp = ncp.drain_spinel_tx();
    let (_, aps, payload) = sp
        .iter()
        .find_map(|f| extract_ota_aps(f, &TEST_NWK_KEY))
        .expect("OTA ZDO unicast frame");
    assert_eq!(aps.profile_id, Some(PROFILE_ZDO));
    assert_eq!(aps.src_endpoint, Some(0));
    assert_eq!(aps.dst_endpoint, Some(0));
    assert_eq!(aps.cluster_id, Some(0x0021));
    assert_eq!(payload, vec![0x42, 0x01, 0x02, 0x03]);

    // 2. Broadcast ZDO via AF.DataRequestExt with ep=0 -> PROFILE_ZDO, NO AF_DATA_CONFIRM.
    let mut bcast_addr = [0u8; 8];
    bcast_addr[0..2].copy_from_slice(&0xFFFCu16.to_le_bytes());
    let zdo_bcast = AfDataRequestExt {
        dst_addr_mode: 0x0F,
        dst_addr: bcast_addr,
        dst_endpoint: 0,
        dst_pan_id: 0,
        src_endpoint: 0,
        cluster_id: 0x0036,
        trans_id: 0x12,
        options: 0x00,
        radius: 30,
        data: vec![0x43, 60, 0x01],
    };
    let rsps_b = send_znp(&mut ncp, &zdo_bcast.to_frame(), 3_000);
    assert!(
        !rsps_b
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "NO AF_DATA_CONFIRM for ep=0 ZDO broadcast"
    );
    assert!(
        rsps_b
            .iter()
            .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND),
        "broadcast Mgmt_Permit_Joining_req (0x0036) must loop back locally and emit ZDO_PERMIT_JOIN_IND"
    );
    let sp_b = ncp.drain_spinel_tx();
    let (_, aps_b, _) = sp_b
        .iter()
        .find_map(|f| extract_ota_aps(f, &TEST_NWK_KEY))
        .expect("OTA ZDO broadcast frame");
    assert_eq!(aps_b.profile_id, Some(PROFILE_ZDO));

    // 3. Dual-client Z2M check: non-ZDO broadcast on ep=1 STILL emits AF_DATA_CONFIRM,
    //    and cluster 0x0021 from ep=1 STILL uses PROFILE_GP / ep=242!
    let gp_req = AfDataRequest {
        dst_addr: 0xFFFD,
        dst_endpoint: ENDPOINT_GREEN_POWER,
        src_endpoint: 1,
        cluster_id: CLUSTER_GREEN_POWER,
        trans_id: 0x22,
        options: 0x00,
        radius: 30,
        data: vec![0x11, 0x01, 0x02, 0x00],
    };
    let rsps_gp = send_znp(&mut ncp, &gp_req.to_frame(), 10_000_000);
    ncp.tick(10_100_000);
    assert!(
        rsps_gp.iter().any(|f| f.cmd_type == MtCmdType::Areq
            && f.subsys == MtSubsys::Af
            && f.cmd1 == af_cmd::DATA_CONFIRM),
        "Z2M non-ZDO broadcast MUST still receive AF_DATA_CONFIRM"
    );
    let confirm = AfDataConfirm::decode(
        &rsps_gp
            .iter()
            .find(|f| f.cmd1 == af_cmd::DATA_CONFIRM)
            .unwrap()
            .payload,
    )
    .unwrap();
    assert_eq!(confirm.endpoint, 1);
    assert_eq!(confirm.trans_id, 0x22);
    let sp_gp = ncp.drain_spinel_tx();
    let (_, aps_gp, _) = sp_gp
        .iter()
        .filter_map(|f| extract_ota_aps(f, &TEST_NWK_KEY))
        .find(|(_, aps, _)| aps.profile_id == Some(PROFILE_GP))
        .expect("OTA GP broadcast frame");
    assert_eq!(aps_gp.profile_id, Some(PROFILE_GP));
    assert_eq!(aps_gp.src_endpoint, Some(ENDPOINT_GREEN_POWER));
}

// ===========================================================================
// P0-7: Local coordinator 0x0000 ZDO requests via AF.DataRequestExt -> ZDO.MsgCbIncoming
// ===========================================================================

#[test]
fn p0_7_local_coord_zdo_via_af_data_request_ext_emits_zdo_msg_cb_incoming() {
    let mut ncp = new_formed_ncp(1_000);

    // Register EP 1 and wildcard ZDO callback (0xFFFF) just like zigpy-znp does.
    let _ = send_znp(
        &mut ncp,
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: PROFILE_HA,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0000, 0x0006],
            out_clusters: vec![0x0019],
        }
        .to_frame(),
        1_100,
    );
    let _ = send_znp(
        &mut ncp,
        &ZdoMsgCbRegisterReq { cluster_id: 0xFFFF }.to_frame(),
        1_200,
    );

    let send_local_zdo = |ncp: &mut ZigbeeNcp<InMemoryNvStore>, cluster_id: u16, data: Vec<u8>| {
        let req = AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [0u8; 8], // 0x0000
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 0,
            cluster_id,
            trans_id: 1,
            options: 0,
            radius: 30,
            data,
        };
        let rsps = send_znp(ncp, &req.to_frame(), 2_000);
        // Must have SRSP + ZDO_MSG_CB_INCOMING (and NO AF_DATA_CONFIRM!)
        assert!(
            !rsps
                .iter()
                .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
            "no AF_DATA_CONFIRM for local ZDO 0x{cluster_id:04X}"
        );
        let cb_frame = rsps
            .iter()
            .find(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Zdo
                    && f.cmd1 == zdo_cmd::MSG_CB_INCOMING
            })
            .unwrap_or_else(|| panic!("missing ZDO_MSG_CB_INCOMING for 0x{cluster_id:04X}"));
        ZdoMsgCbIncoming::decode(&cb_frame.payload).unwrap()
    };

    // Node_Desc (0x0002)
    let nd = send_local_zdo(&mut ncp, 0x0002, vec![0x11, 0x00, 0x00]);
    assert_eq!(nd.cluster_id, 0x8002);
    assert_eq!(nd.seq_num, 0x11);
    assert_eq!(nd.security_use, 0);
    assert_eq!(nd.data[0], ZnpStatus::Success.as_u8());
    assert_eq!(nd.data.len(), 16);

    // Power_Desc (0x0003)
    let pd = send_local_zdo(&mut ncp, 0x0003, vec![0x12, 0x00, 0x00]);
    assert_eq!(pd.cluster_id, 0x8003);
    assert_eq!(pd.seq_num, 0x12);
    assert_eq!(pd.data, vec![0x00, 0x00, 0x00, 0x10, 0xC1]);

    // Active_EP (0x0005)
    let ae = send_local_zdo(&mut ncp, 0x0005, vec![0x13, 0x00, 0x00]);
    assert_eq!(ae.cluster_id, 0x8005);
    assert_eq!(ae.seq_num, 0x13);
    assert_eq!(ae.data, vec![0x00, 0x00, 0x00, 1, 1]);

    // Simple_Desc (0x0004)
    let sd = send_local_zdo(&mut ncp, 0x0004, vec![0x14, 0x00, 0x00, 1]);
    assert_eq!(sd.cluster_id, 0x8004);
    assert_eq!(sd.seq_num, 0x14);
    assert_eq!(sd.data[0], 0x00);
    assert_eq!(sd.data[4], 1); // endpoint 1

    // Match_Desc (0x0006)
    let md = send_local_zdo(
        &mut ncp,
        0x0006,
        vec![0x15, 0x00, 0x00, 0x04, 0x01, 1, 0x06, 0x00, 0],
    );
    assert_eq!(md.cluster_id, 0x8006);
    assert_eq!(md.seq_num, 0x15);
    assert_eq!(md.data, vec![0x00, 0x00, 0x00, 1, 1]);

    // NWK_Addr (0x0000) & IEEE_Addr (0x0001)
    let mut nwk_req = vec![0x16];
    nwk_req.extend_from_slice(&COORD_IEEE.to_le_bytes());
    nwk_req.extend_from_slice(&[0x00, 0x00]);
    let na = send_local_zdo(&mut ncp, 0x0000, nwk_req);
    assert_eq!(na.cluster_id, 0x8000);
    assert_eq!(na.seq_num, 0x16);
    assert_eq!(na.data[0], 0x00);
    assert_eq!(&na.data[1..9], &COORD_IEEE.to_le_bytes());
    assert_eq!(&na.data[9..11], &0x0000u16.to_le_bytes());

    let ia = send_local_zdo(&mut ncp, 0x0001, vec![0x17, 0x00, 0x00, 0x00, 0x00]);
    assert_eq!(ia.cluster_id, 0x8001);
    assert_eq!(ia.seq_num, 0x17);
    assert_eq!(&ia.data[1..9], &COORD_IEEE.to_le_bytes());

    // Bind (0x0021) / Unbind (0x0022) -> 0x84 NOT_SUPPORTED
    assert_eq!(
        send_local_zdo(&mut ncp, 0x0021, vec![0x18]).data,
        vec![0x84]
    );
    assert_eq!(
        send_local_zdo(&mut ncp, 0x0022, vec![0x19]).data,
        vec![0x84]
    );

    // Mgmt_Lqi (0x0031), Mgmt_Rtg (0x0032), Mgmt_Bind (0x0033)
    assert_eq!(
        send_local_zdo(&mut ncp, 0x0031, vec![0x1A, 0x00]).data[0],
        0x00
    );
    assert_eq!(
        send_local_zdo(&mut ncp, 0x0032, vec![0x1B, 0x00]).data[0],
        0x00
    );
    assert_eq!(
        send_local_zdo(&mut ncp, 0x0033, vec![0x1C, 0x00]).data,
        vec![0x00, 0x00, 0x00, 0x00]
    );

    // Mgmt_Leave (0x0034) for unknown device -> 0x81 DEVICE_NOT_FOUND
    let mut leave_req = vec![0x1D];
    leave_req.extend_from_slice(&0x0015_8D00_DEAD_BEEFu64.to_le_bytes());
    leave_req.push(0x00);
    assert_eq!(send_local_zdo(&mut ncp, 0x0034, leave_req).data, vec![0x81]);

    // Mgmt_Permit_Joining (0x0036) loopback -> answers locally with ZERO OTA TX!
    let _ = ncp.drain_spinel_tx();
    let pj = send_local_zdo(&mut ncp, 0x0036, vec![0x1E, 60, 0x01]);
    assert_eq!(pj.cluster_id, 0x8036);
    assert_eq!(pj.seq_num, 0x1E);
    assert_eq!(pj.data, vec![0x00]);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "local Mgmt_Permit_Joining(0x0000) must NOT emit duplicate OTA TX"
    );
}

// ===========================================================================
// P1-6: ZDO.MsgCbIncoming security_use reflects actual aps.security (0 for NWK-only)
// ===========================================================================

#[test]
fn p1_6_zdo_msg_cb_incoming_security_use_reflects_aps_security() {
    let mut ncp = new_formed_ncp(1_000);
    let _ = send_znp(
        &mut ncp,
        &ZdoMsgCbRegisterReq { cluster_id: 0x8005 }.to_frame(),
        1_100,
    );
    let remote_short = 0x4567u16;
    let remote_ieee = 0x0015_8D00_3333_4444u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(remote_short, remote_ieee, None);

    // Craft an incoming NWK-encrypted (APS security=false) ZDO Active_EP_rsp (0x8005).
    let nwk = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: remote_short,
        radius: 29,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(10, remote_ieee, 0);
    let aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false, // APS security = 0!
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(0),
        group_id: None,
        cluster_id: Some(0x8005),
        profile_id: Some(PROFILE_ZDO),
        src_endpoint: Some(0),
        aps_counter: 7,
        ext_hdr: None,
    };
    let mut aps_buf = [0u8; 16];
    let aps_len = aps.try_encode_into(&mut aps_buf).unwrap();
    let mut pt = Vec::new();
    pt.extend_from_slice(&aps_buf[..aps_len]);
    pt.extend_from_slice(&[0x55, 0x00, 0x67, 0x45, 0x01, 0x01]); // tsn=0x55, status=0, nwk=0x4567, cnt=1, ep=1

    let nwk_frame = encrypt_nwk_frame(&nwk, &aux, &pt, &TEST_NWK_KEY).unwrap();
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
        dst_pan_id: Some(ncp.server().pan_id()),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(remote_short),
        aux_security: None,
        header_ies: &[],
        payload: &nwk_frame,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&builder, &mut psdu).unwrap();
    let mut sp_buf = [0u8; MAX_PSDU_LEN + 32];
    let sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        },
        &mut sp_buf,
    )
    .unwrap();
    ncp.feed_spinel_frame(&sp_buf[..sp_len], 5_000).unwrap();
    let znp_inds = decode_znp(&ncp.drain_znp_tx());
    let cb = znp_inds
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
        .expect("ZDO_MSG_CB_INCOMING");
    let decoded = ZdoMsgCbIncoming::decode(&cb.payload).unwrap();
    assert_eq!(decoded.cluster_id, 0x8005);
    assert_eq!(decoded.seq_num, 0x55);
    assert_eq!(
        decoded.security_use, 0,
        "NWK-only ZDO response must report security_use=0"
    );
}

// ===========================================================================
// P1-7: AF.IncomingMsgExt includes 3-byte trailer (MacSrcAddr + MsgResultRadius)
// ===========================================================================

#[test]
fn p1_7_af_incoming_msg_ext_includes_3_byte_trailer() {
    let msg = AfIncomingMsgExt {
        group_id: 0x0000,
        cluster_id: 0x1000,
        src_addr_mode: 0x03,
        src_addr: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        src_endpoint: 0xFE,
        src_pan_id: 0xABCD,
        dst_endpoint: 12,
        was_broadcast: 1,
        link_quality: 200,
        security_use: 0,
        timestamp: 0x1234_5678,
        trans_seq_num: 3,
        data: vec![0xAA, 0xBB, 0xCC],
        mac_src_addr: Some(0xFFFE),
        msg_result_radius: Some(0),
    };
    let frame = msg.to_frame();
    assert_eq!(frame.payload.len(), 27 + 3 + 3);
    assert_eq!(&frame.payload[30..32], &0xFFFEu16.to_le_bytes());
    assert_eq!(frame.payload[32], 0);
    let decoded = AfIncomingMsgExt::decode(&frame.payload).unwrap();
    assert_eq!(decoded, msg);
}

// ===========================================================================
// P0-8: Groupcast (DstAddrMode=0x01) with dst_endpoint=0 is NOT ZDO:
//       MUST transmit OTA with PROFILE_HA (0x0104) and emit AF.DataConfirm
// ===========================================================================

#[test]
fn p0_8_groupcast_with_dst_ep_0_uses_profile_ha_and_emits_data_confirm() {
    let mut ncp = new_formed_ncp(1_000);
    let _ = send_znp(
        &mut ncp,
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: PROFILE_HA,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0000, 0x0006, 0x0008],
            out_clusters: vec![0x0006, 0x0008],
        }
        .to_frame(),
        1_100,
    );
    let _ = ncp.drain_spinel_tx();

    let group_id = 0x0002u16;
    let mut dst_addr = [0u8; 8];
    dst_addr[0..2].copy_from_slice(&group_id.to_le_bytes());

    let group_req = AfDataRequestExt {
        dst_addr_mode: 0x01, // AddrMode.Group
        dst_addr,
        dst_endpoint: 0, // zigpy-znp sends dst_ep or 0 for groupcasts
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: 0x0006, // OnOff
        trans_id: 0x33,
        options: 0x00,
        radius: 30,
        data: vec![0x01, 0x05, 0x01], // ZCL OnOff On
    };
    let rsps = send_znp(&mut ncp, &group_req.to_frame(), 2_000);

    // Must return SRSP(SUCCESS) AND AF.DataConfirm(status=0, ep=1, trans_id=0x33)
    assert!(
        rsps.iter().any(|f| f.cmd_type == MtCmdType::Srsp
            && f.subsys == MtSubsys::Af
            && f.payload == vec![ZnpStatus::Success.as_u8()]),
        "missing AF.DataRequestExt SRSP(SUCCESS)"
    );
    let confirm_frame = rsps
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
        })
        .expect("groupcast MUST emit AF.DataConfirm");
    let confirm = AfDataConfirm::decode(&confirm_frame.payload).unwrap();
    assert_eq!(confirm.status, ZnpStatus::Success.as_u8());
    assert_eq!(confirm.endpoint, 1);
    assert_eq!(confirm.trans_id, 0x33);

    // OTA APS frame must use PROFILE_HA (0x0104), Group delivery mode, and group_id
    let sp = ncp.drain_spinel_tx();
    let (_, aps, payload) = sp
        .iter()
        .find_map(|f| extract_ota_aps(f, &TEST_NWK_KEY))
        .expect("OTA groupcast frame");
    assert_eq!(
        aps.profile_id,
        Some(PROFILE_HA),
        "groupcast MUST use PROFILE_HA (0x0104), not PROFILE_ZDO"
    );
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Group);
    assert_eq!(aps.group_id, Some(group_id));
    assert_eq!(aps.src_endpoint, Some(1));
    assert_eq!(aps.cluster_id, Some(0x0006));
    assert_eq!(payload, vec![0x01, 0x05, 0x01]);
}
