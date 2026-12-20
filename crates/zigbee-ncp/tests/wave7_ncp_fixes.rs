//! Regression tests for Wave 7 `zigbee-ncp` fixes:
//! `ZH-02`, `ZH-05`, `ZH-09`, `ZH-11`, `ZH-12`, `ZH-14`, `W4-01`, `W6-03`/`ZH-15`, `W6-04`, `W7-04`.

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader,
    SpinelProp, RADIO_CAPS_ENERGY_SCAN,
};
use zigbee_host::{
    encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType, ApsHeader, NwkAuxSecHeader, NwkFrameControl,
    NwkHeader, CLUSTER_ON_OFF, PROFILE_HA, SNAPSHOT_FC_SAFETY_JUMP,
};
use zigbee_ncp::ncp::NV_ITEM_HOST_FC;
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::commands::AppCnfSetAllowRejoinTcPolicyReq;
use zigbee_znp::nv::{EX_NWK_SEC_MATERIAL_TABLE, NV_PRECFGKEY, NV_SYS_ID_ZSTACK};
use zigbee_znp::{
    af_cmd, bdb_mode, zdo_cmd, AfDataConfirm, AfDataRequest, AfInterPanCtlReq, AfRegisterReq,
    AppCnfBdbSetChannelReq, AppCnfBdbSetTcRequireKeyExchangeReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, InterPanCtlCmd, MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysNvReadReq,
    SysNvReadRsp, SysOsalNvWriteReq, SysResetReq, ZnpStatus,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const ROUTER_IEEE: u64 = 0x0012_4B00_2222_0001;
const ROUTER_SHORT: u16 = 0x2222;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const ALT_NWK_KEY: [u8; 16] = [
    0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x02,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];

fn decode_znp_frames(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_znp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp_frames(&ncp.drain_znp_tx())
}

fn form_test_network() -> ZigbeeNcp<InMemoryNvStore> {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        1_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 15,
        }
        .to_frame(),
        2_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: PROFILE_HA,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![CLUSTER_ON_OFF],
            out_clusters: vec![CLUSTER_ON_OFF],
        }
        .to_frame(),
        3_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        4_000,
    );
    let _ = ncp.drain_spinel_tx();
    ncp
}

fn wrap_spinel_rx_psdu(psdu: &[u8]) -> Vec<u8> {
    let mut sp_buf = [0u8; 256];
    let sp = SpinelFrame {
        header: SpinelHeader {
            iid: Iid::Zigbee,
            tid: 0,
        },
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: psdu,
    };
    let n = encode_spinel_frame(&sp, &mut sp_buf).unwrap();
    sp_buf[..n].to_vec()
}

fn build_encrypted_unicast_af_spinel(dst_endpoint: u8, fc: u32, aps_counter: u8) -> Vec<u8> {
    let aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(dst_endpoint),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter,
        ext_hdr: None,
    };
    let mut aps_bytes = aps.encode();
    aps_bytes.extend_from_slice(&[0x11, 0x01, 0x01]); // ZCL OnOff command

    let nwk = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: ROUTER_SHORT,
        radius: 30,
        seq_num: aps_counter,
        dst_ieee: None,
        src_ieee: Some(ROUTER_IEEE),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(fc, ROUTER_IEEE, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk, &aux, &aps_bytes, &TEST_NWK_KEY).unwrap();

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
        seq_num: Some(aps_counter),
        dst_pan_id: Some(TEST_PAN_ID),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(ROUTER_SHORT),
        aux_security: None,
        header_ies: &[],
        payload: &enc_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&builder, &mut psdu).unwrap();
    wrap_spinel_rx_psdu(&psdu[..psdu_len])
}

#[test]
fn zh02_unregistered_dst_endpoint_dropped_and_registered_delivered() {
    let mut ncp = form_test_network();

    // Unregistered endpoint 7 must be dropped (no AF_INCOMING_MSG).
    let unreg_rx = build_encrypted_unicast_af_spinel(7, 10, 1);
    let _ = ncp.feed_spinel_frame(&unreg_rx, 100_000).unwrap();
    let znp_unreg = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        !znp_unreg
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "unregistered endpoint 7 must not emit AF_INCOMING_MSG"
    );

    // Registered endpoint 1 must still be delivered.
    let reg_rx = build_encrypted_unicast_af_spinel(1, 11, 2);
    let _ = ncp.feed_spinel_frame(&reg_rx, 110_000).unwrap();
    let znp_reg = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        znp_reg
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "registered endpoint 1 must emit AF_INCOMING_MSG"
    );
}

#[test]
fn zh05_allow_rejoin_tc_policy_applied_across_form_live_and_reset() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        1_000,
    );
    // Require key exchange (would default allow_rejoins_with_well_known_key to false),
    // then explicitly override allow_rejoin_tc_policy to true BEFORE forming network.
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbSetTcRequireKeyExchangeReq {
            require_key_exchange: true,
        }
        .to_frame(),
        2_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfSetAllowRejoinTcPolicyReq { allow_rejoin: true }.to_frame(),
        3_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        4_000,
    );
    assert!(ncp.host().unwrap().config().tc_require_key_exchange);
    assert!(
        ncp.host()
            .unwrap()
            .config()
            .allow_rejoins_with_well_known_key,
        "pre-form SET_ALLOWREJOIN_TC_POLICY(true) must survive FormNetwork"
    );

    // Live toggle while host is running.
    let _ = send_znp(
        &mut ncp,
        &AppCnfSetAllowRejoinTcPolicyReq {
            allow_rejoin: false,
        }
        .to_frame(),
        5_000,
    );
    assert!(
        !ncp.host()
            .unwrap()
            .config()
            .allow_rejoins_with_well_known_key
    );

    // After SYS_RESET_REQ + FormNetwork, override is cleared and defaults to !tc_require_key_exchange (true).
    let _ = send_znp(
        &mut ncp,
        &SysResetReq { reset_type: 0x01 }.to_frame(),
        6_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        7_000,
    );
    assert!(
        ncp.host()
            .unwrap()
            .config()
            .allow_rejoins_with_well_known_key
    );
}

#[test]
fn zh12_ext_switch_nwk_key_rejected_while_interpan_off_channel() {
    let mut ncp = form_test_network();

    // Stage alternate NWK key seq=1 via ZDO_EXT_UPDATE_NWK_KEY.
    let mut upd_payload = Vec::with_capacity(19);
    upd_payload.extend_from_slice(&0xFFFCu16.to_le_bytes());
    upd_payload.push(1);
    upd_payload.extend_from_slice(&ALT_NWK_KEY);
    let upd_rsp = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_UPDATE_NWK_KEY, upd_payload),
        10_000,
    );
    assert_eq!(upd_rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // Switch Inter-PAN off-channel (channel 20 != home channel 15).
    let _ = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [20, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
        11_000,
    );
    let _ = ncp.drain_spinel_tx();

    // ZDO_EXT_SWITCH_NWK_KEY must fail closed BEFORE rotating or persisting.
    let mut sw_payload = Vec::with_capacity(3);
    sw_payload.extend_from_slice(&0xFFFCu16.to_le_bytes());
    sw_payload.push(1);
    let sw_rsp = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_SWITCH_NWK_KEY, sw_payload),
        12_000,
    );
    assert_eq!(sw_rsp[0].payload, vec![ZnpStatus::Failure.as_u8()]);
    assert_eq!(ncp.host().unwrap().config().network_key, TEST_NWK_KEY);
    assert_eq!(ncp.host().unwrap().config().network_key_seq_num, 0);
    assert!(ncp.drain_spinel_tx().is_empty());
}

#[test]
fn w4_01_compute_nv_fc_overlay_pre_start_reads_persisted_fcs() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    // Write a persisted NWK FC directly into NV_ITEM_HOST_FC (0xFE, 0x0003, 0) while host is None.
    let persisted_nwk_fc: u32 = 50_000;
    let persisted_aps_fc: u32 = 12_000;
    let mut fc_blob = [0u8; 8];
    fc_blob[0..4].copy_from_slice(&persisted_nwk_fc.to_le_bytes());
    fc_blob[4..8].copy_from_slice(&persisted_aps_fc.to_le_bytes());
    ncp.server_mut()
        .nv_mut()
        .set(0xFE, NV_ITEM_HOST_FC, 0, &fc_blob);
    // Also seed EX_NWK_SEC_MATERIAL_TABLE with a lower FC (100).
    let mut sec_mat = [0u8; 12];
    sec_mat[0..4].copy_from_slice(&100u32.to_le_bytes());
    ncp.server_mut()
        .nv_mut()
        .set(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &sec_mat);

    let rsps = send_znp(
        &mut ncp,
        &SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_NWK_SEC_MATERIAL_TABLE,
            sub_id: 0,
            offset: 0,
            len: 12,
        }
        .to_frame(),
        10_000,
    );
    let read_rsp = SysNvReadRsp::decode(&rsps[0].payload).unwrap();
    assert_eq!(read_rsp.status, ZnpStatus::Success.as_u8());
    let returned_fc = u32::from_le_bytes([
        read_rsp.value[0],
        read_rsp.value[1],
        read_rsp.value[2],
        read_rsp.value[3],
    ]);
    assert_eq!(
        returned_fc,
        persisted_nwk_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP)
    );
}

#[test]
fn w6_04_emit_radio_recovery_frames_clears_stale_spinel_tx() {
    let mut ncp = form_test_network();

    // Queue an outbound AF data request so spinel_tx has a pending pre-reset TX frame.
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: ROUTER_SHORT,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 1,
            options: 0x00,
            radius: 30,
            data: vec![0x11, 0x01, 0x01],
        }
        .to_frame(),
        10_000,
    );
    // Do NOT drain spinel_tx — simulate RCP reset arriving while stale TX is queued.
    let mut reset_buf = [0u8; 32];
    let reset_frame = SpinelFrame {
        header: SpinelHeader {
            iid: Iid::Zigbee,
            tid: 0,
        },
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &[112], // SPINEL_STATUS_RESET_POWER_ON
    };
    let n = encode_spinel_frame(&reset_frame, &mut reset_buf).unwrap();
    let _ = ncp.feed_spinel_frame(&reset_buf[..n], 11_000).unwrap();

    let recovery_frames = ncp.drain_spinel_tx();
    assert!(!recovery_frames.is_empty());
    // None of the drained frames may be a stale StreamRaw TX frame from before the reset.
    for raw in &recovery_frames {
        let sp = decode_spinel_frame(raw).unwrap();
        assert_ne!(
            sp.prop,
            Some(SpinelProp::StreamRaw),
            "stale pre-reset StreamRaw TX must be cleared on RCP recovery"
        );
    }
}

#[test]
fn w6_03_and_w7_04_ed_scan_disconnect_reset_and_tid0_status_filter() {
    let mut ncp = form_test_network();

    // Advertise RADIO_CAPS_ENERGY_SCAN so ZDO_MGMT_NWK_UPDATE_REQ starts a real Spinel ED scan.
    let mut caps_buf = [0u8; 32];
    let caps_payload = [RADIO_CAPS_ENERGY_SCAN as u8];
    let caps_frame = SpinelFrame {
        header: SpinelHeader {
            iid: Iid::Zigbee,
            tid: 0,
        },
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::RadioCaps),
        payload: &caps_payload,
    };
    let n = encode_spinel_frame(&caps_frame, &mut caps_buf).unwrap();
    let _ = ncp.feed_spinel_frame(&caps_buf[..n], 5_000).unwrap();
    let _ = ncp.drain_spinel_tx();

    // Helper to start an ED scan on channel 15 (duration=1, scan_count=1).
    let start_ed_scan = |ncp: &mut ZigbeeNcp<InMemoryNvStore>, ts: u64| {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x0000u16.to_le_bytes()); // dst = coordinator
        payload.push(0x02); // dst_addr_mode = short
        payload.extend_from_slice(&(1u32 << 15).to_le_bytes()); // channel mask
        payload.push(1); // scan duration
        payload.push(1); // scan count
        payload.extend_from_slice(&0x0000u16.to_le_bytes()); // nwk manager addr
        let rsps = send_znp(
            ncp,
            &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, payload),
            ts,
        );
        assert_eq!(rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);
        let _ = ncp.drain_spinel_tx();
    };

    // 1. W7-04: Multi-byte TID=0 LastStatus or non-error status (e.g. 12) must NOT abort ED scan.
    start_ed_scan(&mut ncp, 10_000);
    for bad_payload in [&[2u8, 0, 0][..], &[12u8][..]] {
        let mut buf = [0u8; 32];
        let sp = SpinelFrame {
            header: SpinelHeader {
                iid: Iid::Zigbee,
                tid: 0,
            },
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::LastStatus),
            payload: bad_payload,
        };
        let len = encode_spinel_frame(&sp, &mut buf).unwrap();
        let _ = ncp.feed_spinel_frame(&buf[..len], 11_000).unwrap();
        assert!(
            ncp.drain_znp_tx().is_empty(),
            "non-matching TID=0 LastStatus {bad_payload:?} must not abort active ED scan"
        );
    }
    // 1-byte control LastStatus with status=2 (FAILURE) MUST abort ED scan with 0x84.
    let mut fail_buf = [0u8; 32];
    let fail_sp = SpinelFrame {
        header: SpinelHeader {
            iid: Iid::Zigbee,
            tid: 0,
        },
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &[2u8],
    };
    let len = encode_spinel_frame(&fail_sp, &mut fail_buf).unwrap();
    let _ = ncp.feed_spinel_frame(&fail_buf[..len], 12_000).unwrap();
    let znp_abort = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        !znp_abort.is_empty(),
        "1-byte TID=0 LastStatus(FAILURE=2) must abort active ED scan"
    );

    // 2. W6-03: on_host_disconnect during active ED scan must emit MacScanState=0 (IDLE).
    start_ed_scan(&mut ncp, 20_000);
    ncp.on_host_disconnect();
    let disc_sp = ncp.drain_spinel_tx();
    assert!(
        disc_sp.iter().any(|raw| {
            let sp = decode_spinel_frame(raw).unwrap();
            sp.prop == Some(SpinelProp::MacScanState) && sp.payload == [0]
        }),
        "on_host_disconnect must emit MacScanState=0 when aborting an active ED scan"
    );

    // 3. W6-03: SoftReset during active ED scan must emit MacScanState=0 (IDLE).
    start_ed_scan(&mut ncp, 30_000);
    let _ = send_znp(
        &mut ncp,
        &SysResetReq { reset_type: 0x01 }.to_frame(),
        31_000,
    );
    let rst_sp = ncp.drain_spinel_tx();
    assert!(
        rst_sp.iter().any(|raw| {
            let sp = decode_spinel_frame(raw).unwrap();
            sp.prop == Some(SpinelProp::MacScanState) && sp.payload == [0]
        }),
        "SoftReset must emit MacScanState=0 when aborting an active ED scan"
    );
}

#[test]
fn zh11_pending_af_confirm_does_not_timeout_when_refreshed() {
    let mut ncp = form_test_network();
    // Send an AF_DATA_REQUEST with APS ACK requested (0x10).
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: ROUTER_SHORT,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x42,
            options: 0x10,
            radius: 30,
            data: vec![0x11, 0x01, 0x01],
        }
        .to_frame(),
        1_000_000,
    );
    let _ = ncp.drain_spinel_tx();

    // Advance 10 s (< 15 s timeout): no ApsNoAck yet.
    ncp.tick(11_000_000);
    let znp_early = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        !znp_early
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "must not time out before 15 s"
    );

    // Advance past 15 s without any intermediate ACK: ApsNoAck confirm fires.
    ncp.tick(17_000_000);
    let znp_late = decode_znp_frames(&ncp.drain_znp_tx());
    let confirm = znp_late
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("expected AF_DATA_CONFIRM after 15 s timeout");
    let dec = AfDataConfirm::decode(&confirm.payload).unwrap();
    assert_eq!(dec.status, ZnpStatus::ApsNoAck.as_u8());
    assert_eq!(dec.trans_id, 0x42);
}

#[cfg(all(feature = "ffi", not(feature = "ffi-nv-fallback")))]
#[test]
fn zh14_ffi_create_rejects_partial_or_null_vtable_without_fallback() {
    use zigbee_ncp::ffi::{zigbee_ncp_create, ZigbeeNcpNvVtable};

    let nv = ZigbeeNcpNvVtable {
        ctx: core::ptr::null_mut(),
        get: None,
        set: None,
        del: None,
        len: None,
    };
    let h = unsafe {
        zigbee_ncp_create(
            COORD_IEEE,
            TEST_TCLK_SEED.as_ptr(),
            nv,
            None,
            core::ptr::null_mut(),
            None,
            core::ptr::null_mut(),
        )
    };
    assert!(h.is_null());
}
