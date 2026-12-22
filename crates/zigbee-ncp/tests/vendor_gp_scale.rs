// SPDX-License-Identifier: MIT OR Apache-2.0

//! Vendor-specific & scale regression tests for Zigbee Green Power (`14-0563`):
//! 1. EnOcean PTM 215Z / Friends of Hue re-commissioning: unsecured `0xE0` and `0xE3` are
//!    allowed while GP Proxy Commissioning Mode is active, while operational commands (`0x10`)
//!    remain strictly blocked against `SecLevel = 0` downgrade.
//! 2. `KeyType = 3` (Zigbee NWK key derived GP group key) fallback in `handle_green_power_rx_event`
//!    and automatic derivation in `sniff_zcl_gp_pairing` when `GPDsecurityKeyPresent = 0`.
//! 3. 32-slot `gp_keys` + `gp_replay` coherent eviction: prefers evicting shared-key entries
//!    before individual-key entries and removes the evicted `GpKeyId` from `gp_replay` so
//!    `gp_keys` and `gp_replay` never desync into a `ReplayDetected` deadlock.
//! 4. `MT_GP` (`GP_SEC_RSP` < 34 B, `GP_DATA_REQ` < 23 B) truncated payload guard.

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::green_power::derive_gp_nwk_group_key;
use zigbee_host::{
    encode_gp_frame_into, encrypt_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType,
    GpSecurityLevel, CLUSTER_GREEN_POWER, ENDPOINT_GREEN_POWER,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, AfDataRequest, AfIncomingMsg, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys,
    NvStore, SysOsalNvWriteReq, ZnpStatus, NV_PANID, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const TEST_NWK_KEY: [u8; 16] = [
    0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
];

fn decode_znp(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_znp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp(&ncp.drain_znp_tx())
}

fn form_network(ncp: &mut ZigbeeNcp<InMemoryNvStore>, base_us: u64) {
    let _ = send_znp(
        ncp,
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame(),
        base_us,
    );
    let _ = send_znp(
        ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        base_us + 1_000,
    );
    let _ = send_znp(
        ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame(),
        base_us + 2_000,
    );
    let _ = send_znp(
        ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        base_us + 3_000,
    );
    ncp.tick(base_us + 4_000);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    assert!(ncp.host().is_some());
}

fn wrap_gp_mac_spinel(gp_nwk: &[u8], mac_seq: u8) -> Vec<u8> {
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::None,
        },
        seq_num: Some(mac_seq),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: gp_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&builder, &mut psdu).unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut out = vec![0u8; psdu_len + 16];
    let len = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(len);
    out
}

fn drain_gp_af_incoming(ncp: &mut ZigbeeNcp<InMemoryNvStore>) -> Vec<AfIncomingMsg> {
    decode_znp(&ncp.drain_znp_tx())
        .into_iter()
        .filter(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG
        })
        .map(|f| AfIncomingMsg::decode(&f.payload).unwrap())
        .filter(|m| m.dst_endpoint == ENDPOINT_GREEN_POWER && m.cluster_id == CLUSTER_GREEN_POWER)
        .collect()
}

fn send_gp_proxy_commissioning_mode(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    enter: bool,
    window_secs: Option<u16>,
    now_us: u64,
) {
    let mut zcl = Vec::new();
    zcl.push(0x19); // Cluster-specific | Server-to-Client | DisableDefaultResponse
    zcl.push(0x01); // TSN
    zcl.push(0x02); // GP Proxy Commissioning Mode
    let mut options = u8::from(enter);
    if window_secs.is_some() {
        options |= 0x02;
    }
    zcl.push(options);
    if let Some(w) = window_secs {
        zcl.extend_from_slice(&w.to_le_bytes());
    }
    let _ = send_znp(
        ncp,
        &AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: ENDPOINT_GREEN_POWER,
            src_endpoint: ENDPOINT_GREEN_POWER,
            cluster_id: CLUSTER_GREEN_POWER,
            trans_id: 0x01,
            options: 0x00,
            radius: 30,
            data: zcl,
        }
        .to_frame(),
        now_us,
    );
    let _ = ncp.drain_spinel_tx();
}

fn provision_gp_key_via_sec_rsp(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    src_id: u32,
    sec_level: u8,
    sec_key_type: u8,
    key: &[u8; 16],
    now_us: u64,
) {
    let mut sec_rsp = vec![0u8; 34];
    sec_rsp[0] = 0x00; // GP_SEC_RSP_MATCH
    sec_rsp[2] = 0x00; // AppId::SrcId
    sec_rsp[3..7].copy_from_slice(&src_id.to_le_bytes());
    sec_rsp[16] = sec_level;
    sec_rsp[17] = sec_key_type;
    sec_rsp[18..34].copy_from_slice(key);
    let rsp = send_znp(
        ncp,
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp),
        now_us,
    );
    assert_eq!(rsp.len(), 1);
    assert_eq!(rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
}

fn make_sec_src_id_gpdf(
    src_id: u32,
    sec_level: GpSecurityLevel,
    security_key: bool,
    fc: u32,
    cmd_id: u8,
    key: &[u8; 16],
    mac_seq: u8,
) -> Vec<u8> {
    let f = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: sec_level,
        security_key,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(fc),
        command_id: cmd_id,
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut buf = [0u8; 64];
    let len = encrypt_gp_frame_into(&f, key, &mut buf).unwrap();
    wrap_gp_mac_spinel(&buf[..len], mac_seq)
}

fn make_unsec_src_id_gpdf(src_id: u32, cmd_id: u8, payload: &[u8], mac_seq: u8) -> Vec<u8> {
    let f = GpFrame {
        nwk_fcf: 0x0C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::NoSecurity,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        command_id: cmd_id,
        command_payload: payload,
        mic: None,
        payload_offset: 0,
    };
    let mut buf = [0u8; 64];
    let len = encode_gp_frame_into(&f, &mut buf).unwrap();
    wrap_gp_mac_spinel(&buf[..len], mac_seq)
}

/// EnOcean PTM 215Z / Friends of Hue re-commissioning:
/// When a previously paired PTM 215Z (present in both `gp_keys` and `gp_replay`) sends an
/// unsecured Commissioning (`0xE0`) or Channel Request (`0xE3`) while GP Proxy Commissioning Mode
/// is active, it MUST be forwarded as `GP_COMMISSIONING_NOTIFICATION` (`0x04`). Meanwhile,
/// unsecured operational commands (`0x10` Recall Scene 0) from the same paired PTM 215Z MUST
/// remain strictly blocked (both inside and outside commissioning mode).
#[test]
fn ptm_215z_recommissioning_allows_0xe0_and_0xe3_while_blocking_operational_seclevel0() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x5A; 32]));
    form_network(&mut ncp, 10_000);

    let ptm_src_id = 0x0152_4321u32;
    let ptm_key = [0x42u8; 16];
    provision_gp_key_via_sec_rsp(&mut ncp, ptm_src_id, 2, 4, &ptm_key, 20_000);

    // Send one valid SecLevel 2 operational frame (0x10 Recall Scene 0) so gp_replay also tracks it.
    let op_sec = make_sec_src_id_gpdf(
        ptm_src_id,
        GpSecurityLevel::Full4ByteFc4ByteMic,
        true,
        1,
        0x10,
        &ptm_key,
        1,
    );
    ncp.feed_spinel_frame(&op_sec, 30_000).unwrap();
    let notifs = drain_gp_af_incoming(&mut ncp);
    assert_eq!(notifs.len(), 1);
    assert_eq!(notifs[0].data[2], 0x00); // GP Notification

    // Outside commissioning mode: unsecured 0xE0, 0xE3, and 0x10 are ALL dropped.
    let unsec_e0 = make_unsec_src_id_gpdf(ptm_src_id, 0xE0, &[0x02, 0x00], 2);
    let unsec_e3 = make_unsec_src_id_gpdf(ptm_src_id, 0xE3, &[0x44], 3);
    let unsec_10 = make_unsec_src_id_gpdf(ptm_src_id, 0x10, &[], 4);
    ncp.feed_spinel_frame(&unsec_e0, 40_000).unwrap();
    ncp.feed_spinel_frame(&unsec_e3, 41_000).unwrap();
    ncp.feed_spinel_frame(&unsec_10, 42_000).unwrap();
    assert!(
        drain_gp_af_incoming(&mut ncp).is_empty(),
        "outside commissioning mode, all unsecured GPDFs from paired PTM 215Z must be dropped"
    );

    // Enter GP Proxy Commissioning Mode (180 s).
    send_gp_proxy_commissioning_mode(&mut ncp, true, Some(180), 50_000);

    // Unsecured 0xE0 (Commissioning) MUST pass through as GP Commissioning Notification (0x04).
    let unsec_e0_comm = make_unsec_src_id_gpdf(ptm_src_id, 0xE0, &[0x02, 0x00], 5);
    ncp.feed_spinel_frame(&unsec_e0_comm, 60_000).unwrap();
    let n_e0 = drain_gp_af_incoming(&mut ncp);
    assert_eq!(
        n_e0.len(),
        1,
        "paired PTM 215Z unsecured 0xE0 must be allowed during commissioning mode"
    );
    assert_eq!(n_e0[0].data[2], 0x04); // GP Commissioning Notification

    // Unsecured 0xE3 (Channel Request) MUST pass through as GP Commissioning Notification (0x04).
    let unsec_e3_comm = make_unsec_src_id_gpdf(ptm_src_id, 0xE3, &[0x44], 6);
    ncp.feed_spinel_frame(&unsec_e3_comm, 70_000).unwrap();
    let n_e3 = drain_gp_af_incoming(&mut ncp);
    assert_eq!(
        n_e3.len(),
        1,
        "paired PTM 215Z unsecured 0xE3 must be allowed during commissioning mode"
    );
    assert_eq!(n_e3[0].data[2], 0x04); // GP Commissioning Notification

    // Unsecured operational 0x10 MUST STILL BE BLOCKED even while commissioning mode is active!
    let unsec_10_comm = make_unsec_src_id_gpdf(ptm_src_id, 0x10, &[], 7);
    ncp.feed_spinel_frame(&unsec_10_comm, 80_000).unwrap();
    assert!(
        drain_gp_af_incoming(&mut ncp).is_empty(),
        "operational 0x10 at SecLevel 0 must remain blocked even during commissioning mode"
    );
}

/// `KeyType = 3` (Zigbee NWK key derived GP group key) fallback in `handle_green_power_rx_event`
/// AND automatic key derivation in `sniff_zcl_gp_pairing` when `AddSink = 1`, `KeyPresent = 0`,
/// and `SecurityKeyType = 3`.
#[test]
fn gp_keytype3_fallback_and_zcl_gp_pairing_sniff() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x5A; 32]));
    form_network(&mut ncp, 10_000);

    let derived_key = derive_gp_nwk_group_key(&TEST_NWK_KEY);

    // 1. Unprovisioned GPD using derived NWK group key (KeyType = 3) with SecurityKey = 0.
    let src_fallback = 0x0100_3333u32;
    let gpdf_kt3 = make_sec_src_id_gpdf(
        src_fallback,
        GpSecurityLevel::Full4ByteFc4ByteMic,
        false,
        10,
        0x22,
        &derived_key,
        1,
    );
    ncp.feed_spinel_frame(&gpdf_kt3, 20_000).unwrap();
    let notifs = drain_gp_af_incoming(&mut ncp);
    assert_eq!(
        notifs.len(),
        1,
        "KeyType = 3 shared-key fallback must authenticate with derive_gp_nwk_group_key(nwk_key)"
    );
    assert_eq!(notifs[0].data[2], 0x00); // GP Notification
    let options = u16::from_le_bytes([notifs[0].data[3], notifs[0].data[4]]);
    let reported_key_type = (options >> 8) & 0x07;
    assert_eq!(
        reported_key_type, 3,
        "GP Notification must report SecurityKeyType = 3"
    );

    // 2. ZCL GP Pairing (cmd 0x01) with AddSink=1, CommMode=1 (groupcast), SecLevel=2,
    //    SecKeyType=3, FCPresent=1 (FC=100), KeyPresent=0 -> NCP must derive KeyType=3 key
    //    and seed replay FC=100.
    let src_sniff = 0x0100_4444u32;
    let opts: u32 = (1u32 << 3) // AppId = 0, AddSink = 1
        | (1u32 << 5) // CommMode = 1 (groupcast: 2B SinkGroupID)
        | (2u32 << 9) // SecurityLevel = 2
        | (3u32 << 11) // SecurityKeyType = 3
        | (1u32 << 14); // GPDsecurityFrameCounterPresent = 1 (KeyPresent = 0)
    let mut zcl_pairing = Vec::new();
    zcl_pairing.push(0x19); // Cluster-specific | Server-to-Client | DisableDefaultResponse
    zcl_pairing.push(0x02); // TSN
    zcl_pairing.push(0x01); // GP Pairing
    zcl_pairing.extend_from_slice(&opts.to_le_bytes()[..3]);
    zcl_pairing.extend_from_slice(&src_sniff.to_le_bytes());
    zcl_pairing.extend_from_slice(&0x1234u16.to_le_bytes()); // SinkGroupID
    zcl_pairing.push(0x02); // DeviceID
    zcl_pairing.extend_from_slice(&100u32.to_le_bytes()); // GPDsecurityFrameCounter = 100

    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: ENDPOINT_GREEN_POWER,
            src_endpoint: ENDPOINT_GREEN_POWER,
            cluster_id: CLUSTER_GREEN_POWER,
            trans_id: 0x02,
            options: 0x00,
            radius: 30,
            data: zcl_pairing,
        }
        .to_frame(),
        30_000,
    );
    let _ = ncp.drain_spinel_tx();

    // Replayed FC = 100 must be dropped because sniff seeded gp_replay.
    let gpdf_replay = make_sec_src_id_gpdf(
        src_sniff,
        GpSecurityLevel::Full4ByteFc4ByteMic,
        false,
        100,
        0x22,
        &derived_key,
        2,
    );
    ncp.feed_spinel_frame(&gpdf_replay, 40_000).unwrap();
    assert!(
        drain_gp_af_incoming(&mut ncp).is_empty(),
        "FC=100 seeded by GP Pairing sniff must be rejected as replay"
    );

    // Fresh FC = 101 must authenticate with the derived KeyType = 3 key.
    let gpdf_fresh = make_sec_src_id_gpdf(
        src_sniff,
        GpSecurityLevel::Full4ByteFc4ByteMic,
        false,
        101,
        0x22,
        &derived_key,
        3,
    );
    ncp.feed_spinel_frame(&gpdf_fresh, 41_000).unwrap();
    let n_fresh = drain_gp_af_incoming(&mut ncp);
    assert_eq!(n_fresh.len(), 1);
    assert_eq!(n_fresh[0].data[2], 0x00);
    let opts_fresh = u16::from_le_bytes([n_fresh[0].data[3], n_fresh[0].data[4]]);
    assert_eq!((opts_fresh >> 8) & 0x07, 3);
}

/// 32-slot `gp_keys` + `gp_replay` coherent eviction:
/// 1. Fill all 32 slots with individual-key GPDs and advance all 32 in `gp_replay`.
/// 2. Provision a 33rd GPD with a shared key (`KeyType = 3`): `gp_keys` evicts GPD #1 AND removes
///    GPD #1 from `gp_replay`, so the 33rd GPD's secured frame succeeds without `ReplayDetected`
///    deadlock!
/// 3. Provision a 34th GPD (individual key): `gp_keys` prefers evicting the shared-key 33rd GPD
///    before any of the remaining 31 individual-key GPDs!
#[test]
fn gp_32_slot_keys_and_replay_coherent_eviction_no_deadlock() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x5A; 32]));
    form_network(&mut ncp, 10_000);

    let key_for = |idx: u32| -> [u8; 16] {
        let mut k = [0xA0u8; 16];
        k[0..4].copy_from_slice(&idx.to_le_bytes());
        k
    };

    // 1. Provision 32 individual-key GPDs and send 1 secured frame from each -> 32/32 pinned.
    let mut ts = 20_000u64;
    for i in 1..=32u32 {
        let src_id = 0x1000_0000 + i;
        let k = key_for(i);
        provision_gp_key_via_sec_rsp(&mut ncp, src_id, 2, 4, &k, ts);
        ts += 1_000;
        let gpdf = make_sec_src_id_gpdf(
            src_id,
            GpSecurityLevel::Full4ByteFc4ByteMic,
            true,
            1,
            0x22,
            &k,
            i as u8,
        );
        ncp.feed_spinel_frame(&gpdf, ts).unwrap();
        ts += 1_000;
        let notifs = drain_gp_af_incoming(&mut ncp);
        assert_eq!(notifs.len(), 1, "initial GPD #{i} must authenticate");
    }

    // 2. Provision 33rd GPD with shared KeyType = 3.
    //    Eviction MUST remove GPD #1 from BOTH gp_keys and gp_replay so gp_replay has a free slot.
    let src_33 = 0x1000_0033u32;
    let derived_key = derive_gp_nwk_group_key(&TEST_NWK_KEY);
    provision_gp_key_via_sec_rsp(&mut ncp, src_33, 2, 3, &derived_key, ts);
    ts += 1_000;

    let gpdf_33 = make_sec_src_id_gpdf(
        src_33,
        GpSecurityLevel::Full4ByteFc4ByteMic,
        false,
        1,
        0x22,
        &derived_key,
        33,
    );
    ncp.feed_spinel_frame(&gpdf_33, ts).unwrap();
    ts += 1_000;
    let n33 = drain_gp_af_incoming(&mut ncp);
    assert_eq!(
        n33.len(),
        1,
        "33rd shared-key GPD must succeed without ReplayDetected deadlock after coherent eviction"
    );
    assert_eq!(n33[0].data[2], 0x00);

    // 3. Provision 34th GPD (individual key): eviction MUST prefer the shared-key 33rd GPD
    //    over individual GPDs #2..=#32.
    let src_34 = 0x1000_0034u32;
    let k34 = key_for(34);
    provision_gp_key_via_sec_rsp(&mut ncp, src_34, 2, 4, &k34, ts);
    ts += 1_000;

    let gpdf_34 = make_sec_src_id_gpdf(
        src_34,
        GpSecurityLevel::Full4ByteFc4ByteMic,
        true,
        1,
        0x22,
        &k34,
        34,
    );
    ncp.feed_spinel_frame(&gpdf_34, ts).unwrap();
    ts += 1_000;
    assert_eq!(drain_gp_af_incoming(&mut ncp).len(), 1);

    // Individual GPD #2 (oldest remaining individual GPD) must STILL be present and decryptable!
    let gpdf_2 = make_sec_src_id_gpdf(
        0x1000_0002,
        GpSecurityLevel::Full4ByteFc4ByteMic,
        true,
        2,
        0x22,
        &key_for(2),
        35,
    );
    ncp.feed_spinel_frame(&gpdf_2, ts).unwrap();
    assert_eq!(
        drain_gp_af_incoming(&mut ncp).len(),
        1,
        "individual GPD #2 must survive because shared-key GPD #33 was evicted first"
    );
}

/// `MT_GP` truncated payload guard:
/// - `GP_SEC_RSP` payload `< 34` B returns `ZnpStatus::InvalidParam`; `>= 34` B returns `Success`.
/// - `GP_DATA_REQ` payload `< 23` B returns `ZnpStatus::InvalidParam`; `>= 23` B returns `BufferFull`.
#[test]
fn mt_gp_truncated_payload_guard() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x5A; 32]));
    form_network(&mut ncp, 10_000);

    let rsp_sec_short = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, vec![0u8; 33]),
        20_000,
    );
    assert_eq!(rsp_sec_short.len(), 1);
    assert_eq!(
        rsp_sec_short[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    let rsp_sec_ok = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, vec![0u8; 34]),
        21_000,
    );
    assert_eq!(rsp_sec_ok.len(), 1);
    assert_eq!(rsp_sec_ok[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let rsp_data_short = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::DATA_REQ, vec![0u8; 22]),
        22_000,
    );
    assert_eq!(rsp_data_short.len(), 1);
    assert_eq!(
        rsp_data_short[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    let rsp_data_ok = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::DATA_REQ, vec![0u8; 23]),
        23_000,
    );
    assert_eq!(rsp_data_ok.len(), 1);
    assert_eq!(rsp_data_ok[0].payload, vec![ZnpStatus::BufferFull.as_u8()]);
}
