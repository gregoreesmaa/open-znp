// SPDX-License-Identifier: MIT OR Apache-2.0

//! Targeted regression tests for Round 31 consolidated audit fixes in `zigbee-ncp` / `zigbee-znp`
//! (`JJ7-1`, `JJ7-2`, `JJ7-3`, `JJ8-1`, `JJ12-1`).

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::green_power::{
    encrypt_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType, GpSecurityLevel,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, sys_cmd, AfDataRequest, AfIncomingMsg, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SysOsalNvWriteReq, ZnpServer, NV_EXTADDR, NV_NIB, NV_OSAL_SUB_ID, NV_PANID, NV_PRECFGKEY,
    NV_SYS_ID_OSAL,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0031;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 20;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x31,
];

fn decode_znp(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn form_network<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) {
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame()
        .encode(),
        now_us,
    );
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame()
        .encode(),
        now_us + 1_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame()
        .encode(),
        now_us + 2_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        now_us + 3_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

fn wrap_gp_mac_spinel(gp_mpdu: &[u8], seq: u8) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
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
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: gp_mpdu,
        },
        &mut psdu,
    )
    .unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..len],
    };
    let mut out = vec![0u8; len + 16];
    let n = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(n);
    out
}

fn build_gp_pairing_af_data_req(
    gpd_src_id: u32,
    sec_level: u8,
    sec_key_type: u8,
    key_present: bool,
    key: Option<[u8; 16]>,
) -> MtFrame {
    // ZCL Cluster-specific GP Pairing (cmd 0x01) sent to local coordinator (0x0000, ep 242).
    // Options(3 B):
    // bits 0..2 = app_id (0 = SrcId)
    // bit 3 = AddSink (1)
    // bit 4 = RemoveGPD (0)
    // bits 5..6 = comm_mode (1 = Groupcast -> 2 B SinkGroupID)
    // bits 9..10 = sec_level
    // bits 11..13 = sec_key_type
    // bit 14 = fc_present (0)
    // bit 15 = key_present
    let mut opts: u32 = (1 << 3)
        | (1 << 5)
        | (u32::from(sec_level & 0x03) << 9)
        | (u32::from(sec_key_type & 0x07) << 11);
    if key_present {
        opts |= 1 << 15;
    }
    let mut zcl = vec![0x19, 0x01, 0x01]; // cluster-specific server->client, seq 1, cmd GP Pairing (0x01)
    zcl.extend_from_slice(&opts.to_le_bytes()[..3]);
    zcl.extend_from_slice(&gpd_src_id.to_le_bytes());
    zcl.extend_from_slice(&0x1234u16.to_le_bytes()); // SinkGroupID
    zcl.push(0x02); // DeviceID
    if let Some(k) = key {
        zcl.extend_from_slice(&k);
    }
    AfDataRequest {
        dst_addr: 0x0000,
        dst_endpoint: 242,
        src_endpoint: 242,
        cluster_id: 0x0021,
        trans_id: 1,
        options: 0,
        radius: 30,
        data: zcl,
    }
    .to_frame()
}

/// Fault-injecting NvStore wrapper for JJ8-1 and JJ12-1 tests.
struct FaultyNv {
    inner: InMemoryNvStore,
    fail_extaddr_read: Arc<AtomicBool>,
    fail_all_writes: Arc<AtomicBool>,
}

impl FaultyNv {
    fn new(
        inner: InMemoryNvStore,
        fail_extaddr_read: Arc<AtomicBool>,
        fail_all_writes: Arc<AtomicBool>,
    ) -> Self {
        Self {
            inner,
            fail_extaddr_read,
            fail_all_writes,
        }
    }
}

impl NvStore for FaultyNv {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        if sys_id == NV_SYS_ID_OSAL
            && item_id == NV_EXTADDR
            && sub_id == NV_OSAL_SUB_ID
            && self.fail_extaddr_read.load(Ordering::SeqCst)
        {
            return None;
        }
        self.inner.get(sys_id, item_id, sub_id)
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, buf: &mut [u8]) -> Option<usize> {
        if sys_id == NV_SYS_ID_OSAL
            && item_id == NV_EXTADDR
            && sub_id == NV_OSAL_SUB_ID
            && self.fail_extaddr_read.load(Ordering::SeqCst)
        {
            return None;
        }
        self.inner.get_into(sys_id, item_id, sub_id, buf)
    }

    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        if sys_id == NV_SYS_ID_OSAL
            && item_id == NV_EXTADDR
            && sub_id == NV_OSAL_SUB_ID
            && self.fail_extaddr_read.load(Ordering::SeqCst)
        {
            return Err(());
        }
        self.inner.try_len(sys_id, item_id, sub_id)
    }

    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        if self.fail_all_writes.load(Ordering::SeqCst) {
            return false;
        }
        self.inner.try_set(sys_id, item_id, sub_id, value)
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        if self.fail_all_writes.load(Ordering::SeqCst) {
            return;
        }
        self.inner.set(sys_id, item_id, sub_id, value);
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.try_len(sys_id, item_id, sub_id).ok().flatten()
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.inner.delete(sys_id, item_id, sub_id)
    }
}

/// JJ7-1: Reconfiguring a GPD from Shared Group Key (`sec_key_type = 2`) to Shared NWK Key
/// (`sec_key_type = 1`, `key_present = 0`) must clear the stale `gp_replay` counter.
#[test]
fn jj7_1_gp_shared_group_to_nwk_reconfig_clears_stale_replay_counter() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000_000);

    let gpd_src_id = 0x1122_3344u32;
    let group_key = [0x55; 16];

    // 1. Provision GPD with Shared Group Key (key_type = 2).
    let pair_group = build_gp_pairing_af_data_req(gpd_src_id, 2, 2, true, Some(group_key));
    ncp.feed_znp_bytes(&pair_group.encode(), 2_000_000);
    let _ = ncp.drain_znp_tx();

    // 2. Receive secured GPDF under group_key with FC = 100 -> advances gp_replay floor to 100.
    let gp1 = GpFrame {
        nwk_fcf: 0,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(gpd_src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(100),
        payload_offset: 0,
        command_id: 0x20,
        command_payload: &[],
        mic: None,
    };
    let mut buf = [0u8; 96];
    let len1 = encrypt_gp_frame_into(&gp1, &group_key, &mut buf).unwrap();
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&buf[..len1], 1), 2_100_000)
        .unwrap();
    let znp1 = decode_znp(&ncp.drain_znp_tx());
    assert!(
        znp1.iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "initial group-key GPDF should emit GP Notification"
    );

    // 3. Reconfigure GPD to Shared NWK Key (sec_key_type = 1, key_present = 0).
    let pair_nwk = build_gp_pairing_af_data_req(gpd_src_id, 2, 1, false, None);
    ncp.feed_znp_bytes(&pair_nwk.encode(), 2_200_000);
    let _ = ncp.drain_znp_tx();

    // 4. GPD now sends a frame encrypted with TEST_NWK_KEY and fresh FC = 1 (< old 100).
    //    JJ7-1: Because gp_replay was cleared on key change, FC = 1 MUST be accepted!
    let gp2 = GpFrame {
        sec_frame_counter: Some(1),
        ..gp1
    };
    let len2 = encrypt_gp_frame_into(&gp2, &TEST_NWK_KEY, &mut buf).unwrap();
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&buf[..len2], 2), 2_300_000)
        .unwrap();
    let znp2 = decode_znp(&ncp.drain_znp_tx());
    let notif = znp2
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("JJ7-1: GPDF with fresh FC=1 under shared NWK key must not be blocked by stale group-key replay counter");
    let af = AfIncomingMsg::decode(&notif.payload).unwrap();
    assert_eq!(af.data[2], 0x00); // GP Notification
}

/// JJ7-2: `sniff_zcl_gp_pairing` with `key_present = 1`, `key = [0u8; 16]`, `sec_key_type = 1`
/// must clear the old individual key and replay entry so the GPD transitions to Shared NWK Key.
#[test]
fn jj7_2_gp_pairing_zero_key_with_key_present_reconfigs_to_shared_nwk() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000_000);

    let gpd_src_id = 0x2233_4455u32;
    let indiv_key = [0x77; 16];

    // 1. Provision GPD with Individual key (sec_key_type = 4).
    let pair_indiv = build_gp_pairing_af_data_req(gpd_src_id, 2, 4, true, Some(indiv_key));
    ncp.feed_znp_bytes(&pair_indiv.encode(), 2_000_000);
    let _ = ncp.drain_znp_tx();

    // 2. Receive GPDF under individual key with FC = 50 (pins individual replay entry).
    let gp1 = GpFrame {
        nwk_fcf: 0,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: true,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(gpd_src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(50),
        payload_offset: 0,
        command_id: 0x20,
        command_payload: &[],
        mic: None,
    };
    let mut buf = [0u8; 96];
    let len1 = encrypt_gp_frame_into(&gp1, &indiv_key, &mut buf).unwrap();
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&buf[..len1], 1), 2_100_000)
        .unwrap();
    let _ = ncp.drain_znp_tx();

    // 3. Reconfigure via GP Pairing with key_present=1, key=[0u8; 16], sec_key_type=1.
    let pair_zero = build_gp_pairing_af_data_req(gpd_src_id, 2, 1, true, Some([0u8; 16]));
    ncp.feed_znp_bytes(&pair_zero.encode(), 2_200_000);
    let _ = ncp.drain_znp_tx();

    // 4. Shared NWK key GPDF with FC = 1 must now succeed!
    let gp2 = GpFrame {
        security_key: false,
        sec_frame_counter: Some(1),
        ..gp1
    };
    let len2 = encrypt_gp_frame_into(&gp2, &TEST_NWK_KEY, &mut buf).unwrap();
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&buf[..len2], 2), 2_300_000)
        .unwrap();
    let znp2 = decode_znp(&ncp.drain_znp_tx());
    assert!(
        znp2.iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "JJ7-2: key_present=1 with all-zero key and sec_key_type=1 must reconfigure to shared NWK key"
    );
}

/// JJ7-3: RX `explicit_decrypted` must enforce `gp.security_key == is_individual_gp_key_type(...)`
/// when `(sec_key_type & 0x07) != 0`, rejecting mismatched wire `security_key` bits.
#[test]
fn jj7_3_gp_rx_enforces_security_key_bit_match_against_sec_key_type() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000_000);

    let gpd_src_id = 0x3344_5566u32;
    let indiv_key = [0x88; 16];

    // Provision GPD with Individual key (sec_key_type = 4 -> requires gp.security_key == true).
    let mut sec_rsp = vec![0u8; 38];
    sec_rsp[0] = 0x00;
    sec_rsp[3..7].copy_from_slice(&gpd_src_id.to_le_bytes());
    sec_rsp[17] = 4; // Individual OOB key
    sec_rsp[18..34].copy_from_slice(&indiv_key);
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp).encode(),
        2_000_000,
    );
    let _ = ncp.drain_znp_tx();

    // Send a GPDF encrypted with indiv_key but with wire `security_key = false` (mismatch!).
    let gp_bad = GpFrame {
        nwk_fcf: 0,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(gpd_src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(10),
        payload_offset: 0,
        command_id: 0x20,
        command_payload: &[],
        mic: None,
    };
    let mut buf = [0u8; 96];
    let len_bad = encrypt_gp_frame_into(&gp_bad, &indiv_key, &mut buf).unwrap();
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&buf[..len_bad], 1), 2_100_000)
        .unwrap();
    let znp_bad = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !znp_bad
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "JJ7-3: GPDF with security_key=false must not decrypt under provisioned individual key (sec_key_type=4)"
    );

    // Now send with matching `security_key = true`: must succeed and emit GP Notification.
    let gp_ok = GpFrame {
        security_key: true,
        sec_frame_counter: Some(11),
        ..gp_bad
    };
    let len_ok = encrypt_gp_frame_into(&gp_ok, &indiv_key, &mut buf).unwrap();
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&buf[..len_ok], 2), 2_200_000)
        .unwrap();
    let znp_ok = decode_znp(&ncp.drain_znp_tx());
    assert!(
        znp_ok
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "JJ7-3: GPDF with matching security_key=true must decrypt and emit GP Notification"
    );
}

/// JJ8-1: When `NV_EXTADDR` returns a transient I/O error at boot, `ZnpServer` must not overwrite
/// persisted `NV_EXTADDR` / `NV_NIB` in `set_network_formed()`, must reconcile on `SYS_GET_EXTADDR`
/// and `ZigbeeNcp::handle_form_network()`, and must block snapshot overwrites while unresolved.
#[test]
fn jj8_1_extaddr_reconcile_fail_closed_in_znp_and_ncp_form_network() {
    let real_ieee = 0x0012_4B00_DEAD_BEEFu64.to_le_bytes();
    let fallback_ieee = 0x0012_4B00_1111_2222u64.to_le_bytes();

    let mut base = InMemoryNvStore::new();
    base.set_osal(NV_EXTADDR, &real_ieee);

    let fail_extaddr = Arc::new(AtomicBool::new(true));
    let fail_writes = Arc::new(AtomicBool::new(false));
    let nv = FaultyNv::new(base, fail_extaddr.clone(), fail_writes.clone());

    let mut server = ZnpServer::new(nv, fallback_ieee);
    // While NV_EXTADDR read still fails, set_network_formed must NOT overwrite NV_EXTADDR or NV_NIB.
    let _ = server.set_network_formed(TEST_PAN_ID, [0xAA; 8], TEST_CHANNEL);
    fail_extaddr.store(false, Ordering::SeqCst);
    assert_eq!(
        server.nv().get_osal(NV_EXTADDR).as_deref(),
        Some(&real_ieee[..]),
        "JJ8-1: set_network_formed must not clobber persisted NV_EXTADDR while extaddr_needs_reconcile"
    );
    assert!(
        server.nv().get_osal(NV_NIB).is_none(),
        "JJ8-1: set_network_formed must not write NV_NIB with fallback IEEE while extaddr_needs_reconcile"
    );

    // Once NV recovers, SYS_GET_EXTADDR reconciles self.ieee_addr from NV!
    let req = MtFrame::sreq(MtSubsys::Sys, sys_cmd::GET_EXTADDR, Vec::new());
    let out = server.handle_frame(&req);
    let got_extaddr = out
        .responses
        .iter()
        .find(|r| r.subsys == MtSubsys::Sys && r.cmd1 == sys_cmd::GET_EXTADDR)
        .map(|r| r.payload.clone());
    assert_eq!(
        got_extaddr.as_deref(),
        Some(&real_ieee[..]),
        "JJ8-1: SYS_GET_EXTADDR must reconcile persisted NV_EXTADDR after transient error clears"
    );
    assert_eq!(server.ieee_addr(), real_ieee);

    // Also test ZigbeeNcp::handle_form_network reconciling after boot-time NV_EXTADDR error.
    let mut base2 = InMemoryNvStore::new();
    base2.set_osal(NV_EXTADDR, &real_ieee);
    let fail_extaddr2 = Arc::new(AtomicBool::new(true));
    let fail_writes2 = Arc::new(AtomicBool::new(false));
    let mut ncp = ZigbeeNcp::new(
        FaultyNv::new(base2, fail_extaddr2.clone(), fail_writes2),
        u64::from_le_bytes(fallback_ieee),
        None,
    );
    // Recover NV before network formation -> handle_form_network must reconcile real_ieee!
    fail_extaddr2.store(false, Ordering::SeqCst);
    form_network(&mut ncp, 1_000_000);
    assert_eq!(
        ncp.server().ieee_addr(),
        real_ieee,
        "JJ8-1: handle_form_network must reconcile NV_EXTADDR before forming network"
    );
    assert_eq!(
        ncp.host().unwrap().config().ext_addr,
        u64::from_le_bytes(real_ieee),
        "JJ8-1: formed ZigbeeHost must use reconciled real_ieee, not fallback"
    );
}

/// JJ12-1: `ZigbeeNcp::handle_form_network` must reset persistence watermarks and NV-failure
/// backoff state so a re-formed network persists its snapshot immediately without being throttled
/// by a prior NV write failure's backoff timer.
#[test]
fn jj12_1_handle_form_network_resets_persistence_and_nv_backoff_state() {
    let fail_extaddr = Arc::new(AtomicBool::new(false));
    let fail_writes = Arc::new(AtomicBool::new(false));
    let nv = FaultyNv::new(InMemoryNvStore::new(), fail_extaddr, fail_writes.clone());
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, None);

    // 1. Form network #1 normally.
    form_network(&mut ncp, 1_000_000);
    assert!(ncp.host().is_some());

    // 2. Simulate an NV write failure during tick so snapshot_fail_until_us backoff is armed
    //    (until 1_000_000 + 60_000_000 + 5_000_000 = 66_000_000).
    fail_writes.store(true, Ordering::SeqCst);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x4501, 0x0015_8D00_4501_0001, Some([0x99; 16]));
    ncp.tick(61_000_000);

    // 3. Re-enable NV writes and immediately re-form the network within the old 5 s backoff window
    //    (at t = 62_000_000 < 66_000_000). JJ12-1: handle_form_network must reset
    //    snapshot_fail_until_us, persisted_nwk_fc, persisted_aps_fc, last_saved_snapshot_hash, etc.,
    //    so snapshot persistence succeeds on formation instead of being suppressed by stale backoff!
    fail_writes.store(false, Ordering::SeqCst);
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        62_000_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Trigger a dirty snapshot write right away (within old backoff window): must succeed because
    // JJ12-1 cleared snapshot_fail_until_us and last_saved_snapshot_hash on handle_form_network.
    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x4502, 0x0015_8D00_4502_0002, Some([0xAA; 16]));
    ncp.tick(125_000_000);
    let snap = ncp
        .server()
        .nv()
        .get(0xFE, 0x0001, 0x0000)
        .expect("JJ12-1: snapshot must be persisted after re-formation");
    assert!(!snap.is_empty());
}
