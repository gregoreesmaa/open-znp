// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spec-Grounded Resilience Suite: `zigbee-ncp` NVS Crash-Safety, Key-Rotation FC,
//! Z-Stack Backup `rxFrmCntr` Round-Trip, `SoftReset` Backoff Bypass, Silent-SED
//! Pacing/Expiry Lockstep, Inter-PAN 30 s Watchdog, and Z2M Framing/Payload Cliffs.
//!
//! Covers the 7 hardened weak-spot cliffs from commit `00ea6f5`:
//! 1. Immediate TCLK snapshot persistence within `OTA_SNAPSHOT_COOLDOWN_US` (5 s).
//! 2. Post-key-rotation NWK frame counter persistence & nonce safety.
//! 3. Z-Stack backup `rxFrmCntr` (`incoming_aps_fc`) export & import anti-replay round-trip
//!    (Path A `EX_TCLK_TABLE[12..16]` and Path B `EX_APS_KEY_DATA_TABLE[20..24]`).
//! 4. `SoftReset` backoff bypass flush (`snapshot_fail_until_us` & `fc_fail_until_us`).
//! 5. Silent-SED `defer_in_flight_retry` pacing & 15 s `PendingAfConfirm` lockstep.
//! 6. Inter-PAN `Set` 30 s watchdog TTL & cleanup paths (`Clr`, `SoftReset`, host disconnect, RCP reset).
//! 7. Z2M interop & framing cliffs (`SYS_RESET_REQ(clear_state)`, `MtFrameDecoder` resync,
//!    exact AF payload max/+1 boundaries).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use ieee802154_core::aes_ccm::{ccm_star_encrypt_with_cipher, Aes128, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, encode_uint21, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    decrypt_aps_command_payload, derive_key_verify_hash, ApsDeliveryMode, ApsFrameType, ApsHeader,
    RequestKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand, CLUSTER_ON_OFF,
    CLUSTER_TOUCHLINK, REQUEST_KEY_TYPE_TC_LINK_KEY, STANDARD_KEY_TYPE_APP_LINK_KEY,
    ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_zigbee_nonce, decrypt_nwk_frame, encrypt_nwk_frame, NwkAuxSecHeader, NwkFrameControl,
    NwkHeader, ZigbeeKeyType,
};
use zigbee_host::{HostEvent, SNAPSHOT_FC_SAFETY_JUMP};
use zigbee_ncp::{ZigbeeNcp, NV_ITEM_HOST_FC};
use zigbee_znp::{
    af_cmd, bdb_mode, sys_cmd, AfDataConfirm, AfDataRequest, AfDataRequestExt, AfDataRequestSrcRtg,
    AfInterPanCtlReq, AfRegisterReq, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq,
    InterPanCtlCmd, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysNvReadReq,
    SysOsalNvReadExtReq, SysOsalNvReadReq, SysOsalNvWriteReq, SysResetReq, ZnpStatus, EX_ADDRMGR,
    EX_APS_KEY_DATA_TABLE, EX_NWK_SEC_MATERIAL_TABLE, EX_TCLK_TABLE, MAX_PAYLOAD_LEN,
    NV_APS_LINK_KEY_TABLE, NV_CHANLIST, NV_EXTADDR, NV_NIB, NV_NWKKEY, NV_NWK_ACTIVE_KEY_INFO,
    NV_PANID, NV_PRECFGKEY, NV_STARTUP_OPTION, NV_SYS_ID_ZSTACK, NV_TCLK_SEED,
};

const COORD_IEEE: u64 = 0x0012_4B00_CAFE_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const HOME_CHANNEL: u8 = 15;
const TEST_TCLK_SEED: [u8; 32] = [0xA5; 32];

const KEY_0: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const KEY_1: [u8; 16] = [
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x02,
];
const KEY_2: [u8; 16] = [
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x03,
];

const NV_SYS_ID_INTERNAL: u8 = 0xFE;
const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;
const NV_SUB_HOST_SNAPSHOT: u16 = 0x0000;
const NV_SUB_HOST_FC: u16 = 0x0000;

const AF_OPT_ACK_REQUEST: u8 = 0x10;
const AF_OPT_SKIP_ROUTING: u8 = 0x80;

const MAC_CMD_DATA_REQUEST: u8 = 0x04;
const SPINEL_STATUS_RESET_POWER_ON: u32 = 112;

type NvKey = (u8, u16, u16);

// ===========================================================================
// Fault-Injecting & Counting NvStore Harness
// ===========================================================================

#[derive(Clone, Debug, Default)]
struct FaultNvStore {
    data: BTreeMap<NvKey, Vec<u8>>,
    write_counts: BTreeMap<NvKey, usize>,
    fail_try_set: BTreeSet<NvKey>,
    fail_all_writes: bool,
}

impl FaultNvStore {
    fn new() -> Self {
        Self::default()
    }

    fn write_count(&self, key: NvKey) -> usize {
        self.write_counts.get(&key).copied().unwrap_or(0)
    }

    fn clone_persisted_state(&self) -> Self {
        Self {
            data: self.data.clone(),
            write_counts: BTreeMap::new(),
            fail_try_set: BTreeSet::new(),
            fail_all_writes: false,
        }
    }

    fn snapshot_key() -> NvKey {
        (
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
        )
    }

    fn fc_key() -> NvKey {
        (NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, NV_SUB_HOST_FC)
    }
}

impl NvStore for FaultNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.data.get(&(sys_id, item_id, sub_id)).cloned()
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        let v = self.data.get(&(sys_id, item_id, sub_id))?;
        let n = v.len().min(out.len());
        out[..n].copy_from_slice(&v[..n]);
        Some(n)
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.data.get(&(sys_id, item_id, sub_id)).map(Vec::len)
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        let _ = self.try_set(sys_id, item_id, sub_id, value);
    }

    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        let key = (sys_id, item_id, sub_id);
        if self.fail_all_writes || self.fail_try_set.contains(&key) {
            return false;
        }
        self.data.insert(key, value.to_vec());
        *self.write_counts.entry(key).or_insert(0) += 1;
        true
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.data.remove(&(sys_id, item_id, sub_id)).is_some()
    }
}

// ===========================================================================
// Shared ZNP / Spinel / 802.15.4 Wire Helpers
// ===========================================================================

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_mt<N: NvStore>(ncp: &mut ZigbeeNcp<N>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    let wire = frame.encode();
    ncp.feed_znp_bytes(&wire, now_us);
    decode_znp(&ncp.drain_znp_tx())
}

fn write_osal_nv<N: NvStore>(ncp: &mut ZigbeeNcp<N>, id: u16, value: &[u8], now_us: u64) {
    let req = SysOsalNvWriteReq {
        id,
        offset: 0,
        value: value.to_vec(),
    };
    let rsps = send_mt(ncp, &req.to_frame(), now_us);
    assert!(
        rsps.iter()
            .any(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::OSAL_NV_WRITE),
        "expected SYS_OSAL_NV_WRITE SRSP for 0x{id:04X}"
    );
}

fn register_ha_ep1<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) {
    let reg = AfRegisterReq {
        endpoint: 1,
        app_prof_id: 0x0104,
        app_device_id: 0x0005,
        app_dev_ver: 0,
        latency_req: 0,
        in_clusters: vec![CLUSTER_ON_OFF, 0x0000],
        out_clusters: vec![CLUSTER_ON_OFF, 0x0019],
    };
    let _ = send_mt(ncp, &reg.to_frame(), now_us);
}

fn form_network<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) {
    write_osal_nv(ncp, NV_PANID, &TEST_PAN_ID.to_le_bytes(), now_us);
    write_osal_nv(ncp, NV_PRECFGKEY, &KEY_0, now_us);
    write_osal_nv(
        ncp,
        NV_CHANLIST,
        &(1u32 << HOME_CHANNEL).to_le_bytes(),
        now_us,
    );
    let set_ch = AppCnfBdbSetChannelReq {
        is_primary: true,
        channel_mask: 1u32 << HOME_CHANNEL,
    };
    let _ = send_mt(ncp, &set_ch.to_frame(), now_us);
    let start = AppCnfBdbStartCommissioningReq {
        mode: bdb_mode::NETWORK_FORMATION,
    };
    let _ = send_mt(ncp, &start.to_frame(), now_us);
    register_ha_ep1(ncp, now_us);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
}

fn form_fresh_ncp(now_us: u64) -> ZigbeeNcp<FaultNvStore> {
    let mut ncp = ZigbeeNcp::new(FaultNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, now_us);
    ncp
}

fn cold_reboot_from(nv: FaultNvStore, now_us: u64) -> ZigbeeNcp<FaultNvStore> {
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    let start = AppCnfBdbStartCommissioningReq {
        mode: bdb_mode::NETWORK_FORMATION,
    };
    let _ = send_mt(&mut ncp, &start.to_frame(), now_us);
    register_ha_ep1(&mut ncp, now_us);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    ncp
}

fn wrap_spinel_rx(psdu: &[u8]) -> Vec<u8> {
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: psdu,
    };
    let mut out = vec![0u8; psdu.len() + 16];
    let n = encode_spinel_frame(&sp, &mut out).expect("encode spinel rx");
    out.truncate(n);
    out
}

fn build_mac_data_psdu(pan_id: u16, src_short: u16, mac_seq: u8, nwk_bytes: &[u8]) -> Vec<u8> {
    let mac = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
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
        seq_num: Some(mac_seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: nwk_bytes,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&mac, &mut psdu).expect("build MAC data PSDU");
    psdu[..n].to_vec()
}

fn build_mac_data_poll_psdu(pan_id: u16, src_short: u16, mac_seq: u8) -> Vec<u8> {
    let mac = FrameBuilder {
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
        seq_num: Some(mac_seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_DATA_REQUEST],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&mac, &mut psdu).expect("build MAC poll PSDU");
    psdu[..n].to_vec()
}

#[allow(clippy::too_many_arguments)]
fn build_nwk_encrypted_spinel_rx(
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    key_seq: u8,
    nwk_key: &[u8; 16],
    mac_seq: u8,
    nwk_seq: u8,
    aps_bytes: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: zigbee_host::NwkFrameType::Data,
            protocol_version: 2,
            discover_route: zigbee_host::NwkDiscoverRoute::Suppress,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 30,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, key_seq);
    let nwk_buf = encrypt_nwk_frame(&nwk_hdr, &aux, aps_bytes, nwk_key).expect("encrypt NWK frame");
    let psdu = build_mac_data_psdu(TEST_PAN_ID, src_short, mac_seq, &nwk_buf);
    wrap_spinel_rx(&psdu)
}

/// Build an APS-encrypted command frame (`ApsHeader(Command, security=true) || AuxHdr || Cipher || MIC`)
/// wrapped inside an NWK-encrypted MAC Data PSDU inside a Spinel `StreamRaw` RX frame.
#[allow(clippy::too_many_arguments)]
fn build_aps_encrypted_cmd_spinel_rx(
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    nwk_key_seq: u8,
    nwk_key: &[u8; 16],
    aps_fc: u32,
    aps_counter: u8,
    link_key: &[u8; 16],
    aps_cmd_payload: &[u8],
    mac_seq: u8,
    nwk_seq: u8,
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
    let mut aps_buf = [0u8; MAX_PSDU_LEN];
    let hdr_len = aps_hdr
        .try_encode_into(&mut aps_buf)
        .expect("encode APS header");
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(src_ieee),
        key_seq_num: None,
    };
    let sec_ctrl_wire = (ZigbeeKeyType::DataKey as u8) << 3 | 0x20; // ext_nonce = 1, sec_level = 0
    let sec_ctrl_crypto = sec_ctrl_wire | 0x05; // ENC-MIC-32
    let mut aux_arr = [0u8; 14];
    let aux_len = aux.encode_into(sec_ctrl_wire, &mut aux_arr);
    aps_buf[hdr_len..hdr_len + aux_len].copy_from_slice(&aux_arr[..aux_len]);
    let aad_len = hdr_len + aux_len;
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, sec_ctrl_crypto);
    let cipher = Aes128::new(link_key);
    let mut payload_enc = aps_cmd_payload.to_vec();
    let mut mic = [0u8; 4];
    // CCM* AAD uses sec_ctrl_crypto at byte `hdr_len` per Zigbee PRO §4.4.1.1.
    let mut aad_buf = [0u8; 32];
    aad_buf[..aad_len].copy_from_slice(&aps_buf[..aad_len]);
    aad_buf[hdr_len] = sec_ctrl_crypto;
    let mic_len = ccm_star_encrypt_with_cipher(
        &cipher,
        &nonce,
        &aad_buf[..aad_len],
        &mut payload_enc,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .expect("encrypt APS command");
    aps_buf[aad_len..aad_len + payload_enc.len()].copy_from_slice(&payload_enc);
    aps_buf[aad_len + payload_enc.len()..aad_len + payload_enc.len() + mic_len]
        .copy_from_slice(&mic[..mic_len]);
    let total_aps = aad_len + payload_enc.len() + mic_len;
    build_nwk_encrypted_spinel_rx(
        src_short,
        src_ieee,
        nwk_fc,
        nwk_key_seq,
        nwk_key,
        mac_seq,
        nwk_seq,
        &aps_buf[..total_aps],
    )
}

/// Perform a full OTA BDB TCLK exchange (`Request-Key` -> decrypt `Transport-Key(TCLK)` -> `Verify-Key`)
/// for a device already known to `ncp.host()`. Returns the derived 16-byte TCLK.
#[allow(clippy::too_many_arguments)]
fn complete_ota_tclk_exchange<N: NvStore>(
    ncp: &mut ZigbeeNcp<N>,
    dev_short: u16,
    dev_ieee: u64,
    initial_link_key: &[u8; 16],
    nwk_key: &[u8; 16],
    nwk_key_seq: u8,
    nwk_fc_base: u32,
    aps_fc_base: u32,
    now_us: u64,
) -> [u8; 16] {
    // Step 1: Device sends APS-encrypted Request-Key (0x08, key_type = 0x04 TC Link Key).
    let req_cmd = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let req_rx = build_aps_encrypted_cmd_spinel_rx(
        dev_short,
        dev_ieee,
        nwk_fc_base,
        nwk_key_seq,
        nwk_key,
        aps_fc_base,
        0x10,
        initial_link_key,
        &req_cmd.encode(),
        0x21,
        0x31,
    );
    let _ = ncp.drain_spinel_tx();
    let ev1 = ncp
        .feed_spinel_frame(&req_rx, now_us)
        .expect("feed Request-Key");
    assert!(
        matches!(ev1, Some(HostEvent::TclkRequested { device_ieee, .. }) if device_ieee == dev_ieee),
        "expected HostEvent::TclkRequested, got {ev1:?}"
    );

    // Extract the coordinator's Transport-Key(TCLK) from outbound Spinel TX and decrypt it.
    let tx_frames = ncp.drain_spinel_tx();
    let mut derived_tclk: Option<[u8; 16]> = None;
    for sp_raw in &tx_frames {
        let Ok(sp) = decode_spinel_frame(sp_raw) else {
            continue;
        };
        if sp.prop != Some(SpinelProp::StreamRaw) {
            continue;
        }
        let Ok(mac) = parse_frame(sp.payload) else {
            continue;
        };
        let Ok(dec_nwk) = decrypt_nwk_frame(mac.payload, nwk_key, Some(COORD_IEEE)) else {
            continue;
        };
        let aps_plain = &dec_nwk.payload;
        let Ok((aps_hdr, aps_hdr_len)) = ApsHeader::parse(aps_plain) else {
            continue;
        };
        if aps_hdr.frame_type == ApsFrameType::Command && aps_hdr.security {
            if let Ok((_aps_fc, cmd_plain)) = decrypt_aps_command_payload(
                aps_plain,
                aps_hdr_len,
                initial_link_key,
                Some(COORD_IEEE),
            ) {
                // Transport-Key(TCLK): [0x05, 0x04, key[16], dst_ieee[8], src_ieee[8]]
                if cmd_plain.len() >= 34 && cmd_plain[0] == 0x05 && cmd_plain[1] == 0x04 {
                    let mut k = [0u8; 16];
                    k.copy_from_slice(&cmd_plain[2..18]);
                    derived_tclk = Some(k);
                    break;
                }
            }
        }
    }
    let tclk = derived_tclk.expect("coordinator must emit Transport-Key(TCLK)");

    // Step 2: Device sends NWK-encrypted (APS-unencrypted per BDB §10.2.5) Verify-Key (0x0F).
    let hash = derive_key_verify_hash(&tclk);
    let verify_cmd = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: hash,
    };
    let aps_hdr = ApsHeader {
        frame_type: ApsFrameType::Command,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: None,
        group_id: None,
        cluster_id: None,
        profile_id: None,
        src_endpoint: None,
        aps_counter: 0x11,
        ext_hdr: None,
    };
    let mut aps_buf = [0u8; MAX_PSDU_LEN];
    let hlen = aps_hdr.try_encode_into(&mut aps_buf).expect("aps hdr");
    let v_bytes = verify_cmd.encode();
    aps_buf[hlen..hlen + v_bytes.len()].copy_from_slice(&v_bytes);
    let verify_rx = build_nwk_encrypted_spinel_rx(
        dev_short,
        dev_ieee,
        nwk_fc_base + 1,
        nwk_key_seq,
        nwk_key,
        0x22,
        0x32,
        &aps_buf[..hlen + v_bytes.len()],
    );
    let ev2 = ncp
        .feed_spinel_frame(&verify_rx, now_us + 50_000)
        .expect("feed Verify-Key");
    assert!(
        matches!(ev2, Some(HostEvent::TclkVerified { device_ieee }) if device_ieee == dev_ieee),
        "expected HostEvent::TclkVerified, got {ev2:?}"
    );
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    tclk
}

/// Extract all `SpinelProp::PhyChan` channel values set in outbound Spinel frames.
fn extract_phy_chan_sets(spinel_frames: &[Vec<u8>]) -> Vec<u8> {
    let mut chans = Vec::new();
    for raw in spinel_frames {
        if let Ok(sp) = decode_spinel_frame(raw) {
            if sp.cmd == SpinelCmd::PropValueSet
                && sp.prop == Some(SpinelProp::PhyChan)
                && !sp.payload.is_empty()
            {
                chans.push(sp.payload[0]);
            }
        }
    }
    chans
}

/// Extract all `AF_DATA_CONFIRM` frames from decoded ZNP frames.
fn extract_af_confirms(frames: &[MtFrame]) -> Vec<AfDataConfirm> {
    frames
        .iter()
        .filter(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
        })
        .filter_map(|f| AfDataConfirm::decode(&f.payload).ok())
        .collect()
}

/// Extract `(nwk_fc, aps_fc)` from `NV_ITEM_HOST_FC` in `FaultNvStore`.
fn read_nv_host_fc(nv: &FaultNvStore) -> Option<(u32, u32)> {
    let raw = nv.get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, NV_SUB_HOST_FC)?;
    if raw.len() != 8 {
        return None;
    }
    Some((
        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
    ))
}

/// Trigger an OTA `Update-Device` (StandardUnsecuredJoin) via a parent router so `save_snapshot_ota`
/// runs through the real OTA path.
#[allow(clippy::too_many_arguments)]
fn feed_ota_update_device_join<N: NvStore>(
    ncp: &mut ZigbeeNcp<N>,
    parent_short: u16,
    parent_ieee: u64,
    parent_link_key: &[u8; 16],
    child_short: u16,
    child_ieee: u64,
    nwk_fc: u32,
    aps_fc: u32,
    now_us: u64,
) {
    ncp.host_mut().unwrap().permit_join(180, now_us);
    let upd = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: child_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let rx = build_aps_encrypted_cmd_spinel_rx(
        parent_short,
        parent_ieee,
        nwk_fc,
        0,
        &KEY_0,
        aps_fc,
        0x44,
        parent_link_key,
        &upd.encode(),
        0x55,
        0x66,
    );
    let ev = ncp
        .feed_spinel_frame(&rx, now_us)
        .expect("feed Update-Device");
    assert!(
        matches!(ev, Some(HostEvent::UpdateDevice { .. })),
        "expected UpdateDevice event, got {ev:?}"
    );
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
}

// ===========================================================================
// SECTION 1: Immediate TCLK Snapshot Persistence Within OTA_SNAPSHOT_COOLDOWN_US (5 s)
// ===========================================================================

#[test]
fn tclk_verified_persists_immediately_within_5s_ota_cooldown_and_survives_power_loss() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    // Parent router already in network.
    let parent_short = 0x1001u16;
    let parent_ieee = 0x0015_8D00_0000_1001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(parent_short, parent_ieee, None);
    ncp.flush_persistence(t0);

    // Trigger an OTA join at t0 + 10s so `save_snapshot_ota` writes NVS and arms the 5 s cooldown.
    let t_ota = t0 + 10_000_000;
    let dev_a_short = 0x2001u16;
    let dev_a_ieee = 0x0015_8D00_0000_2001u64;
    feed_ota_update_device_join(
        &mut ncp,
        parent_short,
        parent_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        dev_a_short,
        dev_a_ieee,
        10,
        10,
        t_ota,
    );
    let writes_after_ota = ncp.server().nv().write_count(FaultNvStore::snapshot_key());

    // Within 1 s (inside the 5 s OTA_SNAPSHOT_COOLDOWN_US window), complete TCLK verification for dev_a.
    let t_tclk = t_ota + 1_000_000;
    let tclk = complete_ota_tclk_exchange(
        &mut ncp,
        dev_a_short,
        dev_a_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &KEY_0,
        0,
        1,
        1,
        t_tclk,
    );
    assert!(ncp.host().unwrap().has_verified_tclk(dev_a_ieee));
    assert!(
        ncp.server().nv().write_count(FaultNvStore::snapshot_key()) > writes_after_ota,
        "TclkVerified MUST persist snapshot immediately even within 5 s OTA cooldown"
    );

    // Simulate instant power loss (NO SoftReset, NO tick advance).
    let nv_after_crash = ncp.server().nv().clone_persisted_state();
    drop(ncp);

    let rebooted = cold_reboot_from(nv_after_crash, t_tclk + 2_000_000);
    let host = rebooted.host().expect("host restored");
    assert!(
        host.has_verified_tclk(dev_a_ieee),
        "verified TCLK device MUST survive instant power loss inside 5 s cooldown"
    );
    assert_eq!(host.device_link_key(dev_a_ieee), tclk);
}

#[test]
fn ota_join_without_tclk_is_deferred_during_5s_cooldown_while_tclk_verified_bypasses() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);
    let parent_short = 0x1002u16;
    let parent_ieee = 0x0015_8D00_0000_1002u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(parent_short, parent_ieee, None);
    ncp.flush_persistence(t0);

    // First OTA event at t = 20s writes snapshot and starts the 5 s cooldown.
    let t1 = t0 + 10_000_000;
    feed_ota_update_device_join(
        &mut ncp,
        parent_short,
        parent_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        0x2010,
        0x0015_8D00_0000_2010,
        1,
        1,
        t1,
    );
    let count_after_first = ncp.server().nv().write_count(FaultNvStore::snapshot_key());

    // Second plain OTA join at t1 + 500ms MUST be deferred by the 5 s cooldown.
    let dev_b_short = 0x2011u16;
    let dev_b_ieee = 0x0015_8D00_0000_2011u64;
    feed_ota_update_device_join(
        &mut ncp,
        parent_short,
        parent_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        dev_b_short,
        dev_b_ieee,
        2,
        2,
        t1 + 500_000,
    );
    assert_eq!(
        ncp.server().nv().write_count(FaultNvStore::snapshot_key()),
        count_after_first,
        "plain OTA join inside 5 s cooldown must defer snapshot write"
    );

    // TCLK verification for dev_b at t1 + 1.5s MUST bypass the 5 s cooldown and write immediately.
    let tclk_b = complete_ota_tclk_exchange(
        &mut ncp,
        dev_b_short,
        dev_b_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &KEY_0,
        0,
        1,
        1,
        t1 + 1_500_000,
    );
    assert_eq!(
        ncp.server().nv().write_count(FaultNvStore::snapshot_key()),
        count_after_first + 1,
        "TclkVerified must bypass OTA_SNAPSHOT_COOLDOWN_US and persist immediately"
    );

    let nv = ncp.server().nv().clone_persisted_state();
    drop(ncp);
    let rebooted = cold_reboot_from(nv, t1 + 3_000_000);
    assert!(rebooted.host().unwrap().has_verified_tclk(dev_b_ieee));
    assert_eq!(rebooted.host().unwrap().device_link_key(dev_b_ieee), tclk_b);
}

#[test]
fn multiple_rapid_tclk_verifications_within_5s_all_survive_instant_power_loss() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);
    let parent_short = 0x1003u16;
    let parent_ieee = 0x0015_8D00_0000_1003u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(parent_short, parent_ieee, None);
    ncp.flush_persistence(t0);

    let devices = [
        (0x2101u16, 0x0015_8D00_0000_2101u64, t0 + 200_000),
        (0x2102u16, 0x0015_8D00_0000_2102u64, t0 + 600_000),
        (0x2103u16, 0x0015_8D00_0000_2103u64, t0 + 1_200_000),
    ];
    for (idx, &(short, ieee, _)) in devices.iter().enumerate() {
        feed_ota_update_device_join(
            &mut ncp,
            parent_short,
            parent_ieee,
            &ZIGBEE_ALLIANCE_09_KEY,
            short,
            ieee,
            10 + idx as u32,
            10 + idx as u32,
            t0 + 50_000 + idx as u64 * 10_000,
        );
    }

    let mut expected_keys = Vec::new();
    for &(short, ieee, ts) in &devices {
        let k = complete_ota_tclk_exchange(
            &mut ncp,
            short,
            ieee,
            &ZIGBEE_ALLIANCE_09_KEY,
            &KEY_0,
            0,
            1,
            1,
            ts,
        );
        expected_keys.push((ieee, k));
    }

    // Instant power loss without SoftReset.
    let nv = ncp.server().nv().clone_persisted_state();
    drop(ncp);

    let rebooted = cold_reboot_from(nv, t0 + 2_000_000);
    let host = rebooted.host().unwrap();
    for (ieee, k) in expected_keys {
        assert!(
            host.has_verified_tclk(ieee),
            "device 0x{ieee:016X} must survive rapid TCLK power loss"
        );
        assert_eq!(host.device_link_key(ieee), k);
    }
}

#[test]
fn tclk_verified_snapshot_write_failure_sets_dirty_and_recovers_after_backoff() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);
    let parent_short = 0x1004u16;
    let parent_ieee = 0x0015_8D00_0000_1004u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(parent_short, parent_ieee, None);
    ncp.flush_persistence(t0);

    let dev_short = 0x2201u16;
    let dev_ieee = 0x0015_8D00_0000_2201u64;
    feed_ota_update_device_join(
        &mut ncp,
        parent_short,
        parent_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        dev_short,
        dev_ieee,
        10,
        10,
        t0 + 100_000,
    );

    // Inject snapshot write failure during TCLK verification.
    ncp.server_mut()
        .nv_mut()
        .fail_try_set
        .insert(FaultNvStore::snapshot_key());
    let tclk = complete_ota_tclk_exchange(
        &mut ncp,
        dev_short,
        dev_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &KEY_0,
        0,
        1,
        1,
        t0 + 1_000_000,
    );

    // Heal NV and advance past 60 s SNAPSHOT_FLUSH_INTERVAL_US so tick() flushes dirty snapshot.
    ncp.server_mut()
        .nv_mut()
        .fail_try_set
        .remove(&FaultNvStore::snapshot_key());
    ncp.tick(t0 + 62_000_000);

    let nv = ncp.server().nv().clone_persisted_state();
    drop(ncp);
    let rebooted = cold_reboot_from(nv, t0 + 65_000_000);
    assert!(rebooted.host().unwrap().has_verified_tclk(dev_ieee));
    assert_eq!(rebooted.host().unwrap().device_link_key(dev_ieee), tclk);
}

// ===========================================================================
// SECTION 2: Post-Key-Rotation NWK Frame Counter Persistence & Nonce Safety
// ===========================================================================

#[test]
fn post_key_rotation_nwk_fc_reset_detected_and_persisted_immediately_without_saturating_sub_blindness(
) {
    let t0 = 1_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    // Advance NWK FC to 10_000 and persist.
    ncp.host_mut().unwrap().raise_nwk_frame_counter(10_000);
    ncp.flush_persistence(t0 + 100_000);
    assert_eq!(read_nv_host_fc(ncp.server().nv()).unwrap().0, 10_000);

    // Rotate NWK key (seq 0 -> 1): `nwk_frame_counter` resets to 1 (< persisted_nwk_fc = 10_000).
    let _switch_frame = ncp
        .host_mut()
        .unwrap()
        .rotate_network_key(KEY_1, 1)
        .expect("rotate network key");
    assert_eq!(ncp.host().unwrap().nwk_frame_counter(), 1);

    let fc_writes_before = ncp.server().nv().write_count(FaultNvStore::fc_key());

    // Step 1: tick immediately at FC = 1 -> `maybe_persist_host_fc` MUST detect
    // `nwk_frame_counter < persisted_nwk_fc` and persist immediately!
    ncp.tick(t0 + 200_000);
    assert!(
        ncp.server().nv().write_count(FaultNvStore::fc_key()) > fc_writes_before,
        "maybe_persist_host_fc must detect nwk_fc < persisted_nwk_fc after key rotation"
    );
    assert_eq!(read_nv_host_fc(ncp.server().nv()).unwrap().0, 1);

    // Step 2: advance new key's FC to 512 (step boundary) -> persists 512.
    let w1 = ncp.server().nv().write_count(FaultNvStore::fc_key());
    ncp.host_mut().unwrap().raise_nwk_frame_counter(512);
    ncp.tick(t0 + 250_000);
    assert_eq!(read_nv_host_fc(ncp.server().nv()).unwrap().0, 1); // delta = 511 < 512
    ncp.host_mut().unwrap().raise_nwk_frame_counter(513);
    ncp.tick(t0 + 260_000);
    assert!(ncp.server().nv().write_count(FaultNvStore::fc_key()) > w1);
    assert_eq!(read_nv_host_fc(ncp.server().nv()).unwrap().0, 513);

    // Step 3: advance to 960 (delta = 447 < 512) -> no unnecessary write; then 1025 -> persists 1025.
    let w2 = ncp.server().nv().write_count(FaultNvStore::fc_key());
    ncp.host_mut().unwrap().raise_nwk_frame_counter(960);
    ncp.tick(t0 + 270_000);
    assert_eq!(ncp.server().nv().write_count(FaultNvStore::fc_key()), w2);
    ncp.host_mut().unwrap().raise_nwk_frame_counter(1025);
    ncp.tick(t0 + 280_000);
    assert!(ncp.server().nv().write_count(FaultNvStore::fc_key()) > w2);
    assert_eq!(read_nv_host_fc(ncp.server().nv()).unwrap().0, 1025);
}

#[test]
fn post_key_rotation_power_loss_reboot_never_reuses_nonce_and_preserves_sec_material_hwm() {
    let t0 = 1_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    // Seed EX_NWK_SEC_MATERIAL_TABLE[0] (12 bytes) as Z2M/Z-Stack does.
    let mut sec_mat = [0u8; 12];
    sec_mat[0..4].copy_from_slice(&500u32.to_le_bytes());
    ncp.server_mut()
        .nv_mut()
        .set(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &sec_mat);

    // Advance NWK FC to 10_000 and persist (mirrors 10_000 into EX_NWK_SEC_MATERIAL_TABLE[0..4]).
    ncp.host_mut().unwrap().raise_nwk_frame_counter(10_000);
    ncp.flush_persistence(t0 + 100_000);
    let stored_sec = ncp
        .server()
        .nv()
        .get(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0)
        .unwrap();
    let hwm_before =
        u32::from_le_bytes([stored_sec[0], stored_sec[1], stored_sec[2], stored_sec[3]]);
    assert_eq!(hwm_before, 10_000);

    // Rotate key to KEY_1 (seq 1) and advance new key FC to 600.
    let _ = ncp
        .host_mut()
        .unwrap()
        .rotate_network_key(KEY_1, 1)
        .expect("rotate key");
    ncp.tick(t0 + 200_000);
    ncp.host_mut().unwrap().raise_nwk_frame_counter(600);
    ncp.tick(t0 + 300_000);

    // EX_NWK_SEC_MATERIAL_TABLE[0..4] resets on key rotation (to 1) so pre-rotation
    // high FCs from KEY_0 do not poison the new KEY_1 backup/reboot FC, while cold
    // reboot still jumps strictly ahead of KEY_1's persisted FC (600 + safety jump)
    // to guarantee zero nonce reuse!
    let stored_sec_after = ncp
        .server()
        .nv()
        .get(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0)
        .unwrap();
    let hwm_after = u32::from_le_bytes([
        stored_sec_after[0],
        stored_sec_after[1],
        stored_sec_after[2],
        stored_sec_after[3],
    ]);
    assert_eq!(
        hwm_after, 1,
        "EX_NWK_SEC_MATERIAL_TABLE must reset to new key's FC (1) upon key rotation"
    );

    // Update NV_NWK_ACTIVE_KEY_INFO to KEY_1 (seq 1) as coordinator key rotation persists active key.
    let mut active_key_nv = [0u8; 17];
    active_key_nv[0] = 1;
    active_key_nv[1..17].copy_from_slice(&KEY_1);
    ncp.server_mut()
        .nv_mut()
        .set_osal(NV_NWK_ACTIVE_KEY_INFO, &active_key_nv);

    // Simulate power-loss reboot.
    let nv = ncp.server().nv().clone_persisted_state();
    drop(ncp);
    let rebooted = cold_reboot_from(nv, t0 + 5_000_000);
    let restored_fc = rebooted.host().unwrap().nwk_frame_counter();
    assert!(
        restored_fc >= 600 + SNAPSHOT_FC_SAFETY_JUMP,
        "restored FC ({restored_fc}) must be strictly ahead of new key's persisted FC + safety jump ({})",
        600 + SNAPSHOT_FC_SAFETY_JUMP
    );
}

#[test]
fn post_key_rotation_fc_hard_limit_blocks_tx_if_nv_write_fails_on_rotated_low_fc() {
    let t0 = 1_000_000u64;
    let mut ncp = form_fresh_ncp(t0);
    let dst_short = 0x3001u16;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dst_short, 0x0015_8D00_0000_3001, None);
    ncp.host_mut().unwrap().raise_nwk_frame_counter(10_000);
    ncp.flush_persistence(t0 + 100_000);

    // Inject NV_ITEM_HOST_FC write failure, then rotate key so live FC (1) < persisted_nwk_fc (10_000).
    ncp.server_mut()
        .nv_mut()
        .fail_try_set
        .insert(FaultNvStore::fc_key());
    let _ = ncp
        .host_mut()
        .unwrap()
        .rotate_network_key(KEY_1, 1)
        .expect("rotate key");

    // Outbound AF_DATA_REQUEST MUST fail closed because `nwk_frame_counter < persisted_nwk_fc`
    // could not be persisted to NVS!
    let req = AfDataRequest {
        dst_addr: dst_short,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 1,
        options: 0,
        radius: 30,
        data: vec![0x01, 0x01, 0x01],
    };
    let rsps = send_mt(&mut ncp, &req.to_frame(), t0 + 200_000);
    let confirms = extract_af_confirms(&rsps);
    assert_eq!(confirms.len(), 1);
    assert_eq!(
        confirms[0].status,
        ZnpStatus::Failure.as_u8(),
        "TX must fail closed when rotated low FC cannot be persisted"
    );

    // Heal NV and advance past 5 s NV_FAIL_BACKOFF_US -> next AF_DATA_REQUEST succeeds!
    ncp.server_mut()
        .nv_mut()
        .fail_try_set
        .remove(&FaultNvStore::fc_key());
    let req2 = AfDataRequest { trans_id: 2, ..req };
    let rsps2 = send_mt(&mut ncp, &req2.to_frame(), t0 + 6_000_000);
    let confirms2 = extract_af_confirms(&rsps2);
    assert_eq!(confirms2.len(), 1);
    assert_eq!(confirms2[0].status, ZnpStatus::Success.as_u8());
}

#[test]
fn post_key_rotation_double_rotation_and_seq_wraparound_255_to_0_monotonic_fc() {
    let t0 = 1_000_000u64;
    let mut ncp = form_fresh_ncp(t0);
    ncp.server_mut()
        .nv_mut()
        .set(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &[0u8; 12]);

    // First rotation to seq 255 with high FC 20_000.
    ncp.host_mut().unwrap().raise_nwk_frame_counter(20_000);
    ncp.flush_persistence(t0 + 100_000);
    let _ = ncp
        .host_mut()
        .unwrap()
        .rotate_network_key(KEY_1, 255)
        .expect("rotate to 255");
    ncp.tick(t0 + 200_000);
    assert_eq!(read_nv_host_fc(ncp.server().nv()).unwrap().0, 1);

    // Advance FC on seq 255 to 700, then wrap seq 255 -> 0 with KEY_2.
    ncp.host_mut().unwrap().raise_nwk_frame_counter(700);
    ncp.tick(t0 + 250_000);
    assert_eq!(read_nv_host_fc(ncp.server().nv()).unwrap().0, 700);

    let _ = ncp
        .host_mut()
        .unwrap()
        .rotate_network_key(KEY_2, 0)
        .expect("rotate 255 -> 0");
    ncp.tick(t0 + 260_000);
    assert_eq!(read_nv_host_fc(ncp.server().nv()).unwrap().0, 1);

    // Reboot and verify restored FC is strictly ahead of KEY_2's persisted FC (1 + safety jump).
    let nv = ncp.server().nv().clone_persisted_state();
    drop(ncp);
    let rebooted = cold_reboot_from(nv, t0 + 1_000_000);
    assert!(
        rebooted.host().unwrap().nwk_frame_counter() > SNAPSHOT_FC_SAFETY_JUMP,
        "reboot after seq wraparound must jump strictly ahead of new key's persisted FC + safety jump"
    );
}

#[test]
fn live_nv_read_overlay_on_sec_material_table_reports_max_of_stored_and_live_fc() {
    let t0 = 1_000_000u64;
    let mut ncp = form_fresh_ncp(t0);
    let mut sec_mat = [0u8; 12];
    sec_mat[0..4].copy_from_slice(&500u32.to_le_bytes());
    ncp.server_mut()
        .nv_mut()
        .set(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &sec_mat);

    // Live FC (12_345) > stored (500) -> overlay reports 12_345.
    ncp.host_mut().unwrap().raise_nwk_frame_counter(12_345);
    let read_req = SysNvReadReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_NWK_SEC_MATERIAL_TABLE,
        sub_id: 0,
        offset: 0,
        len: 12,
    };
    let rsps = send_mt(&mut ncp, &read_req.to_frame(), t0 + 100_000);
    let srsp = rsps
        .iter()
        .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::NV_READ)
        .expect("NV_READ SRSP");
    assert_eq!(srsp.payload[0], ZnpStatus::Success.as_u8());
    let reported_fc = u32::from_le_bytes([
        srsp.payload[2],
        srsp.payload[3],
        srsp.payload[4],
        srsp.payload[5],
    ]);
    assert_eq!(reported_fc, 12_345);

    // Flush to mirror 12_345 into EX_NWK_SEC_MATERIAL_TABLE, then rotate key (live FC -> 1).
    ncp.flush_persistence(t0 + 200_000);
    let _ = ncp
        .host_mut()
        .unwrap()
        .rotate_network_key(KEY_1, 1)
        .unwrap();
    let rsps2 = send_mt(&mut ncp, &read_req.to_frame(), t0 + 300_000);
    let srsp2 = rsps2
        .iter()
        .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::NV_READ)
        .expect("NV_READ SRSP 2");
    let reported_fc2 = u32::from_le_bytes([
        srsp2.payload[2],
        srsp2.payload[3],
        srsp2.payload[4],
        srsp2.payload[5],
    ]);
    assert_eq!(
        reported_fc2, 12_345,
        "overlay must report max(stored HWM, live FC) after key rotation"
    );
}

// ===========================================================================
// SECTION 3: Z-Stack Backup rxFrmCntr (incoming_aps_fc) Export & Import Round-Trip
// ===========================================================================

#[test]
fn zstack_backup_exports_rx_frm_cntr_at_ex_aps_key_data_table_bytes_20_to_24() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    let dev_short = 0x4001u16;
    let dev_ieee = 0x0015_8D00_0000_4001u64;
    let custom_tclk = [0x42u8; 16];
    let target_rx_fc = 0x0001_2345u32;

    // Establish verified TCLK device, then deliver an APS-encrypted command at FC = 0x0001_2345.
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, Some(custom_tclk));
    ncp.host_mut().unwrap().raise_aps_frame_counter(0x0000_0777);

    // Send a benign APS-encrypted Request-Key(AppLinkKey) or Update-Device to advance incoming_aps_fc.
    let req_cmd = RequestKeyCommand {
        key_type: STANDARD_KEY_TYPE_APP_LINK_KEY,
        partner_ieee: Some(0x0015_8D00_0000_9999),
    };
    let rx = build_aps_encrypted_cmd_spinel_rx(
        dev_short,
        dev_ieee,
        10,
        0,
        &KEY_0,
        target_rx_fc,
        0x22,
        &custom_tclk,
        &req_cmd.encode(),
        0x11,
        0x12,
    );
    let _ = ncp
        .feed_spinel_frame(&rx, t0 + 100_000)
        .expect("feed APS rx");
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    // Read NV_APS_LINK_KEY_TABLE via SYS_OSAL_NV_READ_EXT.
    let read_tbl_ext = SysOsalNvReadExtReq {
        id: NV_APS_LINK_KEY_TABLE,
        offset: 0,
    };
    let rsps_ext = send_mt(&mut ncp, &read_tbl_ext.to_frame(), t0 + 200_000);
    let tbl_srsp = rsps_ext
        .iter()
        .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::OSAL_NV_READ_EXT)
        .expect("OSAL_NV_READ_EXT SRSP");
    assert_eq!(tbl_srsp.payload[0], ZnpStatus::Success.as_u8());
    let tbl_data = &tbl_srsp.payload[2..];
    assert!(tbl_data.len() >= 7);
    let key_nv_id = u16::from_le_bytes([tbl_data[4], tbl_data[5]]);

    // Also verify SYS_OSAL_NV_READ returns matching header/entry.
    let read_tbl = SysOsalNvReadReq {
        id: NV_APS_LINK_KEY_TABLE,
        offset: 0,
    };
    let rsps_std = send_mt(&mut ncp, &read_tbl.to_frame(), t0 + 210_000);
    let std_srsp = rsps_std
        .iter()
        .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::OSAL_NV_READ)
        .expect("OSAL_NV_READ SRSP");
    assert_eq!(std_srsp.payload[0], ZnpStatus::Success.as_u8());
    assert_eq!(&std_srsp.payload[2..9], &tbl_data[..7]);

    // Read EX_APS_KEY_DATA_TABLE[key_nv_id] via SYS_NV_READ.
    let read_kd = SysNvReadReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_APS_KEY_DATA_TABLE,
        sub_id: key_nv_id,
        offset: 0,
        len: 24,
    };
    let kd_rsps = send_mt(&mut ncp, &read_kd.to_frame(), t0 + 220_000);
    let kd_srsp = kd_rsps
        .iter()
        .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::NV_READ)
        .expect("EX_APS_KEY_DATA_TABLE SRSP");
    assert_eq!(kd_srsp.payload[0], ZnpStatus::Success.as_u8());
    assert_eq!(kd_srsp.payload[1], 24);
    let rec = &kd_srsp.payload[2..26];
    assert_eq!(&rec[0..16], &custom_tclk);
    let exported_tx_fc = u32::from_le_bytes([rec[16], rec[17], rec[18], rec[19]]);
    let exported_rx_fc = u32::from_le_bytes([rec[20], rec[21], rec[22], rec[23]]);
    assert!(exported_tx_fc >= 0x0000_0777);
    assert_eq!(
        exported_rx_fc, target_rx_fc,
        "EX_APS_KEY_DATA_TABLE[20..24] must export device incoming_aps_fc"
    );
}

#[test]
fn zstack_backup_restore_path_a_ex_tclk_table_restores_incoming_aps_fc_and_rejects_replay() {
    let mut nv = FaultNvStore::new();
    nv.set_osal(NV_PANID, &TEST_PAN_ID.to_le_bytes());
    nv.set_osal(NV_PRECFGKEY, &KEY_0);
    nv.set_osal(NV_CHANLIST, &(1u32 << HOME_CHANNEL).to_le_bytes());
    nv.set_osal(NV_EXTADDR, &COORD_IEEE.to_le_bytes());

    let dev_short = 0x4101u16;
    let dev_ieee = 0x0015_8D00_0000_4101u64;
    let seed = [
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE,
        0xAF,
    ];
    let seed_shift = 3u8;
    let rx_fc_saved = 0x0001_2345u32;
    let tx_fc_saved = 0x0000_0500u32;

    // Expected Z-Stack 3.x Path-A derived TCLK.
    let ext_le = dev_ieee.to_le_bytes();
    let mut expected_tclk = [0u8; 16];
    for j in 0..16 {
        expected_tclk[j] = seed[(j + usize::from(seed_shift)) % 16] ^ ext_le[j % 8];
    }

    // Populate EX_ADDRMGR[0], NV_TCLK_SEED, and EX_TCLK_TABLE[0].
    let mut addrmgr = [0u8; 11];
    addrmgr[0] = 0x01;
    addrmgr[1..3].copy_from_slice(&dev_short.to_le_bytes());
    addrmgr[3..11].copy_from_slice(&ext_le);
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0, &addrmgr);
    nv.set_osal(NV_TCLK_SEED, &seed);

    let mut tclk_entry = [0u8; 19];
    tclk_entry[0..4].copy_from_slice(&tx_fc_saved.to_le_bytes());
    tclk_entry[4..8].copy_from_slice(&rx_fc_saved.to_le_bytes());
    tclk_entry[8..16].copy_from_slice(&ext_le);
    tclk_entry[16] = 0x02; // verified TCLK
    tclk_entry[17] = 0x00;
    tclk_entry[18] = seed_shift;
    nv.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0, &tclk_entry);

    let mut ncp = cold_reboot_from(nv, 10_000_000);
    let host = ncp.host().unwrap();
    assert!(host.has_verified_tclk(dev_ieee));
    assert_eq!(host.device_link_key(dev_ieee), expected_tclk);
    let exported_fcs: BTreeMap<u64, u32> = host
        .export_incoming_aps_frame_counters()
        .into_iter()
        .collect();
    assert_eq!(exported_fcs.get(&dev_ieee).copied(), Some(rx_fc_saved));

    // Replay with APS FC == rx_fc_saved MUST be rejected!
    let upd_replay = UpdateDeviceCommand {
        device_ieee: 0x0015_8D00_0000_5555,
        device_short: 0x5555,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    ncp.host_mut().unwrap().permit_join(180, 10_100_000);
    let replay_rx = build_aps_encrypted_cmd_spinel_rx(
        dev_short,
        dev_ieee,
        10,
        0,
        &KEY_0,
        rx_fc_saved,
        0x30,
        &expected_tclk,
        &upd_replay.encode(),
        0x40,
        0x41,
    );
    let replay_res = ncp.feed_spinel_frame(&replay_rx, 10_100_000);
    assert!(
        replay_res.is_err(),
        "APS frame with FC == restored rxFrmCntr must be rejected as replay, got {replay_res:?}"
    );

    // Frame with APS FC == rx_fc_saved + 1 MUST succeed!
    let fresh_rx = build_aps_encrypted_cmd_spinel_rx(
        dev_short,
        dev_ieee,
        11,
        0,
        &KEY_0,
        rx_fc_saved + 1,
        0x31,
        &expected_tclk,
        &upd_replay.encode(),
        0x42,
        0x43,
    );
    let fresh_ev = ncp
        .feed_spinel_frame(&fresh_rx, 10_200_000)
        .expect("rxFrmCntr + 1 must be accepted");
    assert!(matches!(fresh_ev, Some(HostEvent::UpdateDevice { .. })));
}

#[test]
fn zstack_backup_restore_path_b_ex_aps_key_data_table_restores_incoming_aps_fc_and_rejects_replay()
{
    let mut nv = FaultNvStore::new();
    nv.set_osal(NV_PANID, &TEST_PAN_ID.to_le_bytes());
    nv.set_osal(NV_PRECFGKEY, &KEY_0);
    nv.set_osal(NV_CHANLIST, &(1u32 << HOME_CHANNEL).to_le_bytes());
    nv.set_osal(NV_EXTADDR, &COORD_IEEE.to_le_bytes());

    let dev_short = 0x4201u16;
    let dev_ieee = 0x0015_8D00_0000_4201u64;
    let explicit_key = [0x77u8; 16];
    let rx_fc_saved = 0x0002_3456u32;
    let tx_fc_saved = 0x0000_0800u32;

    // Populate EX_ADDRMGR[0], NV_APS_LINK_KEY_TABLE, EX_APS_KEY_DATA_TABLE[0].
    let mut addrmgr = [0u8; 11];
    addrmgr[0] = 0x01;
    addrmgr[1..3].copy_from_slice(&dev_short.to_le_bytes());
    addrmgr[3..11].copy_from_slice(&dev_ieee.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0, &addrmgr);

    let mut lk_table = Vec::new();
    lk_table.extend_from_slice(&1u16.to_le_bytes()); // entry_count = 1
    lk_table.extend_from_slice(&0u16.to_le_bytes()); // ami = 0
    lk_table.extend_from_slice(&0u16.to_le_bytes()); // keyNvId = 0
    lk_table.push(0x00); // authOpt
    nv.set_osal(NV_APS_LINK_KEY_TABLE, &lk_table);

    let mut kd = [0u8; 24];
    kd[0..16].copy_from_slice(&explicit_key);
    kd[16..20].copy_from_slice(&tx_fc_saved.to_le_bytes());
    kd[20..24].copy_from_slice(&rx_fc_saved.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 0, &kd);

    let mut ncp = cold_reboot_from(nv, 10_000_000);
    let host = ncp.host().unwrap();
    assert!(host.has_verified_tclk(dev_ieee));
    assert_eq!(host.device_link_key(dev_ieee), explicit_key);
    let exported_fcs: BTreeMap<u64, u32> = host
        .export_incoming_aps_frame_counters()
        .into_iter()
        .collect();
    assert_eq!(exported_fcs.get(&dev_ieee).copied(), Some(rx_fc_saved));

    // Older FC (rx_fc_saved - 10) and equal FC (rx_fc_saved) MUST both be rejected as replay.
    let upd = UpdateDeviceCommand {
        device_ieee: 0x0015_8D00_0000_5556,
        device_short: 0x5556,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    ncp.host_mut().unwrap().permit_join(180, 10_100_000);
    for (i, stale_fc) in [rx_fc_saved - 10, rx_fc_saved].into_iter().enumerate() {
        let stale_rx = build_aps_encrypted_cmd_spinel_rx(
            dev_short,
            dev_ieee,
            20 + i as u32,
            0,
            &KEY_0,
            stale_fc,
            0x50 + i as u8,
            &explicit_key,
            &upd.encode(),
            0x50 + i as u8,
            0x60 + i as u8,
        );
        assert!(
            ncp.feed_spinel_frame(&stale_rx, 10_100_000 + i as u64 * 10_000)
                .is_err(),
            "stale APS FC 0x{stale_fc:08X} must be rejected"
        );
    }

    // FC == rx_fc_saved + 1 MUST succeed.
    let ok_rx = build_aps_encrypted_cmd_spinel_rx(
        dev_short,
        dev_ieee,
        25,
        0,
        &KEY_0,
        rx_fc_saved + 1,
        0x55,
        &explicit_key,
        &upd.encode(),
        0x55,
        0x65,
    );
    let ev = ncp
        .feed_spinel_frame(&ok_rx, 10_200_000)
        .expect("rxFrmCntr + 1 must succeed");
    assert!(matches!(ev, Some(HostEvent::UpdateDevice { .. })));
}

#[test]
fn zstack_backup_full_export_then_import_round_trip_preserves_rx_frm_cntr_anti_replay() {
    let t0 = 10_000_000u64;
    let mut ncp1 = form_fresh_ncp(t0);

    let dev_short = 0x4301u16;
    let dev_ieee = 0x0015_8D00_0000_4301u64;
    let tclk = [0x88u8; 16];
    let rx_fc = 0x0003_4567u32;

    ncp1.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, Some(tclk));
    let req_cmd = RequestKeyCommand {
        key_type: STANDARD_KEY_TYPE_APP_LINK_KEY,
        partner_ieee: Some(0x0015_8D00_0000_9998),
    };
    let rx = build_aps_encrypted_cmd_spinel_rx(
        dev_short,
        dev_ieee,
        15,
        0,
        &KEY_0,
        rx_fc,
        0x10,
        &tclk,
        &req_cmd.encode(),
        0x10,
        0x10,
    );
    let _ = ncp1.feed_spinel_frame(&rx, t0 + 100_000).unwrap();

    // Export EX_ADDRMGR[0], NV_APS_LINK_KEY_TABLE, and EX_APS_KEY_DATA_TABLE[0] via MT commands.
    let addrmgr_rsps = send_mt(
        &mut ncp1,
        &SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_ADDRMGR,
            sub_id: 0,
            offset: 0,
            len: 11,
        }
        .to_frame(),
        t0 + 200_000,
    );
    let addrmgr_bytes = addrmgr_rsps[0].payload[2..13].to_vec();

    // Read full NV_APS_LINK_KEY_TABLE (first chunk has count + slot 0).
    let lkt_rsps = send_mt(
        &mut ncp1,
        &SysOsalNvReadExtReq {
            id: NV_APS_LINK_KEY_TABLE,
            offset: 0,
        }
        .to_frame(),
        t0 + 210_000,
    );
    let lkt_chunk = &lkt_rsps[0].payload[2..];
    let key_nv_id = u16::from_le_bytes([lkt_chunk[4], lkt_chunk[5]]);

    let kd_rsps = send_mt(
        &mut ncp1,
        &SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_APS_KEY_DATA_TABLE,
            sub_id: key_nv_id,
            offset: 0,
            len: 24,
        }
        .to_frame(),
        t0 + 220_000,
    );
    let kd_bytes = kd_rsps[0].payload[2..26].to_vec();

    // Import exported Z-Stack backup items into a completely blank NvStore (NO internal snapshot!).
    let mut nv2 = FaultNvStore::new();
    nv2.set_osal(NV_PANID, &TEST_PAN_ID.to_le_bytes());
    nv2.set_osal(NV_PRECFGKEY, &KEY_0);
    nv2.set_osal(NV_CHANLIST, &(1u32 << HOME_CHANNEL).to_le_bytes());
    nv2.set_osal(NV_EXTADDR, &COORD_IEEE.to_le_bytes());
    nv2.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0, &addrmgr_bytes);
    nv2.set_osal(NV_APS_LINK_KEY_TABLE, &lkt_chunk[..7]);
    nv2.set(
        NV_SYS_ID_ZSTACK,
        EX_APS_KEY_DATA_TABLE,
        key_nv_id,
        &kd_bytes,
    );

    let mut ncp2 = cold_reboot_from(nv2, t0 + 1_000_000);
    assert!(ncp2.host().unwrap().has_verified_tclk(dev_ieee));
    assert_eq!(ncp2.host().unwrap().device_link_key(dev_ieee), tclk);

    let upd = UpdateDeviceCommand {
        device_ieee: 0x0015_8D00_0000_5557,
        device_short: 0x5557,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    ncp2.host_mut().unwrap().permit_join(180, t0 + 1_100_000);

    // Replay at rx_fc rejected; rx_fc + 1 accepted.
    let replay_rx = build_aps_encrypted_cmd_spinel_rx(
        dev_short,
        dev_ieee,
        30,
        0,
        &KEY_0,
        rx_fc,
        0x20,
        &tclk,
        &upd.encode(),
        0x20,
        0x20,
    );
    assert!(ncp2.feed_spinel_frame(&replay_rx, t0 + 1_100_000).is_err());

    let next_rx = build_aps_encrypted_cmd_spinel_rx(
        dev_short,
        dev_ieee,
        31,
        0,
        &KEY_0,
        rx_fc + 1,
        0x21,
        &tclk,
        &upd.encode(),
        0x21,
        0x21,
    );
    let ev = ncp2
        .feed_spinel_frame(&next_rx, t0 + 1_200_000)
        .expect("rx_fc + 1 must pass after round-trip");
    assert!(matches!(ev, Some(HostEvent::UpdateDevice { .. })));
}

#[test]
fn zstack_backup_restore_zero_rx_frm_cntr_allows_first_frame_fc_zero_once() {
    let mut nv = FaultNvStore::new();
    nv.set_osal(NV_PANID, &TEST_PAN_ID.to_le_bytes());
    nv.set_osal(NV_PRECFGKEY, &KEY_0);
    nv.set_osal(NV_CHANLIST, &(1u32 << HOME_CHANNEL).to_le_bytes());
    nv.set_osal(NV_EXTADDR, &COORD_IEEE.to_le_bytes());

    let dev_short = 0x4401u16;
    let dev_ieee = 0x0015_8D00_0000_4401u64;
    let key = [0x99u8; 16];

    let mut addrmgr = [0u8; 11];
    addrmgr[0] = 0x01;
    addrmgr[1..3].copy_from_slice(&dev_short.to_le_bytes());
    addrmgr[3..11].copy_from_slice(&dev_ieee.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0, &addrmgr);

    let mut lkt = Vec::new();
    lkt.extend_from_slice(&1u16.to_le_bytes());
    lkt.extend_from_slice(&0u16.to_le_bytes());
    lkt.extend_from_slice(&0u16.to_le_bytes());
    lkt.push(0);
    nv.set_osal(NV_APS_LINK_KEY_TABLE, &lkt);

    let mut kd = [0u8; 24];
    kd[0..16].copy_from_slice(&key);
    // rxFrmCntr = 0 at [20..24]
    nv.set(NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 0, &kd);

    let mut ncp = cold_reboot_from(nv, 10_000_000);
    ncp.host_mut().unwrap().permit_join(180, 10_100_000);
    let upd = UpdateDeviceCommand {
        device_ieee: 0x0015_8D00_0000_5558,
        device_short: 0x5558,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };

    // First frame at aps_fc == 0 MUST succeed.
    let first_zero = build_aps_encrypted_cmd_spinel_rx(
        dev_short,
        dev_ieee,
        1,
        0,
        &KEY_0,
        0,
        0x01,
        &key,
        &upd.encode(),
        0x01,
        0x01,
    );
    assert!(ncp.feed_spinel_frame(&first_zero, 10_100_000).is_ok());

    // Second frame at aps_fc == 0 MUST be rejected as replay.
    let dup_zero = build_aps_encrypted_cmd_spinel_rx(
        dev_short,
        dev_ieee,
        2,
        0,
        &KEY_0,
        0,
        0x02,
        &key,
        &upd.encode(),
        0x02,
        0x02,
    );
    assert!(ncp.feed_spinel_frame(&dup_zero, 10_200_000).is_err());
}

// ===========================================================================
// SECTION 4: SoftReset Backoff Bypass Flush
// ===========================================================================

#[test]
fn soft_reset_clears_active_snapshot_and_fc_backoffs_and_flushes_before_reset() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    // Inject transient write failures on both snapshot and FC items.
    ncp.server_mut()
        .nv_mut()
        .fail_try_set
        .insert(FaultNvStore::snapshot_key());
    ncp.server_mut()
        .nv_mut()
        .fail_try_set
        .insert(FaultNvStore::fc_key());

    // Mutate device table + advance FCs beyond step threshold and trigger failed persist -> arms 5 s backoffs.
    let dev_short = 0x5001u16;
    let dev_ieee = 0x0015_8D00_0000_5001u64;
    let dev_tclk = [0x55u8; 16];
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, Some(dev_tclk));
    ncp.host_mut().unwrap().raise_nwk_frame_counter(2_500);
    ncp.host_mut().unwrap().raise_aps_frame_counter(1_200);

    let t_fail = t0 + 1_000_000;
    ncp.flush_persistence(t_fail); // fails both writes -> arms snapshot_fail_until_us & fc_fail_until_us = t_fail + 5s

    let snap_writes_before = ncp.server().nv().write_count(FaultNvStore::snapshot_key());
    let fc_writes_before = ncp.server().nv().write_count(FaultNvStore::fc_key());

    // Restore NV health at t_fail + 1s (4 s BEFORE the 5 s backoff expires) and immediately SoftReset.
    ncp.server_mut().nv_mut().fail_try_set.clear();
    let t_reset = t_fail + 1_000_000;
    let rsps = send_mt(
        &mut ncp,
        &SysResetReq { reset_type: 0x01 }.to_frame(),
        t_reset,
    );
    assert!(
        rsps.iter()
            .any(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::RESET_IND),
        "SoftReset must emit SYS_RESET_IND"
    );
    assert!(ncp.host().is_none(), "SoftReset must tear down live host");

    assert!(
        ncp.server().nv().write_count(FaultNvStore::snapshot_key()) > snap_writes_before,
        "SoftReset MUST clear snapshot_fail_until_us and flush dirty snapshot"
    );
    assert!(
        ncp.server().nv().write_count(FaultNvStore::fc_key()) > fc_writes_before,
        "SoftReset MUST clear fc_fail_until_us and flush pending FCs"
    );
    let (flushed_nwk, flushed_aps) = read_nv_host_fc(ncp.server().nv()).expect("flushed FCs");
    assert!(flushed_nwk >= 2_500);
    assert!(flushed_aps >= 1_200);

    // Cold-boot a fresh NCP from that NV and verify both device & FCs survived!
    let nv = ncp.server().nv().clone_persisted_state();
    drop(ncp);
    let rebooted = cold_reboot_from(nv, t_reset + 1_000_000);
    let host = rebooted.host().unwrap();
    assert!(host.has_verified_tclk(dev_ieee));
    assert_eq!(host.device_link_key(dev_ieee), dev_tclk);
    assert!(host.nwk_frame_counter() >= 2_500 + SNAPSHOT_FC_SAFETY_JUMP);
    assert!(host.aps_frame_counter() >= 1_200 + SNAPSHOT_FC_SAFETY_JUMP);
}

#[test]
fn soft_reset_with_only_rx_fc_dirty_and_active_backoff_flushes_rx_fc_to_nvs() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);
    let dev_short = 0x5101u16;
    let dev_ieee = 0x0015_8D00_0000_5101u64;
    let dev_tclk = [0x66u8; 16];
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, Some(dev_tclk));
    ncp.flush_persistence(t0);

    // Arm snapshot_fail_until_us by failing a snapshot write.
    ncp.server_mut()
        .nv_mut()
        .fail_try_set
        .insert(FaultNvStore::snapshot_key());
    let rx = build_aps_encrypted_cmd_spinel_rx(
        dev_short,
        dev_ieee,
        777,
        0,
        &KEY_0,
        888,
        0x10,
        &dev_tclk,
        &RequestKeyCommand {
            key_type: STANDARD_KEY_TYPE_APP_LINK_KEY,
            partner_ieee: Some(0x0015_8D00_0000_9997),
        }
        .encode(),
        0x10,
        0x10,
    );
    let _ = ncp.feed_spinel_frame(&rx, t0 + 1_000_000).unwrap();
    ncp.flush_persistence(t0 + 1_000_000); // arms snapshot_fail_until_us = t0 + 6s

    // Heal NV at t0 + 2s (before backoff expires) and SoftReset.
    ncp.server_mut().nv_mut().fail_try_set.clear();
    let _ = send_mt(
        &mut ncp,
        &SysResetReq { reset_type: 0x01 }.to_frame(),
        t0 + 2_000_000,
    );

    let nv = ncp.server().nv().clone_persisted_state();
    drop(ncp);
    let rebooted = cold_reboot_from(nv, t0 + 3_000_000);
    let fcs: BTreeMap<u64, u32> = rebooted
        .host()
        .unwrap()
        .export_incoming_aps_frame_counters()
        .into_iter()
        .collect();
    assert_eq!(fcs.get(&dev_ieee).copied(), Some(888));
}

#[test]
fn soft_reset_when_nv_still_failing_does_not_panic_and_clears_runtime_state() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x5201, 0x0015_8D00_0000_5201, None);
    ncp.server_mut().nv_mut().fail_all_writes = true;

    let rsps = send_mt(
        &mut ncp,
        &SysResetReq { reset_type: 0x01 }.to_frame(),
        t0 + 1_000_000,
    );
    assert!(rsps
        .iter()
        .any(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::RESET_IND));
    assert!(ncp.host().is_none());
    assert!(ncp.server().assoc_devices().is_empty());
}

#[test]
fn tick_respects_backoff_while_soft_reset_bypasses_it() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    ncp.server_mut()
        .nv_mut()
        .fail_try_set
        .insert(FaultNvStore::snapshot_key());
    ncp.server_mut()
        .nv_mut()
        .fail_try_set
        .insert(FaultNvStore::fc_key());

    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x5301, 0x0015_8D00_0000_5301, None);
    ncp.host_mut().unwrap().raise_nwk_frame_counter(2_000);
    ncp.flush_persistence(t0 + 1_000_000); // arms 5 s backoff until t0 + 6s

    // Heal NV at t0 + 2s.
    ncp.server_mut().nv_mut().fail_try_set.clear();
    let snap_before = ncp.server().nv().write_count(FaultNvStore::snapshot_key());
    let fc_before = ncp.server().nv().write_count(FaultNvStore::fc_key());

    // Normal tick() during active backoff MUST NOT write to NVS.
    ncp.tick(t0 + 2_000_000);
    assert_eq!(
        ncp.server().nv().write_count(FaultNvStore::snapshot_key()),
        snap_before,
        "tick() must honor snapshot_fail_until_us backoff"
    );
    assert_eq!(
        ncp.server().nv().write_count(FaultNvStore::fc_key()),
        fc_before,
        "tick() must honor fc_fail_until_us backoff"
    );

    // SoftReset at t0 + 2.1s MUST bypass both backoffs and write immediately.
    let _ = send_mt(
        &mut ncp,
        &SysResetReq { reset_type: 0x01 }.to_frame(),
        t0 + 2_100_000,
    );
    assert!(ncp.server().nv().write_count(FaultNvStore::snapshot_key()) > snap_before);
    assert!(ncp.server().nv().write_count(FaultNvStore::fc_key()) > fc_before);
}

// ===========================================================================
// SECTION 5: Silent-SED defer_in_flight_retry Pacing & 15 s PendingAfConfirm Lockstep
// ===========================================================================

#[test]
fn silent_sed_deferred_indirect_retry_does_not_stall_unicast_pacing_to_active_router() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    let sed_short = 0x6001u16;
    let sed_ieee = 0x0015_8D00_0000_6001u64;
    let router_short = 0x6002u16;
    let router_ieee = 0x0015_8D00_0000_6002u64;

    ncp.host_mut()
        .unwrap()
        .import_backup_device(sed_short, sed_ieee, None);
    assert!(ncp
        .host_mut()
        .unwrap()
        .mark_backup_end_device(sed_short, false));
    ncp.host_mut()
        .unwrap()
        .import_backup_device(router_short, router_ieee, None);

    // Queue an APS-ACK unicast to the silent SED (buffered in indirect_tx_queue).
    let sed_req = AfDataRequest {
        dst_addr: sed_short,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 10,
        options: AF_OPT_ACK_REQUEST,
        radius: 30,
        data: vec![0x01, 0x01, 0x01],
    };
    let _ = send_mt(&mut ncp, &sed_req.to_frame(), t0);
    assert_eq!(ncp.host().unwrap().indirect_tx_len(sed_ieee), 1);
    let _ = ncp.drain_spinel_tx();

    // Advance past APS retry timeout (1.6 s -> 2.0 s) so StormShaper attempts an APS retry for
    // the SED and `ZigbeeHost` calls `defer_in_flight_retry` because the frame is still buffered.
    let t_retry = t0 + 2_000_000;
    ncp.tick(t_retry);
    let _ = ncp.drain_spinel_tx();

    // Immediately (at t_retry + 1 ms, well below 20 ms `unicast_pacing_us`) send a unicast to
    // the active router. If `defer_in_flight_retry` had left `last_unicast_tx_us = Some(t_retry)`,
    // the router unicast would be stalled for 19 ms!
    let router_req = AfDataRequest {
        dst_addr: router_short,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 11,
        options: AF_OPT_ACK_REQUEST,
        radius: 30,
        data: vec![0x01, 0x02, 0x00],
    };
    let _ = send_mt(&mut ncp, &router_req.to_frame(), t_retry + 1_000);
    let spinel_tx = ncp.drain_spinel_tx();
    let sent_to_router = spinel_tx.iter().any(|raw| {
        decode_spinel_frame(raw).ok().is_some_and(|sp| {
            sp.prop == Some(SpinelProp::StreamRaw)
                && parse_frame(sp.payload)
                    .ok()
                    .is_some_and(|mac| mac.prefix.dst_addr == Addr::Short(router_short))
        })
    });
    assert!(
        sent_to_router,
        "router unicast at t_retry + 1 ms must emit immediately without being stalled by deferred SED retry"
    );
}

#[test]
fn silent_sed_15s_pending_af_confirm_timeout_emits_aps_no_ack_and_purges_indirect_tx_no_phantom_at_16s(
) {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    let sed_short = 0x6101u16;
    let sed_ieee = 0x0015_8D00_0000_6101u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(sed_short, sed_ieee, None);
    assert!(ncp
        .host_mut()
        .unwrap()
        .mark_backup_end_device(sed_short, false));

    let sed_req = AfDataRequest {
        dst_addr: sed_short,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 42,
        options: AF_OPT_ACK_REQUEST,
        radius: 30,
        data: vec![0x01, 0x01, 0x01],
    };
    let rsps = send_mt(&mut ncp, &sed_req.to_frame(), t0);
    assert!(
        extract_af_confirms(&rsps).is_empty(),
        "APS-ACK confirm must be async"
    );
    assert_eq!(ncp.host().unwrap().indirect_tx_len(sed_ieee), 1);
    assert_eq!(ncp.host().unwrap().in_flight_count(), 1);
    let _ = ncp.drain_spinel_tx();

    // Advance in 1 s steps up to t0 + 7 s (before 7.68 s MAC_TRANSACTION_PERSISTENCE_TIME_US).
    for sec in 1u64..=7 {
        ncp.tick(t0 + sec * 1_000_000);
        let znp = decode_znp(&ncp.drain_znp_tx());
        assert!(
            extract_af_confirms(&znp).is_empty(),
            "must not emit AF_DATA_CONFIRM before 7.68 s (at {sec}s)"
        );
    }

    // Advance to t0 + 8.0 s -> indirect TX expires, emits MacTransactionExpired (0xF0),
    // AND aborts `in_flight` + purges `indirect_tx_queue`!
    ncp.tick(t0 + 8_000_000);
    let znp_at_8 = decode_znp(&ncp.drain_znp_tx());
    let confirms = extract_af_confirms(&znp_at_8);
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].status, ZnpStatus::MacTransactionExpired.as_u8());
    assert_eq!(confirms[0].endpoint, 1);
    assert_eq!(confirms[0].trans_id, 42);
    assert_eq!(
        ncp.host().unwrap().in_flight_count(),
        0,
        "in_flight must be purged on indirect TX expiry"
    );
    assert_eq!(
        ncp.host().unwrap().indirect_tx_len(sed_ieee),
        0,
        "indirect_tx_queue entry must be purged on 15 s timeout"
    );
    let _ = ncp.drain_spinel_tx();

    // At t = 16 s, SED wakes up and sends a MAC Data Request poll: ZERO phantom data frame!
    let poll_psdu = build_mac_data_poll_psdu(TEST_PAN_ID, sed_short, 0x77);
    let _ = ncp
        .feed_spinel_frame(&wrap_spinel_rx(&poll_psdu), t0 + 16_000_000)
        .expect("feed SED poll");
    let spinel_after_poll = ncp.drain_spinel_tx();
    let delivered_data = spinel_after_poll.iter().any(|raw| {
        decode_spinel_frame(raw).ok().is_some_and(|sp| {
            sp.prop == Some(SpinelProp::StreamRaw)
                && parse_frame(sp.payload).ok().is_some_and(|mac| {
                    mac.prefix.fcf.frame_type == FrameType::Data
                        && mac.prefix.dst_addr == Addr::Short(sed_short)
                })
        })
    });
    assert!(
        !delivered_data,
        "SED waking at t = 16 s MUST NOT receive a phantom frame after ApsNoAck"
    );
}

#[test]
fn silent_sed_waking_before_15s_receives_buffered_frame_and_acks_successfully() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    let sed_short = 0x6201u16;
    let sed_ieee = 0x0015_8D00_0000_6201u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(sed_short, sed_ieee, None);
    assert!(ncp
        .host_mut()
        .unwrap()
        .mark_backup_end_device(sed_short, false));

    let sed_req = AfDataRequest {
        dst_addr: sed_short,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 55,
        options: AF_OPT_ACK_REQUEST,
        radius: 30,
        data: vec![0x01, 0x01, 0x01],
    };
    let _ = send_mt(&mut ncp, &sed_req.to_frame(), t0);
    let _ = ncp.drain_spinel_tx();

    // Advance to t0 + 5 s (within 7.68 s indirect TX persistence window) and have SED poll.
    ncp.tick(t0 + 5_000_000);
    let _ = ncp.drain_spinel_tx();
    let poll_psdu = build_mac_data_poll_psdu(TEST_PAN_ID, sed_short, 0x88);
    let _ = ncp
        .feed_spinel_frame(&wrap_spinel_rx(&poll_psdu), t0 + 5_100_000)
        .expect("feed SED poll");

    // Extract delivered APS header to build matching APS ACK.
    let spinel_tx = ncp.drain_spinel_tx();
    let mut delivered_aps: Option<ApsHeader> = None;
    for raw in &spinel_tx {
        if let Ok(sp) = decode_spinel_frame(raw) {
            if sp.prop == Some(SpinelProp::StreamRaw) {
                if let Ok(mac) = parse_frame(sp.payload) {
                    if mac.prefix.fcf.frame_type == FrameType::Data
                        && mac.prefix.dst_addr == Addr::Short(sed_short)
                    {
                        if let Ok(dec_nwk) =
                            decrypt_nwk_frame(mac.payload, &KEY_0, Some(COORD_IEEE))
                        {
                            if let Ok((aps_hdr, _)) = ApsHeader::parse(&dec_nwk.payload) {
                                delivered_aps = Some(aps_hdr);
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    let aps = delivered_aps.expect("SED poll at t = 10 s must deliver buffered frame");

    // SED replies with APS Data ACK.
    let ack_hdr = ApsHeader {
        frame_type: ApsFrameType::Ack,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: aps.src_endpoint,
        group_id: None,
        cluster_id: aps.cluster_id,
        profile_id: aps.profile_id,
        src_endpoint: aps.dst_endpoint,
        aps_counter: aps.aps_counter,
        ext_hdr: None,
    };
    let mut ack_buf = [0u8; 32];
    let ack_len = ack_hdr.try_encode_into(&mut ack_buf).unwrap();
    let ack_rx = build_nwk_encrypted_spinel_rx(
        sed_short,
        sed_ieee,
        5,
        0,
        &KEY_0,
        0x89,
        0x89,
        &ack_buf[..ack_len],
    );
    let _ = ncp.feed_spinel_frame(&ack_rx, t0 + 10_200_000).unwrap();
    let confirms = extract_af_confirms(&decode_znp(&ncp.drain_znp_tx()));
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].status, ZnpStatus::Success.as_u8());
    assert_eq!(confirms[0].trans_id, 55);

    // Ticking past 20 s must NOT emit any duplicate failure confirm.
    ncp.tick(t0 + 25_000_000);
    assert!(extract_af_confirms(&decode_znp(&ncp.drain_znp_tx())).is_empty());
}

#[test]
fn silent_sed_multiple_queued_frames_purge_only_expired_aps_counter_preserving_newer() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    let sed_short = 0x6301u16;
    let sed_ieee = 0x0015_8D00_0000_6301u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(sed_short, sed_ieee, None);
    assert!(ncp
        .host_mut()
        .unwrap()
        .mark_backup_end_device(sed_short, false));

    // Frame 1 at t0 (non-coalesceable Read Attributes on cluster 0x0000).
    let req1 = AfDataRequest {
        dst_addr: sed_short,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: 0x0000,
        trans_id: 1,
        options: AF_OPT_ACK_REQUEST,
        radius: 30,
        data: vec![0x00, 0x01, 0x00, 0x04, 0x00],
    };
    let _ = send_mt(&mut ncp, &req1.to_frame(), t0);

    // Frame 2 at t0 + 4 s (so at t0 + 8.0 s Frame 1 has expired after 7.68 s while Frame 2 is queued).
    let req2 = AfDataRequest {
        trans_id: 2,
        data: vec![0x00, 0x02, 0x00, 0x05, 0x00],
        ..req1
    };
    let _ = send_mt(&mut ncp, &req2.to_frame(), t0 + 4_000_000);
    assert!(ncp.host().unwrap().indirect_tx_len(sed_ieee) >= 1);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    // Advance to t0 + 8.0 s: Frame 1 expires (7.68 s) with MacTransactionExpired (0xF0) and is purged
    // from both in_flight and indirect_tx_queue.
    ncp.tick(t0 + 8_000_000);
    let confirms = extract_af_confirms(&decode_znp(&ncp.drain_znp_tx()));
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].trans_id, 1);
    assert_eq!(confirms[0].status, ZnpStatus::MacTransactionExpired.as_u8());
    // Next tick drains queued Frame 2 into indirect_tx_queue now that Frame 1's in_flight slot is free.
    ncp.tick(t0 + 8_100_000);
    assert_eq!(
        ncp.host().unwrap().indirect_tx_len(sed_ieee),
        1,
        "only expired Frame 1 should be purged; Frame 2 must remain queued and enter indirect_tx_queue"
    );
    let _ = ncp.drain_spinel_tx();

    // SED polls at t0 + 10 s (within 7.68 s of Frame 2 entering indirect_tx_queue at 8.1 s) -> receives Frame 2!
    let poll_psdu = build_mac_data_poll_psdu(TEST_PAN_ID, sed_short, 0x91);
    let _ = ncp
        .feed_spinel_frame(&wrap_spinel_rx(&poll_psdu), t0 + 10_000_000)
        .unwrap();
    let tx = ncp.drain_spinel_tx();
    let delivered = tx.iter().any(|raw| {
        decode_spinel_frame(raw).ok().is_some_and(|sp| {
            sp.prop == Some(SpinelProp::StreamRaw)
                && parse_frame(sp.payload).ok().is_some_and(|mac| {
                    mac.prefix.fcf.frame_type == FrameType::Data
                        && mac.prefix.dst_addr == Addr::Short(sed_short)
                })
        })
    });
    assert!(delivered, "newer Frame 2 must still be delivered on poll");
}

// ===========================================================================
// SECTION 6: Inter-PAN Set 30 s Watchdog TTL
// ===========================================================================

fn send_interpan_set<N: NvStore>(ncp: &mut ZigbeeNcp<N>, channel: u8, now_us: u64) -> Vec<u8> {
    let req = AfInterPanCtlReq {
        cmd: InterPanCtlCmd::Set.as_u8(),
        data: [channel, 0, 0, 0],
        data_len: 1,
    };
    let rsps = send_mt(ncp, &req.to_frame(), now_us);
    assert_eq!(rsps[0].payload[0], ZnpStatus::Success.as_u8());
    extract_phy_chan_sets(&ncp.drain_spinel_tx())
}

fn send_interpan_clr<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) -> Vec<u8> {
    let req = AfInterPanCtlReq {
        cmd: InterPanCtlCmd::Clr.as_u8(),
        data: [0; 4],
        data_len: 0,
    };
    let rsps = send_mt(ncp, &req.to_frame(), now_us);
    assert_eq!(rsps[0].payload[0], ZnpStatus::Success.as_u8());
    extract_phy_chan_sets(&ncp.drain_spinel_tx())
}

#[test]
fn interpan_set_emits_phy_chan_and_watchdog_auto_restores_home_channel_at_30s() {
    let t0 = 1_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    let chans = send_interpan_set(&mut ncp, 25, t0);
    assert_eq!(chans, vec![25]);
    assert_eq!(ncp.server().interpan_channel(), Some(25));

    // At t0 + 29.999 s: still active, no home-channel restore yet.
    ncp.tick(t0 + 29_999_000);
    assert_eq!(ncp.server().interpan_channel(), Some(25));
    assert!(extract_phy_chan_sets(&ncp.drain_spinel_tx()).is_empty());

    // At t0 + 30.0 s: watchdog fires, clears Inter-PAN mode, and emits PhyChan(15).
    ncp.tick(t0 + 30_000_000);
    assert_eq!(ncp.server().interpan_channel(), None);
    assert_eq!(
        extract_phy_chan_sets(&ncp.drain_spinel_tx()),
        vec![HOME_CHANNEL]
    );
}

#[test]
fn interpan_tx_refreshes_30s_watchdog_ttl() {
    let t0 = 1_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    assert_eq!(send_interpan_set(&mut ncp, 25, t0), vec![25]);

    // At t0 + 20 s, send an Inter-PAN AF_DATA_REQUEST_EXT (dst_endpoint = 0xFE).
    let t_tx = t0 + 20_000_000;
    let ip_tx = AfDataRequestExt {
        dst_addr_mode: 0x0F,
        dst_addr: [0xFF, 0xFF, 0, 0, 0, 0, 0, 0],
        dst_endpoint: 0xFE,
        dst_pan_id: 0xFFFF,
        src_endpoint: 1,
        cluster_id: CLUSTER_TOUCHLINK,
        trans_id: 1,
        options: 0,
        radius: 1,
        data: vec![0x11, 0x01, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x02, 0x33],
    };
    let _ = send_mt(&mut ncp, &ip_tx.to_frame(), t_tx);
    let _ = ncp.drain_spinel_tx();

    // At t0 + 35 s (35 s after Set, 15 s after TX): still active!
    ncp.tick(t0 + 35_000_000);
    assert_eq!(ncp.server().interpan_channel(), Some(25));
    assert!(extract_phy_chan_sets(&ncp.drain_spinel_tx()).is_empty());

    // At t_tx + 30 s (t0 + 50 s): watchdog expires and restores home channel 15.
    ncp.tick(t_tx + 30_000_000);
    assert_eq!(ncp.server().interpan_channel(), None);
    assert_eq!(
        extract_phy_chan_sets(&ncp.drain_spinel_tx()),
        vec![HOME_CHANNEL]
    );
}

#[test]
fn interpan_second_set_refreshes_30s_watchdog_ttl_and_switches_channel() {
    let t0 = 1_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    assert_eq!(send_interpan_set(&mut ncp, 25, t0), vec![25]);

    // Refresh with Set(ch=20) at t0 + 25 s.
    let t_set2 = t0 + 25_000_000;
    assert_eq!(send_interpan_set(&mut ncp, 20, t_set2), vec![20]);
    assert_eq!(ncp.server().interpan_channel(), Some(20));

    // At t0 + 40 s (15 s after second Set): still on ch 20.
    ncp.tick(t0 + 40_000_000);
    assert_eq!(ncp.server().interpan_channel(), Some(20));
    assert!(extract_phy_chan_sets(&ncp.drain_spinel_tx()).is_empty());

    // At t_set2 + 30 s: watchdog restores home channel 15.
    ncp.tick(t_set2 + 30_000_000);
    assert_eq!(ncp.server().interpan_channel(), None);
    assert_eq!(
        extract_phy_chan_sets(&ncp.drain_spinel_tx()),
        vec![HOME_CHANNEL]
    );
}

#[test]
fn interpan_clr_and_host_disconnect_clear_interpan_and_cancel_watchdog() {
    let t0 = 1_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    // Case A: Clr restores home channel immediately and cancels watchdog.
    assert_eq!(send_interpan_set(&mut ncp, 25, t0), vec![25]);
    assert_eq!(
        send_interpan_clr(&mut ncp, t0 + 5_000_000),
        vec![HOME_CHANNEL]
    );
    assert_eq!(ncp.server().interpan_channel(), None);
    ncp.tick(t0 + 45_000_000);
    assert!(
        extract_phy_chan_sets(&ncp.drain_spinel_tx()).is_empty(),
        "watchdog must not fire after explicit Clr"
    );

    // Case B: on_host_disconnect() restores home channel immediately and cancels watchdog.
    let t1 = t0 + 50_000_000;
    assert_eq!(send_interpan_set(&mut ncp, 20, t1), vec![20]);
    ncp.on_host_disconnect();
    assert_eq!(ncp.server().interpan_channel(), None);
    assert_eq!(
        extract_phy_chan_sets(&ncp.drain_spinel_tx()),
        vec![HOME_CHANNEL]
    );
    ncp.tick(t1 + 45_000_000);
    assert!(
        extract_phy_chan_sets(&ncp.drain_spinel_tx()).is_empty(),
        "watchdog must not fire after on_host_disconnect"
    );
}

#[test]
fn interpan_soft_reset_and_rcp_reset_clear_interpan_state_cleanly() {
    let t0 = 1_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    // Case A: Unsolicited MG24 RCP reset (STATUS_RESET_POWER_ON = 112) clears Inter-PAN and restores home ch.
    assert_eq!(send_interpan_set(&mut ncp, 25, t0), vec![25]);
    let mut status_buf = [0u8; 3];
    let slen = encode_uint21(SPINEL_STATUS_RESET_POWER_ON, &mut status_buf).unwrap();
    let reset_sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &status_buf[..slen],
    };
    let mut raw = [0u8; 16];
    let n = encode_spinel_frame(&reset_sp, &mut raw).unwrap();
    let _ = ncp.feed_spinel_frame(&raw[..n], t0 + 5_000_000).unwrap();
    assert_eq!(ncp.server().interpan_channel(), None);
    let rec_chans = extract_phy_chan_sets(&ncp.drain_spinel_tx());
    assert!(
        rec_chans.contains(&HOME_CHANNEL),
        "RCP reset recovery must re-set home channel 15, got {rec_chans:?}"
    );
    ncp.tick(t0 + 45_000_000);
    assert!(extract_phy_chan_sets(&ncp.drain_spinel_tx()).is_empty());

    // Case B: SoftReset clears Inter-PAN state cleanly.
    let t1 = t0 + 50_000_000;
    assert_eq!(send_interpan_set(&mut ncp, 25, t1), vec![25]);
    let _ = send_mt(
        &mut ncp,
        &SysResetReq { reset_type: 0x01 }.to_frame(),
        t1 + 1_000_000,
    );
    assert_eq!(ncp.server().interpan_channel(), None);
    let _ = ncp.drain_spinel_tx();
    ncp.tick(t1 + 45_000_000);
    assert!(extract_phy_chan_sets(&ncp.drain_spinel_tx()).is_empty());
}

// ===========================================================================
// SECTION 7: Z2M Interop & Framing Cliffs
// ===========================================================================

#[test]
fn sys_reset_req_clear_state_erases_network_and_nvs_state_cleanly() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    // Populate live devices, TCLK, NV tables, and internal snapshot.
    let dev_short = 0x7001u16;
    let dev_ieee = 0x0015_8D00_0000_7001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, Some([0xAB; 16]));
    ncp.server_mut()
        .register_device_addr(dev_ieee.to_le_bytes(), dev_short);
    ncp.server_mut()
        .nv_mut()
        .set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0, &[0x01; 11]);
    ncp.server_mut()
        .nv_mut()
        .set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0, &[0x02; 19]);
    ncp.server_mut()
        .nv_mut()
        .set(NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 0, &[0x03; 24]);
    ncp.server_mut()
        .nv_mut()
        .set_osal(NV_APS_LINK_KEY_TABLE, &[1, 0, 0, 0, 0, 0, 0]);
    ncp.server_mut().nv_mut().set_osal(NV_NIB, &[0x55; 110]);
    ncp.server_mut()
        .nv_mut()
        .set_osal(NV_NWK_ACTIVE_KEY_INFO, &[0x01; 17]);
    ncp.flush_persistence(t0 + 100_000);
    assert!(ncp
        .server()
        .nv()
        .get(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT
        )
        .is_some());

    // Set NV_STARTUP_OPTION = 0x02 (STARTOPT_CLEAR_STATE) and send SYS_RESET_REQ.
    write_osal_nv(&mut ncp, NV_STARTUP_OPTION, &[0x02], t0 + 200_000);
    let rsps = send_mt(
        &mut ncp,
        &SysResetReq { reset_type: 0x01 }.to_frame(),
        t0 + 300_000,
    );
    assert!(
        rsps.iter()
            .any(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::RESET_IND),
        "SYS_RESET_REQ(clear_state) must emit SYS_RESET_IND"
    );
    assert!(ncp.host().is_none());
    assert!(ncp.server().assoc_devices().is_empty());

    let nv = ncp.server().nv();
    assert!(nv
        .get(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT
        )
        .is_none());
    assert!(nv.get_osal(NV_NIB).is_none());
    assert!(nv.get_osal(NV_NWK_ACTIVE_KEY_INFO).is_none());
    assert!(nv.get_osal(NV_APS_LINK_KEY_TABLE).is_none());
    assert!(nv.get(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0).is_none());
    assert!(nv.get(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0).is_none());
    assert!(nv.get(NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 0).is_none());
    assert_eq!(nv.get_osal(NV_STARTUP_OPTION).as_deref(), Some(&[0x00][..]));
    // Z2M 2.14.4 invariant: NV_NWKKEY is re-seeded to 21 zero bytes.
    assert_eq!(nv.get_osal(NV_NWKKEY).as_deref(), Some(&[0u8; 21][..]));

    // Re-forming starts a clean network with zero stale devices.
    form_network(&mut ncp, t0 + 1_000_000);
    assert!(ncp.host().unwrap().ieee_to_short(dev_ieee).is_none());
    assert!(!ncp.host().unwrap().has_verified_tclk(dev_ieee));
}

#[test]
fn mt_frame_decoder_mid_frame_chunk_drop_corrupted_fcs_and_sof_resync() {
    let mut dec = MtFrameDecoder::new();

    let good1 = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]);
    let good2 = MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![0xAA, 0xBB, 0xCC]);
    let wire1 = good1.encode();
    let wire2 = good2.encode();

    // 1) Corrupted FCS frame immediately followed by valid frame -> bad frame dropped, good1 recovered.
    let mut bad_fcs = wire2.clone();
    *bad_fcs.last_mut().unwrap() ^= 0xFF;
    let mut stream = Vec::new();
    stream.extend_from_slice(&bad_fcs);
    stream.extend_from_slice(&wire1);
    let out = dec.feed(&stream);
    assert_eq!(out, vec![good1.clone()]);

    // 2) Invalid LEN > MAX_PAYLOAD_LEN (251..=255) garbage followed by valid frame -> resyncs cleanly.
    let mut garbage = vec![0x00, 0x11, 0xFE, 251, 0xFE, 255, 0x99];
    garbage.extend_from_slice(&wire2);
    let out2 = dec.feed(&garbage);
    assert_eq!(out2, vec![good2.clone()]);

    // 3) Mid-frame chunk drop: start a 20-byte payload frame, drop its tail, then send two valid frames.
    // The first valid frame gets consumed/rejected as FCS error of the truncated frame, and the
    // decoder resynchronizes on the next 0xFE SOF (or earlier if SOF-resync occurs).
    let truncated_header = [0xFE, 5, 0x21, 0x02, 0x01, 0x02]; // promises 5 payload bytes + FCS, drops 4 bytes
    let mut stream3 = Vec::new();
    stream3.extend_from_slice(&truncated_header);
    // Feed enough trailing frames so resync is guaranteed without panicking.
    stream3.extend_from_slice(&wire1);
    stream3.extend_from_slice(&wire2);
    let out3 = dec.feed(&stream3);
    assert!(
        out3.contains(&good2),
        "decoder must resync on subsequent 0xFE SOF after mid-frame chunk drop, got {out3:?}"
    );
}

#[test]
fn mt_frame_decoder_max_length_250_byte_payload_and_back_to_back_byte_at_a_time() {
    let f_empty = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]);
    let f_one = MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![0x42]);
    let max_payload: Vec<u8> = (0..MAX_PAYLOAD_LEN).map(|i| (i & 0xFF) as u8).collect();
    let f_max = MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, max_payload);

    // 251-byte payload must fail try_encode cleanly.
    let over = MtFrame::sreq(
        MtSubsys::Af,
        af_cmd::DATA_REQUEST,
        vec![0u8; MAX_PAYLOAD_LEN + 1],
    );
    assert!(over.try_encode().is_err());

    let expected = vec![f_empty.clone(), f_max.clone(), f_one.clone(), f_max.clone()];
    let mut wire = Vec::new();
    for f in &expected {
        wire.extend_from_slice(&f.try_encode().unwrap());
    }

    // Feed 1 byte at a time.
    let mut dec_byte = MtFrameDecoder::new();
    let mut got_byte = Vec::new();
    for &b in &wire {
        got_byte.extend(dec_byte.feed(&[b]));
    }
    assert_eq!(got_byte, expected);

    // Feed in irregular chunks (7, 13, 1, 64, ...).
    let mut dec_chunk = MtFrameDecoder::new();
    let mut got_chunk = Vec::new();
    let chunk_sizes = [7, 13, 1, 64, 3, 128, 2, 19];
    let mut pos = 0usize;
    let mut ci = 0usize;
    while pos < wire.len() {
        let take = chunk_sizes[ci % chunk_sizes.len()].min(wire.len() - pos);
        got_chunk.extend(dec_chunk.feed(&wire[pos..pos + take]));
        pos += take;
        ci += 1;
    }
    assert_eq!(got_chunk, expected);
}

#[test]
fn af_data_request_and_ext_exact_max_payload_accepted_and_plus_one_rejected_cleanly() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    let dst_1hop = 0x7101u16;
    let dst_2hop = 0x7102u16;
    let dst_4hop = 0x7103u16;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dst_1hop, 0x0015_8D00_0000_7101, None);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dst_2hop, 0x0015_8D00_0000_7102, None);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dst_4hop, 0x0015_8D00_0000_7103, None);
    ncp.host_mut()
        .unwrap()
        .seed_source_route(dst_2hop, &[0x7201, 0x7202], t0);
    ncp.host_mut()
        .unwrap()
        .seed_source_route(dst_4hop, &[0x7201, 0x7202, 0x7203, 0x7204], t0);

    let cases = [
        (dst_1hop, 0u8, false, "1-hop"),
        (dst_2hop, 0u8, false, "2-relay source route"),
        (dst_4hop, 0u8, false, "4-relay source route"),
        (dst_4hop, AF_OPT_SKIP_ROUTING, true, "4-relay skip_routing"),
    ];

    let mut trans_id = 1u8;
    let mut now = t0 + 100_000;
    for (dst, options, skip_routing, label) in cases {
        let max_len = ncp
            .host()
            .unwrap()
            .max_unicast_payload_len_with_options(dst, skip_routing);
        assert!(max_len > 0, "{label}: max_len must be positive");

        // Exact max via AF_DATA_REQUEST -> accepted.
        let ok_req = AfDataRequest {
            dst_addr: dst,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: 0x0019, // OTA cluster
            trans_id,
            options,
            radius: 30,
            data: vec![0xAA; max_len],
        };
        let rsps_ok = send_mt(&mut ncp, &ok_req.to_frame(), now);
        let confirms_ok = extract_af_confirms(&rsps_ok);
        assert_eq!(
            confirms_ok.len(),
            1,
            "{label}: exact max ({max_len}) must emit AF_DATA_CONFIRM"
        );
        assert_eq!(
            confirms_ok[0].status,
            ZnpStatus::Success.as_u8(),
            "{label}: exact max ({max_len}) must succeed"
        );
        trans_id += 1;
        now += 50_000;

        // max + 1 via AF_DATA_REQUEST -> rejected cleanly with InvalidParam.
        let bad_req = AfDataRequest {
            trans_id,
            data: vec![0xBB; max_len + 1],
            ..ok_req
        };
        let rsps_bad = send_mt(&mut ncp, &bad_req.to_frame(), now);
        let confirms_bad = extract_af_confirms(&rsps_bad);
        assert_eq!(confirms_bad.len(), 1);
        assert_eq!(
            confirms_bad[0].status,
            ZnpStatus::InvalidParam.as_u8(),
            "{label}: max+1 ({}) must return InvalidParam",
            max_len + 1
        );
        trans_id += 1;
        now += 50_000;

        // Exact max & max + 1 via AF_DATA_REQUEST_EXT.
        let mut dst_addr_8 = [0u8; 8];
        dst_addr_8[..2].copy_from_slice(&dst.to_le_bytes());
        let ok_ext = AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: dst_addr_8,
            dst_endpoint: 1,
            dst_pan_id: TEST_PAN_ID,
            src_endpoint: 1,
            cluster_id: 0x0019,
            trans_id,
            options,
            radius: 30,
            data: vec![0xCC; max_len],
        };
        let rsps_ext_ok = send_mt(&mut ncp, &ok_ext.to_frame(), now);
        let confirms_ext_ok = extract_af_confirms(&rsps_ext_ok);
        assert_eq!(confirms_ext_ok.len(), 1);
        assert_eq!(confirms_ext_ok[0].status, ZnpStatus::Success.as_u8());
        trans_id += 1;
        now += 50_000;

        let bad_ext = AfDataRequestExt {
            trans_id,
            data: vec![0xDD; max_len + 1],
            ..ok_ext
        };
        let rsps_ext_bad = send_mt(&mut ncp, &bad_ext.to_frame(), now);
        let confirms_ext_bad = extract_af_confirms(&rsps_ext_bad);
        assert_eq!(confirms_ext_bad.len(), 1);
        assert_eq!(
            confirms_ext_bad[0].status,
            ZnpStatus::InvalidParam.as_u8(),
            "{label}: AF_DATA_REQUEST_EXT max+1 must return InvalidParam"
        );
        trans_id += 1;
        now += 50_000;
        let _ = ncp.drain_spinel_tx();
    }

    // Also test AF_DATA_REQUEST_SRC_RTG with 3 relays at exact max vs max + 1.
    let dst_src_rtg = 0x7104u16;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dst_src_rtg, 0x0015_8D00_0000_7104, None);
    let relays = vec![0x7301u16, 0x7302, 0x7303];
    ncp.host_mut()
        .unwrap()
        .seed_source_route(dst_src_rtg, &relays, now);
    let max_sr = ncp
        .host()
        .unwrap()
        .max_unicast_payload_len_with_options(dst_src_rtg, false);
    let sr_ok = AfDataRequestSrcRtg {
        dst_addr: dst_src_rtg,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: 0x0019,
        trans_id: 90,
        options: 0,
        radius: 30,
        relay_list: relays.clone(),
        data: vec![0xEE; max_sr],
    };
    let rsps_sr_ok = send_mt(&mut ncp, &sr_ok.to_frame(), now);
    assert_eq!(
        extract_af_confirms(&rsps_sr_ok)[0].status,
        ZnpStatus::Success.as_u8()
    );

    let sr_bad = AfDataRequestSrcRtg {
        trans_id: 91,
        data: vec![0xFF; max_sr + 1],
        ..sr_ok
    };
    let rsps_sr_bad = send_mt(&mut ncp, &sr_bad.to_frame(), now + 50_000);
    assert_eq!(
        extract_af_confirms(&rsps_sr_bad)[0].status,
        ZnpStatus::InvalidParam.as_u8()
    );
}

#[test]
fn af_data_request_groupcast_and_broadcast_exact_max_payload_boundary() {
    let t0 = 10_000_000u64;
    let mut ncp = form_fresh_ncp(t0);

    // Groupcast APS header is 8 bytes (FCF[1] + GroupId[2] + Cluster[2] + Profile[2] + SrcEp[1] + Counter[1] = 9 bytes? Check exact encoded len).
    let grp_hdr = ApsHeader::groupcast_ha(0x0010, 1, CLUSTER_ON_OFF, 1);
    let mut tmp = [0u8; 32];
    let grp_hdr_len = grp_hdr.try_encode_into(&mut tmp).unwrap();
    let max_grp_payload = (MAX_PSDU_LEN - 37) - grp_hdr_len;

    let mut grp_addr = [0u8; 8];
    grp_addr[..2].copy_from_slice(&0x0010u16.to_le_bytes());
    let grp_ok = AfDataRequestExt {
        dst_addr_mode: 0x01,
        dst_addr: grp_addr,
        dst_endpoint: 1,
        dst_pan_id: TEST_PAN_ID,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 1,
        options: 0,
        radius: 30,
        data: vec![0x11; max_grp_payload],
    };
    let rsps_ok = send_mt(&mut ncp, &grp_ok.to_frame(), t0 + 100_000);
    assert_eq!(
        extract_af_confirms(&rsps_ok)[0].status,
        ZnpStatus::Success.as_u8()
    );

    let grp_bad = AfDataRequestExt {
        trans_id: 2,
        data: vec![0x22; max_grp_payload + 1],
        ..grp_ok
    };
    let rsps_bad = send_mt(&mut ncp, &grp_bad.to_frame(), t0 + 200_000);
    assert_eq!(
        extract_af_confirms(&rsps_bad)[0].status,
        ZnpStatus::InvalidParam.as_u8()
    );

    // Broadcast APS header (FCF[1] + DstEp[1] + Cluster[2] + Profile[2] + SrcEp[1] + Counter[1] = 8 bytes).
    let bcast_hdr = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Broadcast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(0x0104),
        src_endpoint: Some(1),
        aps_counter: 1,
        ext_hdr: None,
    };
    let bcast_hdr_len = bcast_hdr.try_encode_into(&mut tmp).unwrap();
    let max_bcast_payload = (MAX_PSDU_LEN - 37) - bcast_hdr_len;

    let bcast_ok = AfDataRequest {
        dst_addr: 0xFFFD,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 3,
        options: 0,
        radius: 30,
        data: vec![0x33; max_bcast_payload],
    };
    let rsps_bok = send_mt(&mut ncp, &bcast_ok.to_frame(), t0 + 300_000);
    assert_eq!(
        extract_af_confirms(&rsps_bok)[0].status,
        ZnpStatus::Success.as_u8()
    );

    let bcast_bad = AfDataRequest {
        trans_id: 4,
        data: vec![0x44; max_bcast_payload + 1],
        ..bcast_ok
    };
    let rsps_bbad = send_mt(&mut ncp, &bcast_bad.to_frame(), t0 + 400_000);
    assert_eq!(
        extract_af_confirms(&rsps_bbad)[0].status,
        ZnpStatus::InvalidParam.as_u8()
    );

    // Oversized Inter-PAN payload (exceeds 802.15.4 MTU) must fail cleanly without panicking.
    let ip_oversized = AfDataRequestExt {
        dst_addr_mode: 0x0F,
        dst_addr: [0xFF, 0xFF, 0, 0, 0, 0, 0, 0],
        dst_endpoint: 0xFE,
        dst_pan_id: 0xFFFF,
        src_endpoint: 1,
        cluster_id: CLUSTER_TOUCHLINK,
        trans_id: 5,
        options: 0,
        radius: 1,
        data: vec![0x55; 120],
    };
    let rsps_ip = send_mt(&mut ncp, &ip_oversized.to_frame(), t0 + 500_000);
    let ip_confirms = extract_af_confirms(&rsps_ip);
    assert_eq!(ip_confirms.len(), 1);
    assert_ne!(ip_confirms[0].status, ZnpStatus::Success.as_u8());
}
