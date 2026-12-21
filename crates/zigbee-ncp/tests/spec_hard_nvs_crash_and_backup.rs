// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hard Spec Suite 2: NVS Crash-Consistency, Z-Stack 3.x Heterogeneous Backup Fuzzer,
//! Network Key Rotation (`255 -> 0` Wraparound & Mid-Rotation Cold Reboot), and
//! Frame Counter Exhaustion (`u32::MAX`) / `FC = 0` Boundary Matrix.
//!
//! Covers:
//! 1. **Multi-Reboot Power-Cut & Torn-Write NVS Crash-Consistency**
//!    (`05-3474-23` §4.3.1.1, §4.4.1.1, `13-0402-13` §6.9 / §7.1):
//!    - `CrashJournalNvStore` recording every NV write/delete op `k` across a composite workload
//!      (form -> join + TCLK -> TX 1,200 frames -> GP RX -> key rotate -> soft reset).
//!    - Forking NV at every op index `k` (plus torn-write bit-flipped/truncated variants at `k`),
//!      cold-booting a fresh `ZigbeeNcp`, running 2 additional crash-reboot cycles, and verifying
//!      every emitted NWK/APS frame against a `GlobalNonceUniquenessOracle`.
//!    - Boot-read fault recovery across all 7 NV items + `NV_FAIL_BACKOFF_US` healing +
//!      single-tick burst at `FC_PERSIST_HARD_LIMIT - 1` followed by immediate power-cut crash.
//! 2. **Network Key Rotation Under Live Traffic, `u8` Seq Wraparound (`255 -> 0`) &
//!    Mid-Rotation Cold Reboot** (`05-3474-23` §4.7.3.12):
//!    - Straggling SED continuing on `K_old` (monotonic `prev_nwk_incoming_fc`) while FFD router
//!      switches immediately to `K_new` at `FC = 1`, replay attacker rejected, double rotation
//!      `K0 -> K1 -> K2`, and mid-transition cold reboot across `seq 255 -> 0`.
//! 3. **Z-Stack 3.x Heterogeneous Backup Restore Fuzzer** (`SWRA198` §3.8, `05-3474-23` §4.5.1):
//!    - Mixed Path-A (`NV_TCLK_SEED` + `EX_TCLK_TABLE` `seedShift 0..15`, verified `0x02` vs
//!      unverified `0x00`/`0x01`) + Path-B (`NV_APS_LINK_KEY_TABLE` + `EX_ADDRMGR` +
//!      `EX_APS_KEY_DATA_TABLE` with high `txFrmCntr`) + `EX_DEVICE_LIST`.
//!    - Fault injection at individual tables/slots during `handle_form_network`, fail-closed
//!      TX + snapshot checks, fault healing + `persist_host_fc_now` reconciliation of
//!      `backup_max_aps_fc + 1024`, live TCLK decryption, and full export -> restore round-trip.
//! 4. **Frame Counter Exhaustion (`u32::MAX - 1030 .. u32::MAX`) & `FC = 0` First-Frame
//!    Boundary Matrix** (`05-3474-23` §4.3.1 / §4.4.1):
//!    - TX succeeds through `u32::MAX - 1`, fails closed at `u32::MAX`; reboot at `u32::MAX - 500`
//!      saturates cleanly without wrapping; RX `FC = 0` accepted once, persisted across
//!      snapshot + reboot, second `FC = 0` rejected as replay (both NWK and APS).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use ieee802154_core::aes_ccm::{ccm_star_encrypt_with_cipher, Aes128, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_switch_key_aps, decrypt_aps_command_payload, ApsDeliveryMode, ApsFrameType, ApsHeader,
    SwitchKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus, CLUSTER_ON_OFF,
};
use zigbee_host::nwk::{
    build_zigbee_nonce, decrypt_nwk_frame, encrypt_nwk_frame, NwkAuxSecHeader, NwkFrameControl,
    NwkHeader, ZigbeeKeyType,
};
use zigbee_host::{
    decode_snapshot, encrypt_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType,
    GpSecurityLevel, HostError, NwkError, SNAPSHOT_FC_SAFETY_JUMP,
};
use zigbee_ncp::{ZigbeeNcp, NV_ITEM_HOST_FC};
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, sys_cmd, AfDataRequest, AfRegisterReq, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SysNvReadReq, SysOsalNvReadReq, SysOsalNvWriteReq, SysResetReq, UtilAssocFindDeviceRsp,
    ZnpStatus, EX_ADDRMGR, EX_APS_KEY_DATA_TABLE, EX_DEVICE_LIST, EX_NWK_SEC_MATERIAL_TABLE,
    EX_TCLK_TABLE, NV_APS_LINK_KEY_TABLE, NV_CHANLIST, NV_EXTADDR, NV_EXTENDED_PAN_ID, NV_NIB,
    NV_NWKKEY, NV_NWK_ACTIVE_KEY_INFO, NV_OSAL_SUB_ID, NV_PANID, NV_PRECFGKEY, NV_SYS_ID_OSAL,
    NV_SYS_ID_ZSTACK, NV_TCLK_SEED,
};

const COORD_IEEE: u64 = 0x0012_4B00_CAFE_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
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

/// Mirror of `zigbee-ncp/src/ncp/persistence.rs` constants for boundary verification.
const FC_PERSIST_HARD_LIMIT: u32 = SNAPSHOT_FC_SAFETY_JUMP - 64;
const NV_FAIL_BACKOFF_US: u64 = 5_000_000;

// ===========================================================================
// Harness 1: CrashJournalNvStore (deterministic write-journal + torn-write + fault injector)
// ===========================================================================

type NvKey = (u8, u16, u16);

#[derive(Clone, Debug)]
struct NvJournalOp {
    key: NvKey,
    /// `Some(bytes)` for a write, `None` for a delete.
    new_val: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
struct CrashJournalNvStore {
    initial: BTreeMap<NvKey, Vec<u8>>,
    data: BTreeMap<NvKey, Vec<u8>>,
    journal: Vec<NvJournalOp>,
    record_journal: bool,
    fail_try_len: BTreeSet<NvKey>,
    fail_get: BTreeSet<NvKey>,
    fail_try_set: BTreeSet<NvKey>,
    fail_all_writes: bool,
}

impl CrashJournalNvStore {
    fn new() -> Self {
        Self {
            initial: BTreeMap::new(),
            data: BTreeMap::new(),
            journal: Vec::new(),
            record_journal: true,
            fail_try_len: BTreeSet::new(),
            fail_get: BTreeSet::new(),
            fail_try_set: BTreeSet::new(),
            fail_all_writes: false,
        }
    }

    fn from_map(map: BTreeMap<NvKey, Vec<u8>>) -> Self {
        Self {
            initial: map.clone(),
            data: map,
            journal: Vec::new(),
            record_journal: false,
            fail_try_len: BTreeSet::new(),
            fail_get: BTreeSet::new(),
            fail_try_set: BTreeSet::new(),
            fail_all_writes: false,
        }
    }

    /// Reconstruct exact NV state immediately after applying the first `op_count` journaled ops.
    fn fork_at(&self, op_count: usize) -> Self {
        let mut map = self.initial.clone();
        for op in self.journal.iter().take(op_count) {
            match &op.new_val {
                Some(v) => {
                    map.insert(op.key, v.clone());
                }
                None => {
                    map.remove(&op.key);
                }
            }
        }
        Self::from_map(map)
    }

    /// Reconstruct NV state immediately before op `op_idx`, then apply a torn write of op `op_idx`:
    /// - If `truncate` is true and value length > 1, truncates to half length.
    /// - Otherwise bit-flips a byte in the written value.
    ///
    /// Returns `None` if op `op_idx` is a delete or empty write.
    fn fork_torn_at(&self, op_idx: usize, truncate: bool) -> Option<Self> {
        let op = self.journal.get(op_idx)?;
        let raw = op.new_val.as_ref()?;
        if raw.is_empty() {
            return None;
        }
        let mut forked = self.fork_at(op_idx);
        let mut torn = raw.clone();
        if truncate && torn.len() > 1 {
            torn.truncate(torn.len() / 2);
        } else {
            let flip_idx = torn.len() / 2;
            torn[flip_idx] ^= 0x5A;
        }
        forked.data.insert(op.key, torn);
        Some(forked)
    }

    fn clear_all_faults(&mut self) {
        self.fail_try_len.clear();
        self.fail_get.clear();
        self.fail_try_set.clear();
        self.fail_all_writes = false;
    }

    fn clone_clean(&self) -> Self {
        Self::from_map(self.data.clone())
    }
}

impl NvStore for CrashJournalNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        if self.fail_get.contains(&(sys_id, item_id, sub_id)) {
            return None;
        }
        self.data.get(&(sys_id, item_id, sub_id)).cloned()
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        if self.fail_get.contains(&(sys_id, item_id, sub_id)) {
            return None;
        }
        let v = self.data.get(&(sys_id, item_id, sub_id))?;
        let n = v.len().min(out.len());
        out[..n].copy_from_slice(&v[..n]);
        Some(v.len())
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        let key = (sys_id, item_id, sub_id);
        self.data.insert(key, value.to_vec());
        if self.record_journal {
            self.journal.push(NvJournalOp {
                key,
                new_val: Some(value.to_vec()),
            });
        }
    }

    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        let key = (sys_id, item_id, sub_id);
        if self.fail_all_writes || self.fail_try_set.contains(&key) {
            return false;
        }
        self.set(sys_id, item_id, sub_id, value);
        true
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        let key = (sys_id, item_id, sub_id);
        let removed = self.data.remove(&key).is_some();
        if removed && self.record_journal {
            self.journal.push(NvJournalOp { key, new_val: None });
        }
        removed
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.data.get(&(sys_id, item_id, sub_id)).map(Vec::len)
    }

    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        if self.fail_try_len.contains(&(sys_id, item_id, sub_id)) {
            return Err(());
        }
        Ok(self.len(sys_id, item_id, sub_id))
    }
}

// ===========================================================================
// Harness 2: GlobalNonceUniquenessOracle
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum NonceLayer {
    Nwk,
    Aps,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct NonceTuple {
    layer: NonceLayer,
    key: [u8; 16],
    src_ieee: u64,
    sec_ctrl: u8,
    fc: u32,
}

#[derive(Clone, Debug)]
struct GlobalNonceUniquenessOracle {
    nwk_keys: Vec<[u8; 16]>,
    aps_keys: Vec<[u8; 16]>,
    seen: BTreeMap<NonceTuple, String>,
    nwk_frames_seen: usize,
    aps_frames_seen: usize,
}

impl GlobalNonceUniquenessOracle {
    fn new(nwk_keys: Vec<[u8; 16]>, aps_keys: Vec<[u8; 16]>) -> Self {
        Self {
            nwk_keys,
            aps_keys,
            seen: BTreeMap::new(),
            nwk_frames_seen: 0,
            aps_frames_seen: 0,
        }
    }

    fn record_nonce(&mut self, tuple: NonceTuple, context: &str) {
        if let Some(prev_ctx) = self.seen.get(&tuple) {
            panic!(
                "NONCE COLLISION DETECTED! layer={:?} key={:02X?} src_ieee={:#018X} sec_ctrl={:#04X} fc={} | first seen in [{}], collided in [{}]",
                tuple.layer, tuple.key, tuple.src_ieee, tuple.sec_ctrl, tuple.fc, prev_ctx, context
            );
        }
        self.seen.insert(tuple, context.to_string());
    }

    /// Inspect every outbound Spinel `StreamRaw` frame, extract NWK and (when present) APS
    /// AES-CCM* nonces, and assert strict global uniqueness.
    fn ingest_spinel_frames(&mut self, frames: &[Vec<u8>], default_src_ieee: u64, context: &str) {
        for raw in frames {
            let Ok(sp) = decode_spinel_frame(raw) else {
                continue;
            };
            if sp.cmd != SpinelCmd::PropValueSet || sp.prop != Some(SpinelProp::StreamRaw) {
                continue;
            }
            let Ok(mac) = parse_frame(sp.payload) else {
                continue;
            };
            if mac.prefix.fcf.frame_type != FrameType::Data || mac.payload.len() < 8 {
                continue;
            }
            let Ok((nwk_hdr, nwk_hdr_len)) = NwkHeader::parse(mac.payload) else {
                continue;
            };

            let nwk_payload_storage: Vec<u8>;
            let aps_slice: &[u8] = if nwk_hdr.frame_ctrl.security {
                let Ok((aux, _aux_len)) = NwkAuxSecHeader::parse(&mac.payload[nwk_hdr_len..])
                else {
                    continue;
                };
                let src_ieee = aux
                    .source_ieee
                    .or(nwk_hdr.src_ieee)
                    .unwrap_or(default_src_ieee);
                // Find which known NWK key decrypts this frame.
                let mut matched_key: Option<[u8; 16]> = None;
                let mut decrypted: Option<Vec<u8>> = None;
                for &k in &self.nwk_keys {
                    if let Ok(dec) = decrypt_nwk_frame(mac.payload, &k, Some(src_ieee)) {
                        matched_key = Some(k);
                        decrypted = Some(dec.payload);
                        break;
                    }
                }
                let key = matched_key.unwrap_or_else(|| {
                    panic!(
                        "Oracle failed to decrypt NWK frame in [{}] (fc={}, key_seq={:?})",
                        context, aux.frame_counter, aux.key_seq_num
                    )
                });
                self.nwk_frames_seen += 1;
                self.record_nonce(
                    NonceTuple {
                        layer: NonceLayer::Nwk,
                        key,
                        src_ieee,
                        sec_ctrl: aux.sec_ctrl_crypto(),
                        fc: aux.frame_counter,
                    },
                    context,
                );
                nwk_payload_storage = decrypted.unwrap();
                &nwk_payload_storage
            } else {
                &mac.payload[nwk_hdr_len..]
            };

            // If NWK Data frame carries an APS-secured frame, also inspect the APS nonce!
            if nwk_hdr.frame_ctrl.frame_type == zigbee_host::nwk::NwkFrameType::Data {
                if let Ok((aps_hdr, aps_hdr_len)) = ApsHeader::parse(aps_slice) {
                    if aps_hdr.security && aps_slice.len() > aps_hdr_len {
                        if let Ok((aps_aux, _)) = NwkAuxSecHeader::parse(&aps_slice[aps_hdr_len..])
                        {
                            let aps_src_ieee = aps_aux.source_ieee.unwrap_or(default_src_ieee);
                            let mut matched_aps_key: Option<[u8; 16]> = None;
                            for &k in &self.aps_keys {
                                if decrypt_aps_command_payload(
                                    aps_slice,
                                    aps_hdr_len,
                                    &k,
                                    Some(aps_src_ieee),
                                )
                                .is_ok()
                                {
                                    matched_aps_key = Some(k);
                                    break;
                                }
                            }
                            if let Some(k) = matched_aps_key {
                                self.aps_frames_seen += 1;
                                self.record_nonce(
                                    NonceTuple {
                                        layer: NonceLayer::Aps,
                                        key: k,
                                        src_ieee: aps_src_ieee,
                                        sec_ctrl: aps_aux.sec_ctrl_crypto(),
                                        fc: aps_aux.frame_counter,
                                    },
                                    context,
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

// ===========================================================================
// Shared Frame / ZNP / Spinel Helpers
// ===========================================================================

fn decode_znp_frames(raws: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raws {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_znp<N: NvStore>(ncp: &mut ZigbeeNcp<N>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp_frames(&ncp.drain_znp_tx())
}

fn form_network<N: NvStore>(ncp: &mut ZigbeeNcp<N>, pan_id: u16, nwk_key: [u8; 16], now_us: u64) {
    let writes = [
        (NV_PANID, pan_id.to_le_bytes().to_vec()),
        (NV_EXTENDED_PAN_ID, COORD_IEEE.to_le_bytes().to_vec()),
        (NV_CHANLIST, (1u32 << TEST_CHANNEL).to_le_bytes().to_vec()),
        (NV_PRECFGKEY, nwk_key.to_vec()),
    ];
    for (i, (id, value)) in writes.into_iter().enumerate() {
        ncp.feed_znp_bytes(
            &SysOsalNvWriteReq {
                id,
                offset: 0,
                value,
            }
            .to_frame()
            .encode(),
            now_us + (i as u64) * 10,
        );
    }
    ncp.feed_znp_bytes(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame()
        .encode(),
        now_us + 50,
    );
    ncp.feed_znp_bytes(
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![CLUSTER_ON_OFF],
            out_clusters: vec![CLUSTER_ON_OFF],
        }
        .to_frame()
        .encode(),
        now_us + 60,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        now_us + 70,
    );
    ncp.tick(now_us + 100);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

/// Resume an already-configured NV store without rewriting `NV_PRECFGKEY` / `NV_PANID`.
fn boot_resume_from_nv<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) {
    ncp.feed_znp_bytes(
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![CLUSTER_ON_OFF],
            out_clusters: vec![CLUSTER_ON_OFF],
        }
        .to_frame()
        .encode(),
        now_us,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        now_us + 10,
    );
    ncp.tick(now_us + 20);
}

fn wrap_stream_raw_rx(psdu: &[u8]) -> Vec<u8> {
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

#[allow(clippy::too_many_arguments)]
fn build_encrypted_zcl_psdu(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    nwk_key: &[u8; 16],
    key_seq: u8,
    nwk_fc: u32,
    nwk_seq: u8,
    aps_counter: u8,
    zcl_payload: &[u8],
) -> Vec<u8> {
    let aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(0x0104),
        src_endpoint: Some(1),
        aps_counter,
        ext_hdr: None,
    };
    let mut aps_bytes = aps.encode();
    aps_bytes.extend_from_slice(zcl_payload);

    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 5,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, key_seq);
    let nwk_buf = encrypt_nwk_frame(&nwk_hdr, &aux, &aps_bytes, nwk_key).expect("encrypt nwk");

    let mac = FrameBuilder {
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
        seq_num: Some(nwk_seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: &nwk_buf,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&mac, &mut psdu).expect("build mac");
    psdu[..len].to_vec()
}

/// Build an NWK+APS-secured `Update-Device` (`0x06`) command PSDU encrypted under a device's
/// custom Trust Center Link Key (`ZigbeeKeyType::DataKey`), with explicit `nwk_fc` and `aps_fc`.
#[allow(clippy::too_many_arguments)]
fn build_aps_secured_update_device_psdu(
    pan_id: u16,
    router_short: u16,
    router_ieee: u64,
    nwk_key: &[u8; 16],
    key_seq: u8,
    nwk_fc: u32,
    nwk_seq: u8,
    aps_key: &[u8; 16],
    aps_fc: u32,
    aps_counter: u8,
    joining_ieee: u64,
    joining_short: u16,
) -> Vec<u8> {
    let upd = UpdateDeviceCommand {
        device_ieee: joining_ieee,
        device_short: joining_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let mut cmd_payload = upd.encode();

    let aps_hdr = ApsHeader::command(aps_counter, true, true);
    let aps_hdr_bytes = aps_hdr.encode();

    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(router_ieee),
        key_seq_num: None,
    };
    let mut aux_crypto = [0u8; 14];
    let aux_len = aux
        .try_encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto)
        .expect("encode aps aux");

    let mut aad = Vec::with_capacity(aps_hdr_bytes.len() + aux_len);
    aad.extend_from_slice(&aps_hdr_bytes);
    aad.extend_from_slice(&aux_crypto[..aux_len]);

    let nonce = build_zigbee_nonce(router_ieee, aps_fc, aux.sec_ctrl_crypto());
    let cipher = Aes128::new(aps_key);
    let mut mic = [0u8; 4];
    ccm_star_encrypt_with_cipher(
        &cipher,
        &nonce,
        &aad,
        &mut cmd_payload,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .expect("ccm encrypt aps");

    let mut aps_frame = Vec::with_capacity(aad.len() + cmd_payload.len() + 4);
    aps_frame.extend_from_slice(&aps_hdr_bytes);
    aps_frame.push(aux.sec_ctrl_wire());
    aps_frame.extend_from_slice(&aux_crypto[1..aux_len]);
    aps_frame.extend_from_slice(&cmd_payload);
    aps_frame.extend_from_slice(&mic);

    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: router_short,
        radius: 5,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let nwk_aux = NwkAuxSecHeader::network_key(nwk_fc, router_ieee, key_seq);
    let nwk_buf = encrypt_nwk_frame(&nwk_hdr, &nwk_aux, &aps_frame, nwk_key).expect("encrypt nwk");

    let mac = FrameBuilder {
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
        seq_num: Some(nwk_seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(router_short),
        aux_security: None,
        header_ies: &[],
        payload: &nwk_buf,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&mac, &mut psdu).expect("build mac");
    psdu[..len].to_vec()
}

fn send_af_unicast<N: NvStore>(
    ncp: &mut ZigbeeNcp<N>,
    dst_short: u16,
    trans_id: u8,
    now_us: u64,
) -> (u8, Vec<Vec<u8>>) {
    let req = AfDataRequest {
        dst_addr: dst_short,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id,
        options: 0x00,
        radius: 5,
        data: vec![0x11, trans_id, 0x01],
    };
    let znp_rsps = send_znp(ncp, &req.to_frame(), now_us);
    let srsp_status = znp_rsps
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_REQUEST
        })
        .and_then(|f| f.payload.first().copied())
        .unwrap_or(0xFF);
    let confirm_status = znp_rsps
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
        })
        .and_then(|f| f.payload.first().copied());
    let effective_status = if srsp_status != ZnpStatus::Success.as_u8() {
        srsp_status
    } else {
        confirm_status.unwrap_or(srsp_status)
    };
    let spinel = ncp.drain_spinel_tx();
    (effective_status, spinel)
}

fn register_router_neighbor<N: NvStore>(
    ncp: &mut ZigbeeNcp<N>,
    short: u16,
    ieee: u64,
    tclk: Option<[u8; 16]>,
    nwk_key: &[u8; 16],
    key_seq: u8,
    now_us: u64,
) {
    ncp.host_mut()
        .expect("host")
        .import_backup_device(short, ieee, tclk);
    let psdu = build_encrypted_zcl_psdu(
        TEST_PAN_ID,
        short,
        ieee,
        nwk_key,
        key_seq,
        1,
        1,
        1,
        &[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x00],
    );
    let _ = ncp.feed_spinel_frame(&wrap_stream_raw_rx(&psdu), now_us);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

// ===========================================================================
// Harness 3: ZStackBackupFuzzer (deterministic PRNG heterogeneous Z-Stack 3.x backup)
// ===========================================================================

struct Xorshift64(u64);

impl Xorshift64 {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_bytes_16(&mut self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.next_u64().to_le_bytes());
        out[8..16].copy_from_slice(&self.next_u64().to_le_bytes());
        if out == [0u8; 16] {
            out[0] = 1;
        }
        out
    }
}

#[derive(Clone, Debug)]
struct FuzzedBackupDevice {
    short_addr: u16,
    ieee: u64,
    expected_tclk: Option<[u8; 16]>,
    unverified_derived_tclk: Option<[u8; 16]>,
    is_direct_ed: bool,
    rx_on_when_idle: bool,
}

struct FuzzedBackup {
    nv: CrashJournalNvStore,
    nwk_key: [u8; 16],
    path_a_verified: Vec<FuzzedBackupDevice>,
    path_a_unverified: Vec<FuzzedBackupDevice>,
    path_b_explicit: Vec<FuzzedBackupDevice>,
    expected_max_aps_fc: u32,
}

struct ZStackBackupFuzzer {
    rng: Xorshift64,
}

impl ZStackBackupFuzzer {
    fn new(seed: u64) -> Self {
        Self {
            rng: Xorshift64::new(seed),
        }
    }

    fn derive_path_a_key(tclk_seed: &[u8; 16], ext_addr: u64, seed_shift: u8) -> [u8; 16] {
        let ext_le = ext_addr.to_le_bytes();
        let shift = usize::from(seed_shift) % 16;
        let mut derived = [0u8; 16];
        for j in 0..16 {
            derived[j] = tclk_seed[(j + shift) % 16] ^ ext_le[j % 8];
        }
        derived
    }

    fn build_heterogeneous_backup(&mut self) -> FuzzedBackup {
        let mut nv = CrashJournalNvStore::new();
        nv.record_journal = false;

        let nwk_key = KEY_0;
        let tclk_seed = self.rng.next_bytes_16();

        nv.set(
            NV_SYS_ID_OSAL,
            NV_PANID,
            NV_OSAL_SUB_ID,
            &TEST_PAN_ID.to_le_bytes(),
        );
        nv.set(
            NV_SYS_ID_OSAL,
            NV_EXTENDED_PAN_ID,
            NV_OSAL_SUB_ID,
            &COORD_IEEE.to_le_bytes(),
        );
        nv.set(
            NV_SYS_ID_OSAL,
            NV_CHANLIST,
            NV_OSAL_SUB_ID,
            &(1u32 << TEST_CHANNEL).to_le_bytes(),
        );
        nv.set(NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID, &nwk_key);
        let mut active_info = [0u8; 17];
        active_info[0] = 3; // key seq 3
        active_info[1..17].copy_from_slice(&nwk_key);
        nv.set(
            NV_SYS_ID_OSAL,
            NV_NWK_ACTIVE_KEY_INFO,
            NV_OSAL_SUB_ID,
            &active_info,
        );
        nv.set(NV_SYS_ID_OSAL, NV_TCLK_SEED, NV_OSAL_SUB_ID, &tclk_seed);

        let mut addrmgr_idx: u16 = 0;
        let mut tclk_idx: u16 = 0;
        let mut dev_list_idx: u16 = 0;
        let mut expected_max_aps_fc: u32 = 0;

        let mut path_a_verified = Vec::new();
        let mut path_a_unverified = Vec::new();
        let mut path_b_explicit = Vec::new();

        // Path A: 16 verified entries covering ALL seedShift 0..15.
        for shift in 0u8..16u8 {
            let short_addr = 0x1100 + u16::from(shift);
            let ieee = 0x0015_8D00_AAAA_0000u64 + u64::from(shift) + 1;
            let derived = Self::derive_path_a_key(&tclk_seed, ieee, shift);
            let tx_fc = 100_000 + u32::from(shift) * 1_000;
            expected_max_aps_fc = expected_max_aps_fc.max(tx_fc);

            let mut am = [0u8; 11];
            am[0] = 0x01;
            am[1..3].copy_from_slice(&short_addr.to_le_bytes());
            am[3..11].copy_from_slice(&ieee.to_le_bytes());
            nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, addrmgr_idx, &am);

            let mut tclk = [0u8; 19];
            tclk[0..4].copy_from_slice(&tx_fc.to_le_bytes());
            tclk[8..16].copy_from_slice(&ieee.to_le_bytes());
            tclk[16] = 0x02; // verified
            tclk[18] = shift;
            nv.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, tclk_idx, &tclk);

            // Make shift 0 sleepy SED (0x01) and shift 1 rx-on-idle RFD (0x02).
            let (is_direct_ed, rx_on_when_idle) = if shift == 0 {
                let mut dl = [0u8; UtilAssocFindDeviceRsp::WIRE_LEN];
                dl[0..2].copy_from_slice(&short_addr.to_le_bytes());
                dl[2..4].copy_from_slice(&addrmgr_idx.to_le_bytes());
                dl[4] = 0x01; // CHILD_RFD (sleepy)
                nv.set(NV_SYS_ID_ZSTACK, EX_DEVICE_LIST, dev_list_idx, &dl);
                dev_list_idx += 1;
                (true, false)
            } else if shift == 1 {
                let mut dl = [0u8; UtilAssocFindDeviceRsp::WIRE_LEN];
                dl[0..2].copy_from_slice(&short_addr.to_le_bytes());
                dl[2..4].copy_from_slice(&addrmgr_idx.to_le_bytes());
                dl[4] = 0x02; // CHILD_RFD_RX_IDLE
                nv.set(NV_SYS_ID_ZSTACK, EX_DEVICE_LIST, dev_list_idx, &dl);
                dev_list_idx += 1;
                (true, true)
            } else {
                (false, true)
            };

            path_a_verified.push(FuzzedBackupDevice {
                short_addr,
                ieee,
                expected_tclk: Some(derived),
                unverified_derived_tclk: None,
                is_direct_ed,
                rx_on_when_idle,
            });
            addrmgr_idx += 1;
            tclk_idx += 1;
        }

        // Path A: 2 unverified entries (keyAttr = 0x00 and 0x01) must NOT import derived TCLK,
        // though their txFrmCntr still participates in backup_max_aps_fc.
        for (i, attr) in [0x00u8, 0x01u8].into_iter().enumerate() {
            let short_addr = 0x1200 + i as u16;
            let ieee = 0x0015_8D00_BBBB_0001u64 + i as u64;
            let shift = (i as u8) + 3;
            let derived = Self::derive_path_a_key(&tclk_seed, ieee, shift);
            let tx_fc = 200_000 + (i as u32) * 5_000;
            expected_max_aps_fc = expected_max_aps_fc.max(tx_fc);

            let mut am = [0u8; 11];
            am[0] = 0x01;
            am[1..3].copy_from_slice(&short_addr.to_le_bytes());
            am[3..11].copy_from_slice(&ieee.to_le_bytes());
            nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, addrmgr_idx, &am);

            let mut tclk = [0u8; 19];
            tclk[0..4].copy_from_slice(&tx_fc.to_le_bytes());
            tclk[8..16].copy_from_slice(&ieee.to_le_bytes());
            tclk[16] = attr;
            tclk[18] = shift;
            nv.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, tclk_idx, &tclk);

            path_a_unverified.push(FuzzedBackupDevice {
                short_addr,
                ieee,
                expected_tclk: None,
                unverified_derived_tclk: Some(derived),
                is_direct_ed: false,
                rx_on_when_idle: true,
            });
            addrmgr_idx += 1;
            tclk_idx += 1;
        }

        // Path B: 4 explicit APS link key entries via NV_APS_LINK_KEY_TABLE + EX_ADDRMGR +
        // EX_APS_KEY_DATA_TABLE with high txFrmCntr (up to 750_000).
        let path_b_count: u16 = 4;
        let mut lk_table = Vec::with_capacity(2 + usize::from(path_b_count) * 5);
        lk_table.extend_from_slice(&path_b_count.to_le_bytes());
        for i in 0..path_b_count {
            let short_addr = 0x2200 + i;
            let ieee = 0x0015_8D00_CCCC_0001u64 + u64::from(i);
            let explicit_key = self.rng.next_bytes_16();
            let tx_fc = 600_000 + u32::from(i) * 50_000;
            expected_max_aps_fc = expected_max_aps_fc.max(tx_fc);

            let ami = addrmgr_idx;
            let mut am = [0u8; 11];
            am[0] = 0x01;
            am[1..3].copy_from_slice(&short_addr.to_le_bytes());
            am[3..11].copy_from_slice(&ieee.to_le_bytes());
            nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, ami, &am);

            let key_nv_id = i;
            let mut kd = [0u8; 24];
            kd[0..16].copy_from_slice(&explicit_key);
            kd[16..20].copy_from_slice(&tx_fc.to_le_bytes());
            nv.set(NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, key_nv_id, &kd);

            lk_table.extend_from_slice(&ami.to_le_bytes());
            lk_table.extend_from_slice(&key_nv_id.to_le_bytes());
            lk_table.push(0x00);

            path_b_explicit.push(FuzzedBackupDevice {
                short_addr,
                ieee,
                expected_tclk: Some(explicit_key),
                unverified_derived_tclk: None,
                is_direct_ed: false,
                rx_on_when_idle: true,
            });
            addrmgr_idx += 1;
        }
        nv.set(
            NV_SYS_ID_OSAL,
            NV_APS_LINK_KEY_TABLE,
            NV_OSAL_SUB_ID,
            &lk_table,
        );

        FuzzedBackup {
            nv,
            nwk_key,
            path_a_verified,
            path_a_unverified,
            path_b_explicit,
            expected_max_aps_fc,
        }
    }
}

// ===========================================================================
// Harness 4: KeyRotationTimeline
// ===========================================================================

struct KeyRotationTimeline {
    ncp: ZigbeeNcp<CrashJournalNvStore>,
    now_us: u64,
    ffd_short: u16,
    ffd_ieee: u64,
    sed_short: u16,
    sed_ieee: u64,
}

impl KeyRotationTimeline {
    fn new(initial_key: [u8; 16], initial_seq: u8) -> Self {
        let mut nv = CrashJournalNvStore::new();
        nv.record_journal = false;
        let mut active = [0u8; 17];
        active[0] = initial_seq;
        active[1..17].copy_from_slice(&initial_key);
        nv.set(
            NV_SYS_ID_OSAL,
            NV_NWK_ACTIVE_KEY_INFO,
            NV_OSAL_SUB_ID,
            &active,
        );

        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
        form_network(&mut ncp, TEST_PAN_ID, initial_key, 1_000);
        assert_eq!(
            ncp.host().expect("host").config().network_key_seq_num,
            initial_seq
        );

        let ffd_short = 0x3001;
        let ffd_ieee = 0x0015_8D00_3001_0001;
        let sed_short = 0x3002;
        let sed_ieee = 0x0015_8D00_3002_0002;

        ncp.host_mut()
            .unwrap()
            .import_backup_device(ffd_short, ffd_ieee, None);
        ncp.host_mut()
            .unwrap()
            .import_backup_device(sed_short, sed_ieee, None);
        ncp.host_mut()
            .unwrap()
            .mark_backup_end_device(sed_short, false);

        Self {
            ncp,
            now_us: 20_000,
            ffd_short,
            ffd_ieee,
            sed_short,
            sed_ieee,
        }
    }

    fn inject_rx_from(
        &mut self,
        src_short: u16,
        src_ieee: u64,
        key: &[u8; 16],
        key_seq: u8,
        nwk_fc: u32,
        seq: u8,
    ) -> bool {
        self.now_us += 10_000;
        let psdu = build_encrypted_zcl_psdu(
            TEST_PAN_ID,
            src_short,
            src_ieee,
            key,
            key_seq,
            nwk_fc,
            seq,
            seq,
            &[0x18, seq, 0x0A, 0x00, 0x00, 0x10, 0x01],
        );
        let _ = self.ncp.drain_znp_tx();
        let _ = self.ncp.drain_spinel_tx();
        let _ = self
            .ncp
            .feed_spinel_frame(&wrap_stream_raw_rx(&psdu), self.now_us);
        let znp = decode_znp_frames(&self.ncp.drain_znp_tx());
        znp.iter().any(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG
        })
    }

    fn rotate(&mut self, new_key: [u8; 16], new_seq: u8) -> Result<Vec<u8>, HostError> {
        self.ncp
            .host_mut()
            .unwrap()
            .rotate_network_key(new_key, new_seq)
    }
}

// ===========================================================================
// AREA 1 TESTS: Multi-Reboot Power-Cut & Torn-Write NVS Crash-Consistency
// ===========================================================================

/// Area 1.1: Composite workload (form -> join + TCLK -> TX 1,200 frames -> GP RX -> key rotate ->
/// soft reset) under `CrashJournalNvStore`. Fork NV at EVERY write index `k` (plus torn-write
/// truncated and bit-flipped variants at `k`), cold-boot a fresh `ZigbeeNcp`, run 2 more
/// crash-reboot cycles, and feed every emitted NWK/APS frame into `GlobalNonceUniquenessOracle`.
#[test]
fn area1_crash_journal_every_write_and_torn_write_nonce_uniqueness() {
    let router_short = 0x4001u16;
    let router_ieee = 0x0015_8D00_4001_0001u64;
    let router_tclk: [u8; 16] = [0x77; 16];
    let gp_src_id: u32 = 0x0123_4567;
    let gp_key: [u8; 16] = [0x99; 16];

    let nv = CrashJournalNvStore::new();
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));

    let mut oracle = GlobalNonceUniquenessOracle::new(
        vec![KEY_0, KEY_1],
        vec![router_tclk, zigbee_host::ZIGBEE_ALLIANCE_09_KEY],
    );
    // Snapshot the oracle state after each journal length so forked runs at op index `k`
    // inherit every pre-crash frame emitted up through op `k`.
    let mut oracle_at_op: Vec<GlobalNonceUniquenessOracle> = vec![oracle.clone()];
    let sync_oracle_checkpoints =
        |ncp: &ZigbeeNcp<CrashJournalNvStore>,
         oracle: &GlobalNonceUniquenessOracle,
         checkpoints: &mut Vec<GlobalNonceUniquenessOracle>| {
            let jlen = ncp.server().nv().journal.len();
            while checkpoints.len() <= jlen {
                checkpoints.push(oracle.clone());
            }
            if let Some(last) = checkpoints.last_mut() {
                *last = oracle.clone();
            }
        };

    let mut now_us: u64 = 1_000;
    // 1. Form network.
    form_network(&mut ncp, TEST_PAN_ID, KEY_0, now_us);
    sync_oracle_checkpoints(&ncp, &oracle, &mut oracle_at_op);

    // 2. Join router + verified custom TCLK + APS-secured Remove-Device TX (exercises APS FC).
    now_us += 50_000;
    register_router_neighbor(
        &mut ncp,
        router_short,
        router_ieee,
        Some(router_tclk),
        &KEY_0,
        0,
        now_us,
    );
    let aps_rm = ncp
        .host_mut()
        .unwrap()
        .build_remove_device_spinel(router_short, router_ieee, 0x0015_8D00_DEAD_BEEF)
        .expect("build remove device");
    oracle.ingest_spinel_frames(&[aps_rm], COORD_IEEE, "pre-crash:aps-rm");
    ncp.flush_persistence(now_us + 1_000);
    sync_oracle_checkpoints(&ncp, &oracle, &mut oracle_at_op);

    // 3. TX 1,200 AF frames (crossing multiple FC_PERSIST_STEP = 512 boundaries).
    for i in 0u32..1_200u32 {
        now_us += 20_000;
        let (status, spinel) = send_af_unicast(&mut ncp, router_short, (i & 0xFF) as u8, now_us);
        assert_eq!(status, ZnpStatus::Success.as_u8(), "pre-crash AF TX #{i}");
        oracle.ingest_spinel_frames(&spinel, COORD_IEEE, &format!("pre-crash:tx#{i}"));
        ncp.tick(now_us + 1_000);
        let tick_sp = ncp.drain_spinel_tx();
        oracle.ingest_spinel_frames(&tick_sp, COORD_IEEE, &format!("pre-crash:tick#{i}"));
        sync_oracle_checkpoints(&ncp, &oracle, &mut oracle_at_op);
    }

    // 4. Green Power RX (register GP key via GP_SEC_RSP, inject encrypted GP frame, flush).
    now_us += 100_000;
    let mut gp_sec_rsp = vec![
        0x00, // Status = GP_SEC_RSP_MATCH
        0x00, // dGPStubHandle
        0x00, // Endpoint
        0x00, // AppId = SrcId
    ];
    gp_sec_rsp.extend_from_slice(&gp_src_id.to_le_bytes()); // SrcId
    gp_sec_rsp.extend_from_slice(&[0u8; 4]); // IEEE high padding (8-byte field in GP_SEC_RSP)
    gp_sec_rsp.push(0x02); // SecurityLevel = EncMic32 (2)
    gp_sec_rsp.push(0x04); // SecurityKeyType = Individual (4)
    gp_sec_rsp.extend_from_slice(&gp_key); // 16-byte key
    gp_sec_rsp.extend_from_slice(&10u32.to_le_bytes()); // SecurityFrameCounter
    let _ = send_znp(
        &mut ncp,
        &MtFrame::new(MtCmdType::Sreq, MtSubsys::Gp, gp_cmd::SEC_RSP, gp_sec_rsp),
        now_us,
    );
    let gp_frame = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        direction: GpDirection::FromZgpd,
        rx_after_tx: false,
        app_id: GpAppId::SrcId,
        src_id: Some(gp_src_id),
        src_ieee: None,
        endpoint: None,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: true,
        sec_frame_counter: Some(11),
        command_id: 0x20, // Toggle
        payload_offset: 0,
        command_payload: &[],
        mic: None,
    };
    let mut gp_nwk = [0u8; 64];
    let gp_len = encrypt_gp_frame_into(&gp_frame, &gp_key, &mut gp_nwk).expect("encrypt gp");
    let gp_mac = FrameBuilder {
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
        seq_num: Some(1),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: &gp_nwk[..gp_len],
    };
    let mut gp_psdu = [0u8; MAX_PSDU_LEN];
    let gp_psdu_len = build_frame(&gp_mac, &mut gp_psdu).expect("build gp mac");
    let _ = ncp.feed_spinel_frame(&wrap_stream_raw_rx(&gp_psdu[..gp_psdu_len]), now_us + 5_000);
    ncp.flush_persistence(now_us + 10_000);
    sync_oracle_checkpoints(&ncp, &oracle, &mut oracle_at_op);

    // 5. Key rotate K0 -> K1 + TX frames on K1.
    now_us += 100_000;
    let sw = ncp
        .host_mut()
        .unwrap()
        .rotate_network_key(KEY_1, 1)
        .expect("rotate K0->K1");
    oracle.ingest_spinel_frames(&[sw], COORD_IEEE, "pre-crash:switch-key");
    // Mirror active key info so NV reflects K1 after rotation.
    let mut active1 = [0u8; 17];
    active1[0] = 1;
    active1[1..17].copy_from_slice(&KEY_1);
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_NWK_ACTIVE_KEY_INFO,
            offset: 0,
            value: active1.to_vec(),
        }
        .to_frame(),
        now_us + 1_000,
    );
    ncp.flush_persistence(now_us + 2_000);
    for i in 0u8..5 {
        now_us += 20_000;
        let (st, sp) = send_af_unicast(&mut ncp, router_short, i, now_us);
        assert_eq!(st, ZnpStatus::Success.as_u8());
        oracle.ingest_spinel_frames(&sp, COORD_IEEE, &format!("pre-crash:k1-tx#{i}"));
        sync_oracle_checkpoints(&ncp, &oracle, &mut oracle_at_op);
    }

    // 6. Soft reset (SYS_RESET_REQ type=1 soft).
    now_us += 100_000;
    let _ = send_znp(&mut ncp, &SysResetReq { reset_type: 1 }.to_frame(), now_us);
    sync_oracle_checkpoints(&ncp, &oracle, &mut oracle_at_op);

    let journal_len = ncp.server().nv().journal.len();
    assert!(
        journal_len >= 10,
        "composite workload must generate >= 10 NV write/delete ops, got {journal_len}"
    );
    assert!(
        oracle.nwk_frames_seen >= 1_200,
        "expected >= 1,200 NWK frames in baseline oracle, got {}",
        oracle.nwk_frames_seen
    );
    assert!(
        oracle.aps_frames_seen >= 1,
        "expected >= 1 APS frame in baseline oracle, got {}",
        oracle.aps_frames_seen
    );

    let master_nv = ncp.server().nv().clone();

    // Helper: run 2 consecutive crash-reboot cycles from a forked NV store and assert zero
    // nonce collisions against the pre-crash oracle at op `k`.
    let verify_fork = |mut forked_nv: CrashJournalNvStore,
                       mut fork_oracle: GlobalNonceUniquenessOracle,
                       tag: &str| {
        for cycle in 1..=2 {
            let mut reboot_ncp =
                ZigbeeNcp::new(forked_nv.clone_clean(), COORD_IEEE, Some(TEST_TCLK_SEED));
            let base_t = 500_000 * cycle as u64;
            boot_resume_from_nv(&mut reboot_ncp, base_t);
            let boot_sp = reboot_ncp.drain_spinel_tx();

            // If network formed with a key outside {KEY_0, KEY_1} (e.g., pre-NV_PRECFGKEY op k),
            // register that derived fallback key in the oracle BEFORE inspecting boot frames.
            if let Some(h) = reboot_ncp.host() {
                let active_k = h.config().network_key;
                if !fork_oracle.nwk_keys.contains(&active_k) {
                    fork_oracle.nwk_keys.push(active_k);
                }
            }
            fork_oracle.ingest_spinel_frames(&boot_sp, COORD_IEEE, &format!("{tag}:c{cycle}:boot"));

            if let Some(h) = reboot_ncp.host() {
                let active_k = h.config().network_key;
                let active_seq = h.config().network_key_seq_num;
                // Ensure router is reachable as a 1-hop neighbor for unicast TX.
                if h.short_to_ieee(router_short).is_none() {
                    register_router_neighbor(
                        &mut reboot_ncp,
                        router_short,
                        router_ieee,
                        Some(router_tclk),
                        &active_k,
                        active_seq,
                        base_t + 1_000,
                    );
                }
            }

            // Emit 3 NWK AF frames + 1 APS-secured Remove-Device frame per reboot cycle.
            let mut any_af_succeeded = false;
            for j in 0u8..3 {
                let (st, sp) = send_af_unicast(
                    &mut reboot_ncp,
                    router_short,
                    j,
                    base_t + 10_000 + u64::from(j) * 5_000,
                );
                if st == ZnpStatus::Success.as_u8() {
                    any_af_succeeded = true;
                    fork_oracle.ingest_spinel_frames(
                        &sp,
                        COORD_IEEE,
                        &format!("{tag}:c{cycle}:af#{j}"),
                    );
                }
            }
            // Only call the direct host helper when ZigbeeNcp permitted TX (not fail-closed on
            // a torn/corrupted NV FC or snapshot record).
            if any_af_succeeded {
                if let Some(h) = reboot_ncp.host_mut() {
                    if let Ok(rm_sp) = h.build_remove_device_spinel(
                        router_short,
                        router_ieee,
                        0x0015_8D00_BEEF_0000 + cycle as u64,
                    ) {
                        fork_oracle.ingest_spinel_frames(
                            &[rm_sp],
                            COORD_IEEE,
                            &format!("{tag}:c{cycle}:aps-rm"),
                        );
                    }
                }
            }
            // Simulate abrupt power-cut (no flush_persistence) into next reboot cycle!
            forked_nv = reboot_ncp.server().nv().clone_clean();
        }
    };

    // Exhaustively test EVERY journal index k (clean cut + truncated + bit-flipped torn writes).
    for k in 0..=journal_len {
        let base_oracle = oracle_at_op[k.min(oracle_at_op.len() - 1)].clone();
        let forked = master_nv.fork_at(k);
        verify_fork(forked, base_oracle.clone(), &format!("clean@k={k}"));

        if k > 0 {
            let op_idx = k - 1;
            let pre_oracle = oracle_at_op[op_idx.min(oracle_at_op.len() - 1)].clone();
            if let Some(torn_trunc) = master_nv.fork_torn_at(op_idx, true) {
                verify_fork(
                    torn_trunc,
                    pre_oracle.clone(),
                    &format!("torn-trunc@op={op_idx}"),
                );
            }
            if let Some(torn_flip) = master_nv.fork_torn_at(op_idx, false) {
                verify_fork(torn_flip, pre_oracle, &format!("torn-flip@op={op_idx}"));
            }
        }
    }
}

/// Area 1.2: Boot-read fault recovery across all 7 NV items + `NV_FAIL_BACKOFF_US` healing.
#[test]
fn area1_boot_read_fault_recovery_all_7_nv_items_and_backoff_healing() {
    let router_short = 0x4101u16;
    let router_ieee = 0x0015_8D00_4101_0001u64;

    // Step 1: Build a healthy persisted NV store containing all 7 NV items with elevated FCs.
    let mut seed_nv = CrashJournalNvStore::new();
    seed_nv.record_journal = false;
    seed_nv.set(
        NV_SYS_ID_OSAL,
        NV_EXTADDR,
        NV_OSAL_SUB_ID,
        &COORD_IEEE.to_le_bytes(),
    );
    let mut nwkkey_raw = [0u8; 21];
    nwkkey_raw[0] = 0;
    nwkkey_raw[1..17].copy_from_slice(&KEY_0);
    nwkkey_raw[17..21].copy_from_slice(&12_000u32.to_le_bytes());
    seed_nv.set(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID, &nwkkey_raw);
    let mut nib = [0u8; 110];
    nib[109] = 4;
    seed_nv.set(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &nib);

    let mut ncp0 = ZigbeeNcp::new(seed_nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp0.set_initial_frame_counters(15_000, 18_000);
    form_network(&mut ncp0, TEST_PAN_ID, KEY_0, 1_000);
    register_router_neighbor(&mut ncp0, router_short, router_ieee, None, &KEY_0, 0, 5_000);
    ncp0.flush_persistence(10_000);

    let baseline_nwk_fc = ncp0.host().unwrap().nwk_frame_counter();
    let baseline_aps_fc = ncp0.host().unwrap().aps_frame_counter();
    let golden_nv = ncp0.server().nv().clone_clean();
    let golden_snap_bytes = golden_nv
        .get(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
        )
        .expect("golden snapshot persisted");

    // All 7 NV items read during `handle_form_network`:
    // (key, triggers_fc_block)
    let seven_items: [(NvKey, &str, bool); 7] = [
        (
            (
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT,
            ),
            "NV_ITEM_HOST_SNAPSHOT",
            true,
        ),
        (
            (NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, NV_SUB_HOST_FC),
            "NV_ITEM_HOST_FC",
            true,
        ),
        (
            (NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0),
            "EX_NWK_SEC_MATERIAL_TABLE",
            true,
        ),
        (
            (NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID),
            "NV_NWKKEY",
            true,
        ),
        (
            (NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID),
            "NV_PRECFGKEY",
            false,
        ),
        (
            (NV_SYS_ID_OSAL, NV_NWK_ACTIVE_KEY_INFO, NV_OSAL_SUB_ID),
            "NV_NWK_ACTIVE_KEY_INFO",
            false,
        ),
        ((NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID), "NV_NIB", false),
    ];

    for (fault_key, name, expects_fc_block) in seven_items {
        let mut nv = golden_nv.clone_clean();
        nv.fail_try_len.insert(fault_key);

        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
        boot_resume_from_nv(&mut ncp, 100_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        // Snapshot write MUST be blocked on ANY of the 7 boot-read faults.
        ncp.flush_persistence(105_000);
        assert_eq!(
            ncp.server().nv().data.get(&(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT
            )),
            Some(&golden_snap_bytes),
            "{name}: snapshot_write_blocked must prevent overwriting golden snapshot"
        );

        if expects_fc_block {
            // Attempt TX while faulted -> must fail closed and arm NV_FAIL_BACKOFF_US.
            let (st_faulted, sp_faulted) = send_af_unicast(&mut ncp, router_short, 1, 110_000);
            assert_eq!(
                st_faulted,
                ZnpStatus::Failure.as_u8(),
                "{name}: TX must fail closed while FC-critical NV item is faulted"
            );
            assert!(
                sp_faulted.is_empty(),
                "{name}: no radio frame may be emitted while fail-closed"
            );

            // Heal the NV fault, then retry BEFORE NV_FAIL_BACKOFF_US elapses (backoff armed during
            // boot_resume_from_nv's tick at 100_020) -> must remain backed off!
            ncp.server_mut().nv_mut().clear_all_faults();
            let (st_backoff, _) =
                send_af_unicast(&mut ncp, router_short, 2, 100_020 + NV_FAIL_BACKOFF_US - 1);
            assert_eq!(
                st_backoff,
                ZnpStatus::Failure.as_u8(),
                "{name}: retry inside NV_FAIL_BACKOFF_US must remain backed off"
            );

            // Advance clock past NV_FAIL_BACKOFF_US -> reconcile heals, raises FC by +1024, TX succeeds!
            let heal_t = 100_020 + NV_FAIL_BACKOFF_US + 1;
            let (st_healed, sp_healed) = send_af_unicast(&mut ncp, router_short, 3, heal_t);
            assert_eq!(
                st_healed,
                ZnpStatus::Success.as_u8(),
                "{name}: TX must succeed once fault healed and backoff expired"
            );
            assert!(
                !sp_healed.is_empty(),
                "{name}: healed TX must emit radio frame"
            );
            let h = ncp.host().unwrap();
            assert!(
                h.nwk_frame_counter() >= baseline_nwk_fc + SNAPSHOT_FC_SAFETY_JUMP,
                "{name}: healed NWK FC {} must be >= baseline {} + 1024",
                h.nwk_frame_counter(),
                baseline_nwk_fc
            );
            assert!(
                h.aps_frame_counter() >= baseline_aps_fc + SNAPSHOT_FC_SAFETY_JUMP,
                "{name}: healed APS FC {} must be >= baseline {} + 1024",
                h.aps_frame_counter(),
                baseline_aps_fc
            );
        }
    }
}

/// Area 1.3: Single-tick burst starting at `FC_PERSIST_HARD_LIMIT - 1` followed by immediate
/// power-cut crash must never collide with post-reboot frames (`+SNAPSHOT_FC_SAFETY_JUMP`).
#[test]
fn area1_single_tick_burst_at_hard_limit_minus_one_and_immediate_crash() {
    let router_short = 0x4201u16;
    let router_ieee = 0x0015_8D00_4201_0001u64;

    let mut nv = CrashJournalNvStore::new();
    nv.record_journal = false;
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, TEST_PAN_ID, KEY_0, 1_000);
    register_router_neighbor(&mut ncp, router_short, router_ieee, None, &KEY_0, 0, 5_000);
    ncp.flush_persistence(10_000);

    let persisted_nwk_fc = ncp.host().unwrap().nwk_frame_counter();
    let mut oracle = GlobalNonceUniquenessOracle::new(vec![KEY_0], vec![]);

    // Block NV_ITEM_HOST_FC writes so persisted_nwk_fc stays frozen while in-RAM FC advances.
    ncp.server_mut().nv_mut().fail_try_set.insert((
        NV_SYS_ID_INTERNAL,
        NV_ITEM_HOST_FC,
        NV_SUB_HOST_FC,
    ));

    // Advance right up to `persisted_nwk_fc + FC_PERSIST_HARD_LIMIT - 1`.
    let target_before_burst = persisted_nwk_fc + FC_PERSIST_HARD_LIMIT - 1;
    let mut now_us = 20_000u64;
    let mut seq = 0u8;
    while ncp.host().unwrap().nwk_frame_counter() < target_before_burst {
        now_us += 1_000;
        seq = seq.wrapping_add(1);
        let (st, sp) = send_af_unicast(&mut ncp, router_short, seq, now_us);
        assert_eq!(st, ZnpStatus::Success.as_u8());
        oracle.ingest_spinel_frames(&sp, COORD_IEEE, &format!("ramp-up#{seq}"));
    }
    assert_eq!(
        ncp.host().unwrap().nwk_frame_counter() - persisted_nwk_fc,
        FC_PERSIST_HARD_LIMIT - 1
    );

    // Single-tick burst starting at `FC_PERSIST_HARD_LIMIT - 1`:
    // Advance past pacing window so `0xAA` transmits immediately in this tick, pushing delta
    // from `FC_PERSIST_HARD_LIMIT - 1` to `FC_PERSIST_HARD_LIMIT` (allowed, still < +1024).
    now_us += 100_000;
    let (st_last_ok, sp_last_ok) = send_af_unicast(&mut ncp, router_short, 0xAA, now_us);
    assert_eq!(
        st_last_ok,
        ZnpStatus::Success.as_u8(),
        "frame at delta == FC_PERSIST_HARD_LIMIT - 1 should still be permitted"
    );
    oracle.ingest_spinel_frames(&sp_last_ok, COORD_IEEE, "burst-edge-ok");
    assert_eq!(
        ncp.host().unwrap().nwk_frame_counter() - persisted_nwk_fc,
        FC_PERSIST_HARD_LIMIT,
        "burst frame must advance delta to exactly FC_PERSIST_HARD_LIMIT"
    );

    // 2nd frame in same tick sees delta >= FC_PERSIST_HARD_LIMIT and NV write fails -> BLOCKED!
    let (st_blocked, sp_blocked) = send_af_unicast(&mut ncp, router_short, 0xBB, now_us);
    assert_eq!(
        st_blocked,
        ZnpStatus::Failure.as_u8(),
        "TX at delta >= FC_PERSIST_HARD_LIMIT must fail closed"
    );
    assert!(sp_blocked.is_empty());

    // Immediate power-cut crash (no flush) -> cold reboot from NV with healed flash.
    let crashed_nv = ncp.server().nv().clone_clean();
    let mut reboot_ncp = ZigbeeNcp::new(crashed_nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_resume_from_nv(&mut reboot_ncp, 1_000_000);
    let boot_sp = reboot_ncp.drain_spinel_tx();
    oracle.ingest_spinel_frames(&boot_sp, COORD_IEEE, "post-crash:boot");

    assert!(
        reboot_ncp.host().unwrap().nwk_frame_counter()
            >= persisted_nwk_fc + SNAPSHOT_FC_SAFETY_JUMP,
        "post-crash FC must jump by +SNAPSHOT_FC_SAFETY_JUMP above persisted_nwk_fc"
    );
    for i in 0u8..10 {
        let (st, sp) = send_af_unicast(
            &mut reboot_ncp,
            router_short,
            i,
            1_010_000 + u64::from(i) * 5_000,
        );
        assert_eq!(st, ZnpStatus::Success.as_u8());
        oracle.ingest_spinel_frames(&sp, COORD_IEEE, &format!("post-crash:tx#{i}"));
    }
}

// ===========================================================================
// AREA 2 TESTS: Network Key Rotation, `255 -> 0` Wraparound & Mid-Rotation Reboot
// ===========================================================================

/// Area 2.1: Live network key rotation (`05-3474-23` §4.7.3.12):
/// - `Switch-Key` broadcast encrypted under `K_old`, announcing `new_seq`.
/// - Outbound frames on `K_new` start at `FC = 1`.
/// - FFD switches immediately to `K_new` at `FC = 1`; replay rejected.
/// - Straggling SED continues on `K_old` with monotonic `prev_nwk_incoming_fc`; replay attacker rejected.
#[test]
fn area2_live_key_rotation_straggling_sed_ffd_and_replay_rejection() {
    let mut tl = KeyRotationTimeline::new(KEY_0, 0);

    // Pre-rotation traffic on K0 (seq 0) establishes incoming_nwk_fc for both FFD and SED.
    assert!(tl.inject_rx_from(tl.ffd_short, tl.ffd_ieee, &KEY_0, 0, 10, 1));
    assert!(tl.inject_rx_from(tl.sed_short, tl.sed_ieee, &KEY_0, 0, 50, 2));

    // Rotate K0 (seq 0) -> K1 (seq 1).
    let sw_spinel = tl.rotate(KEY_1, 1).expect("rotate K0->K1");

    // Verify Switch-Key frame is encrypted under K0 (seq 0) and carries SwitchKey(1).
    let sp = decode_spinel_frame(&sw_spinel).expect("decode switch spinel");
    let mac = parse_frame(sp.payload).expect("parse switch mac");
    let dec_sw =
        decrypt_nwk_frame(mac.payload, &KEY_0, Some(COORD_IEEE)).expect("switch-key under K0");
    let nwk_aux = dec_sw.aux_sec.expect("switch-key aux");
    let nwk_plain = dec_sw.payload;
    assert_eq!(nwk_aux.key_seq_num, Some(0));
    let expected_aps = build_switch_key_aps(&SwitchKeyCommand { key_seq_num: 1 }, 0, true);
    assert_eq!(nwk_plain[0], expected_aps[0], "APS FCF must be Command");
    assert_eq!(
        &nwk_plain[2..],
        &expected_aps[2..],
        "Switch-Key payload must announce seq 1"
    );

    // Coordinator's next outbound frame uses K1 (seq 1) at FC = 1.
    let (st, tx_sp) = send_af_unicast(&mut tl.ncp, tl.ffd_short, 1, tl.now_us + 10_000);
    assert_eq!(st, ZnpStatus::Success.as_u8());
    let sp_tx = decode_spinel_frame(&tx_sp[0]).expect("decode tx spinel");
    let mac_tx = parse_frame(sp_tx.payload).expect("parse tx mac");
    let dec_tx =
        decrypt_nwk_frame(mac_tx.payload, &KEY_1, Some(COORD_IEEE)).expect("outbound under K1");
    let aux_tx = dec_tx.aux_sec.expect("outbound aux");
    assert_eq!(aux_tx.key_seq_num, Some(1));
    assert_eq!(aux_tx.frame_counter, 1);

    // FFD switches immediately to K1 at FC = 1 -> accepted; replay of FC = 1 -> rejected.
    assert!(
        tl.inject_rx_from(tl.ffd_short, tl.ffd_ieee, &KEY_1, 1, 1, 10),
        "FFD on K1 FC=1 must be accepted"
    );
    assert!(
        !tl.inject_rx_from(tl.ffd_short, tl.ffd_ieee, &KEY_1, 1, 1, 11),
        "FFD replay of K1 FC=1 must be rejected"
    );
    // Replay attacker replays FFD's pre-rotation K0 frame (FC = 10) -> rejected!
    assert!(
        !tl.inject_rx_from(tl.ffd_short, tl.ffd_ieee, &KEY_0, 0, 10, 12),
        "Replay of FFD pre-rotation K0 FC=10 must be rejected"
    );

    // Straggling SED continues on K0 with strictly increasing FC (51, 52) -> accepted!
    assert!(
        tl.inject_rx_from(tl.sed_short, tl.sed_ieee, &KEY_0, 0, 51, 20),
        "Straggling SED on K0 FC=51 must be accepted via prev_network_key"
    );
    assert!(
        tl.inject_rx_from(tl.sed_short, tl.sed_ieee, &KEY_0, 0, 52, 21),
        "Straggling SED on K0 FC=52 must be accepted"
    );
    // Replay attacker replays SED's K0 FC=51 or FC=52 -> rejected!
    assert!(
        !tl.inject_rx_from(tl.sed_short, tl.sed_ieee, &KEY_0, 0, 51, 22),
        "Replay attacker K0 FC=51 must be rejected"
    );
    assert!(
        !tl.inject_rx_from(tl.sed_short, tl.sed_ieee, &KEY_0, 0, 52, 23),
        "Replay attacker K0 FC=52 must be rejected"
    );
}

/// Area 2.2: Double rotation `K0 -> K1 -> K2` drops `K0` completely while keeping `K1` fallback,
/// and rejects invalid rotations (same seq, zero key, active key, previous key).
#[test]
fn area2_double_key_rotation_k0_k1_k2_drops_k0() {
    let mut tl = KeyRotationTimeline::new(KEY_0, 0);
    assert!(tl.inject_rx_from(tl.sed_short, tl.sed_ieee, &KEY_0, 0, 5, 1));

    // Invalid rotation checks before rotating.
    assert!(matches!(
        tl.rotate(KEY_1, 0),
        Err(HostError::Nwk(NwkError::InvalidKeySeqNum(0)))
    ));
    assert!(tl.rotate([0u8; 16], 1).is_err());
    assert!(tl.rotate(KEY_0, 1).is_err());

    // First rotation: K0 (0) -> K1 (1).
    tl.rotate(KEY_1, 1).expect("K0->K1");
    // Cannot rotate back to previous key K0.
    assert!(tl.rotate(KEY_0, 2).is_err());
    assert!(tl.inject_rx_from(tl.ffd_short, tl.ffd_ieee, &KEY_1, 1, 7, 2));

    // Second rotation: K1 (1) -> K2 (2).
    tl.rotate(KEY_2, 2).expect("K1->K2");

    // K0 is now completely dropped (even with a high FC).
    assert!(
        !tl.inject_rx_from(tl.sed_short, tl.sed_ieee, &KEY_0, 0, 100, 3),
        "K0 must be rejected after double rotation K0->K1->K2"
    );
    // K1 straggler with monotonic FC (> 7) is still accepted.
    assert!(
        tl.inject_rx_from(tl.ffd_short, tl.ffd_ieee, &KEY_1, 1, 8, 4),
        "K1 straggler with FC=8 must be accepted after K1->K2"
    );
    // K2 active key at FC=1 is accepted.
    assert!(
        tl.inject_rx_from(tl.sed_short, tl.sed_ieee, &KEY_2, 2, 1, 5),
        "K2 at FC=1 must be accepted"
    );
}

/// Area 2.3: Mid-transition cold reboot across `u8` key sequence wraparound (`255 -> 0`)
/// (`05-3474-23` §4.7.3.12):
/// After rotating `seq 255 -> seq 0`, a cold reboot where the snapshot holds `seq = 0` (`K_new`)
/// while legacy NV (`NV_NWK_ACTIVE_KEY_INFO[0]` or `NV_NWKKEY[0]`) still holds `255` MUST keep
/// `network_key_seq_num == 0` and MUST NOT regress back to `255` via `0u8.max(255u8)`!
#[test]
fn area2_mid_rotation_cold_reboot_seq_255_to_0_no_regression() {
    let mut tl = KeyRotationTimeline::new(KEY_0, 255);
    assert_eq!(tl.ncp.host().unwrap().config().network_key_seq_num, 255);

    // Send traffic on seq 255 and flush snapshot.
    assert!(tl.inject_rx_from(tl.ffd_short, tl.ffd_ieee, &KEY_0, 255, 10, 1));
    tl.ncp.flush_persistence(50_000);

    // Rotate K0 (seq 255) -> K1 (seq 0) - the u8 wraparound!
    let _sw = tl.rotate(KEY_1, 0).expect("rotate 255 -> 0");
    assert_eq!(tl.ncp.host().unwrap().config().network_key_seq_num, 0);

    // Mid-transition crash scenario:
    // Snapshot was flushed with (KEY_1, seq=0), NV_PRECFGKEY was updated to KEY_1,
    // while NV_NWKKEY[0] (or NV_NWK_ACTIVE_KEY_INFO[0] with zeroed key) still has old seq=255
    // from before the atomic write completed.
    tl.ncp.flush_persistence(60_000);
    let mut nv_mid_crash = tl.ncp.server().nv().clone_clean();
    nv_mid_crash.set(NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID, &KEY_1);
    // Remove NV_NWK_ACTIVE_KEY_INFO key bytes (or leave legacy NV_NWKKEY[0] = 255) so
    // `handle_form_network` selects KEY_1 from NV_PRECFGKEY, matches `snap.network_key == KEY_1`,
    // and reads `network_key_seq_num = 255` from NV_NWKKEY[0] while `snap.network_key_seq_num = 0`.
    nv_mid_crash.delete(NV_SYS_ID_OSAL, NV_NWK_ACTIVE_KEY_INFO, NV_OSAL_SUB_ID);
    let mut legacy_nwkkey = [0u8; 21];
    legacy_nwkkey[0] = 255;
    legacy_nwkkey[1..17].copy_from_slice(&KEY_0);
    nv_mid_crash.set(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID, &legacy_nwkkey);

    // Cold reboot a fresh ZigbeeNcp from the mid-transition NV.
    let mut reboot_ncp = ZigbeeNcp::new(nv_mid_crash, COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_resume_from_nv(&mut reboot_ncp, 200_000);

    let restored_seq = reboot_ncp.host().unwrap().config().network_key_seq_num;
    assert_eq!(
        restored_seq, 0,
        "SPEC VIOLATION (05-3474-23 §4.7.3.12): network_key_seq_num regressed from 0 back to {restored_seq} across u8 wraparound (255 -> 0) on cold reboot!"
    );
}

// ===========================================================================
// AREA 3 TESTS: Z-Stack 3.x Heterogeneous Backup Restore Fuzzer
// ===========================================================================

/// Area 3.1: Heterogeneous Z-Stack 3.x backup restore (Path-A `seedShift 0..15`, verified `0x02`
/// vs unverified `0x00`/`0x01`, Path-B explicit APS link keys + high `txFrmCntr`, `EX_DEVICE_LIST`)
/// with live APS-encrypted frame decryption verification for both Path-A and Path-B TCLKs.
#[test]
fn area3_heterogeneous_backup_restore_fuzzer_path_a_and_b() {
    let mut fuzzer = ZStackBackupFuzzer::new(0xDEAD_BEEF_CAFE_0002);
    let backup = fuzzer.build_heterogeneous_backup();

    let mut ncp = ZigbeeNcp::new(backup.nv.clone_clean(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_resume_from_nv(&mut ncp, 10_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    let host = ncp.host().expect("host formed from backup");
    assert_eq!(host.config().network_key_seq_num, 3);
    assert!(
        host.aps_frame_counter() >= backup.expected_max_aps_fc + SNAPSHOT_FC_SAFETY_JUMP,
        "APS FC {} must be >= backup_max_aps_fc {} + 1024",
        host.aps_frame_counter(),
        backup.expected_max_aps_fc
    );

    // Open permit-join so live APS-encrypted Update-Device frames from routers are accepted
    // ONLY if their per-device custom TCLK decrypts them!
    ncp.host_mut().unwrap().permit_join(120, 20_000);

    // Verify ALL 16 Path-A verified devices (seedShift 0..15) decrypt live APS-encrypted frames.
    for (i, dev) in backup.path_a_verified.iter().enumerate() {
        let tclk = dev.expected_tclk.expect("verified path-a tclk");
        let psdu = build_aps_secured_update_device_psdu(
            TEST_PAN_ID,
            dev.short_addr,
            dev.ieee,
            &backup.nwk_key,
            3,
            10 + i as u32,
            (i as u8) + 1,
            &tclk,
            10 + i as u32,
            (i as u8) + 1,
            0x0015_8D00_9900_0000 + i as u64,
            0x5000 + i as u16,
        );
        let _ = ncp.drain_spinel_tx();
        let _ = ncp.feed_spinel_frame(&wrap_stream_raw_rx(&psdu), 30_000 + (i as u64) * 1_000);
        let emitted = ncp.drain_spinel_tx();
        assert!(
            !emitted.is_empty(),
            "Path-A verified device (seedShift={i}, short={:#06X}) must decrypt APS Update-Device with derived TCLK and emit reply/Transport-Key",
            dev.short_addr
        );
    }

    // Verify Path-A unverified devices (keyAttr = 0x00 / 0x01) did NOT import derived TCLK.
    for (i, dev) in backup.path_a_unverified.iter().enumerate() {
        let wrong_derived = dev.unverified_derived_tclk.expect("unverified derived");
        let psdu = build_aps_secured_update_device_psdu(
            TEST_PAN_ID,
            dev.short_addr,
            dev.ieee,
            &backup.nwk_key,
            3,
            100 + i as u32,
            100 + i as u8,
            &wrong_derived,
            100 + i as u32,
            100 + i as u8,
            0x0015_8D00_9800_0000 + i as u64,
            0x5100 + i as u16,
        );
        let _ = ncp.drain_spinel_tx();
        let _ = ncp.feed_spinel_frame(&wrap_stream_raw_rx(&psdu), 60_000 + (i as u64) * 1_000);
        let emitted = ncp.drain_spinel_tx();
        assert!(
            emitted.is_empty(),
            "Path-A unverified device (idx={i}, short={:#06X}) must NOT decrypt with derived TCLK",
            dev.short_addr
        );
    }

    // Verify ALL Path-B explicit APS link key devices decrypt live APS-encrypted frames.
    for (i, dev) in backup.path_b_explicit.iter().enumerate() {
        let tclk = dev.expected_tclk.expect("path-b explicit tclk");
        let psdu = build_aps_secured_update_device_psdu(
            TEST_PAN_ID,
            dev.short_addr,
            dev.ieee,
            &backup.nwk_key,
            3,
            200 + i as u32,
            200 + i as u8,
            &tclk,
            200 + i as u32,
            200 + i as u8,
            0x0015_8D00_9700_0000 + i as u64,
            0x5200 + i as u16,
        );
        let _ = ncp.drain_spinel_tx();
        let _ = ncp.feed_spinel_frame(&wrap_stream_raw_rx(&psdu), 80_000 + (i as u64) * 1_000);
        let emitted = ncp.drain_spinel_tx();
        assert!(
            !emitted.is_empty(),
            "Path-B explicit device (idx={i}, short={:#06X}) must decrypt APS Update-Device with explicit TCLK",
            dev.short_addr
        );
    }

    // Verify direct end-device children from EX_DEVICE_LIST restored with correct rx_on_when_idle.
    let snap = ncp.host().unwrap().export_snapshot();
    for dev in backup.path_a_verified.iter().filter(|d| d.is_direct_ed) {
        let entry = snap
            .devices
            .iter()
            .find(|e| e.ieee_addr == dev.ieee)
            .expect("direct ED in snapshot");
        assert!(
            entry.is_end_device,
            "device {:#06X} must be end device",
            dev.short_addr
        );
        assert_eq!(
            entry.rx_on_when_idle, dev.rx_on_when_idle,
            "device {:#06X} rx_on_when_idle mismatch",
            dev.short_addr
        );
    }
}

/// Area 3.2: Fault injection at individual Z-Stack backup tables/slots during `handle_form_network`,
/// verifying fail-closed TX + snapshot write blocking, followed by fault healing and
/// `persist_host_fc_now` reconciliation of `backup_max_aps_fc + 1024`.
#[test]
fn area3_backup_restore_fault_injection_fail_closed_and_heal() {
    let mut fuzzer = ZStackBackupFuzzer::new(0x1357_9BDF_2468_ACE0);
    let backup = fuzzer.build_heterogeneous_backup();
    let target_short = backup.path_b_explicit[0].short_addr;

    // Individual table/slot read faults: (key, label, expects_fc_block)
    let fault_cases: [(NvKey, &str, bool); 6] = [
        (
            (NV_SYS_ID_OSAL, NV_TCLK_SEED, NV_OSAL_SUB_ID),
            "NV_TCLK_SEED",
            false,
        ),
        (
            (NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 5),
            "EX_TCLK_TABLE[5]",
            true,
        ),
        (
            (NV_SYS_ID_OSAL, NV_APS_LINK_KEY_TABLE, NV_OSAL_SUB_ID),
            "NV_APS_LINK_KEY_TABLE",
            true,
        ),
        (
            (NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 3),
            "EX_APS_KEY_DATA_TABLE[3] (max txFrmCntr)",
            true,
        ),
        ((NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0), "EX_ADDRMGR[0]", false),
        (
            (NV_SYS_ID_ZSTACK, EX_DEVICE_LIST, 0),
            "EX_DEVICE_LIST[0]",
            false,
        ),
    ];

    for (fault_key, label, expects_fc_block) in fault_cases {
        let mut nv = backup.nv.clone_clean();
        nv.fail_try_len.insert(fault_key);

        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
        boot_resume_from_nv(&mut ncp, 100_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        // Snapshot MUST NOT be written while `snapshot_write_blocked` is true!
        ncp.flush_persistence(105_000);
        assert!(
            ncp.server()
                .nv()
                .get(
                    NV_SYS_ID_INTERNAL,
                    NV_ITEM_HOST_SNAPSHOT,
                    NV_SUB_HOST_SNAPSHOT
                )
                .is_none(),
            "{label}: snapshot must remain unwritten while backup read faulted"
        );

        if expects_fc_block {
            // TX must fail closed while fault persists.
            let (st_blocked, sp_blocked) = send_af_unicast(&mut ncp, target_short, 1, 110_000);
            assert_eq!(
                st_blocked,
                ZnpStatus::Failure.as_u8(),
                "{label}: TX must fail closed while backup FC table faulted"
            );
            assert!(sp_blocked.is_empty());

            // Heal the fault and advance past NV_FAIL_BACKOFF_US -> persist_host_fc_now reconciles
            // `backup_max_aps_fc + 1024` and unblocks TX!
            ncp.server_mut().nv_mut().clear_all_faults();
            let heal_t = 110_000 + NV_FAIL_BACKOFF_US + 1;
            let (st_ok, sp_ok) = send_af_unicast(&mut ncp, target_short, 2, heal_t);
            assert_eq!(
                st_ok,
                ZnpStatus::Success.as_u8(),
                "{label}: TX must succeed after healing fault and backoff expiry"
            );
            assert!(!sp_ok.is_empty());
            assert!(
                ncp.host().unwrap().aps_frame_counter()
                    >= backup.expected_max_aps_fc + SNAPSHOT_FC_SAFETY_JUMP,
                "{label}: reconciled APS FC {} must be >= backup_max_aps_fc {} + 1024",
                ncp.host().unwrap().aps_frame_counter(),
                backup.expected_max_aps_fc
            );
        }
    }
}

/// Area 3.3: Full Z-Stack 3.x backup export (via live ZNP `SYS_NV_READ` / `SYS_OSAL_NV_READ`
/// overlays) -> restore round-trip into a brand-new `ZigbeeNcp` with zero internal snapshot.
#[test]
fn area3_zstack_backup_full_export_restore_round_trip() {
    let nv1 = CrashJournalNvStore::new();
    let mut ncp1 = ZigbeeNcp::new(nv1, COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp1.set_initial_frame_counters(50_000, 75_000);
    form_network(&mut ncp1, TEST_PAN_ID, KEY_0, 1_000);

    let rtr_short = 0x6001u16;
    let rtr_ieee = 0x0015_8D00_6001_0001u64;
    let rtr_tclk: [u8; 16] = [0x61; 16];
    let sed_short = 0x6002u16;
    let sed_ieee = 0x0015_8D00_6002_0002u64;
    let sed_tclk: [u8; 16] = [0x62; 16];

    register_router_neighbor(
        &mut ncp1,
        rtr_short,
        rtr_ieee,
        Some(rtr_tclk),
        &KEY_0,
        0,
        5_000,
    );
    ncp1.host_mut()
        .unwrap()
        .import_backup_device(sed_short, sed_ieee, Some(sed_tclk));
    ncp1.host_mut()
        .unwrap()
        .mark_backup_end_device(sed_short, false);

    // Advance FCs via live TX.
    for i in 0u8..10 {
        let (st, _) = send_af_unicast(&mut ncp1, rtr_short, i, 20_000 + u64::from(i) * 1_000);
        assert_eq!(st, ZnpStatus::Success.as_u8());
    }
    let exported_nwk_fc = ncp1.host().unwrap().nwk_frame_counter();
    let exported_aps_fc = ncp1.host().unwrap().aps_frame_counter();

    // Helpers to read via ZNP SYS_NV_READ / SYS_OSAL_NV_READ.
    fn read_sys_nv<N: NvStore>(
        ncp: &mut ZigbeeNcp<N>,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        len: u8,
    ) -> Option<Vec<u8>> {
        let rsps = send_znp(
            ncp,
            &SysNvReadReq {
                sys_id,
                item_id,
                sub_id,
                offset: 0,
                len,
            }
            .to_frame(),
            50_000,
        );
        let srsp = rsps.iter().find(|f| {
            f.cmd_type == MtCmdType::Srsp && f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::NV_READ
        })?;
        if srsp.payload.len() >= 2 && srsp.payload[0] == ZnpStatus::Success.as_u8() {
            let n = usize::from(srsp.payload[1]);
            Some(srsp.payload[2..2 + n].to_vec())
        } else {
            None
        }
    }

    fn read_osal_nv<N: NvStore>(ncp: &mut ZigbeeNcp<N>, id: u16) -> Option<Vec<u8>> {
        let rsps = send_znp(ncp, &SysOsalNvReadReq { id, offset: 0 }.to_frame(), 51_000);
        let srsp = rsps.iter().find(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::Sys
                && f.cmd1 == sys_cmd::OSAL_NV_READ
        })?;
        if srsp.payload.len() >= 2 && srsp.payload[0] == ZnpStatus::Success.as_u8() {
            let n = usize::from(srsp.payload[1]);
            Some(srsp.payload[2..2 + n].to_vec())
        } else {
            None
        }
    }

    // Export into a clean NV store (no internal NV_ITEM_HOST_SNAPSHOT or NV_ITEM_HOST_FC).
    let mut exported_nv = CrashJournalNvStore::new();
    exported_nv.record_journal = false;

    for osal_id in [
        NV_PANID,
        NV_EXTENDED_PAN_ID,
        NV_CHANLIST,
        NV_PRECFGKEY,
        NV_NWK_ACTIVE_KEY_INFO,
        NV_APS_LINK_KEY_TABLE,
    ] {
        if let Some(val) = read_osal_nv(&mut ncp1, osal_id) {
            exported_nv.set(NV_SYS_ID_OSAL, osal_id, NV_OSAL_SUB_ID, &val);
        }
    }
    if let Some(sec_mat) = read_sys_nv(
        &mut ncp1,
        NV_SYS_ID_ZSTACK,
        EX_NWK_SEC_MATERIAL_TABLE,
        0,
        12,
    ) {
        exported_nv.set(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &sec_mat);
    }
    for sub in 0u16..16 {
        if let Some(am) = read_sys_nv(&mut ncp1, NV_SYS_ID_ZSTACK, EX_ADDRMGR, sub, 11) {
            if am[0] != 0 {
                exported_nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, sub, &am);
            }
        }
        if let Some(kd) = read_sys_nv(&mut ncp1, NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, sub, 24) {
            if kd[0..16] != [0u8; 16] {
                exported_nv.set(NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, sub, &kd);
            }
        }
        if let Some(dl) = read_sys_nv(
            &mut ncp1,
            NV_SYS_ID_ZSTACK,
            EX_DEVICE_LIST,
            sub,
            UtilAssocFindDeviceRsp::WIRE_LEN as u8,
        ) {
            exported_nv.set(NV_SYS_ID_ZSTACK, EX_DEVICE_LIST, sub, &dl);
        }
    }

    // Restore into brand-new NCP #2.
    let mut ncp2 = ZigbeeNcp::new(exported_nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_resume_from_nv(&mut ncp2, 100_000);
    let _ = ncp2.drain_znp_tx();
    let _ = ncp2.drain_spinel_tx();

    let h2 = ncp2.host().expect("ncp2 formed");
    assert_eq!(h2.config().pan_id, TEST_PAN_ID);
    assert_eq!(h2.config().channel, TEST_CHANNEL);
    assert_eq!(h2.config().network_key, KEY_0);
    assert!(
        h2.nwk_frame_counter() >= exported_nwk_fc + SNAPSHOT_FC_SAFETY_JUMP,
        "restored NWK FC {} must be >= exported {} + 1024",
        h2.nwk_frame_counter(),
        exported_nwk_fc
    );
    assert!(
        h2.aps_frame_counter() >= exported_aps_fc + SNAPSHOT_FC_SAFETY_JUMP,
        "restored APS FC {} must be >= exported {} + 1024",
        h2.aps_frame_counter(),
        exported_aps_fc
    );

    // Verify restored TCLKs decrypt live APS-encrypted frames on NCP #2!
    ncp2.host_mut().unwrap().permit_join(120, 110_000);
    let psdu_rtr = build_aps_secured_update_device_psdu(
        TEST_PAN_ID,
        rtr_short,
        rtr_ieee,
        &KEY_0,
        0,
        10,
        1,
        &rtr_tclk,
        10,
        1,
        0x0015_8D00_AAAA_9999,
        0x7001,
    );
    let _ = ncp2.feed_spinel_frame(&wrap_stream_raw_rx(&psdu_rtr), 120_000);
    assert!(
        !ncp2.drain_spinel_tx().is_empty(),
        "restored router TCLK must decrypt live APS frame on NCP #2"
    );

    // Verify sleepy direct end device restored from EX_DEVICE_LIST.
    let snap2 = ncp2.host().unwrap().export_snapshot();
    let sed_entry = snap2
        .devices
        .iter()
        .find(|d| d.ieee_addr == sed_ieee)
        .expect("SED restored");
    assert!(sed_entry.is_end_device);
    assert!(!sed_entry.rx_on_when_idle);
}

// ===========================================================================
// AREA 4 TESTS: Frame Counter Exhaustion (`u32::MAX`) & `FC = 0` Boundary Matrix
// ===========================================================================

/// Area 4.1: Frame Counter Exhaustion (`u32::MAX - 1030 .. u32::MAX`) (`05-3474-23` §4.3.1 / §4.4.1):
/// - TX succeeds through `u32::MAX - 1`, fails closed at `u32::MAX` (never wraps to 0).
/// - Both NWK and APS counters fail closed at `u32::MAX`.
/// - Reboot from `u32::MAX - 500` saturates cleanly to `u32::MAX` without wrapping.
#[test]
fn area4_nwk_and_aps_fc_exhaustion_boundary_matrix() {
    let router_short = 0x7001u16;
    let router_ieee = 0x0015_8D00_7001_0001u64;
    let router_tclk: [u8; 16] = [0x88; 16];

    // Part A: Start at u32::MAX - 4 -> TX succeeds for u32::MAX - 4 ..= u32::MAX - 1,
    // then fails closed at u32::MAX.
    let mut ncp = ZigbeeNcp::new(CrashJournalNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_initial_frame_counters(u32::MAX - 4, u32::MAX - 2);
    form_network(&mut ncp, TEST_PAN_ID, KEY_0, 1_000);
    register_router_neighbor(
        &mut ncp,
        router_short,
        router_ieee,
        Some(router_tclk),
        &KEY_0,
        0,
        5_000,
    );

    let mut expected_fc = ncp.host().unwrap().nwk_frame_counter();
    assert!(expected_fc >= u32::MAX - 4);
    let mut now_us = 100_000u64;
    let mut trans_id = 1u8;
    while expected_fc < u32::MAX {
        now_us += 100_000;
        let (st, mut sp) = send_af_unicast(&mut ncp, router_short, trans_id, now_us);
        if sp.is_empty() {
            ncp.tick(now_us + 50_000);
            sp = ncp.drain_spinel_tx();
        }
        assert_eq!(
            st,
            ZnpStatus::Success.as_u8(),
            "NWK TX at FC={expected_fc} must succeed"
        );
        assert!(
            !sp.is_empty(),
            "NWK TX at FC={expected_fc} must emit a Spinel frame"
        );
        let dec_sp = decode_spinel_frame(&sp[0]).expect("decode spinel");
        let mac = parse_frame(dec_sp.payload).expect("parse mac");
        let dec = decrypt_nwk_frame(mac.payload, &KEY_0, Some(COORD_IEEE)).expect("decrypt");
        let aux = dec.aux_sec.expect("nwk aux");
        assert_eq!(aux.frame_counter, expected_fc);
        expected_fc += 1;
        trans_id = trans_id.wrapping_add(1);
    }
    assert_eq!(ncp.host().unwrap().nwk_frame_counter(), u32::MAX);

    // At u32::MAX, NWK TX MUST fail closed and NOT wrap!
    let (st_exhausted, sp_exhausted) =
        send_af_unicast(&mut ncp, router_short, 0xFE, now_us + 2_000);
    assert_ne!(
        st_exhausted,
        ZnpStatus::Success.as_u8(),
        "NWK TX at u32::MAX must fail closed"
    );
    assert!(
        sp_exhausted.is_empty(),
        "no frame may be emitted when NWK FC == u32::MAX"
    );
    assert_eq!(
        ncp.host().unwrap().nwk_frame_counter(),
        u32::MAX,
        "NWK FC must stay saturated at u32::MAX and never wrap to 0"
    );

    // APS counter exhaustion: succeeds through u32::MAX - 1, fails closed at u32::MAX.
    let h = ncp.host_mut().unwrap();
    while h.aps_frame_counter() < u32::MAX {
        let cur = h.aps_frame_counter();
        assert_eq!(h.next_aps_frame_counter().expect("aps fc"), cur);
    }
    assert_eq!(
        h.next_aps_frame_counter(),
        Err(HostError::Nwk(NwkError::FrameCounterExhausted))
    );
    assert_eq!(h.aps_frame_counter(), u32::MAX);

    // Part B: Start at u32::MAX - 1030, TX 530 frames (reaching u32::MAX - 500, crossing
    // FC_PERSIST_STEP = 512), flush, then cold-reboot: +SNAPSHOT_FC_SAFETY_JUMP (+1024)
    // must saturate cleanly to u32::MAX without wrapping!
    let mut ncp_sat = ZigbeeNcp::new(CrashJournalNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp_sat.set_initial_frame_counters(u32::MAX - 1_030, u32::MAX - 500);
    form_network(&mut ncp_sat, TEST_PAN_ID, KEY_0, 1_000);
    register_router_neighbor(
        &mut ncp_sat,
        router_short,
        router_ieee,
        None,
        &KEY_0,
        0,
        5_000,
    );
    let mut t = 10_000u64;
    for i in 0u32..530 {
        t += 25_000;
        let (st, _) = send_af_unicast(&mut ncp_sat, router_short, (i & 0xFF) as u8, t);
        assert_eq!(st, ZnpStatus::Success.as_u8());
        ncp_sat.tick(t + 500);
        let _ = ncp_sat.drain_spinel_tx();
    }
    let pre_reboot_nwk_fc = ncp_sat.host().unwrap().nwk_frame_counter();
    assert!(pre_reboot_nwk_fc >= u32::MAX - 500);
    ncp_sat.flush_persistence(t + 5_000);

    let mut reboot_sat = ZigbeeNcp::new(
        ncp_sat.server().nv().clone_clean(),
        COORD_IEEE,
        Some(TEST_TCLK_SEED),
    );
    boot_resume_from_nv(&mut reboot_sat, 2_000_000);
    let _ = reboot_sat.drain_spinel_tx();

    assert_eq!(
        reboot_sat.host().unwrap().nwk_frame_counter(),
        u32::MAX,
        "reboot from u32::MAX - 500 must saturate NWK FC to u32::MAX without wrapping"
    );
    assert_eq!(
        reboot_sat.host().unwrap().aps_frame_counter(),
        u32::MAX,
        "reboot from u32::MAX - 500 must saturate APS FC to u32::MAX without wrapping"
    );
    let (st_sat, sp_sat) = send_af_unicast(&mut reboot_sat, router_short, 1, 2_010_000);
    assert_ne!(
        st_sat,
        ZnpStatus::Success.as_u8(),
        "TX after saturated reboot at u32::MAX must fail closed"
    );
    assert!(sp_sat.is_empty());
}

/// Area 4.2: RX `FC = 0` First-Frame Boundary Matrix (`05-3474-23` §4.3.1.2 & §4.4.1.2):
/// - First NWK frame with `FC = 0` is ACCEPTED once.
/// - Second NWK frame with `FC = 0` is REJECTED as replay.
/// - Snapshot + cold reboot preserves `has_nwk_fc = true` at `FC = 0`, so `FC = 0` is STILL
///   rejected after reboot, while `FC = 1` is accepted.
/// - Same exact boundary matrix for APS security (`incoming_aps_fc = 0`) under a custom TCLK!
#[test]
fn area4_rx_fc_zero_first_frame_boundary_and_persistence() {
    let dev_short = 0x7101u16;
    let dev_ieee = 0x0015_8D00_7101_0001u64;
    let dev_tclk: [u8; 16] = [0x91; 16];

    let mut ncp = ZigbeeNcp::new(CrashJournalNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, TEST_PAN_ID, KEY_0, 1_000);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, Some(dev_tclk));

    // --- NWK FC = 0 ---
    let send_nwk_rx =
        |ncp: &mut ZigbeeNcp<CrashJournalNvStore>, fc: u32, seq: u8, t: u64| -> bool {
            let psdu = build_encrypted_zcl_psdu(
                TEST_PAN_ID,
                dev_short,
                dev_ieee,
                &KEY_0,
                0,
                fc,
                seq,
                seq,
                &[0x18, seq, 0x0A, 0x00, 0x00, 0x10, 0x01],
            );
            let _ = ncp.drain_znp_tx();
            let _ = ncp.feed_spinel_frame(&wrap_stream_raw_rx(&psdu), t);
            decode_znp_frames(&ncp.drain_znp_tx()).iter().any(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Af
                    && f.cmd1 == af_cmd::INCOMING_MSG
            })
        };

    assert!(
        send_nwk_rx(&mut ncp, 0, 1, 10_000),
        "first NWK RX with FC=0 must be ACCEPTED"
    );
    assert!(
        !send_nwk_rx(&mut ncp, 0, 2, 15_000),
        "second NWK RX with FC=0 must be REJECTED as replay"
    );

    // --- APS FC = 0 ---
    ncp.host_mut().unwrap().permit_join(120, 20_000);
    let send_aps_rx = |ncp: &mut ZigbeeNcp<CrashJournalNvStore>,
                       nwk_fc: u32,
                       aps_fc: u32,
                       seq: u8,
                       t: u64|
     -> bool {
        let psdu = build_aps_secured_update_device_psdu(
            TEST_PAN_ID,
            dev_short,
            dev_ieee,
            &KEY_0,
            0,
            nwk_fc,
            seq,
            &dev_tclk,
            aps_fc,
            seq,
            0x0015_8D00_FACE_0000 + u64::from(seq),
            0x7200 + u16::from(seq),
        );
        let _ = ncp.drain_spinel_tx();
        let _ = ncp.feed_spinel_frame(&wrap_stream_raw_rx(&psdu), t);
        !ncp.drain_spinel_tx().is_empty()
    };

    assert!(
        send_aps_rx(&mut ncp, 1, 0, 10, 25_000),
        "first APS RX with FC=0 must be ACCEPTED"
    );
    assert!(
        !send_aps_rx(&mut ncp, 2, 0, 11, 30_000),
        "second APS RX with FC=0 must be REJECTED as replay"
    );

    // Verify snapshot persisted has_nwk_fc and has_aps_fc at FC=0 (for APS) and current NWK FC.
    // Also test a second fresh device that ONLY received NWK FC=0 (so its NWK FC stays literally 0
    // across snapshot+reboot!).
    let dev2_short = 0x7102u16;
    let dev2_ieee = 0x0015_8D00_7102_0002u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev2_short, dev2_ieee, None);
    let psdu_dev2_0 = build_encrypted_zcl_psdu(
        TEST_PAN_ID,
        dev2_short,
        dev2_ieee,
        &KEY_0,
        0,
        0,
        1,
        1,
        &[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01],
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.feed_spinel_frame(&wrap_stream_raw_rx(&psdu_dev2_0), 35_000);
    assert!(decode_znp_frames(&ncp.drain_znp_tx()).iter().any(|f| {
        f.cmd_type == MtCmdType::Areq && f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG
    }));

    ncp.flush_persistence(40_000);

    // Verify encoded snapshot preserves `has_nwk_fc == true` with `incoming_nwk_fc == 0` for dev2,
    // and `has_aps_fc == true` with `incoming_aps_fc == 0` for dev1.
    let raw_snap = ncp
        .server()
        .nv()
        .get(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
        )
        .expect("snapshot present");
    let decoded_snap = decode_snapshot(&raw_snap).expect("decode snapshot");
    let d1_snap = decoded_snap
        .devices
        .iter()
        .find(|d| d.ieee_addr == dev_ieee)
        .expect("dev1 in snap");
    assert!(d1_snap.has_aps_fc && d1_snap.incoming_aps_fc == 0);
    let d2_snap = decoded_snap
        .devices
        .iter()
        .find(|d| d.ieee_addr == dev2_ieee)
        .expect("dev2 in snap");
    assert!(d2_snap.has_nwk_fc && d2_snap.incoming_nwk_fc == 0);

    // Cold reboot a fresh ZigbeeNcp from NV!
    let mut reboot_ncp = ZigbeeNcp::new(
        ncp.server().nv().clone_clean(),
        COORD_IEEE,
        Some(TEST_TCLK_SEED),
    );
    boot_resume_from_nv(&mut reboot_ncp, 200_000);
    let _ = reboot_ncp.drain_znp_tx();
    let _ = reboot_ncp.drain_spinel_tx();

    // Post-reboot: dev2 NWK FC=0 MUST STILL be rejected as replay; NWK FC=1 MUST be accepted!
    let psdu_dev2_0_replay = build_encrypted_zcl_psdu(
        TEST_PAN_ID,
        dev2_short,
        dev2_ieee,
        &KEY_0,
        0,
        0,
        2,
        2,
        &[0x18, 0x02, 0x0A, 0x00, 0x00, 0x10, 0x01],
    );
    let _ = reboot_ncp.feed_spinel_frame(&wrap_stream_raw_rx(&psdu_dev2_0_replay), 210_000);
    assert!(
        !decode_znp_frames(&reboot_ncp.drain_znp_tx())
            .iter()
            .any(|f| f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG),
        "post-reboot NWK RX FC=0 must STILL be rejected as replay"
    );

    let psdu_dev2_1 = build_encrypted_zcl_psdu(
        TEST_PAN_ID,
        dev2_short,
        dev2_ieee,
        &KEY_0,
        0,
        1,
        3,
        3,
        &[0x18, 0x03, 0x0A, 0x00, 0x00, 0x10, 0x01],
    );
    let _ = reboot_ncp.feed_spinel_frame(&wrap_stream_raw_rx(&psdu_dev2_1), 220_000);
    assert!(
        decode_znp_frames(&reboot_ncp.drain_znp_tx())
            .iter()
            .any(|f| f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG),
        "post-reboot NWK RX FC=1 must be accepted"
    );

    // Post-reboot: dev1 APS FC=0 MUST STILL be rejected as replay; APS FC=1 MUST be accepted!
    reboot_ncp.host_mut().unwrap().permit_join(120, 230_000);
    assert!(
        !send_aps_rx(&mut reboot_ncp, 10, 0, 20, 240_000),
        "post-reboot APS RX FC=0 must STILL be rejected as replay"
    );
    assert!(
        send_aps_rx(&mut reboot_ncp, 11, 1, 21, 250_000),
        "post-reboot APS RX FC=1 must be accepted"
    );
}
