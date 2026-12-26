// SPDX-License-Identifier: MIT OR Apache-2.0

//! Core `ZigbeeNcp<N: NvStore>` state machine wiring `ZnpServer` ↔ `ZigbeeHost`.
//!
//! Submodules:
//! - `znp_ingress`: ZNP MT byte ingress, live NV overlay, deferred server actions, ZCL sniffers
//! - `network_form`: `handle_form_network`, Z-Stack backup restore, `read_backup_max_aps_fc`
//! - `host_events`: `handle_host_event`, device/group synchronization helpers
//! - `persistence`: snapshot save/restore, frame counter persistence & recovery guards
//! - `spinel_af_bridge`: Spinel TX/RX, TID tracking, `AF_DATA_CONFIRM` bridge, LQI mapping
//!
//! Z-Stack MT (`SWRA198` §3) subsystem handlers live under `zstack_mt_swra198`:
//! - `mt_af` (§3.2 `MT_AF`)
//! - `mt_zdo` (§3.12 `MT_ZDO`)
//! - `mt_gp` (§3.14 `MT_GREENPOWER`)

mod host_events;
mod network_form;
mod persistence;
mod spinel_af_bridge;
mod znp_ingress;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::num::{NonZeroU16, NonZeroU64, NonZeroU8};

#[cfg(feature = "radio-spinel")]
use ieee802154_core::spinel::SpinelProp;
use zeroize::{Zeroize, Zeroizing};
#[cfg(feature = "green-power")]
use zigbee_host::green_power::GpReplayTable;
#[cfg(feature = "green-power")]
use zigbee_host::GpAppId;
use zigbee_host::ZigbeeHost;
use zigbee_znp::{
    MtCmdType, MtFrame, MtFrameDecoder, MtFrameRef, MtSubsys, NvStore, ZnpServer, MAX_PAYLOAD_LEN,
};

#[cfg(feature = "green-power")]
use crate::zstack_mt_swra198::mt_gp::GpKeyEntry;

use spinel_af_bridge::PendingAfConfirm;

pub(crate) use host_events::{
    register_group_member_ep_in, remove_from_all_groups_ep_in, remove_from_group_ep_in,
};
pub(crate) use network_form::first_channel_from_mask;
pub use spinel_af_bridge::rssi_to_zigbee_lqi;
#[cfg(feature = "radio-direct")]
pub use spinel_af_bridge::DirectRadioConfig;
pub(crate) use spinel_af_bridge::{
    flush_host_spinel_into, push_pending_non_ack_af_confirm, PendingNonAckAfConfirm,
    PendingSpinelTxConfirm,
};
#[cfg(feature = "touchlink")]
pub(crate) use spinel_af_bridge::{
    occupied_tid_mask, push_spinel_tx_with_channel_into, record_pending_spinel_tx_into,
};
pub(crate) use znp_ingress::{
    is_zcl_remove_all_groups, parse_zcl_add_group_id, parse_zcl_remove_group_id,
};
#[cfg(feature = "multipan-shaper")]
pub(crate) use znp_ingress::{parse_coalesced_light_zcl, parse_zcl_on_off_state};

/// Coordinator short address (`0x0000`).
pub(crate) const COORD_SHORT_ADDR: u16 = 0x0000;
/// IEEE 802.15.4 MAC broadcast short address (`0xFFFF`).
pub(crate) const MAC_BROADCAST_ADDR: u16 = 0xFFFF;
/// Zigbee NWK broadcast to all rx-on-when-idle devices (`0xFFFD`).
pub(crate) const NWK_BROADCAST_RX_ON_IDLE: u16 = 0xFFFD;
/// Zigbee ZDO Device_annce cluster ID (`0x0013`).
pub(crate) const ZDO_DEVICE_ANNCE_CLUSTER: u16 = 0x0013;

/// Internal NV storage key for persisting [`CoordinatorSnapshot`].
pub(super) use zigbee_znp::nv::NV_SYS_ID_INTERNAL;
const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;
const NV_SUB_HOST_SNAPSHOT: u16 = 0x0000;
/// Internal NV item ID for persisting hot NWK/APS outgoing frame counters (8 bytes:
/// `outgoing_nwk_fc: u32 LE || outgoing_aps_fc: u32 LE`) under `NV_SYS_ID_INTERNAL = 0xFE`,
/// `sub_id = 0x0000`.
pub const NV_ITEM_HOST_FC: u16 = 0x0003;
pub(super) const NV_SUB_HOST_FC: u16 = 0x0000;
/// Internal 1-byte NV flag under `NV_SYS_ID_INTERNAL = 0xFE`, `sub_id = 0x0000` distinguishing a
/// staged-next network key (`[1]`, written by `ZDO_EXT_UPDATE_NWK_KEY`) from a post-switch
/// retired previous key (`[0]`, written by `ZDO_EXT_SWITCH_NWK_KEY`).
pub(super) const NV_ITEM_ALT_KEY_IS_STAGED: u16 = 0x0004;
pub(super) const NV_SUB_ALT_KEY_IS_STAGED: u16 = 0x0000;

/// Periodic dirty-snapshot flush interval in [`ZigbeeNcp::tick`] (60 seconds).
const SNAPSHOT_FLUSH_INTERVAL_US: u64 = 60_000_000;
/// Periodic RX frame-counter-only snapshot flush interval in [`ZigbeeNcp::tick`] (30 minutes).
const RX_FC_SNAPSHOT_FLUSH_INTERVAL_US: u64 = 1_800_000_000;
/// Inter-PAN temporary channel override TTL (30 seconds).
const INTERPAN_SET_TTL_US: u64 = 30_000_000;

/// Maximum number of Zigbee groups tracked in `group_members`.
const MAX_GROUPS: usize = 64;

/// FCC maximum IEEE 802.15.4 TX power on Channel 26 (2480 MHz band-edge limit, 0 dBm).
pub(crate) const CH26_MAX_TX_POWER_DBM: i8 = 0;

/// Compute the effective radio TX power in dBm for `channel` given a requested power,
/// clamping to `[-20, 20]` dBm and enforcing the FCC Channel 26 ceiling (`<= 0 dBm`).
#[inline]
pub(crate) fn effective_tx_power_for_channel(channel: u8, requested_dbm: i8) -> i8 {
    let clamped = requested_dbm.clamp(-20, 20);
    if channel == 26 {
        clamped.min(CH26_MAX_TX_POWER_DBM)
    } else {
        clamped
    }
}

/// Flat byte-arena queue storing variable-length frames with zero per-frame heap allocations
/// in steady state.
pub(crate) struct FrameQueue {
    buf: Vec<u8>,
    lens: Vec<u16>,
}

impl FrameQueue {
    const fn new() -> Self {
        Self {
            buf: Vec::new(),
            lens: Vec::new(),
        }
    }

    fn clear(&mut self) {
        #[cfg(all(feature = "tables-128", not(feature = "tables-256")))]
        const BUF_SHRINK_THRESHOLD: usize = 512;
        #[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
        const BUF_SHRINK_THRESHOLD: usize = 4096;
        const LENS_SHRINK_THRESHOLD: usize = 64;
        if !self.buf.is_empty() {
            self.buf.as_mut_slice().zeroize();
            self.buf.clear();
        }
        if self.buf.capacity() > BUF_SHRINK_THRESHOLD {
            self.buf.shrink_to(BUF_SHRINK_THRESHOLD);
        }
        self.lens.clear();
        if self.lens.capacity() > LENS_SHRINK_THRESHOLD {
            self.lens.shrink_to(LENS_SHRINK_THRESHOLD);
        }
    }

    fn push_znp_frame_ref(&mut self, frame: MtFrameRef<'_>) {
        let len = frame.payload.len();
        if len > MAX_PAYLOAD_LEN {
            return;
        }
        let total = len + 5;
        let cmd0 = frame.cmd0();
        let mut fcs = (len as u8) ^ cmd0 ^ frame.cmd1;
        for &b in frame.payload {
            fcs ^= b;
        }
        self.buf.reserve(total);
        self.buf
            .extend_from_slice(&[zigbee_znp::frame::SOF, len as u8, cmd0, frame.cmd1]);
        self.buf.extend_from_slice(frame.payload);
        self.buf.push(fcs);
        self.lens.push(total as u16);
    }

    #[cfg(feature = "radio-spinel")]
    pub(super) fn push_spinel_stream_raw(
        &mut self,
        hdr: u8,
        cmd: u8,
        prop: u8,
        psdu: &[u8],
        ch: u8,
        ack_req: bool,
    ) {
        const META_LEN: usize = 16;
        let total_len = 5 + psdu.len() + META_LEN;
        let Ok(len_u16) = u16::try_from(total_len) else {
            return;
        };
        let psdu_len_le = (psdu.len() as u16).to_le_bytes();
        let retries = if ack_req { 3u8 } else { 0u8 };
        // Full 16-byte OpenThread Spinel PROP_STREAM_RAW TX metadata (`C C C b b b b L L C`):
        // avoids Stock OT RCP 2.7.2.0 defaulting omitted `max_frame_retries` to Thread's 15.
        let meta: [u8; META_LEN] = [
            ch,      // channel
            4,       // max_csma_backoffs
            retries, // max_frame_retries (3 for unicast, 0 for broadcast)
            1,       // csma_ca_enabled
            1,       // is_header_updated
            0,       // is_a_retransmit
            1,       // is_security_processed
            0, 0, 0, 0, // tx_delay (u32 LE)
            0, 0, 0, 0,  // tx_delay_base_time (u32 LE)
            ch, // rx_channel_after_tx_done
        ];
        self.buf.reserve(total_len);
        self.buf
            .extend_from_slice(&[hdr, cmd, prop, psdu_len_le[0], psdu_len_le[1]]);
        self.buf.extend_from_slice(psdu);
        self.buf.extend_from_slice(&meta);
        self.lens.push(len_u16);
    }

    pub(super) fn push_spinel_masked(&mut self, first: u8, rest: &[u8]) {
        let total_len = 1 + rest.len();
        let Ok(len_u16) = u16::try_from(total_len) else {
            return;
        };
        self.buf.reserve(total_len);
        self.buf.push(first);
        self.buf.extend_from_slice(rest);
        self.lens.push(len_u16);
    }

    fn push_with(&mut self, max_len: usize, f: impl FnOnce(&mut [u8]) -> Option<usize>) {
        struct TruncateGuard<'a> {
            buf: &'a mut Vec<u8>,
            target: usize,
        }
        impl Drop for TruncateGuard<'_> {
            fn drop(&mut self) {
                self.buf.truncate(self.target);
            }
        }

        let start = self.buf.len();
        self.buf.resize(start + max_len, 0);
        let mut guard = TruncateGuard {
            buf: &mut self.buf,
            target: start,
        };
        if let Some(written) = f(&mut guard.buf[start..start + max_len]) {
            let clamped = written.min(max_len);
            if let Ok(len_u16) = u16::try_from(clamped) {
                guard.target = start + clamped;
                drop(guard);
                self.lens.push(len_u16);
                return;
            }
        }
        drop(guard);
    }

    fn drain_with(&mut self, mut f: impl FnMut(&[u8])) {
        if self.lens.is_empty() {
            return;
        }
        struct ClearGuard<'a>(&'a mut FrameQueue);
        impl Drop for ClearGuard<'_> {
            fn drop(&mut self) {
                self.0.clear();
            }
        }

        let guard = ClearGuard(self);
        let mut offset = 0usize;
        for &len in &guard.0.lens {
            let end = offset + usize::from(len);
            f(&guard.0.buf[offset..end]);
            offset = end;
        }
        drop(guard);
    }

    fn drain_contiguous(&mut self, f: impl FnOnce(&[u8])) {
        if self.buf.is_empty() {
            self.lens.clear();
            return;
        }
        struct ClearGuard<'a>(&'a mut FrameQueue);
        impl Drop for ClearGuard<'_> {
            fn drop(&mut self) {
                self.0.clear();
            }
        }

        let guard = ClearGuard(self);
        f(&guard.0.buf);
        drop(guard);
    }

    fn drain_to_vecs(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(self.lens.len());
        self.drain_with(|frame| out.push(frame.to_vec()));
        out
    }
}

impl Drop for FrameQueue {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            self.buf.as_mut_slice().zeroize();
        }
    }
}

/// Owned byte buffer whose contents are zeroized on drop (`no_std` + `alloc`
/// compatible without requiring the `zeroize/alloc` feature).
pub(super) struct ZeroizedBytes(pub(super) Vec<u8>);

impl Drop for ZeroizedBytes {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// Compact sorted-vector map for small bounded tables (`<= 64` entries),
/// eliminating `BTreeMap` monomorphization bloat and per-node heap slack on embedded targets.
pub(crate) struct SmallMap<K, V>(Vec<(K, V)>);

impl<K, V> Default for SmallMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> SmallMap<K, V> {
    pub(crate) const fn new() -> Self {
        Self(Vec::new())
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    #[inline]
    pub(crate) fn iter(&self) -> core::slice::Iter<'_, (K, V)> {
        self.0.iter()
    }

    #[inline]
    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
        self.0.iter_mut().map(|(k, v)| (&*k, v))
    }

    #[inline]
    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.0.iter().map(|(_, v)| v)
    }

    pub(crate) fn retain(&mut self, mut f: impl FnMut(&K, &mut V) -> bool) {
        self.0.retain_mut(|(k, v)| f(k, v));
    }
}

impl<K: Ord, V> SmallMap<K, V> {
    #[inline]
    pub(crate) fn contains_key(&self, key: &K) -> bool {
        self.0.binary_search_by(|(k, _)| k.cmp(key)).is_ok()
    }

    #[inline]
    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        let idx = self.0.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        Some(&self.0[idx].1)
    }

    #[inline]
    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let idx = self.0.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        Some(&mut self.0[idx].1)
    }

    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.0.binary_search_by(|(k, _)| k.cmp(&key)) {
            Ok(idx) => Some(core::mem::replace(&mut self.0[idx].1, value)),
            Err(idx) => {
                self.0.insert(idx, (key, value));
                None
            }
        }
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        let idx = self.0.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        Some(self.0.remove(idx).1)
    }

    pub(crate) fn get_or_insert_default(&mut self, key: K) -> &mut V
    where
        V: Default,
    {
        match self.0.binary_search_by(|(k, _)| k.cmp(&key)) {
            Ok(idx) => &mut self.0[idx].1,
            Err(idx) => {
                self.0.insert(idx, (key, V::default()));
                &mut self.0[idx].1
            }
        }
    }
}

/// Active coordinator Energy Detection (ED) scan driven by `Mgmt_NWK_Update_req`
/// (`scan_duration = 0..=5`) over Spinel (`MacScanMask` / `MacScanPeriod` / `MacScanState = 2`).
pub(crate) struct PendingEdScan {
    pub(crate) scan_channels_mask: u32,
    #[cfg_attr(not(feature = "radio-direct"), allow(dead_code))]
    pub(crate) period_ms: u16,
    pub(crate) ed_values: [u8; 16],
    pub(crate) received_mask: u32,
    pub(crate) started_at_us: u64,
    pub(crate) timeout_us: u64,
    pub(crate) from_af_zdo: bool,
    pub(crate) zdo_seq: u8,
}

/// Complete onboard Zigbee 3.0 Network Co-Processor bridging Z-Stack 3.x.0 ZNP
/// serial MT frames to OpenThread Multi-IID Spinel (`IID 1`) radio frames.
pub struct ZigbeeNcp<N: NvStore> {
    pub(crate) server: ZnpServer<N>,
    decoder: MtFrameDecoder,
    pub(crate) host: Option<Box<ZigbeeHost>>,
    pub(crate) pre_start_snapshot_host: Option<Box<ZigbeeHost>>,
    pub(crate) coordinator_ieee: u64,
    tclk_seed: Option<Zeroizing<[u8; 32]>>,
    pub(crate) znp_tx: FrameQueue,
    pub(crate) spinel_tx: FrameQueue,
    pub(crate) permit_join_was_open: bool,
    pending_install_codes: Vec<(u8, u64, ZeroizedBytes)>,
    pub(crate) use_ot_stream_raw_meta: bool,
    #[cfg(feature = "radio-direct")]
    pub(crate) direct_radio_track_tx: bool,
    tx_power_dbm: Option<i8>,
    pub(crate) snapshot_dirty: bool,
    pub(crate) rx_fc_snapshot_dirty: bool,
    pub(crate) snapshot_had_routes: bool,
    last_snapshot_save_us: u64,
    last_saved_snapshot_hash: Option<NonZeroU64>,
    snapshot_fail_until_us: Option<NonZeroU64>,
    snapshot_write_blocked: bool,
    fc_fail_until_us: Option<NonZeroU64>,
    fc_needs_reconcile: bool,
    fc_mirror_dirty: bool,
    fc_mirror_key_rotated: bool,
    fc_host_write_dirty: bool,
    snapshot_fc_needs_reconcile: bool,
    aps_backup_fc_needs_reconcile: bool,
    last_tick_us: u64,
    pub(crate) interpan_set_at_us: Option<u64>,
    boot_mtorr_due_us: Option<NonZeroU64>,
    pub(crate) pending_channel_switch: Option<(NonZeroU8, u64)>,
    pub(crate) pending_pan_id_switch: Option<(NonZeroU16, u64)>,
    #[cfg(feature = "radio-spinel")]
    pub(crate) observed_phy_channel: Option<u8>,
    #[cfg(feature = "radio-spinel")]
    pub(crate) phy_channel_sync_retry_at_us: Option<u64>,
    #[cfg(feature = "radio-spinel")]
    pub(crate) phy_channel_sync_attempts: u8,
    pub(crate) last_pan_id_conflict_us: Option<u64>,
    persisted_nwk_fc: u32,
    persisted_aps_fc: u32,
    assoc_device_ieee: SmallMap<u16, u64>,
    group_members: SmallMap<u16, Vec<u16>>,
    non_ep1_group_members: SmallMap<u16, Vec<(u16, u8)>>,
    non_ep1_overflowed: bool,
    group_member_ieee: SmallMap<u16, u64>,
    pub(crate) zdo_tsn: u8,
    init_nwk_fc: u32,
    init_aps_fc: u32,
    #[cfg(feature = "green-power")]
    pub(crate) gp_replay: Option<Box<GpReplayTable>>,
    #[cfg(feature = "green-power")]
    pub(crate) gp_keys: Vec<GpKeyEntry>,
    #[cfg(feature = "green-power")]
    pub(crate) gp_commissioning_until_us: Option<NonZeroU64>,
    #[cfg(feature = "green-power")]
    pub(crate) gp_commissioning_exit_on_pairing: bool,
    #[cfg(feature = "green-power")]
    pub(crate) gp_unverified_dedup: Vec<(GpAppId, u64, u8, u32, u64)>,
    pending_af_confirms: Vec<PendingAfConfirm>,
    pub(crate) pending_spinel_tx: Vec<PendingSpinelTxConfirm>,
    pub(crate) pending_non_ack_af_confirms: Vec<PendingNonAckAfConfirm>,
    pub(crate) rcp_supports_energy_scan: bool,
    pub(crate) pending_ed_scan: Option<PendingEdScan>,
}

impl<N: NvStore> ZigbeeNcp<N> {
    /// Construct a heap-allocated [`ZigbeeNcp`] with an already-wrapped
    /// zeroizing TCLK seed (used by FFI to avoid extra stack copies).
    #[cfg(feature = "ffi")]
    #[inline(never)]
    pub(crate) fn new_boxed_zeroizing(
        nv: N,
        coordinator_ieee: u64,
        tclk_seed: Option<Zeroizing<[u8; 32]>>,
    ) -> Box<Self> {
        Box::new(Self::new_with_zeroizing_seed(
            nv,
            coordinator_ieee,
            tclk_seed,
        ))
    }

    /// Construct a heap-allocated [`ZigbeeNcp`] to minimize stack usage on embedded targets.
    #[inline(never)]
    pub fn new_boxed(nv: N, coordinator_ieee: u64, tclk_seed: Option<[u8; 32]>) -> Box<Self> {
        Box::new(Self::new(nv, coordinator_ieee, tclk_seed))
    }

    /// Construct a new `ZigbeeNcp` with the given NV backend, coordinator 64-bit
    /// IEEE address, and optional 32-byte CSPRNG seed for per-device TCLKs.
    pub fn new(nv: N, coordinator_ieee: u64, mut tclk_seed: Option<[u8; 32]>) -> Self {
        let seed = tclk_seed.map(Zeroizing::new);
        if let Some(ref mut s) = tclk_seed {
            s.zeroize();
        }
        Self::new_with_zeroizing_seed(nv, coordinator_ieee, seed)
    }

    fn new_with_zeroizing_seed(
        nv: N,
        coordinator_ieee: u64,
        tclk_seed: Option<Zeroizing<[u8; 32]>>,
    ) -> Self {
        let mut server = ZnpServer::new(nv, coordinator_ieee.to_le_bytes());
        server.set_use_external_addr_mgr(true);
        // P0-3: On startup load of an already-formed network (e.g. Z2M -> ZHA migration),
        // mirror a 16-byte NV_TCLK_SEED (0x0101) if absent so zigpy-znp's load_network_info()
        // never falsely raises NetworkNotFormed.
        let mut bdb_flag = [0u8; 2];
        let already_formed = server
            .nv()
            .get_into(
                zigbee_znp::nv::NV_SYS_ID_OSAL,
                zigbee_znp::nv::NV_BDBNODEISONANETWORK,
                zigbee_znp::nv::NV_OSAL_SUB_ID,
                &mut bdb_flag,
            )
            .is_some_and(|n| n >= 1 && bdb_flag[0] != 0);
        if already_formed
            && matches!(
                server.nv().try_len(
                    zigbee_znp::nv::NV_SYS_ID_OSAL,
                    zigbee_znp::nv::NV_TCLK_SEED,
                    zigbee_znp::nv::NV_OSAL_SUB_ID,
                ),
                Ok(None)
            )
        {
            let derived = Zeroizing::new(if let Some(ref seed) = tclk_seed {
                zigbee_host::derive_domain_key(b"ZIGBEE_TCLK_SEED_V1", seed, coordinator_ieee)
            } else {
                let mut fallback = [0u8; 16];
                fallback[0..8].copy_from_slice(&server.ieee_addr());
                fallback[8..16].copy_from_slice(&server.extended_pan_id());
                if fallback == [0u8; 16] {
                    fallback[0] = 0x5A;
                }
                fallback
            });
            let _ = server.nv_mut().try_set(
                zigbee_znp::nv::NV_SYS_ID_OSAL,
                zigbee_znp::nv::NV_TCLK_SEED,
                zigbee_znp::nv::NV_OSAL_SUB_ID,
                &derived[..],
            );
        }
        Self {
            server,
            decoder: MtFrameDecoder::new(),
            host: None,
            pre_start_snapshot_host: None,
            coordinator_ieee,
            tclk_seed,
            znp_tx: FrameQueue::new(),
            spinel_tx: FrameQueue::new(),
            permit_join_was_open: false,
            pending_install_codes: Vec::new(),
            use_ot_stream_raw_meta: false,
            #[cfg(feature = "radio-direct")]
            direct_radio_track_tx: false,
            tx_power_dbm: None,
            snapshot_dirty: false,
            rx_fc_snapshot_dirty: false,
            snapshot_had_routes: false,
            last_snapshot_save_us: 0,
            last_saved_snapshot_hash: None,
            snapshot_fail_until_us: None,
            snapshot_write_blocked: false,
            fc_fail_until_us: None,
            fc_needs_reconcile: false,
            fc_mirror_dirty: false,
            fc_mirror_key_rotated: false,
            fc_host_write_dirty: false,
            snapshot_fc_needs_reconcile: false,
            aps_backup_fc_needs_reconcile: false,
            last_tick_us: 0,
            interpan_set_at_us: None,
            boot_mtorr_due_us: None,
            pending_channel_switch: None,
            pending_pan_id_switch: None,
            #[cfg(feature = "radio-spinel")]
            observed_phy_channel: None,
            #[cfg(feature = "radio-spinel")]
            phy_channel_sync_retry_at_us: None,
            #[cfg(feature = "radio-spinel")]
            phy_channel_sync_attempts: 0,
            last_pan_id_conflict_us: None,
            persisted_nwk_fc: 0,
            persisted_aps_fc: 0,
            assoc_device_ieee: SmallMap::new(),
            group_members: SmallMap::new(),
            non_ep1_group_members: SmallMap::new(),
            non_ep1_overflowed: false,
            group_member_ieee: SmallMap::new(),
            zdo_tsn: 1,
            init_nwk_fc: 1,
            init_aps_fc: 1,
            #[cfg(feature = "green-power")]
            gp_replay: None,
            #[cfg(feature = "green-power")]
            gp_keys: Vec::new(),
            #[cfg(feature = "green-power")]
            gp_commissioning_until_us: None,
            #[cfg(feature = "green-power")]
            gp_commissioning_exit_on_pairing: false,
            #[cfg(feature = "green-power")]
            gp_unverified_dedup: Vec::new(),
            pending_af_confirms: Vec::new(),
            pending_spinel_tx: Vec::new(),
            pending_non_ack_af_confirms: Vec::new(),
            rcp_supports_energy_scan: false,
            pending_ed_scan: None,
        }
    }

    /// Flush dirty snapshot and monotonic NWK/APS frame counters to NV storage.
    pub fn flush_persistence(&mut self, now_us: u64) {
        if let Some(host) = self.host.as_mut() {
            if host.take_addr_table_dirty() {
                self.snapshot_dirty = true;
            }
            if host.take_rx_fc_dirty() {
                self.rx_fc_snapshot_dirty = true;
            }
            if host.has_persistable_routes() || self.snapshot_had_routes {
                self.snapshot_dirty = true;
            }
            if self.snapshot_dirty || self.rx_fc_snapshot_dirty {
                self.save_snapshot_now(now_us);
            }
            let _ = self.persist_host_fc_now(true, now_us);
        }
    }

    /// Set minimum initial outgoing NWK and APS security frame counters used when
    /// forming or restoring a network (e.g. when migrating from another coordinator
    /// stack so existing devices do not reject frames as replays).
    pub fn set_initial_frame_counters(&mut self, nwk_fc: u32, aps_fc: u32) {
        self.init_nwk_fc = nwk_fc.max(1);
        self.init_aps_fc = aps_fc.max(1);
    }

    /// Enable or disable OpenThread `StreamRaw` TX metadata framing
    /// (`u16 LE psdu_len || psdu || StreamRawTxMeta`) on outbound `StreamRaw` frames.
    ///
    /// Default is `false` (bare PSDU) for backwards compatibility with unit tests.
    /// Set to `true` when speaking to live `multipan-rcp` over Spinel `IID 1`.
    pub fn set_ot_stream_raw_meta(&mut self, enabled: bool) {
        self.use_ot_stream_raw_meta = enabled;
    }

    /// Return whether outbound `StreamRaw` TX frames use OpenThread metadata framing.
    pub fn ot_stream_raw_meta(&self) -> bool {
        self.use_ot_stream_raw_meta
    }

    /// Return whether the attached Spinel RCP advertised `RADIO_CAPS_ENERGY_SCAN`.
    pub fn rcp_supports_energy_scan(&self) -> bool {
        self.rcp_supports_energy_scan
    }

    /// Return the last valid IEEE 802.15.4 channel (`11..=26`) reported by the Spinel RCP
    /// via `PropValueIs(PhyChan, ...)`, if any.
    #[cfg(feature = "radio-spinel")]
    pub fn observed_phy_channel(&self) -> Option<u8> {
        self.observed_phy_channel
    }

    /// Clear any pending `PhyChan` mismatch retry timer and attempt counter.
    #[cfg(feature = "radio-spinel")]
    #[inline]
    pub(super) fn reset_phy_channel_sync(&mut self) {
        self.phy_channel_sync_retry_at_us = None;
        self.phy_channel_sync_attempts = 0;
    }

    /// Borrow the inner [`ZnpServer`].
    pub fn server(&self) -> &ZnpServer<N> {
        &self.server
    }

    /// Mutably borrow the inner [`ZnpServer`].
    pub fn server_mut(&mut self) -> &mut ZnpServer<N> {
        &mut self.server
    }

    /// Borrow the inner [`ZigbeeHost`], if the network has been formed.
    pub fn host(&self) -> Option<&ZigbeeHost> {
        self.host.as_deref()
    }

    /// Mutably borrow the inner [`ZigbeeHost`], if the network has been formed.
    pub fn host_mut(&mut self) -> Option<&mut ZigbeeHost> {
        self.host.as_deref_mut()
    }

    /// Look up the 16-bit short address associated with a 64-bit IEEE address.
    pub fn short_for_ieee(&self, ieee: u64) -> Option<u16> {
        self.host.as_ref()?.ieee_to_short(ieee)
    }

    /// Return the earliest timestamp (in microseconds) when [`Self::tick`] has
    /// scheduled work to emit or expire, or `None` when idle.
    pub fn next_wakeup_us(&self, now_us: u64) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        let mut consider = |ts: u64| {
            let clamped = ts.max(now_us);
            earliest = Some(earliest.map_or(clamped, |e| e.min(clamped)));
        };

        if let Some(ts) = self.host.as_ref().and_then(|h| h.next_wakeup_us(now_us)) {
            consider(ts);
        }
        if let Some(due) = self.boot_mtorr_due_us {
            consider(due.get());
        }
        if let Some((_, due)) = self.pending_channel_switch {
            consider(due);
        }
        #[cfg(feature = "radio-spinel")]
        if let Some(retry_at) = self.phy_channel_sync_retry_at_us {
            consider(retry_at);
        }
        if let Some((_, due)) = self.pending_pan_id_switch {
            consider(due);
        }
        if let Some(set_at) = self.interpan_set_at_us {
            consider(set_at.saturating_add(INTERPAN_SET_TTL_US));
        }
        if let Some(ref scan) = self.pending_ed_scan {
            consider(scan.started_at_us.saturating_add(scan.timeout_us));
        }
        for entry in &self.pending_spinel_tx {
            consider(
                entry
                    .enqueued_at_us
                    .saturating_add(spinel_af_bridge::SPINEL_TX_CONFIRM_TIMEOUT_US),
            );
        }
        for entry in &self.pending_af_confirms {
            consider(
                entry
                    .enqueued_at_us
                    .saturating_add(spinel_af_bridge::PENDING_AF_CONFIRM_TIMEOUT_US),
            );
        }
        for entry in &self.pending_non_ack_af_confirms {
            consider(
                entry
                    .enqueued_at_us
                    .saturating_add(spinel_af_bridge::PENDING_AF_CONFIRM_TIMEOUT_US),
            );
        }
        if self.host.is_some() {
            if let Some(until) = self.fc_fail_until_us {
                consider(until.get());
            }
            if !self.snapshot_write_blocked {
                if self.snapshot_dirty {
                    let mut due = self
                        .last_snapshot_save_us
                        .saturating_add(SNAPSHOT_FLUSH_INTERVAL_US);
                    if let Some(until) = self.snapshot_fail_until_us {
                        due = due.max(until.get());
                    }
                    consider(due);
                }
                if self.rx_fc_snapshot_dirty {
                    let mut due = self
                        .last_snapshot_save_us
                        .saturating_add(RX_FC_SNAPSHOT_FLUSH_INTERVAL_US);
                    if let Some(until) = self.snapshot_fail_until_us {
                        due = due.max(until.get());
                    }
                    consider(due);
                }
            }
        }
        earliest
    }

    /// Return the currently active IEEE 802.15.4 channel (`11..=26`), accounting for
    /// any temporary Inter-PAN channel override before the home network channel.
    #[inline]
    pub(crate) fn active_channel(&self) -> u8 {
        self.server
            .interpan_channel()
            .or_else(|| self.host.as_ref().map(|h| h.config().channel))
            .unwrap_or_else(|| self.server.channel())
    }

    /// Emit Spinel `PhyChan` (and `PhyTxPower` when entering or leaving Channel 26)
    /// enforcing the FCC Channel 26 TX power cap (`<= 0 dBm`):
    /// - Entering Ch 26 (`target_ch == 26`): emit `PhyTxPower(<= 0)` BEFORE `PhyChan(26)`.
    /// - Leaving Ch 26 (`prev_ch == Some(26)` and `target_ch != 26`): emit `PhyChan(target_ch)`
    ///   and then restore `PhyTxPower(requested)` AFTER `PhyChan(target_ch)`.
    pub(crate) fn emit_channel_switch_with_ch26_power(
        &mut self,
        prev_ch: Option<u8>,
        target_ch: u8,
    ) {
        if target_ch == 26 {
            let effective = effective_tx_power_for_channel(26, self.tx_power_dbm.unwrap_or(0));
            self.server.set_tx_power(effective);
            #[cfg(feature = "radio-spinel")]
            {
                self.push_spinel_set(SpinelProp::PhyTxPower, &[effective as u8]);
                self.push_spinel_set(SpinelProp::PhyChan, &[target_ch]);
            }
        } else {
            #[cfg(feature = "radio-spinel")]
            self.push_spinel_set(SpinelProp::PhyChan, &[target_ch]);
            if prev_ch == Some(26) {
                let req = self
                    .tx_power_dbm
                    .unwrap_or(zigbee_znp::server::DEFAULT_TX_POWER_DBM);
                let effective = effective_tx_power_for_channel(target_ch, req);
                self.server.set_tx_power(effective);
                #[cfg(feature = "radio-spinel")]
                self.push_spinel_set(SpinelProp::PhyTxPower, &[effective as u8]);
            }
        }
    }

    #[cold]
    #[inline(never)]
    pub(super) fn apply_pending_channel_switch(&mut self, new_ch: u8, now_us: u64) {
        let old_ch = self
            .host
            .as_ref()
            .map_or_else(|| self.server.channel(), |h| h.config().channel);
        self.pending_channel_switch = None;
        if let Some(host) = self.host.as_mut() {
            host.set_channel(new_ch);
        }
        self.server.set_channel(new_ch);
        self.snapshot_dirty = true;
        if self.host.is_some() {
            self.save_snapshot_now(now_us);
        }
        if self.server.interpan_channel().is_none() {
            #[cfg(feature = "radio-spinel")]
            self.reset_phy_channel_sync();
            self.emit_channel_switch_with_ch26_power(Some(old_ch), new_ch);
        }
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Zdo,
            zigbee_znp::zdo_cmd::STATE_CHANGE_IND,
            &[0x09],
        ));
    }

    #[cold]
    #[inline(never)]
    pub(super) fn apply_pending_pan_id_switch(&mut self, new_pan_id: u16, now_us: u64) {
        self.pending_pan_id_switch = None;
        if let Some(host) = self.host.as_mut() {
            host.set_pan_id(new_pan_id);
        }
        self.server.set_pan_id(new_pan_id);
        self.snapshot_dirty = true;
        if self.host.is_some() {
            self.save_snapshot_now(now_us);
        }
        #[cfg(feature = "radio-spinel")]
        self.push_spinel_set(SpinelProp::Mac154PanId, &new_pan_id.to_le_bytes());
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Zdo,
            zigbee_znp::zdo_cmd::STATE_CHANGE_IND,
            &[0x09],
        ));
    }

    #[cold]
    #[inline(never)]
    pub(super) fn try_enqueue_boot_mtorr(&mut self) {
        if let Some(host) = self.host.as_mut() {
            if host.enqueue_mtorr(true) {
                self.boot_mtorr_due_us = None;
            }
        } else {
            self.boot_mtorr_due_us = None;
        }
    }

    /// Advance periodic timers to `now_us`:
    /// - Detects Permit-Join expiry and emits `ZDO_PERMIT_JOIN_IND(0)`
    /// - Ticks `ZigbeeHost::tick(now_us)` (15 s Link Status, StormShaper
    ///   coalescing/pacing/retries, indirect TX persistence expiration)
    /// - Persists stepped frame counters (`NV_ITEM_HOST_FC`) when threshold reached
    /// - Periodically flushes dirty [`zigbee_host::CoordinatorSnapshot`] state to NV storage.
    pub fn tick(&mut self, now_us: u64) {
        self.last_tick_us = self.last_tick_us.max(now_us);
        if self.permit_join_was_open
            && self
                .host
                .as_ref()
                .is_some_and(|host| !host.is_permit_join_open(now_us))
        {
            self.permit_join_was_open = false;
            self.push_zdo_permit_join_ind(0);
        }

        if let Some(set_at) = self.interpan_set_at_us {
            if now_us.saturating_sub(set_at) >= INTERPAN_SET_TTL_US {
                let prev_interpan = self.server.interpan_channel();
                self.interpan_set_at_us = None;
                self.server.clear_interpan_channel();
                if let Some(home_ch) = self.host.as_ref().map(|h| h.config().channel) {
                    #[cfg(feature = "radio-spinel")]
                    self.reset_phy_channel_sync();
                    self.emit_channel_switch_with_ch26_power(prev_interpan, home_ch);
                }
            }
        }

        if let Some((new_ch, due_us)) = self.pending_channel_switch {
            if now_us >= due_us {
                self.apply_pending_channel_switch(new_ch.get(), now_us);
            }
        }

        #[cfg(feature = "radio-spinel")]
        if let Some(retry_at_us) = self.phy_channel_sync_retry_at_us {
            if now_us >= retry_at_us {
                self.phy_channel_sync_retry_at_us = None;
                let desired_ch = self
                    .server
                    .interpan_channel()
                    .or_else(|| self.host.as_ref().map(|h| h.config().channel));
                if let Some(desired) = desired_ch {
                    if self.observed_phy_channel != Some(desired)
                        && self.phy_channel_sync_attempts
                            < spinel_af_bridge::PHY_CHANNEL_SYNC_MAX_ATTEMPTS
                    {
                        self.phy_channel_sync_attempts += 1;
                        // When retrying Ch 26 while MG24 is still observed on another channel,
                        // emit only PhyChan(26) so sibling Thread isn't throttled to 0 dBm every
                        // 2 s; MG24 clamps TX power inside apply_home_channel_switch(26).
                        if desired == 26 && self.observed_phy_channel != Some(26) {
                            self.push_spinel_set(SpinelProp::PhyChan, &[desired]);
                        } else {
                            self.emit_channel_switch_with_ch26_power(
                                self.observed_phy_channel,
                                desired,
                            );
                        }
                        if self.phy_channel_sync_attempts
                            < spinel_af_bridge::PHY_CHANNEL_SYNC_MAX_ATTEMPTS
                        {
                            self.phy_channel_sync_retry_at_us = Some(now_us.saturating_add(
                                spinel_af_bridge::PHY_CHANNEL_SYNC_RETRY_INTERVAL_US,
                            ));
                        }
                    } else if self.observed_phy_channel == Some(desired) {
                        self.phy_channel_sync_attempts = 0;
                    }
                }
            }
        }

        if let Some((new_pan_id, due_us)) = self.pending_pan_id_switch {
            if now_us >= due_us {
                self.apply_pending_pan_id_switch(new_pan_id.get(), now_us);
            }
        }

        let mut flushed_spinel = false;
        if !self.check_or_retry_fc_persist_blocked(now_us) {
            if let Some(due_us) = self.boot_mtorr_due_us {
                if now_us >= due_us.get() {
                    self.try_enqueue_boot_mtorr();
                }
            }
            flushed_spinel = self.flush_host_spinel(now_us);
            let addr_table_dirty = self
                .host
                .as_deref_mut()
                .is_some_and(ZigbeeHost::take_addr_table_dirty);
            if addr_table_dirty {
                self.prune_stale_assoc_and_groups();
                self.snapshot_dirty = true;
            }
        }
        if !flushed_spinel {
            self.drain_canceled_aps_confirms_to_af_confirms();
        }
        self.expire_pending_af_confirms(now_us);
        self.expire_pending_spinel_tx(now_us);
        if self
            .pending_ed_scan
            .as_ref()
            .is_some_and(|scan| now_us.saturating_sub(scan.started_at_us) >= scan.timeout_us)
        {
            self.finish_pending_ed_scan(0x84);
        }
        self.maybe_persist_host_fc(now_us);

        if (self.snapshot_dirty || self.rx_fc_snapshot_dirty) && self.host.is_some() {
            let elapsed = now_us.saturating_sub(self.last_snapshot_save_us);
            if (self.snapshot_dirty && elapsed >= SNAPSHOT_FLUSH_INTERVAL_US)
                || (self.rx_fc_snapshot_dirty && elapsed >= RX_FC_SNAPSHOT_FLUSH_INTERVAL_US)
            {
                self.save_snapshot_now(now_us);
            }
        }
    }

    /// Handle USB/serial host disconnect without tearing down the Zigbee network
    /// or Spinel `IID 1` radio state. Restores the network channel if the host
    /// disconnected mid-Inter-PAN scan.
    pub fn on_host_disconnect(&mut self) {
        self.decoder.reset();
        self.znp_tx.clear();
        self.pending_af_confirms.clear();
        for entry in &mut self.pending_spinel_tx {
            entry.af_confirm = None;
        }
        self.pending_non_ack_af_confirms.clear();
        if self.pending_ed_scan.take().is_some() {
            #[cfg(feature = "radio-spinel")]
            self.push_spinel_set(
                SpinelProp::MacScanState,
                &[spinel_af_bridge::SPINEL_SCAN_STATE_IDLE],
            );
        }
        if let Some(prev_interpan) = self.server.interpan_channel() {
            self.server.clear_interpan_channel();
            self.interpan_set_at_us = None;
            if let Some(ch) = self.host.as_ref().map(|h| h.config().channel) {
                #[cfg(feature = "radio-spinel")]
                self.reset_phy_channel_sync();
                self.emit_channel_switch_with_ch26_power(Some(prev_interpan), ch);
            }
        }
    }

    /// Drain all queued outbound ZNP MT wire frames (ready to write to host serial/USB).
    pub fn drain_znp_tx(&mut self) -> Vec<Vec<u8>> {
        self.znp_tx.drain_to_vecs()
    }

    /// Drain all queued outbound ZNP MT wire frames through `f`, preserving queue capacity.
    pub fn drain_znp_tx_with(&mut self, f: impl FnMut(&[u8])) {
        self.znp_tx.drain_with(f);
    }

    /// Drain all queued outbound ZNP MT wire frames as a single contiguous byte slice
    /// through `f`, preserving queue capacity and zeroizing the buffer afterward.
    pub fn drain_znp_tx_contiguous(&mut self, f: impl FnOnce(&[u8])) {
        self.znp_tx.drain_contiguous(f);
    }

    #[cfg(feature = "ffi")]
    pub(crate) fn clear_znp_tx(&mut self) {
        self.znp_tx.clear();
    }

    /// Drain all queued outbound Spinel `IID 1` frames (ready to send to MG24 RCP).
    pub fn drain_spinel_tx(&mut self) -> Vec<Vec<u8>> {
        self.spinel_tx.drain_to_vecs()
    }

    /// Drain all queued outbound Spinel `IID 1` frames through `f`, preserving queue capacity.
    pub fn drain_spinel_tx_with(&mut self, f: impl FnMut(&[u8])) {
        self.spinel_tx.drain_with(f);
    }

    #[cfg(feature = "ffi")]
    pub(crate) fn clear_spinel_tx(&mut self) {
        self.spinel_tx.clear();
    }

    pub(crate) fn push_znp_frame(&mut self, frame: &MtFrame) {
        self.push_znp_frame_ref(frame.as_ref());
    }

    pub(crate) fn push_znp_frame_ref(&mut self, frame: MtFrameRef<'_>) {
        push_znp_frame_ref_into(&mut self.znp_tx, frame);
    }

    pub(crate) fn push_znp_frame_with(
        &mut self,
        cmd_type: MtCmdType,
        subsys: MtSubsys,
        cmd1: u8,
        max_payload_len: usize,
        encode: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) {
        push_znp_frame_with_into(
            &mut self.znp_tx,
            cmd_type,
            subsys,
            cmd1,
            max_payload_len,
            encode,
        );
    }
}

// ---------------------------------------------------------------------------
// Free helpers (split-borrow friendly & stack-isolated)
// ---------------------------------------------------------------------------

pub(crate) fn push_znp_frame_ref_into(znp_tx: &mut FrameQueue, frame: MtFrameRef<'_>) {
    znp_tx.push_znp_frame_ref(frame);
}

#[inline(never)]
fn finalize_znp_frame(buf: &mut [u8], cmd0: u8, cmd1: u8, payload_len: usize) -> usize {
    buf[0] = zigbee_znp::frame::SOF;
    buf[1] = payload_len as u8;
    buf[2] = cmd0;
    buf[3] = cmd1;
    let mut fcs = buf[1] ^ cmd0 ^ cmd1;
    for &b in &buf[4..4 + payload_len] {
        fcs ^= b;
    }
    buf[4 + payload_len] = fcs;
    5 + payload_len
}

pub(crate) fn push_znp_frame_with_into(
    znp_tx: &mut FrameQueue,
    cmd_type: MtCmdType,
    subsys: MtSubsys,
    cmd1: u8,
    max_payload_len: usize,
    encode: impl FnOnce(&mut [u8]) -> Option<usize>,
) {
    let max_p = max_payload_len.min(MAX_PAYLOAD_LEN);
    let cmd0 = MtFrameRef::new(cmd_type, subsys, cmd1, &[]).cmd0();
    znp_tx.push_with(max_p + 5, |buf| {
        let payload_len = encode(&mut buf[4..4 + max_p])?;
        if payload_len > max_p {
            return None;
        }
        Some(finalize_znp_frame(buf, cmd0, cmd1, payload_len))
    });
}

#[cfg(test)]
mod frame_queue_tests {
    use super::*;

    #[test]
    fn drain_contiguous_empty_does_not_invoke_callback() {
        let mut q = FrameQueue::new();
        let mut called = false;
        q.drain_contiguous(|_| called = true);
        assert!(!called);
    }

    #[test]
    fn drain_contiguous_concatenates_frames_and_clears_preserving_capacity() {
        let mut q = FrameQueue::new();
        let f1 = MtFrameRef::new(MtCmdType::Srsp, MtSubsys::Af, 0x01, &[0x00]);
        let f2 = MtFrameRef::new(MtCmdType::Areq, MtSubsys::Af, 0x80, &[0x00, 0x01, 0x2A]);
        q.push_znp_frame_ref(f1);
        q.push_znp_frame_ref(f2);

        let mut expected = Vec::new();
        let mut q_ref = FrameQueue::new();
        q_ref.push_znp_frame_ref(f1);
        q_ref.push_znp_frame_ref(f2);
        q_ref.drain_with(|frame| expected.extend_from_slice(frame));

        let mut got = Vec::new();
        let mut calls = 0usize;
        q.drain_contiguous(|bytes| {
            calls += 1;
            got.extend_from_slice(bytes);
        });
        assert_eq!(calls, 1);
        assert_eq!(got, expected);
        assert!(q.buf.is_empty());
        assert!(q.lens.is_empty());
        assert!(q.buf.capacity() >= expected.len());
    }

    #[test]
    fn drain_contiguous_clears_queue_on_callback_panic() {
        let mut q = FrameQueue::new();
        let f1 = MtFrameRef::new(MtCmdType::Srsp, MtSubsys::Sys, 0x01, &[0x01, 0x02]);
        q.push_znp_frame_ref(f1);

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            q.drain_contiguous(|_| panic!("boom"));
        }));
        assert!(res.is_err());
        assert!(q.buf.is_empty());
        assert!(q.lens.is_empty());
    }

    #[test]
    fn zh15_frame_queue_clear_shrinks_oversized_capacity() {
        let mut q = FrameQueue::new();
        let payload = [0xABu8; 100];
        let frame = MtFrameRef::new(MtCmdType::Areq, MtSubsys::Af, 0x81, &payload);
        // Push 80 frames (> 64 lens threshold and > 4096 bytes buf threshold).
        for _ in 0..80 {
            q.push_znp_frame_ref(frame);
        }
        assert!(q.buf.capacity() > 4096);
        assert!(q.lens.capacity() > 64);

        q.clear();
        assert!(q.buf.is_empty());
        assert!(q.lens.is_empty());
        assert!(
            q.buf.capacity() <= 4096,
            "oversized FrameQueue buf capacity {} must shrink to <= 4096",
            q.buf.capacity()
        );
        assert!(
            q.lens.capacity() <= 64,
            "oversized FrameQueue lens capacity {} must shrink to <= 64",
            q.lens.capacity()
        );
    }

    #[test]
    fn tr_r2_next_wakeup_us_folds_ncp_deadlines_and_clamps_to_now() {
        let nv = zigbee_znp::InMemoryNvStore::new();
        let mut ncp = ZigbeeNcp::new(nv, 0x0012_4B00_0000_1234, None);
        assert_eq!(ncp.next_wakeup_us(1_000), None);

        // Inter-PAN TTL (30 s from set_at)
        ncp.interpan_set_at_us = Some(2_000_000);
        assert_eq!(ncp.next_wakeup_us(2_500_000), Some(32_000_000));

        // Pending channel switch earlier than Inter-PAN TTL
        ncp.pending_channel_switch = Some((NonZeroU8::new(20).unwrap(), 10_000_000));
        assert_eq!(ncp.next_wakeup_us(2_500_000), Some(10_000_000));

        // Pending Spinel TX confirm timeout (2 s from enqueue) even earlier
        ncp.pending_spinel_tx.push(PendingSpinelTxConfirm {
            enqueued_at_us: 3_000_000,
            unicast_dst: None,
            tid: 1,
            af_confirm: None,
            aps_counter: None,
        });
        assert_eq!(ncp.next_wakeup_us(2_500_000), Some(5_000_000));

        // Pending ED scan timeout earlier still
        ncp.pending_ed_scan = Some(PendingEdScan {
            scan_channels_mask: 1 << 15,
            period_ms: 138,
            ed_values: [0u8; 16],
            received_mask: 0,
            started_at_us: 2_500_000,
            timeout_us: 1_000_000,
            from_af_zdo: false,
            zdo_seq: 1,
        });
        assert_eq!(ncp.next_wakeup_us(2_500_000), Some(3_500_000));

        // Overdue deadline clamps to now_us
        assert_eq!(ncp.next_wakeup_us(4_000_000), Some(4_000_000));

        // Boot MTORR deadline
        ncp.pending_ed_scan = None;
        ncp.pending_spinel_tx.clear();
        ncp.pending_channel_switch = None;
        ncp.interpan_set_at_us = None;
        ncp.boot_mtorr_due_us = NonZeroU64::new(9_000_000);
        assert_eq!(ncp.next_wakeup_us(1_000_000), Some(9_000_000));

        // Pending PAN ID switch
        ncp.pending_pan_id_switch = Some((NonZeroU16::new(0x1234).unwrap(), 7_000_000));
        assert_eq!(ncp.next_wakeup_us(1_000_000), Some(7_000_000));

        // PhyChan mismatch retry deadline earlier than pending PAN ID switch
        #[cfg(feature = "radio-spinel")]
        {
            ncp.phy_channel_sync_retry_at_us = Some(3_000_000);
            assert_eq!(ncp.next_wakeup_us(1_000_000), Some(3_000_000));
        }
    }

    #[test]
    fn tr_r2_sys_random_uses_keyed_aes_mmo_prf_when_seeded() {
        let req = MtFrame::sreq(MtSubsys::Sys, zigbee_znp::sys_cmd::RANDOM, Vec::new()).encode();
        let mut ncp_a = ZigbeeNcp::new(
            zigbee_znp::InMemoryNvStore::new(),
            0x0012_4B00_0000_0001,
            Some([0x11; 32]),
        );
        let mut ncp_b = ZigbeeNcp::new(
            zigbee_znp::InMemoryNvStore::new(),
            0x0012_4B00_0000_0001,
            Some([0x22; 32]),
        );
        ncp_a.feed_znp_bytes(&req, 500_000);
        ncp_b.feed_znp_bytes(&req, 500_000);

        let mut dec_a = MtFrameDecoder::new();
        let mut out_a = Vec::new();
        ncp_a.drain_znp_tx_with(|b| {
            dec_a.feed_with(b, |f| out_a.push(f.payload.to_vec()));
        });
        let mut dec_b = MtFrameDecoder::new();
        let mut out_b = Vec::new();
        ncp_b.drain_znp_tx_with(|b| {
            dec_b.feed_with(b, |f| out_b.push(f.payload.to_vec()));
        });

        assert_eq!(out_a.len(), 1);
        assert_eq!(out_a[0].len(), 2);
        assert_eq!(out_b.len(), 1);
        assert_eq!(out_b[0].len(), 2);
        assert_ne!(
            out_a[0], out_b[0],
            "distinct seeds should yield distinct PRF outputs"
        );
    }
}
