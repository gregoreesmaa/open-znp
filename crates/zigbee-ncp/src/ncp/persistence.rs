// SPDX-License-Identifier: MIT OR Apache-2.0

//! Coordinator snapshot persistence and hot NWK/APS frame counter persistence guards.

use core::num::NonZeroU64;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};
use zigbee_host::persist::decode_snapshot_scalars;
use zigbee_host::SNAPSHOT_FC_SAFETY_JUMP;
#[cfg(feature = "green-power")]
use zigbee_host::{GpAppId, GpKeySnapshotEntry, GpReplaySnapshotEntry};
use zigbee_znp::nv::{
    EX_NWK_SEC_MATERIAL_TABLE, NV_NWKKEY, NV_OSAL_SUB_ID, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK,
};
use zigbee_znp::NvStore;

use super::{
    ZeroizedBytes, ZigbeeNcp, NV_ITEM_HOST_FC, NV_ITEM_HOST_SNAPSHOT, NV_SUB_HOST_FC,
    NV_SUB_HOST_SNAPSHOT, NV_SYS_ID_INTERNAL,
};
#[cfg(feature = "green-power")]
use crate::zstack_mt_swra198::mt_gp::{GpKeyId, MAX_GP_KEYS};

/// Maximum payload bytes stored in a single `NV_ITEM_HOST_SNAPSHOT` sub-item so every NV write
/// stays safely below NVM3's 2048-byte object-size ceiling.
pub(super) const SNAPSHOT_CHUNK_BYTES: usize = 1536;
/// Legacy single-bank magic header for a chunked `NV_ITEM_HOST_SNAPSHOT` manifest at `sub_id = 0`:
/// `[magic(4) = b"ZBC1", total_len_u32_le(4), chunk_count_u16_le(2)]` (bank `base_sub_id = 1`).
const SNAPSHOT_CHUNK_MAGIC: [u8; 4] = *b"ZBC1";
const SNAPSHOT_CHUNK_MANIFEST_LEN: usize = 10;
/// A/B ping-pong atomic magic header for a chunked `NV_ITEM_HOST_SNAPSHOT` manifest at `sub_id = 0`:
/// `[magic(4) = b"ZBC2", total_len_u32_le(4), chunk_count_u16_le(2), base_sub_id_u16_le(2)]`.
const SNAPSHOT_CHUNK_MAGIC_V2: [u8; 4] = *b"ZBC2";
const SNAPSHOT_CHUNK_MANIFEST_V2_LEN: usize = 12;
/// Bank A starting `sub_id` (`1..=64`).
const SNAPSHOT_BANK_A_BASE: u16 = 1;
/// Bank B starting `sub_id` (`65..=128`).
const SNAPSHOT_BANK_B_BASE: u16 = 65;
/// Upper bound on chunk count (64 * 1536 = 98,304 B) to bound reassembly allocation on corrupt NV.
const MAX_SNAPSHOT_CHUNKS: usize = 64;

/// Inspect `sub_id = 0` to determine the currently active chunk bank `(base_sub_id, chunk_count)`
/// for `ZBC1` or `ZBC2` manifests. Returns `None` when absent, legacy single-blob, or invalid.
fn active_chunk_bank<N: NvStore>(nv: &N) -> Option<(u16, usize)> {
    let mut head = Zeroizing::new([0u8; SNAPSHOT_CHUNK_MANIFEST_V2_LEN]);
    let len = nv.get_into(
        NV_SYS_ID_INTERNAL,
        NV_ITEM_HOST_SNAPSHOT,
        NV_SUB_HOST_SNAPSHOT,
        &mut head[..],
    )?;
    if len == SNAPSHOT_CHUNK_MANIFEST_V2_LEN && head[0..4] == SNAPSHOT_CHUNK_MAGIC_V2 {
        let chunk_count = u16::from_le_bytes([head[8], head[9]]) as usize;
        let base = u16::from_le_bytes([head[10], head[11]]);
        if (base == SNAPSHOT_BANK_A_BASE || base == SNAPSHOT_BANK_B_BASE)
            && (1..=MAX_SNAPSHOT_CHUNKS).contains(&chunk_count)
        {
            return Some((base, chunk_count));
        }
    } else if len == SNAPSHOT_CHUNK_MANIFEST_LEN && head[0..4] == SNAPSHOT_CHUNK_MAGIC {
        let chunk_count = u16::from_le_bytes([head[8], head[9]]) as usize;
        if (1..=MAX_SNAPSHOT_CHUNKS).contains(&chunk_count) {
            return Some((SNAPSHOT_BANK_A_BASE, chunk_count));
        }
    }
    None
}

/// Persist `encoded` under `NV_ITEM_HOST_SNAPSHOT`, automatically chunking across
/// alternating A/B ping-pong banks (`sub_id = 1..=64` vs `65..=128`) with an atomic
/// `ZBC2` manifest at `sub_id = 0` whenever `encoded.len() > SNAPSHOT_CHUNK_BYTES`.
///
/// Small snapshots (`<= SNAPSHOT_CHUNK_BYTES`) are written directly to `sub_id = 0`
/// (100% backwards-compatible with legacy single-blob snapshots), and any stale
/// chunk sub-items from a previously larger snapshot are deleted afterwards.
#[cold]
#[inline(never)]
pub(super) fn write_snapshot_bytes<N: NvStore>(nv: &mut N, encoded: &[u8]) -> bool {
    if encoded.len() <= SNAPSHOT_CHUNK_BYTES {
        if !nv.try_set(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
            encoded,
        ) {
            return false;
        }
        cleanup_bank_chunks(nv, SNAPSHOT_BANK_A_BASE, 0);
        cleanup_bank_chunks(nv, SNAPSHOT_BANK_B_BASE, 0);
        return true;
    }

    let chunk_count = encoded.len().div_ceil(SNAPSHOT_CHUNK_BYTES);
    if chunk_count > MAX_SNAPSHOT_CHUNKS || encoded.len() > u32::MAX as usize {
        return false;
    }

    // Choose the INACTIVE bank so any power loss or mid-write NV failure leaves the
    // previously committed manifest and all of its chunks completely intact.
    let new_base = match active_chunk_bank(nv) {
        Some((SNAPSHOT_BANK_A_BASE, _)) => SNAPSHOT_BANK_B_BASE,
        _ => SNAPSHOT_BANK_A_BASE,
    };
    let old_base = if new_base == SNAPSHOT_BANK_A_BASE {
        SNAPSHOT_BANK_B_BASE
    } else {
        SNAPSHOT_BANK_A_BASE
    };

    // Write all new chunks to `new_base..new_base + chunk_count` FIRST.
    for (idx, chunk) in encoded.chunks(SNAPSHOT_CHUNK_BYTES).enumerate() {
        let sub_id = new_base + idx as u16;
        if !nv.try_set(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, sub_id, chunk) {
            return false;
        }
    }

    // Atomically commit the `ZBC2` manifest at `sub_id = 0`.
    let mut manifest = [0u8; SNAPSHOT_CHUNK_MANIFEST_V2_LEN];
    manifest[0..4].copy_from_slice(&SNAPSHOT_CHUNK_MAGIC_V2);
    manifest[4..8].copy_from_slice(&(encoded.len() as u32).to_le_bytes());
    manifest[8..10].copy_from_slice(&(chunk_count as u16).to_le_bytes());
    manifest[10..12].copy_from_slice(&new_base.to_le_bytes());

    if !nv.try_set(
        NV_SYS_ID_INTERNAL,
        NV_ITEM_HOST_SNAPSHOT,
        NV_SUB_HOST_SNAPSHOT,
        &manifest,
    ) {
        return false;
    }

    // ONLY AFTER the new manifest is committed, delete the old bank's chunks and any
    // trailing stale chunks beyond `chunk_count` in the new bank.
    cleanup_bank_chunks(nv, old_base, 0);
    cleanup_bank_chunks(nv, new_base, chunk_count);
    true
}

/// Delete `NV_ITEM_HOST_SNAPSHOT` (`sub_id = 0`) and any chunked `ZBC1`/`ZBC2` bank
/// sub-items across Bank A (`1..=64`) and Bank B (`65..=128`).
#[cold]
#[inline(never)]
pub(super) fn delete_snapshot_bytes<N: NvStore>(nv: &mut N) {
    let _ = nv.delete(
        NV_SYS_ID_INTERNAL,
        NV_ITEM_HOST_SNAPSHOT,
        NV_SUB_HOST_SNAPSHOT,
    );
    cleanup_bank_chunks(nv, SNAPSHOT_BANK_A_BASE, 0);
    cleanup_bank_chunks(nv, SNAPSHOT_BANK_B_BASE, 0);
}

/// Delete contiguous stale snapshot chunks within one bank starting at `start_offset`.
/// Probes forward to find the highest contiguous existing offset, then deletes in reverse
/// order so a mid-cleanup power cut leaves remaining chunks contiguous and never leaks NVM3 slots.
fn cleanup_bank_chunks<N: NvStore>(nv: &mut N, bank_base: u16, start_offset: usize) {
    let mut end_offset = start_offset;
    while end_offset < MAX_SNAPSHOT_CHUNKS {
        let sub_id = bank_base.saturating_add(end_offset as u16);
        match nv.try_len(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, sub_id) {
            Ok(Some(_)) => end_offset += 1,
            Ok(None) | Err(()) => break,
        }
    }
    for offset in (start_offset..end_offset).rev() {
        let sub_id = bank_base.saturating_add(offset as u16);
        let _ = nv.delete(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, sub_id);
    }
}

/// Load `NV_ITEM_HOST_SNAPSHOT`, transparently reassembling `ZBC2` / legacy `ZBC1` chunked
/// snapshots or returning legacy single-blob snapshots stored directly at `sub_id = 0`.
///
/// Returns `Ok(None)` when no snapshot exists, `Ok(Some(bytes))` on success, or `Err(())`
/// on any NV I/O error or corrupt/truncated chunked manifest or chunk.
#[cold]
#[inline(never)]
pub(super) fn load_snapshot_bytes<N: NvStore>(nv: &N) -> Result<Option<ZeroizedBytes>, ()> {
    match nv.try_len(
        NV_SYS_ID_INTERNAL,
        NV_ITEM_HOST_SNAPSHOT,
        NV_SUB_HOST_SNAPSHOT,
    ) {
        Err(()) => return Err(()),
        Ok(None) => return Ok(None),
        Ok(Some(_)) => {}
    }
    let Some(raw_head) = nv.get(
        NV_SYS_ID_INTERNAL,
        NV_ITEM_HOST_SNAPSHOT,
        NV_SUB_HOST_SNAPSHOT,
    ) else {
        return Err(());
    };
    let head = ZeroizedBytes(raw_head);
    let (total_len, chunk_count, base_sub_id) = if head.0.starts_with(&SNAPSHOT_CHUNK_MAGIC_V2) {
        if head.0.len() != SNAPSHOT_CHUNK_MANIFEST_V2_LEN {
            return Err(());
        }
        let total_len = u32::from_le_bytes([head.0[4], head.0[5], head.0[6], head.0[7]]) as usize;
        let chunk_count = u16::from_le_bytes([head.0[8], head.0[9]]) as usize;
        let base_sub_id = u16::from_le_bytes([head.0[10], head.0[11]]);
        if base_sub_id != SNAPSHOT_BANK_A_BASE && base_sub_id != SNAPSHOT_BANK_B_BASE {
            return Err(());
        }
        (total_len, chunk_count, base_sub_id)
    } else if head.0.starts_with(&SNAPSHOT_CHUNK_MAGIC) {
        if head.0.len() != SNAPSHOT_CHUNK_MANIFEST_LEN {
            return Err(());
        }
        let total_len = u32::from_le_bytes([head.0[4], head.0[5], head.0[6], head.0[7]]) as usize;
        let chunk_count = u16::from_le_bytes([head.0[8], head.0[9]]) as usize;
        (total_len, chunk_count, SNAPSHOT_BANK_A_BASE)
    } else {
        return Ok(Some(head));
    };

    if total_len == 0
        || chunk_count == 0
        || chunk_count > MAX_SNAPSHOT_CHUNKS
        || total_len.div_ceil(SNAPSHOT_CHUNK_BYTES) != chunk_count
    {
        return Err(());
    }

    // Verify every chunk exists and that their summed lengths equal `total_len` BEFORE
    // allocating the reassembly buffer so a corrupt manifest can never trigger OOM.
    let mut chunk_lens = [0u16; MAX_SNAPSHOT_CHUNKS];
    let mut verified_len = 0usize;
    for (idx, slot) in chunk_lens[..chunk_count].iter_mut().enumerate() {
        let sub_id = base_sub_id + idx as u16;
        match nv.try_len(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, sub_id) {
            Ok(Some(chunk_len)) if chunk_len > 0 && chunk_len <= SNAPSHOT_CHUNK_BYTES => {
                verified_len = verified_len.checked_add(chunk_len).ok_or(())?;
                if verified_len > total_len {
                    return Err(());
                }
                *slot = chunk_len as u16;
            }
            _ => return Err(()),
        }
    }
    if verified_len != total_len {
        return Err(());
    }

    let mut buf = alloc::vec::Vec::new();
    buf.try_reserve_exact(total_len).map_err(|_| ())?;
    buf.resize(total_len, 0);
    let mut reassembled = ZeroizedBytes(buf);
    let mut offset = 0usize;
    for (idx, &len_u16) in chunk_lens[..chunk_count].iter().enumerate() {
        let sub_id = base_sub_id + idx as u16;
        let expected_len = usize::from(len_u16);
        let Some(actual_len) = nv.get_into(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            sub_id,
            &mut reassembled.0[offset..offset + expected_len],
        ) else {
            return Err(());
        };
        if actual_len != expected_len {
            return Err(());
        }
        offset += expected_len;
    }
    if offset != total_len {
        return Err(());
    }
    Ok(Some(reassembled))
}

/// Step interval for persisting [`NV_ITEM_HOST_FC`] (strictly less than
/// [`FC_PERSIST_HARD_LIMIT`]).
const FC_PERSIST_STEP: u32 = 512;
/// Hard ceiling for unpersisted frame counter delta before blocking TX.
/// Leaves 64-frame single-tick burst headroom below [`SNAPSHOT_FC_SAFETY_JUMP`] (1024)
/// so no single-tick burst starting below the block threshold can cross
/// `persisted_fc + SNAPSHOT_FC_SAFETY_JUMP`.
const FC_PERSIST_HARD_LIMIT: u32 = SNAPSHOT_FC_SAFETY_JUMP - 64;
const _: () = assert!(
    FC_PERSIST_STEP < FC_PERSIST_HARD_LIMIT && FC_PERSIST_HARD_LIMIT < SNAPSHOT_FC_SAFETY_JUMP
);

/// Minimum cooldown between OTA-triggered snapshot writes (5 seconds); earlier OTA triggers
/// defer via `snapshot_dirty = true` to avoid flash wear bursts.
const OTA_SNAPSHOT_COOLDOWN_US: u64 = 5_000_000;
/// Backoff interval after an NV write failure on snapshot or FC persistence (5 seconds) so
/// flash errors never hammer NVS on every `tick()`.
const NV_FAIL_BACKOFF_US: u64 = 5_000_000;

impl<N: NvStore> ZigbeeNcp<N> {
    // -----------------------------------------------------------------------
    // Internal Spinel, Persistence & ZNP helpers
    // -----------------------------------------------------------------------

    #[cold]
    #[inline(never)]
    pub(crate) fn save_snapshot_ota(&mut self, now_us: u64) {
        if self.last_saved_snapshot_hash.is_some()
            && now_us.saturating_sub(self.last_snapshot_save_us) < OTA_SNAPSHOT_COOLDOWN_US
        {
            self.snapshot_dirty = true;
            return;
        }
        self.save_snapshot_now(now_us);
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn save_snapshot_now(&mut self, now_us: u64) {
        if self.snapshot_write_blocked {
            return;
        }
        if self
            .snapshot_fail_until_us
            .is_some_and(|until| now_us < until.get())
        {
            self.snapshot_dirty = true;
            return;
        }
        if let Some(host) = self.host.as_ref() {
            let snap_has_routes = host.has_persistable_routes();
            let mut encoded = alloc::vec::Vec::new();
            #[cfg(feature = "green-power")]
            {
                let mut gp_keys: alloc::vec::Vec<GpKeySnapshotEntry> = self
                    .gp_keys
                    .iter()
                    .take(MAX_GP_KEYS)
                    .map(|entry| {
                        let (app_id, device_id, endpoint, gp_app_id) = match entry.id() {
                            GpKeyId::SrcId(src_id) => {
                                (0x00, u64::from(src_id), 0u8, GpAppId::SrcId)
                            }
                            GpKeyId::Ieee { ieee, endpoint } => {
                                (0x02, ieee, endpoint, GpAppId::Ieee)
                            }
                        };
                        let last_fc = self
                            .gp_replay
                            .as_ref()
                            .and_then(|r| r.get_last_fc_ep(gp_app_id, device_id, endpoint));
                        GpKeySnapshotEntry {
                            app_id,
                            device_id,
                            endpoint,
                            key: *entry.key,
                            last_fc,
                            sec_key_type: entry.sec_key_type & 0x07,
                        }
                    })
                    .collect();
                let gp_replay: alloc::vec::Vec<GpReplaySnapshotEntry> = self
                    .gp_replay
                    .as_ref()
                    .map(|replay| {
                        replay
                            .iter_entries_with_ep()
                            .map(|(gp_app_id, device_id, endpoint, last_fc)| {
                                GpReplaySnapshotEntry {
                                    app_id: match gp_app_id {
                                        GpAppId::SrcId => 0x00,
                                        GpAppId::Ieee => 0x02,
                                    },
                                    device_id,
                                    endpoint,
                                    last_fc,
                                }
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let total_len = host.snapshot_encoded_len_direct_with_gp(&gp_keys, &gp_replay);
                if encoded.try_reserve_exact(total_len).is_err() {
                    for entry in &mut gp_keys {
                        entry.key.zeroize();
                    }
                    self.snapshot_dirty = true;
                    self.snapshot_fail_until_us =
                        NonZeroU64::new(now_us.saturating_add(NV_FAIL_BACKOFF_US));
                    return;
                }
                host.encode_snapshot_streaming_with_gp(&gp_keys, &gp_replay, |chunk| {
                    encoded.extend_from_slice(chunk);
                });
                for entry in &mut gp_keys {
                    entry.key.zeroize();
                }
            }
            #[cfg(not(feature = "green-power"))]
            {
                let total_len = host.snapshot_encoded_len_direct_with_gp(&[], &[]);
                if encoded.try_reserve_exact(total_len).is_err() {
                    self.snapshot_dirty = true;
                    self.snapshot_fail_until_us =
                        NonZeroU64::new(now_us.saturating_add(NV_FAIL_BACKOFF_US));
                    return;
                }
                host.encode_snapshot_streaming_with_gp(&[], &[], |chunk| {
                    encoded.extend_from_slice(chunk);
                });
            }
            let snap_hash = fxhash64(&encoded);
            if self.last_saved_snapshot_hash == Some(snap_hash) {
                encoded.zeroize();
                self.snapshot_had_routes = snap_has_routes;
                self.snapshot_dirty = false;
                self.rx_fc_snapshot_dirty = false;
                self.last_snapshot_save_us = now_us;
                return;
            }
            let persisted = write_snapshot_bytes(self.server.nv_mut(), &encoded);
            encoded.zeroize();
            if persisted {
                self.snapshot_had_routes = snap_has_routes;
                self.last_saved_snapshot_hash = Some(snap_hash);
                self.snapshot_fail_until_us = None;
                self.snapshot_dirty = false;
                self.rx_fc_snapshot_dirty = false;
                self.last_snapshot_save_us = now_us;
            } else {
                self.snapshot_dirty = true;
                self.snapshot_fail_until_us =
                    NonZeroU64::new(now_us.saturating_add(NV_FAIL_BACKOFF_US));
            }
        }
    }

    #[cold]
    #[inline(never)]
    pub(super) fn read_persisted_fcs(&self) -> (u32, u32, bool) {
        let nv = self.server.nv();
        let (fc_nwk, fc_aps, host_fc_err) =
            match nv.try_len(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, NV_SUB_HOST_FC) {
                Err(()) => (0, 0, true),
                Ok(None) => (0, 0, false),
                Ok(Some(8)) => {
                    let mut fc_buf = [0u8; 8];
                    if nv.get_into(
                        NV_SYS_ID_INTERNAL,
                        NV_ITEM_HOST_FC,
                        NV_SUB_HOST_FC,
                        &mut fc_buf,
                    ) == Some(8)
                    {
                        (
                            u32::from_le_bytes([fc_buf[0], fc_buf[1], fc_buf[2], fc_buf[3]]),
                            u32::from_le_bytes([fc_buf[4], fc_buf[5], fc_buf[6], fc_buf[7]]),
                            false,
                        )
                    } else {
                        (0, 0, true)
                    }
                }
                Ok(Some(_)) => (0, 0, true),
            };
        let (sec_mat_fc, sec_mat_err) =
            match nv.try_len(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0) {
                Err(()) => (0, true),
                Ok(None) => (0, false),
                Ok(Some(len)) if len >= 4 => {
                    let mut sec_buf = [0u8; 12];
                    if nv
                        .get_into(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &mut sec_buf)
                        .is_some_and(|n| n >= 4)
                    {
                        (
                            u32::from_le_bytes([sec_buf[0], sec_buf[1], sec_buf[2], sec_buf[3]]),
                            false,
                        )
                    } else {
                        (0, true)
                    }
                }
                Ok(Some(_)) => (0, true),
            };
        let (nwk_key_fc, nwk_key_err) = match nv.try_len(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID)
        {
            Err(()) => (0, true),
            Ok(None) => (0, false),
            Ok(Some(len)) if len >= 21 => {
                let mut nwkkey = Zeroizing::new([0u8; 21]);
                if nv
                    .get_into(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID, &mut nwkkey[..])
                    .is_some_and(|n| n >= 21)
                {
                    (
                        u32::from_le_bytes([nwkkey[17], nwkkey[18], nwkkey[19], nwkkey[20]]),
                        false,
                    )
                } else {
                    (0, true)
                }
            }
            Ok(Some(_)) => (0, true),
        };
        (
            fc_nwk.max(sec_mat_fc.max(nwk_key_fc)),
            fc_aps,
            host_fc_err || sec_mat_err || nwk_key_err,
        )
    }

    #[cold]
    #[inline(never)]
    #[must_use]
    pub(super) fn persist_host_fc_now(&mut self, mirror_sec_material: bool, now_us: u64) -> bool {
        self.persist_host_fc_with_rotation(mirror_sec_material, false, now_us)
    }

    #[cold]
    #[inline(never)]
    #[must_use]
    pub(super) fn persist_host_fc_with_rotation(
        &mut self,
        mirror_sec_material: bool,
        key_rotated: bool,
        now_us: u64,
    ) -> bool {
        if self.host.is_none() {
            return true;
        }
        let was_mirror_dirty = self.fc_mirror_dirty;
        let was_key_rotated = self.fc_mirror_key_rotated;
        let effective_key_rotated = key_rotated || was_key_rotated;
        self.fc_mirror_dirty |= mirror_sec_material || key_rotated;
        self.fc_mirror_key_rotated |= key_rotated;
        if !was_mirror_dirty || (key_rotated && !was_key_rotated) {
            self.fc_host_write_dirty = true;
        }
        if self
            .fc_fail_until_us
            .is_some_and(|until| now_us < until.get())
        {
            return false;
        }
        if self.fc_needs_reconcile {
            let (stored_nwk_fc, stored_aps_fc, io_err) = self.read_persisted_fcs();
            if io_err {
                self.fc_fail_until_us = NonZeroU64::new(now_us.saturating_add(NV_FAIL_BACKOFF_US));
                return false;
            }
            let backup_aps_fc = if self.aps_backup_fc_needs_reconcile {
                let (max_backup_aps_fc, backup_io_err) = self.read_backup_max_aps_fc();
                if backup_io_err {
                    self.fc_needs_reconcile = true;
                    self.aps_backup_fc_needs_reconcile = true;
                    self.fc_fail_until_us =
                        NonZeroU64::new(now_us.saturating_add(NV_FAIL_BACKOFF_US));
                    return false;
                }
                max_backup_aps_fc
            } else {
                0
            };
            let (snap_nwk_fc, snap_aps_fc) = if self.snapshot_fc_needs_reconcile {
                match load_snapshot_bytes(self.server.nv()) {
                    Err(()) => {
                        self.fc_fail_until_us =
                            NonZeroU64::new(now_us.saturating_add(NV_FAIL_BACKOFF_US));
                        return false;
                    }
                    Ok(None) => (0u32, 0u32),
                    Ok(Some(raw)) => {
                        let is_non_empty = !raw.0.is_empty();
                        let decoded = decode_snapshot_scalars(&raw.0).ok();
                        drop(raw);
                        if is_non_empty && decoded.is_none() {
                            self.fc_fail_until_us =
                                NonZeroU64::new(now_us.saturating_add(NV_FAIL_BACKOFF_US));
                            return false;
                        }
                        if let (Some(snap), Some(host)) = (decoded, self.host.as_ref()) {
                            let cfg = host.config();
                            if snap.ext_addr == cfg.ext_addr {
                                let snap_nwk_fc =
                                    if bool::from(snap.network_key.ct_eq(&cfg.network_key)) {
                                        snap.outgoing_nwk_fc
                                    } else {
                                        0
                                    };
                                (snap_nwk_fc, snap.outgoing_aps_fc)
                            } else {
                                (0, 0)
                            }
                        } else {
                            (0, 0)
                        }
                    }
                }
            } else {
                (0u32, 0u32)
            };
            if let Some(host) = self.host.as_mut() {
                if !effective_key_rotated {
                    let max_nwk_fc = stored_nwk_fc.max(snap_nwk_fc);
                    if max_nwk_fc > 0 {
                        host.raise_nwk_frame_counter(
                            max_nwk_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP),
                        );
                    }
                }
                let max_aps_fc = stored_aps_fc.max(backup_aps_fc).max(snap_aps_fc);
                if max_aps_fc > 0 {
                    host.raise_aps_frame_counter(
                        max_aps_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP),
                    );
                }
            }
            self.snapshot_fc_needs_reconcile = false;
            self.aps_backup_fc_needs_reconcile = false;
            self.fc_needs_reconcile = false;
        }
        let Some(host) = self.host.as_ref() else {
            return true;
        };
        let nwk_fc = host.nwk_frame_counter();
        let aps_fc = host.aps_frame_counter();
        let need_host_fc_write = self.fc_host_write_dirty
            || !was_mirror_dirty
            || (key_rotated && !was_key_rotated)
            || self.persisted_nwk_fc == 0
            || self.persisted_aps_fc == 0
            || nwk_fc.saturating_sub(self.persisted_nwk_fc) >= FC_PERSIST_STEP
            || aps_fc.saturating_sub(self.persisted_aps_fc) >= FC_PERSIST_STEP;
        let host_fc_written = need_host_fc_write;
        if need_host_fc_write {
            let mut buf = [0u8; 8];
            buf[0..4].copy_from_slice(&nwk_fc.to_le_bytes());
            buf[4..8].copy_from_slice(&aps_fc.to_le_bytes());
            if !self.server.nv_mut().try_set(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_FC,
                NV_SUB_HOST_FC,
                &buf,
            ) {
                self.fc_fail_until_us = NonZeroU64::new(now_us.saturating_add(NV_FAIL_BACKOFF_US));
                return false;
            }
            self.fc_host_write_dirty = false;
        }
        let mut mirror_ok = true;
        let mut nwk_fc_mirrored = false;
        if mirror_sec_material || effective_key_rotated || self.fc_mirror_dirty {
            // Mirror the live NWK frame counter into EX_NWK_SEC_MATERIAL_TABLE[0..4]
            // on FormNetwork / SoftReset / key rotation; live SYS_NV_READ queries also
            // overlay the latest in-RAM FC so hot 512-frame steps only touch NV_ITEM_HOST_FC.
            match self
                .server
                .nv()
                .try_len(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0)
            {
                Err(()) => {
                    mirror_ok = false;
                }
                Ok(None) => {}
                Ok(Some(12)) => {
                    let mut sec_buf = [0u8; 12];
                    if self.server.nv().get_into(
                        NV_SYS_ID_ZSTACK,
                        EX_NWK_SEC_MATERIAL_TABLE,
                        0,
                        &mut sec_buf,
                    ) == Some(12)
                    {
                        let prev =
                            u32::from_le_bytes([sec_buf[0], sec_buf[1], sec_buf[2], sec_buf[3]]);
                        if effective_key_rotated || nwk_fc > prev {
                            sec_buf[0..4].copy_from_slice(&nwk_fc.to_le_bytes());
                            if !self.server.nv_mut().try_set(
                                NV_SYS_ID_ZSTACK,
                                EX_NWK_SEC_MATERIAL_TABLE,
                                0,
                                &sec_buf,
                            ) {
                                mirror_ok = false;
                            } else {
                                nwk_fc_mirrored = true;
                            }
                        } else {
                            nwk_fc_mirrored = true;
                        }
                    } else {
                        mirror_ok = false;
                    }
                }
                Ok(Some(_)) => {}
            }
            // When the network key rotates, also reset the legacy NV_NWKKEY[17..21] FC so
            // pre-rotation high FCs cannot poison backup exports or reboot reconciliation.
            if effective_key_rotated {
                match self
                    .server
                    .nv()
                    .try_len(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID)
                {
                    Err(()) => {
                        mirror_ok = false;
                    }
                    Ok(None) => {}
                    Ok(Some(21)) => {
                        let mut nwkkey = Zeroizing::new([0u8; 21]);
                        if self.server.nv().get_into(
                            NV_SYS_ID_OSAL,
                            NV_NWKKEY,
                            NV_OSAL_SUB_ID,
                            &mut nwkkey[..],
                        ) == Some(21)
                        {
                            nwkkey[17..21].copy_from_slice(&nwk_fc.to_le_bytes());
                            if !self.server.nv_mut().try_set(
                                NV_SYS_ID_OSAL,
                                NV_NWKKEY,
                                NV_OSAL_SUB_ID,
                                &nwkkey[..],
                            ) {
                                mirror_ok = false;
                            } else {
                                nwk_fc_mirrored = true;
                            }
                        } else {
                            mirror_ok = false;
                        }
                    }
                    Ok(Some(_)) => {}
                }
            }
        }
        if !mirror_ok {
            self.fc_mirror_dirty = true;
            self.fc_mirror_key_rotated |= effective_key_rotated;
            self.fc_fail_until_us = NonZeroU64::new(now_us.saturating_add(NV_FAIL_BACKOFF_US));
            if !effective_key_rotated && (host_fc_written || nwk_fc_mirrored) {
                self.persisted_nwk_fc = nwk_fc;
            }
            if host_fc_written {
                self.persisted_aps_fc = aps_fc;
            }
            return false;
        }
        self.fc_mirror_dirty = false;
        self.fc_mirror_key_rotated = false;
        self.fc_fail_until_us = None;
        if host_fc_written || nwk_fc_mirrored {
            self.persisted_nwk_fc = nwk_fc;
        }
        if host_fc_written {
            self.persisted_aps_fc = aps_fc;
        }
        true
    }

    #[inline]
    fn fc_exceeds_safety_jump(&self) -> bool {
        match self.host.as_ref() {
            Some(host) => {
                let nwk_fc = host.nwk_frame_counter();
                self.fc_needs_reconcile
                    || self.persisted_nwk_fc == 0
                    || self.persisted_aps_fc == 0
                    || nwk_fc < self.persisted_nwk_fc
                    || nwk_fc.saturating_sub(self.persisted_nwk_fc) >= FC_PERSIST_HARD_LIMIT
                    || host
                        .aps_frame_counter()
                        .saturating_sub(self.persisted_aps_fc)
                        >= FC_PERSIST_HARD_LIMIT
            }
            None => false,
        }
    }

    #[inline]
    pub(super) fn check_or_retry_fc_persist_blocked(&mut self, now_us: u64) -> bool {
        if self.fc_exceeds_safety_jump() {
            let key_rotated = self.fc_mirror_key_rotated
                || self
                    .host
                    .as_ref()
                    .is_some_and(|h| h.nwk_frame_counter() < self.persisted_nwk_fc);
            let _ = self.persist_host_fc_with_rotation(true, key_rotated, now_us);
            self.fc_exceeds_safety_jump()
        } else {
            false
        }
    }

    #[inline]
    pub(crate) fn maybe_persist_host_fc(&mut self, now_us: u64) {
        let Some(host) = self.host.as_ref() else {
            return;
        };
        let nwk_fc = host.nwk_frame_counter();
        let key_rotated = nwk_fc < self.persisted_nwk_fc || self.fc_mirror_key_rotated;
        if key_rotated
            || self.fc_mirror_dirty
            || self.fc_host_write_dirty
            || nwk_fc.saturating_sub(self.persisted_nwk_fc) >= FC_PERSIST_STEP
            || host
                .aps_frame_counter()
                .saturating_sub(self.persisted_aps_fc)
                >= FC_PERSIST_STEP
        {
            let _ = self.persist_host_fc_with_rotation(
                key_rotated || self.fc_mirror_dirty,
                key_rotated,
                now_us,
            );
        }
    }
}

/// Fast `#![no_std]` non-zero 64-bit FxHash for skipping identical NVS snapshot writes.
fn fxhash64(bytes: &[u8]) -> NonZeroU64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut hash: u64 = 0;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        hash = (hash.rotate_left(5) ^ word).wrapping_mul(K);
    }
    for &b in rem {
        hash = (hash.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
    }
    NonZeroU64::new(hash).unwrap_or(NonZeroU64::MIN)
}

#[cfg(test)]
mod security_hardening_tests {
    use super::*;
    use zigbee_znp::commands::{app_cnf_cmd, sys_cmd, zdo_cmd};
    use zigbee_znp::frame::{MtCmdType, MtFrame, MtSubsys};
    use zigbee_znp::nv::{
        InMemoryNvStore, NvStore, EX_NWK_SEC_MATERIAL_TABLE, NV_NWKKEY, NV_OSAL_SUB_ID,
        NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK,
    };

    fn form_network(ncp: &mut ZigbeeNcp<InMemoryNvStore>, now_us: u64) {
        let req = MtFrame::new(
            MtCmdType::Sreq,
            MtSubsys::Zdo,
            zdo_cmd::STARTUP_FROM_APP,
            alloc::vec![0x00, 0x00],
        );
        ncp.feed_znp_bytes(&req.encode(), now_us);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
    }

    #[test]
    fn s2_high1_corrupted_snapshot_fails_closed_and_blocks_overwrite() {
        let mut nv = InMemoryNvStore::new();
        let corrupt_bytes = [0xDEu8, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03];
        nv.set(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
            &corrupt_bytes,
        );

        let mut ncp = ZigbeeNcp::new(nv, 0x0012_4B00_0000_0042, None);
        form_network(&mut ncp, 1_000_000);

        assert!(
            ncp.snapshot_fc_needs_reconcile,
            "corrupted non-empty snapshot must set snapshot_fc_needs_reconcile"
        );
        assert!(
            ncp.fc_needs_reconcile,
            "corrupted non-empty snapshot must set fc_needs_reconcile to prevent FC reset"
        );
        assert!(
            ncp.snapshot_write_blocked,
            "corrupted non-empty snapshot must block snapshot overwrite"
        );

        ncp.snapshot_dirty = true;
        ncp.save_snapshot_now(2_000_000);
        assert_eq!(
            ncp.server()
                .nv()
                .get(
                    NV_SYS_ID_INTERNAL,
                    NV_ITEM_HOST_SNAPSHOT,
                    NV_SUB_HOST_SNAPSHOT,
                )
                .as_deref(),
            Some(corrupt_bytes.as_slice()),
            "corrupted snapshot blob must not be overwritten while fail-closed"
        );

        ncp.tick(2_000_000);
        ncp.tick(10_000_000);
        assert!(
            ncp.fc_needs_reconcile,
            "corrupted snapshot must keep fc_needs_reconcile set across ticks"
        );
        assert!(
            ncp.snapshot_fc_needs_reconcile,
            "corrupted snapshot must keep snapshot_fc_needs_reconcile set across ticks"
        );
        assert!(
            ncp.check_or_retry_fc_persist_blocked(16_000_000),
            "corrupted snapshot must keep FC persistence blocked after backoff"
        );
        assert_eq!(
            ncp.server()
                .nv()
                .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, NV_SUB_HOST_FC),
            None,
            "NV_ITEM_HOST_FC must never be written with FC = 1 while snapshot is corrupted"
        );
    }

    #[test]
    fn s2_high1_truncated_fc_records_return_io_err() {
        // 1. Truncated NV_ITEM_HOST_FC (< 8 bytes)
        {
            let mut nv = InMemoryNvStore::new();
            nv.set(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_FC,
                NV_SUB_HOST_FC,
                &[1, 2, 3, 4],
            );
            let ncp = ZigbeeNcp::new(nv, 0x0012_4B00_0000_0043, None);
            let (_, _, io_err) = ncp.read_persisted_fcs();
            assert!(
                io_err,
                "truncated NV_ITEM_HOST_FC must return io_err = true"
            );
        }

        // 2. Truncated EX_NWK_SEC_MATERIAL_TABLE (< 4 bytes)
        {
            let mut nv = InMemoryNvStore::new();
            nv.set(
                NV_SYS_ID_ZSTACK,
                EX_NWK_SEC_MATERIAL_TABLE,
                0,
                &[0xAA, 0xBB],
            );
            let ncp = ZigbeeNcp::new(nv, 0x0012_4B00_0000_0044, None);
            let (_, _, io_err) = ncp.read_persisted_fcs();
            assert!(
                io_err,
                "truncated EX_NWK_SEC_MATERIAL_TABLE must return io_err = true"
            );
        }

        // 3. Truncated NV_NWKKEY (< 21 bytes)
        {
            let mut nv = InMemoryNvStore::new();
            nv.set(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID, &[0x11u8; 10]);
            let ncp = ZigbeeNcp::new(nv, 0x0012_4B00_0000_0045, None);
            let (_, _, io_err) = ncp.read_persisted_fcs();
            assert!(io_err, "truncated NV_NWKKEY must return io_err = true");
        }
    }

    #[test]
    fn s2_high2_secure_default_tc_policy_on_boot_and_sys_reset() {
        let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), 0x0012_4B00_0000_0046, None);
        assert!(ncp.server().tc_require_key_exchange());
        form_network(&mut ncp, 1_000_000);
        assert!(ncp.host().unwrap().tc_require_key_exchange());
        assert!(!ncp.host().unwrap().allow_rejoins_with_well_known_key());

        // Relax both policies explicitly.
        let relax_kex = MtFrame::new(
            MtCmdType::Sreq,
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE,
            alloc::vec![0x00],
        );
        let relax_rejoin = MtFrame::new(
            MtCmdType::Sreq,
            MtSubsys::AppCnf,
            app_cnf_cmd::SET_ALLOWREJOIN_TC_POLICY,
            alloc::vec![0x01],
        );
        ncp.feed_znp_bytes(&relax_kex.encode(), 1_500_000);
        ncp.feed_znp_bytes(&relax_rejoin.encode(), 1_600_000);
        assert!(!ncp.host().unwrap().tc_require_key_exchange());
        assert!(ncp.host().unwrap().allow_rejoins_with_well_known_key());

        // SYS_RESET_REQ must restore secure-by-default TC policy.
        let reset = MtFrame::new(
            MtCmdType::Areq,
            MtSubsys::Sys,
            sys_cmd::RESET_REQ,
            alloc::vec![0x01],
        );
        ncp.feed_znp_bytes(&reset.encode(), 2_000_000);
        assert!(ncp.server().tc_require_key_exchange());

        form_network(&mut ncp, 3_000_000);
        assert!(ncp.host().unwrap().tc_require_key_exchange());
        assert!(!ncp.host().unwrap().allow_rejoins_with_well_known_key());
    }

    #[test]
    fn mirror_write_failure_sets_backoff_avoids_50hz_hammer_and_preserves_fc() {
        #[derive(Default)]
        struct CountingMirrorFailNv {
            inner: InMemoryNvStore,
            fail_sec_mat: bool,
            host_fc_writes: usize,
            sec_mat_writes: usize,
            nwkkey_writes: usize,
        }

        impl NvStore for CountingMirrorFailNv {
            fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<alloc::vec::Vec<u8>> {
                self.inner.get(sys_id, item_id, sub_id)
            }
            fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
                self.inner.set(sys_id, item_id, sub_id, value);
            }
            fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
                if (sys_id, item_id, sub_id)
                    == (NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, NV_SUB_HOST_FC)
                {
                    self.host_fc_writes += 1;
                } else if (sys_id, item_id, sub_id)
                    == (NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0)
                {
                    self.sec_mat_writes += 1;
                    if self.fail_sec_mat {
                        return false;
                    }
                } else if (sys_id, item_id, sub_id) == (NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID) {
                    self.nwkkey_writes += 1;
                }
                self.inner.try_set(sys_id, item_id, sub_id, value)
            }
            fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
                self.inner.delete(sys_id, item_id, sub_id)
            }
            fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
                self.inner.len(sys_id, item_id, sub_id)
            }
        }

        let mut nv = CountingMirrorFailNv::default();
        // Seed EX_NWK_SEC_MATERIAL_TABLE (12 bytes) with a high pre-rotation FC (5000) and
        // NV_NWKKEY (21 bytes) with FC = 5000.
        let mut sec_mat = [0u8; 12];
        sec_mat[0..4].copy_from_slice(&5000u32.to_le_bytes());
        nv.inner
            .set(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &sec_mat);
        let mut nwkkey = [0x11u8; 21];
        nwkkey[0] = 0;
        nwkkey[17..21].copy_from_slice(&5000u32.to_le_bytes());
        nv.inner
            .set(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID, &nwkkey);

        let mut ncp = ZigbeeNcp::new(nv, 0x0012_4B00_0000_0099, None);
        let req = MtFrame::new(
            MtCmdType::Sreq,
            MtSubsys::Zdo,
            zdo_cmd::STARTUP_FROM_APP,
            alloc::vec![0x00, 0x00],
        );
        ncp.feed_znp_bytes(&req.encode(), 1_000_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        // Simulate key rotation (host NWK FC resets to 1 while persisted_nwk_fc > 1).
        let pre_rot_persisted = ncp.persisted_nwk_fc;
        assert!(pre_rot_persisted > 1);
        let _ = ncp
            .host_mut()
            .unwrap()
            .rotate_network_key([0x22; 16], 1)
            .expect("rotate_network_key");
        let post_rot_fc = ncp.host().unwrap().nwk_frame_counter();
        assert_eq!(post_rot_fc, 1);

        // Reset write counters and inject mirror write failure on EX_NWK_SEC_MATERIAL_TABLE.
        {
            let nv_mut = ncp.server_mut().nv_mut();
            nv_mut.host_fc_writes = 0;
            nv_mut.sec_mat_writes = 0;
            nv_mut.nwkkey_writes = 0;
            nv_mut.fail_sec_mat = true;
        }

        let t0 = 10_000_000u64;
        assert!(!ncp.persist_host_fc_with_rotation(true, true, t0));
        assert_eq!(
            ncp.fc_fail_until_us,
            NonZeroU64::new(t0 + NV_FAIL_BACKOFF_US),
            "mirror write failure must arm NV_FAIL_BACKOFF_US backoff"
        );
        assert!(ncp.fc_mirror_dirty);
        assert!(ncp.fc_mirror_key_rotated);
        assert!(
            !ncp.fc_needs_reconcile,
            "mirror-only failure must not arm fc_needs_reconcile (+1024 jump)"
        );
        assert_eq!(
            ncp.persisted_nwk_fc, pre_rot_persisted,
            "key_rotated mirror failure must preserve persisted_nwk_fc for retry"
        );
        assert_eq!(ncp.server().nv().host_fc_writes, 1);
        assert_eq!(ncp.server().nv().sec_mat_writes, 1);
        assert_eq!(ncp.server().nv().nwkkey_writes, 1);

        // Tick at 50 Hz (every 20 ms) for 1 second inside the backoff window:
        // must NOT hammer NVS and must NOT jump nwk_frame_counter by +1024!
        for i in 1..=50u64 {
            ncp.tick(t0 + i * 20_000);
        }
        assert_eq!(
            ncp.server().nv().host_fc_writes,
            1,
            "50 Hz ticks during backoff must not write NV_ITEM_HOST_FC"
        );
        assert_eq!(
            ncp.server().nv().sec_mat_writes,
            1,
            "50 Hz ticks during backoff must not hammer EX_NWK_SEC_MATERIAL_TABLE"
        );
        assert_eq!(
            ncp.server().nv().nwkkey_writes,
            1,
            "50 Hz ticks during backoff must not hammer NV_NWKKEY"
        );
        assert_eq!(
            ncp.host().unwrap().nwk_frame_counter(),
            post_rot_fc,
            "mirror write failure must never burn +1024 NWK FC per tick"
        );

        // After backoff expires, still failing: retries ONLY mirror items (not NV_ITEM_HOST_FC),
        // re-arms backoff, and does NOT jump NWK FC.
        let t1 = t0 + NV_FAIL_BACKOFF_US;
        ncp.tick(t1);
        assert_eq!(
            ncp.server().nv().host_fc_writes,
            1,
            "mirror-only retry must not rewrite NV_ITEM_HOST_FC"
        );
        assert_eq!(ncp.server().nv().sec_mat_writes, 2);
        assert_eq!(ncp.server().nv().nwkkey_writes, 2);
        assert_eq!(
            ncp.fc_fail_until_us,
            NonZeroU64::new(t1 + NV_FAIL_BACKOFF_US)
        );
        let wake = ncp.next_wakeup_us(t1 + 1_000);
        assert!(
            wake.is_some_and(|w| w <= t1 + NV_FAIL_BACKOFF_US),
            "next_wakeup_us must fold fc_fail_until_us backoff deadline (got {wake:?})"
        );
        assert_eq!(ncp.host().unwrap().nwk_frame_counter(), post_rot_fc);

        // Clear fault and advance past second backoff: mirror succeeds, flags clear,
        // EX_NWK_SEC_MATERIAL_TABLE reflects post-rotation FC = 1, and NV_ITEM_HOST_FC was not rewritten.
        ncp.server_mut().nv_mut().fail_sec_mat = false;
        let t2 = t1 + NV_FAIL_BACKOFF_US;
        ncp.tick(t2);
        assert_eq!(ncp.server().nv().host_fc_writes, 1);
        assert_eq!(ncp.server().nv().sec_mat_writes, 3);
        assert!(!ncp.fc_mirror_dirty);
        assert!(!ncp.fc_mirror_key_rotated);
        assert_eq!(ncp.fc_fail_until_us, None);
        assert_eq!(ncp.persisted_nwk_fc, post_rot_fc);
        assert!(
            ncp.host().unwrap().nwk_frame_counter() <= post_rot_fc + 2,
            "mirror retry must never jump NWK FC by +1024 (got {})",
            ncp.host().unwrap().nwk_frame_counter()
        );
        let mut read_sec = [0u8; 12];
        assert_eq!(
            ncp.server().nv().get_into(
                NV_SYS_ID_ZSTACK,
                EX_NWK_SEC_MATERIAL_TABLE,
                0,
                &mut read_sec
            ),
            Some(12)
        );
        assert_eq!(
            u32::from_le_bytes([read_sec[0], read_sec[1], read_sec[2], read_sec[3]]),
            post_rot_fc
        );
    }

    #[derive(Default)]
    struct Max2048NvStore {
        inner: InMemoryNvStore,
        max_written_len: usize,
    }

    impl Max2048NvStore {
        const MAX_OBJ_BYTES: usize = 2048;
    }

    impl NvStore for Max2048NvStore {
        fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<alloc::vec::Vec<u8>> {
            self.inner.get(sys_id, item_id, sub_id)
        }
        fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
            assert!(
                value.len() <= Self::MAX_OBJ_BYTES,
                "NVM3 object size limit exceeded in set(): {} > {}",
                value.len(),
                Self::MAX_OBJ_BYTES
            );
            self.max_written_len = self.max_written_len.max(value.len());
            self.inner.set(sys_id, item_id, sub_id, value);
        }
        fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
            if value.len() > Self::MAX_OBJ_BYTES {
                return false;
            }
            self.max_written_len = self.max_written_len.max(value.len());
            self.inner.try_set(sys_id, item_id, sub_id, value)
        }
        fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
            self.inner.delete(sys_id, item_id, sub_id)
        }
        fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
            self.inner.len(sys_id, item_id, sub_id)
        }
    }

    fn form_network_generic<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) {
        let req = MtFrame::new(
            MtCmdType::Sreq,
            MtSubsys::Zdo,
            zdo_cmd::STARTUP_FROM_APP,
            alloc::vec![0x00, 0x00],
        );
        ncp.feed_znp_bytes(&req.encode(), now_us);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
    }

    #[test]
    fn chunked_snapshot_saves_restores_over_4096_bytes_and_shrinks_to_single_blob() {
        let coord_ieee = 0x0012_4B00_0000_0777u64;
        let mut ncp = ZigbeeNcp::new(Max2048NvStore::default(), coord_ieee, None);
        form_network_generic(&mut ncp, 1_000_000);

        // Verify P0 #3: network_form preserves zigbee_host::host::DEFAULT_MAX_END_DEVICE_CHILDREN.
        assert_eq!(
            ncp.host().unwrap().config().max_end_device_children,
            zigbee_host::host::DEFAULT_MAX_END_DEVICE_CHILDREN
        );

        // Populate paired devices with unique per-device APS link keys so the encoded
        // CoordinatorSnapshot exceeds 4096 bytes (well past NVM3's 2048 B object limit),
        // respecting `zigbee_host::MAX_DEVICES` under `tables-128` (128).
        const DEVICE_COUNT: u16 = if zigbee_host::MAX_DEVICES < 160 {
            zigbee_host::MAX_DEVICES as u16
        } else {
            160
        };
        {
            let host = ncp.host_mut().unwrap();
            for i in 0..DEVICE_COUNT {
                let short_addr = 0x1000u16 + i;
                let ieee_addr = 0x0015_8D00_0001_0000u64 + u64::from(i);
                let mut key = [0xA5u8; 16];
                key[0..2].copy_from_slice(&i.to_le_bytes());
                host.import_backup_device(short_addr, ieee_addr, Some(key));
            }
        }

        let mut expected_bytes = alloc::vec::Vec::new();
        ncp.host()
            .unwrap()
            .encode_snapshot_direct_with_gp(&[], &[], &mut expected_bytes);
        assert!(
            expected_bytes.len() > 4096,
            "test snapshot must exceed 4096 B, got {} B",
            expected_bytes.len()
        );

        ncp.snapshot_dirty = true;
        ncp.save_snapshot_now(2_000_000);
        assert!(
            !ncp.snapshot_dirty,
            "chunked snapshot save must succeed under Max2048NvStore"
        );
        assert!(
            ncp.server().nv().max_written_len <= Max2048NvStore::MAX_OBJ_BYTES,
            "every NV write must respect NVM3's 2048 B limit"
        );

        // Verify ZBC2 manifest at sub_id = 0 and data chunks at sub_id = 1..=chunk_count.
        let expected_chunks = expected_bytes.len().div_ceil(SNAPSHOT_CHUNK_BYTES);
        assert!(expected_chunks >= 3);
        let manifest = ncp
            .server()
            .nv()
            .get(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT,
            )
            .expect("manifest at sub_id = 0");
        assert_eq!(manifest.len(), SNAPSHOT_CHUNK_MANIFEST_V2_LEN);
        assert_eq!(&manifest[0..4], &SNAPSHOT_CHUNK_MAGIC_V2);
        assert_eq!(
            u32::from_le_bytes([manifest[4], manifest[5], manifest[6], manifest[7]]) as usize,
            expected_bytes.len()
        );
        assert_eq!(
            u16::from_le_bytes([manifest[8], manifest[9]]) as usize,
            expected_chunks
        );
        assert_eq!(
            u16::from_le_bytes([manifest[10], manifest[11]]),
            SNAPSHOT_BANK_A_BASE
        );
        for sub_id in 1..=(expected_chunks as u16) {
            let chunk_len = ncp
                .server()
                .nv()
                .len(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, sub_id)
                .expect("chunk must exist");
            assert!(chunk_len > 0 && chunk_len <= SNAPSHOT_CHUNK_BYTES);
        }

        // Verify load_snapshot_bytes reassembles the exact bytes.
        let reassembled = load_snapshot_bytes(ncp.server().nv())
            .expect("load_snapshot_bytes must succeed")
            .expect("snapshot must exist");
        assert_eq!(reassembled.0, expected_bytes);

        // Reboot a fresh ZigbeeNcp from the same Max2048NvStore and verify full restore.
        let mut rebooted_nv = Max2048NvStore::default();
        // Copy persisted NV items by re-using the existing store via mem::take.
        core::mem::swap(&mut rebooted_nv, ncp.server_mut().nv_mut());
        let mut ncp2 = ZigbeeNcp::new(rebooted_nv, coord_ieee, None);
        form_network_generic(&mut ncp2, 5_000_000);
        let host2 = ncp2.host_mut().expect("rebooted host formed");
        assert_eq!(host2.export_device_count(), usize::from(DEVICE_COUNT));
        for i in 0..DEVICE_COUNT {
            let short_addr = 0x1000u16 + i;
            let ieee_addr = 0x0015_8D00_0001_0000u64 + u64::from(i);
            assert_eq!(host2.ieee_to_short(ieee_addr), Some(short_addr));
        }

        // Shrink back to a small (<= SNAPSHOT_CHUNK_BYTES) single-blob snapshot:
        // sub_id = 0 must hold the raw blob directly and all stale chunks 1..=N must be deleted.
        let small_blob = alloc::vec![0x5Au8; 256];
        assert!(write_snapshot_bytes(
            ncp2.server_mut().nv_mut(),
            &small_blob
        ));
        assert_eq!(
            ncp2.server()
                .nv()
                .get(
                    NV_SYS_ID_INTERNAL,
                    NV_ITEM_HOST_SNAPSHOT,
                    NV_SUB_HOST_SNAPSHOT,
                )
                .as_deref(),
            Some(small_blob.as_slice()),
            "small snapshot must be stored directly at sub_id = 0 (legacy single-blob format)"
        );
        for sub_id in 1..=(expected_chunks as u16) {
            assert_eq!(
                ncp2.server()
                    .nv()
                    .len(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, sub_id),
                None,
                "stale chunk sub_id={sub_id} must be deleted after shrinking to single-blob"
            );
        }
        let reloaded_small = load_snapshot_bytes(ncp2.server().nv())
            .expect("small snapshot load must succeed")
            .expect("small snapshot must exist");
        assert_eq!(reloaded_small.0, small_blob);
    }

    #[test]
    fn chunked_snapshot_missing_chunk_or_bad_manifest_fails_closed() {
        let mut nv = Max2048NvStore::default();
        let big = alloc::vec![0x42u8; 4500];
        assert!(write_snapshot_bytes(&mut nv, &big));

        // Delete middle chunk -> must return Err(()).
        assert!(nv.delete(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, 2));
        assert!(load_snapshot_bytes(&nv).is_err());

        // Corrupt manifest (truncated ZBC1) -> must return Err(()).
        nv.set(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
            b"ZBC1\x01\x02",
        );
        assert!(load_snapshot_bytes(&nv).is_err());
    }

    #[test]
    fn zbc2_ping_pong_mid_write_failure_preserves_previous_snapshot_and_reads_zbc1() {
        #[derive(Default)]
        struct FailSubIdNv {
            inner: InMemoryNvStore,
            fail_sub_id: Option<u16>,
        }

        impl NvStore for FailSubIdNv {
            fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<alloc::vec::Vec<u8>> {
                self.inner.get(sys_id, item_id, sub_id)
            }
            fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
                self.inner.set(sys_id, item_id, sub_id, value);
            }
            fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
                if sys_id == NV_SYS_ID_INTERNAL
                    && item_id == NV_ITEM_HOST_SNAPSHOT
                    && self.fail_sub_id == Some(sub_id)
                {
                    return false;
                }
                self.inner.try_set(sys_id, item_id, sub_id, value)
            }
            fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
                self.inner.delete(sys_id, item_id, sub_id)
            }
            fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
                self.inner.len(sys_id, item_id, sub_id)
            }
        }

        let mut nv = FailSubIdNv::default();
        let snap_a = alloc::vec![0x11u8; 4200];
        assert!(write_snapshot_bytes(&mut nv, &snap_a));
        // Active bank is A (base 1). Next write targets bank B (base 65).
        // Inject failure on the second chunk of bank B (sub_id = 66).
        nv.fail_sub_id = Some(SNAPSHOT_BANK_B_BASE + 1);
        let snap_b = alloc::vec![0x22u8; 4500];
        assert!(
            !write_snapshot_bytes(&mut nv, &snap_b),
            "mid-write failure on bank B must return false"
        );

        // Previous snapshot in bank A must remain 100% intact and loadable!
        let loaded = load_snapshot_bytes(&nv)
            .expect("bank A snapshot must survive failed bank B write")
            .expect("snapshot must exist");
        assert_eq!(loaded.0, snap_a);

        // Clear fault: next write succeeds into bank B and deletes bank A chunks.
        nv.fail_sub_id = None;
        assert!(write_snapshot_bytes(&mut nv, &snap_b));
        assert_eq!(
            nv.len(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                SNAPSHOT_BANK_A_BASE
            ),
            None,
            "old bank A chunks must be deleted after bank B commits"
        );
        let loaded_b = load_snapshot_bytes(&nv)
            .expect("bank B snapshot must load cleanly")
            .expect("snapshot must exist");
        assert_eq!(loaded_b.0, snap_b);

        // Legacy ZBC1 manifest must remain readable.
        let mut legacy_nv = InMemoryNvStore::new();
        let legacy_data = alloc::vec![0x77u8; 2000];
        legacy_nv.set(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            1,
            &legacy_data[..SNAPSHOT_CHUNK_BYTES],
        );
        legacy_nv.set(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            2,
            &legacy_data[SNAPSHOT_CHUNK_BYTES..],
        );
        let mut zbc1 = [0u8; SNAPSHOT_CHUNK_MANIFEST_LEN];
        zbc1[0..4].copy_from_slice(&SNAPSHOT_CHUNK_MAGIC);
        zbc1[4..8].copy_from_slice(&(legacy_data.len() as u32).to_le_bytes());
        zbc1[8..10].copy_from_slice(&2u16.to_le_bytes());
        legacy_nv.set(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
            &zbc1,
        );
        let loaded_legacy = load_snapshot_bytes(&legacy_nv)
            .expect("legacy ZBC1 snapshot must remain readable")
            .expect("legacy snapshot must exist");
        assert_eq!(loaded_legacy.0, legacy_data);
    }

    #[test]
    fn corrupt_manifest_huge_total_len_returns_err_without_oom() {
        let mut nv = InMemoryNvStore::new();
        // Craft a ZBC2 manifest claiming 98,304 bytes across 64 chunks with no chunks present.
        let huge_len: u32 = (MAX_SNAPSHOT_CHUNKS * SNAPSHOT_CHUNK_BYTES) as u32;
        let mut manifest = [0u8; SNAPSHOT_CHUNK_MANIFEST_V2_LEN];
        manifest[0..4].copy_from_slice(&SNAPSHOT_CHUNK_MAGIC_V2);
        manifest[4..8].copy_from_slice(&huge_len.to_le_bytes());
        manifest[8..10].copy_from_slice(&(MAX_SNAPSHOT_CHUNKS as u16).to_le_bytes());
        manifest[10..12].copy_from_slice(&SNAPSHOT_BANK_A_BASE.to_le_bytes());
        nv.set(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
            &manifest,
        );
        assert!(
            load_snapshot_bytes(&nv).is_err(),
            "corrupt manifest with missing chunks must fail before allocating"
        );

        // Also test u32::MAX total_len with mismatched chunk_count.
        manifest[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        nv.set(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
            &manifest,
        );
        assert!(
            load_snapshot_bytes(&nv).is_err(),
            "corrupt manifest with huge total_len must fail without OOM"
        );
    }

    #[test]
    fn mirror_retry_without_host_fc_write_preserves_persisted_aps_fc() {
        #[derive(Default)]
        struct RetryMirrorNv {
            inner: InMemoryNvStore,
            fail_sec_mat: bool,
            host_fc_writes: usize,
            sec_mat_writes: usize,
        }

        impl NvStore for RetryMirrorNv {
            fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<alloc::vec::Vec<u8>> {
                self.inner.get(sys_id, item_id, sub_id)
            }
            fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
                self.inner.set(sys_id, item_id, sub_id, value);
            }
            fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
                if (sys_id, item_id, sub_id)
                    == (NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, NV_SUB_HOST_FC)
                {
                    self.host_fc_writes += 1;
                } else if (sys_id, item_id, sub_id)
                    == (NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0)
                {
                    self.sec_mat_writes += 1;
                    if self.fail_sec_mat {
                        return false;
                    }
                }
                self.inner.try_set(sys_id, item_id, sub_id, value)
            }
            fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
                self.inner.delete(sys_id, item_id, sub_id)
            }
            fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
                self.inner.len(sys_id, item_id, sub_id)
            }
        }

        let mut nv = RetryMirrorNv::default();
        let sec_mat = [0u8; 12];
        nv.inner
            .set(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &sec_mat);

        let mut ncp = ZigbeeNcp::new(nv, 0x0012_4B00_0000_00AA, None);
        form_network_generic(&mut ncp, 1_000_000);

        let base_nwk_fc = ncp.host().unwrap().nwk_frame_counter();
        let base_aps_fc = ncp.host().unwrap().aps_frame_counter();

        // Advance both FCs by FC_PERSIST_STEP and inject mirror failure so NV_ITEM_HOST_FC
        // writes `(nwk_t0, aps_t0)` while EX_NWK_SEC_MATERIAL_TABLE fails (`fc_mirror_dirty = true`).
        let nwk_t0 = base_nwk_fc + FC_PERSIST_STEP;
        let aps_t0 = base_aps_fc + FC_PERSIST_STEP;
        {
            let host = ncp.host_mut().unwrap();
            host.raise_nwk_frame_counter(nwk_t0);
            host.raise_aps_frame_counter(aps_t0);
        }
        {
            let nv_mut = ncp.server_mut().nv_mut();
            nv_mut.host_fc_writes = 0;
            nv_mut.sec_mat_writes = 0;
            nv_mut.fail_sec_mat = true;
        }
        let t0 = 10_000_000u64;
        assert!(!ncp.persist_host_fc_with_rotation(true, false, t0));
        assert_eq!(ncp.server().nv().host_fc_writes, 1);
        assert_eq!(ncp.server().nv().sec_mat_writes, 1);
        assert_eq!(ncp.persisted_nwk_fc, nwk_t0);
        assert_eq!(ncp.persisted_aps_fc, aps_t0);
        assert!(ncp.fc_mirror_dirty);

        // Advance both FCs below FC_PERSIST_STEP while mirror is still failing.
        let nwk_t1 = nwk_t0 + 200;
        let aps_t1 = aps_t0 + 300;
        {
            let host = ncp.host_mut().unwrap();
            host.raise_nwk_frame_counter(nwk_t1);
            host.raise_aps_frame_counter(aps_t1);
        }
        let t1 = t0 + NV_FAIL_BACKOFF_US;
        assert!(!ncp.persist_host_fc_with_rotation(true, false, t1));
        assert_eq!(
            ncp.server().nv().host_fc_writes,
            1,
            "mirror retry below FC_PERSIST_STEP must not rewrite NV_ITEM_HOST_FC"
        );
        assert_eq!(
            ncp.persisted_nwk_fc, nwk_t0,
            "failed mirror retry without host_fc write must NOT advance persisted_nwk_fc"
        );
        assert_eq!(
            ncp.persisted_aps_fc, aps_t0,
            "failed mirror retry without host_fc write must NOT advance persisted_aps_fc"
        );

        // Clear fault and retry mirror: EX_NWK_SEC_MATERIAL_TABLE succeeds without rewriting
        // NV_ITEM_HOST_FC, so persisted_nwk_fc advances to nwk_t1 while persisted_aps_fc
        // MUST remain at aps_t0 (the value actually stored in NV_ITEM_HOST_FC).
        ncp.server_mut().nv_mut().fail_sec_mat = false;
        let t2 = t1 + NV_FAIL_BACKOFF_US;
        assert!(ncp.persist_host_fc_with_rotation(true, false, t2));
        assert_eq!(ncp.server().nv().host_fc_writes, 1);
        assert!(!ncp.fc_mirror_dirty);
        assert_eq!(ncp.persisted_nwk_fc, nwk_t1);
        assert_eq!(
            ncp.persisted_aps_fc, aps_t0,
            "mirror-only retry must NOT advance persisted_aps_fc past NV_ITEM_HOST_FC"
        );
    }

    #[test]
    fn delete_snapshot_bytes_removes_manifest_and_both_chunk_banks() {
        let mut nv = InMemoryNvStore::new();
        let big_a = alloc::vec![0xA5u8; SNAPSHOT_CHUNK_BYTES * 2 + 123];
        assert!(write_snapshot_bytes(&mut nv, &big_a));
        // Second write switches to Bank B; seed an extra Bank A chunk too to verify both banks clean.
        let big_b = alloc::vec![0x5Au8; SNAPSHOT_CHUNK_BYTES * 2 + 45];
        assert!(write_snapshot_bytes(&mut nv, &big_b));
        assert!(nv.try_set(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            SNAPSHOT_BANK_A_BASE,
            &[0x11; 16],
        ));

        delete_snapshot_bytes(&mut nv);
        assert!(matches!(load_snapshot_bytes(&nv), Ok(None)));
        assert_eq!(
            nv.len(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT
            ),
            None
        );
        for offset in 0..4u16 {
            assert_eq!(
                nv.len(
                    NV_SYS_ID_INTERNAL,
                    NV_ITEM_HOST_SNAPSHOT,
                    SNAPSHOT_BANK_A_BASE + offset
                ),
                None,
                "Bank A chunk {offset} must be deleted"
            );
            assert_eq!(
                nv.len(
                    NV_SYS_ID_INTERNAL,
                    NV_ITEM_HOST_SNAPSHOT,
                    SNAPSHOT_BANK_B_BASE + offset
                ),
                None,
                "Bank B chunk {offset} must be deleted"
            );
        }
    }
}
