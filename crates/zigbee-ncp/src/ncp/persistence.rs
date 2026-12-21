//! Coordinator snapshot persistence and hot NWK/APS frame counter persistence guards.

use core::num::NonZeroU64;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};
use zigbee_host::{
    decode_snapshot, encode_snapshot, GpAppId, GpKeySnapshotEntry, GpReplaySnapshotEntry,
    SNAPSHOT_FC_SAFETY_JUMP,
};
use zigbee_znp::nv::{
    EX_NWK_SEC_MATERIAL_TABLE, NV_NWKKEY, NV_OSAL_SUB_ID, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK,
};
use zigbee_znp::NvStore;

use super::{
    ZigbeeNcp, NV_ITEM_HOST_FC, NV_ITEM_HOST_SNAPSHOT, NV_SUB_HOST_FC, NV_SUB_HOST_SNAPSHOT,
    NV_SYS_ID_INTERNAL,
};
use crate::zstack_mt_swra198::mt_gp::{GpKeyId, MAX_GP_KEYS};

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
            let mut snap = host.export_snapshot();
            snap.gp_keys = self
                .gp_keys
                .iter()
                .take(MAX_GP_KEYS)
                .map(|entry| {
                    let (app_id, device_id, endpoint, gp_app_id) = match entry.id() {
                        GpKeyId::SrcId(src_id) => (0x00, u64::from(src_id), 0u8, GpAppId::SrcId),
                        GpKeyId::Ieee { ieee, endpoint } => (0x02, ieee, endpoint, GpAppId::Ieee),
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
            snap.gp_replay = self
                .gp_replay
                .as_ref()
                .map(|replay| {
                    replay
                        .iter_entries_with_ep()
                        .map(
                            |(gp_app_id, device_id, endpoint, last_fc)| GpReplaySnapshotEntry {
                                app_id: match gp_app_id {
                                    GpAppId::SrcId => 0x00,
                                    GpAppId::Ieee => 0x02,
                                },
                                device_id,
                                endpoint,
                                last_fc,
                            },
                        )
                        .collect()
                })
                .unwrap_or_default();
            let snap_has_routes = !snap.source_routes.is_empty();
            let mut encoded = encode_snapshot(&snap);
            let snap_hash = fxhash64(&encoded);
            if self.last_saved_snapshot_hash == Some(snap_hash) {
                encoded.zeroize();
                self.snapshot_had_routes = snap_has_routes;
                self.snapshot_dirty = false;
                self.rx_fc_snapshot_dirty = false;
                self.last_snapshot_save_us = now_us;
                return;
            }
            let persisted = self.server.nv_mut().try_set(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT,
                &encoded,
            );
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
                match self.server.nv().try_len(
                    NV_SYS_ID_INTERNAL,
                    NV_ITEM_HOST_SNAPSHOT,
                    NV_SUB_HOST_SNAPSHOT,
                ) {
                    Err(()) => {
                        self.fc_fail_until_us =
                            NonZeroU64::new(now_us.saturating_add(NV_FAIL_BACKOFF_US));
                        return false;
                    }
                    Ok(None) => (0u32, 0u32),
                    Ok(Some(_)) => match self.server.nv().get(
                        NV_SYS_ID_INTERNAL,
                        NV_ITEM_HOST_SNAPSHOT,
                        NV_SUB_HOST_SNAPSHOT,
                    ) {
                        None => {
                            self.fc_fail_until_us =
                                NonZeroU64::new(now_us.saturating_add(NV_FAIL_BACKOFF_US));
                            return false;
                        }
                        Some(mut raw) => {
                            let decoded = decode_snapshot(&raw).ok();
                            raw.zeroize();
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
                    },
                }
            } else {
                (0u32, 0u32)
            };
            if let Some(host) = self.host.as_mut() {
                if !key_rotated {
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
        let mut buf = [0u8; 8];
        buf[0..4].copy_from_slice(&nwk_fc.to_le_bytes());
        buf[4..8].copy_from_slice(&aps_fc.to_le_bytes());
        if !self
            .server
            .nv_mut()
            .try_set(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, NV_SUB_HOST_FC, &buf)
        {
            self.fc_fail_until_us = NonZeroU64::new(now_us.saturating_add(NV_FAIL_BACKOFF_US));
            return false;
        }
        self.fc_fail_until_us = None;
        if mirror_sec_material || key_rotated {
            // Mirror the live NWK frame counter into EX_NWK_SEC_MATERIAL_TABLE[0..4]
            // on FormNetwork / SoftReset / key rotation; live SYS_NV_READ queries also
            // overlay the latest in-RAM FC so hot 512-frame steps only touch NV_ITEM_HOST_FC.
            let mut sec_buf = [0u8; 12];
            if self.server.nv().get_into(
                NV_SYS_ID_ZSTACK,
                EX_NWK_SEC_MATERIAL_TABLE,
                0,
                &mut sec_buf,
            ) == Some(12)
            {
                let prev = u32::from_le_bytes([sec_buf[0], sec_buf[1], sec_buf[2], sec_buf[3]]);
                if key_rotated || nwk_fc > prev {
                    sec_buf[0..4].copy_from_slice(&nwk_fc.to_le_bytes());
                    if !self.server.nv_mut().try_set(
                        NV_SYS_ID_ZSTACK,
                        EX_NWK_SEC_MATERIAL_TABLE,
                        0,
                        &sec_buf,
                    ) {
                        self.fc_needs_reconcile = true;
                    }
                }
            }
            // When the network key rotates, also reset the legacy NV_NWKKEY[17..21] FC so
            // pre-rotation high FCs cannot poison backup exports or reboot reconciliation.
            if key_rotated {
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
                        self.fc_needs_reconcile = true;
                    }
                }
            }
        }
        self.persisted_nwk_fc = nwk_fc;
        self.persisted_aps_fc = aps_fc;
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
            let key_rotated = self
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
        let key_rotated = nwk_fc < self.persisted_nwk_fc;
        if key_rotated
            || nwk_fc.saturating_sub(self.persisted_nwk_fc) >= FC_PERSIST_STEP
            || host
                .aps_frame_counter()
                .saturating_sub(self.persisted_aps_fc)
                >= FC_PERSIST_STEP
        {
            let _ = self.persist_host_fc_with_rotation(key_rotated, key_rotated, now_us);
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
}
