// SPDX-License-Identifier: MIT OR Apache-2.0

//! Coordinator network formation (`handle_form_network`), Z-Stack backup NV restore,
//! and backup APS frame counter scanning.

use core::num::NonZeroU64;

use subtle::ConstantTimeEq;
#[cfg(feature = "green-power")]
use zeroize::Zeroize;
use zeroize::Zeroizing;
#[cfg(feature = "green-power")]
use zigbee_host::GpAppId;
use zigbee_host::{
    derive_domain_key, LocalEndpointDesc, ZigbeeHost, ZigbeeHostConfig, LINK_STATUS_JITTER_US,
    SNAPSHOT_FC_SAFETY_JUMP,
};
use zigbee_znp::nv::{
    EX_ADDRMGR, EX_APS_KEY_DATA_TABLE, EX_DEVICE_LIST, EX_TCLK_IC_TABLE, EX_TCLK_TABLE,
    NV_APS_LINK_KEY_TABLE, NV_NIB, NV_NWKKEY, NV_NWK_ACTIVE_KEY_INFO, NV_NWK_ALTERN_KEY_INFO,
    NV_OSAL_SUB_ID, NV_PRECFGKEY, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK, NV_TCLK_SEED,
};
use zigbee_znp::{NvStore, UtilAssocFindDeviceRsp};

use super::{
    ZigbeeNcp, COORD_SHORT_ADDR, NV_ITEM_ALT_KEY_IS_STAGED, NV_SUB_ALT_KEY_IS_STAGED,
    NV_SYS_ID_INTERNAL,
};
#[cfg(feature = "green-power")]
use crate::zstack_mt_swra198::mt_gp::{new_boxed_gp_replay, GpKeyEntry, GpKeyId, MAX_GP_KEYS};

/// Default fallback 128-bit Zigbee network key when the host forms a network
/// without first writing `NV_PRECFGKEY` and no `tclk_seed` was supplied.
const FALLBACK_NETWORK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

/// Delay after coordinator network start before sending the one-shot post-boot Many-to-One
/// Route Request (`MTORR`) so routers report their `Route Record`s (2 seconds).
const BOOT_MTORR_DELAY_US: u64 = 2_000_000;

impl<N: NvStore> ZigbeeNcp<N> {
    #[cold]
    #[inline(never)]
    pub(super) fn handle_form_network(
        &mut self,
        channel_mask: u32,
        pan_id: u16,
        extended_pan_id: [u8; 8],
        network_key: Option<Zeroizing<[u8; 16]>>,
        now_us: u64,
    ) {
        self.server.clear_assoc_devices();
        self.assoc_device_ieee.clear();
        self.pending_channel_switch = None;
        self.pending_pan_id_switch = None;
        self.last_pan_id_conflict_us = None;
        self.pending_af_confirms.clear();
        self.pending_spinel_tx.clear();
        self.pending_non_ack_af_confirms.clear();
        // MM12-3: Always clear prior Green Power state before forming/restoring a network.
        #[cfg(feature = "green-power")]
        {
            self.gp_replay = None;
            self.gp_keys.clear();
            self.gp_commissioning_until_us = None;
            self.gp_commissioning_exit_on_pairing = false;
            self.gp_unverified_dedup.clear();
        }
        self.persisted_nwk_fc = 0;
        self.persisted_aps_fc = 0;
        self.fc_fail_until_us = None;
        self.snapshot_fc_needs_reconcile = false;
        self.snapshot_fail_until_us = None;
        self.last_saved_snapshot_hash = None;
        self.snapshot_dirty = false;
        self.rx_fc_snapshot_dirty = false;
        self.snapshot_had_routes = false;
        let nwk_cfg_io_err = !self.server.reconcile_nwk_cfg();
        // LL5-2 / MM6-1: Refresh local pan_id / extended_pan_id / channel_mask after `reconcile_nwk_cfg()`.
        let channel_mask = if !nwk_cfg_io_err {
            self.server.primary_channel_mask()
        } else {
            channel_mask
        };
        let mut pan_id = if !nwk_cfg_io_err {
            self.server.pan_id()
        } else {
            pan_id
        };
        let extended_pan_id = if !nwk_cfg_io_err {
            self.server.extended_pan_id()
        } else {
            extended_pan_id
        };
        let server_ch = self.server.channel();
        let channel = if (11..=26).contains(&server_ch) && (channel_mask & (1u32 << server_ch)) != 0
        {
            server_ch
        } else {
            first_channel_from_mask(channel_mask).unwrap_or(server_ch)
        };
        let ext_pan_u64 = u64::from_le_bytes(extended_pan_id);
        let extaddr_io_err = !self.server.reconcile_extaddr();
        let coord_ieee = u64::from_le_bytes(self.server.ieee_addr());
        self.coordinator_ieee = coord_ieee;

        // P1-3: Resolve wildcard PAN ID (0xFFFF or 0x0000) to a valid PAN ID in 0x0001..=0xFFF7.
        if pan_id == 0x0000 || pan_id == 0xFFFF {
            let mut pan_seed = Zeroizing::new([0u8; 32]);
            if let Some(ref seed) = self.tclk_seed {
                pan_seed.copy_from_slice(&seed[..]);
            }
            for (b, t) in pan_seed[0..8].iter_mut().zip(now_us.to_le_bytes()) {
                *b ^= t;
            }
            let derived =
                Zeroizing::new(derive_domain_key(b"ZIGBEE_PANID_V1", &pan_seed, coord_ieee));
            let raw = u16::from_le_bytes([derived[0], derived[1]]);
            pan_id = 1 + (raw % 0xFFF7);
        }

        // Load raw persisted snapshot bytes from internal NV storage (zeroized on drop);
        // transparently reassembles `ZBC1` chunked snapshots or reads legacy single-blob
        // snapshots. Decoded in a single streaming pass via `ZigbeeHost::import_snapshot_bytes_with_gp`
        // without allocating an intermediate `CoordinatorSnapshot`.
        let (persisted_snap_raw, mut snapshot_io_err) =
            match super::persistence::load_snapshot_bytes(self.server.nv()) {
                Err(()) => (None, true),
                Ok(raw) => (raw, false),
            };

        // Load any persisted hot NWK/APS frame counters from NV_ITEM_HOST_FC,
        // Z-Stack EX_NWK_SEC_MATERIAL_TABLE[0], and legacy NV_NWKKEY[17..21].
        let (persisted_nwk_fc, fc_aps, fc_io_err) = self.read_persisted_fcs();
        self.snapshot_fc_needs_reconcile = snapshot_io_err;
        self.fc_needs_reconcile = fc_io_err || snapshot_io_err;
        self.fc_mirror_dirty = false;
        self.fc_mirror_key_rotated = false;
        self.aps_backup_fc_needs_reconcile = false;

        // LL5-3: Probe NV_PRECFGKEY and NV_NWK_ACTIVE_KEY_INFO fail-closed BEFORE key selection,
        // `snapshot_write_blocked`, and `save_snapshot_now`.
        let (probed_precfg_key, precfg_io_err) =
            match self
                .server
                .nv()
                .try_len(NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID)
            {
                Err(()) => (None, true),
                Ok(None) => (None, false),
                Ok(Some(_)) => {
                    let mut buf = Zeroizing::new([0u8; 16]);
                    match self.server.nv().get_into(
                        NV_SYS_ID_OSAL,
                        NV_PRECFGKEY,
                        NV_OSAL_SUB_ID,
                        &mut buf[..],
                    ) {
                        Some(16) if *buf != [0u8; 16] => (Some(buf), false),
                        Some(_) => (None, false),
                        None => (None, true),
                    }
                }
            };
        let (probed_active_key, probed_active_key_seq, active_io_err) = match self
            .server
            .nv()
            .try_len(NV_SYS_ID_OSAL, NV_NWK_ACTIVE_KEY_INFO, NV_OSAL_SUB_ID)
        {
            Err(()) => (None, None, true),
            Ok(None) => (None, None, false),
            Ok(Some(_)) => {
                let mut buf = Zeroizing::new([0u8; 17]);
                match self.server.nv().get_into(
                    NV_SYS_ID_OSAL,
                    NV_NWK_ACTIVE_KEY_INFO,
                    NV_OSAL_SUB_ID,
                    &mut buf[..],
                ) {
                    Some(n) if n >= 17 => {
                        let mut k = Zeroizing::new([0u8; 16]);
                        k.copy_from_slice(&buf[1..17]);
                        let k_opt = (*k != [0u8; 16]).then_some(k);
                        (k_opt, Some(buf[0]), false)
                    }
                    Some(n) if n >= 1 => (None, Some(buf[0]), false),
                    Some(_) => (None, None, false),
                    None => (None, None, true),
                }
            }
        };
        let has_precfg_key = probed_precfg_key.is_some();
        let has_active_key = probed_active_key.is_some();

        // Clear any lazily cached pre-start snapshot host now that we are forming/starting.
        self.pre_start_snapshot_host = None;
        // Load active network key sequence number from NV_NWK_ACTIVE_KEY_INFO[0]
        // (falling back to NV_NWKKEY[0]) and nwkUpdateId from NV_NIB[109], probing
        // fail-closed with `try_len` before `get_into` (OO6-2).
        let (network_key_seq_num, nwk_key_seq_io_err) = if let Some(seq) = probed_active_key_seq {
            (seq, false)
        } else {
            match self
                .server
                .nv()
                .try_len(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID)
            {
                Err(()) => (0, true),
                Ok(None) => (0, false),
                Ok(Some(_)) => {
                    let mut nwkkey = Zeroizing::new([0u8; 21]);
                    match self.server.nv().get_into(
                        NV_SYS_ID_OSAL,
                        NV_NWKKEY,
                        NV_OSAL_SUB_ID,
                        &mut nwkkey[..],
                    ) {
                        Some(n) if n >= 1 => (nwkkey[0], false),
                        Some(_) => (0, false),
                        None => (0, true),
                    }
                }
            }
        };
        let (nwk_update_id, nib_io_err) =
            match self
                .server
                .nv()
                .try_len(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID)
            {
                Err(()) => (0, true),
                Ok(None) => (0, false),
                Ok(Some(_)) => {
                    let mut nib_buf = [0u8; 110];
                    match self.server.nv().get_into(
                        NV_SYS_ID_OSAL,
                        NV_NIB,
                        NV_OSAL_SUB_ID,
                        &mut nib_buf,
                    ) {
                        Some(110) => (nib_buf[109], false),
                        Some(_) => (0, false),
                        None => (0, true),
                    }
                }
            };
        self.snapshot_write_blocked = snapshot_io_err
            || extaddr_io_err
            || nwk_cfg_io_err
            || precfg_io_err
            || active_io_err
            || nib_io_err
            || nwk_key_seq_io_err
            || fc_io_err;

        let explicit_key: Option<Zeroizing<[u8; 16]>> = network_key
            .filter(|k| **k != [0u8; 16])
            .or(probed_active_key)
            .or(probed_precfg_key);
        let fallback_key = explicit_key
            .as_ref()
            .map(|k| Zeroizing::new(**k))
            .unwrap_or_else(|| Zeroizing::new(self.derive_default_network_key()));

        let safe_persisted_nwk_fc = if persisted_nwk_fc > 0 {
            persisted_nwk_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP)
        } else {
            0
        };
        let safe_persisted_aps_fc = if fc_aps > 0 {
            fc_aps.saturating_add(SNAPSHOT_FC_SAFETY_JUMP)
        } else {
            0
        };

        let build_host_cfg = |host_key: &[u8; 16]| {
            let mut cfg = ZigbeeHostConfig::new(pan_id, coord_ieee, *host_key, channel);
            cfg.max_end_device_children = zigbee_host::host::DEFAULT_MAX_END_DEVICE_CHILDREN;
            if cfg.max_end_device_children == 0 {
                cfg.auto_bootstrap_end_device_children = 4;
            }
            if ext_pan_u64 != 0 {
                cfg.extended_pan_id = ext_pan_u64;
            }
            cfg.network_key_seq_num = network_key_seq_num;
            cfg.nwk_update_id = nwk_update_id;
            cfg.tclk_rng_seed = self.tclk_seed.as_deref().copied();
            // Zigbee PRO (05-3474-22 §4.3.1.1): NWK-layer secured frames SHALL set
            // ExtendedNonce = 1 (only APS security permits ExtendedNonce = 0).
            cfg.compact_unicast_nonce = false;
            cfg.initial_nwk_frame_counter = self.init_nwk_fc.max(safe_persisted_nwk_fc).max(1);
            cfg.initial_aps_frame_counter = self.init_aps_fc.max(safe_persisted_aps_fc).max(1);
            cfg.tc_require_key_exchange = self.server.tc_require_key_exchange();
            cfg.allow_rejoins_with_well_known_key = self
                .server
                .allow_rejoin_tc_policy()
                .unwrap_or(!self.server.tc_require_key_exchange());
            cfg.mtorr_period_us = Some(120_000_000);
            cfg.passive_ack_retries = 2;
            cfg
        };

        let init_host_runtime = |host: &mut ZigbeeHost| {
            // Disable StormShaper's cached On/Off state-dedup TTL in NCP mode so explicit Z2M
            // `On`/`Off` commands are never silently suppressed by stale cached state.
            #[cfg(feature = "storm-shaper")]
            host.set_state_ttl_us(0);
            host.set_next_mtorr_due_us(now_us.saturating_add(120_000_000));
            host.set_periodic_link_status(true);
            host.set_link_status_jitter_us(LINK_STATUS_JITTER_US);
            host.set_join_uses_install_code_key(self.server.join_uses_install_code_key());
        };

        let mut host = ZigbeeHost::new_boxed(build_host_cfg(&fallback_key));
        init_host_runtime(&mut host);

        // Restore persisted devices, link keys, and frame counters via single-pass streaming
        // `import_snapshot_bytes_with_gp` (which applies the +1024 FC safety jump) when resuming
        // the same network, without allocating an intermediate `CoordinatorSnapshot`.
        let mut restored = false;
        let mut channel_changed = false;
        if let Some(raw_snap) = persisted_snap_raw {
            if !raw_snap.0.is_empty() {
                #[cfg(feature = "green-power")]
                let mut staged_gp_keys: alloc::vec::Vec<zigbee_host::GpKeySnapshotEntry> =
                    alloc::vec::Vec::new();
                #[cfg(feature = "green-power")]
                let mut staged_gp_replay: alloc::vec::Vec<zigbee_host::GpReplaySnapshotEntry> =
                    alloc::vec::Vec::new();
                let import_res = {
                    #[cfg(feature = "green-power")]
                    {
                        host.import_snapshot_bytes_with_gp(
                            &raw_snap.0,
                            now_us,
                            |entry| {
                                if staged_gp_keys.len() < MAX_GP_KEYS {
                                    staged_gp_keys.push(entry);
                                }
                            },
                            |entry| staged_gp_replay.push(entry),
                        )
                    }
                    #[cfg(not(feature = "green-power"))]
                    {
                        host.import_snapshot_bytes_with_gp(&raw_snap.0, now_us, |_| {}, |_| {})
                    }
                };
                match import_res {
                    Err(_) => {
                        snapshot_io_err = true;
                        self.snapshot_fc_needs_reconcile = true;
                        self.fc_needs_reconcile = true;
                        self.snapshot_write_blocked = true;
                    }
                    Ok(()) => {
                        let snap_ext_addr = host.config().ext_addr;
                        let snap_pan_id = host.config().pan_id;
                        let snap_epid = host.config().extended_pan_id;
                        let snap_key = Zeroizing::new(host.config().network_key);
                        let snap_channel = host.config().channel;
                        let snap_nwk_update_id = host.config().nwk_update_id;
                        let snap_network_key_seq_num = host.config().network_key_seq_num;
                        let snap_nwk_fc = host.nwk_frame_counter();
                        let snap_aps_fc = host.aps_frame_counter();
                        let key_matches = match explicit_key.as_ref() {
                            Some(ek) => bool::from(snap_key.ct_eq(&**ek)),
                            None => *snap_key != [0u8; 16],
                        };
                        if snap_ext_addr == coord_ieee
                            && snap_pan_id == pan_id
                            && (ext_pan_u64 == 0 || snap_epid == ext_pan_u64)
                            && key_matches
                        {
                            channel_changed = snap_channel != channel;
                            host.set_channel(channel);
                            #[inline]
                            fn modular_u8_max(a: u8, b: u8) -> u8 {
                                if b.wrapping_sub(a).wrapping_sub(1) < 127 {
                                    b
                                } else {
                                    a
                                }
                            }
                            host.set_nwk_update_id(modular_u8_max(
                                snap_nwk_update_id,
                                nwk_update_id,
                            ));
                            host.set_network_key_seq_num(modular_u8_max(
                                snap_network_key_seq_num,
                                network_key_seq_num,
                            ));
                            host.raise_nwk_frame_counter(
                                persisted_nwk_fc
                                    .max(self.init_nwk_fc)
                                    .saturating_add(SNAPSHOT_FC_SAFETY_JUMP),
                            );
                            host.raise_aps_frame_counter(
                                fc_aps
                                    .max(self.init_aps_fc)
                                    .saturating_add(SNAPSHOT_FC_SAFETY_JUMP),
                            );
                            self.snapshot_had_routes = host.has_persistable_routes();
                            let _ = host.take_addr_table_dirty();
                            let _ = host.take_rx_fc_dirty();
                            let dev_count = host.export_device_count();
                            for idx in 0..dev_count {
                                if let Some((short_addr, ieee_addr, _)) =
                                    host.export_device_entry_at(idx)
                                {
                                    if short_addr != COORD_SHORT_ADDR && short_addr < 0xFFF8 {
                                        let before_first =
                                            self.server.assoc_devices().first().copied();
                                        self.server.register_device_addr(
                                            ieee_addr.to_le_bytes(),
                                            short_addr,
                                        );
                                        self.assoc_device_ieee.insert(short_addr, ieee_addr);
                                        if let Some(evicted) = before_first {
                                            if evicted != short_addr
                                                && !self.server.assoc_devices().contains(&evicted)
                                            {
                                                self.assoc_device_ieee.remove(&evicted);
                                            }
                                        }
                                        self.server.set_assoc_node_relation(short_addr, 0x05);
                                    }
                                }
                            }
                            let mut ed_idx = 0usize;
                            while let Some((ed_short, _, rx_on_when_idle)) =
                                host.export_direct_end_device_entry(ed_idx)
                            {
                                ed_idx += 1;
                                if ed_short != COORD_SHORT_ADDR && ed_short < 0xFFF8 {
                                    let rel = if rx_on_when_idle { 0x02 } else { 0x01 };
                                    self.server.set_assoc_node_relation(ed_short, rel);
                                }
                            }
                            #[cfg(feature = "green-power")]
                            {
                                self.gp_keys.clear();
                                self.gp_replay = None;
                                self.gp_commissioning_until_us = None;
                                self.gp_commissioning_exit_on_pairing = false;
                                self.gp_unverified_dedup.clear();
                                for entry in staged_gp_keys.iter().take(MAX_GP_KEYS) {
                                    let key_id = match entry.app_id {
                                        0x00 if entry.device_id != 0
                                            && entry.device_id <= u64::from(u32::MAX) =>
                                        {
                                            Some(GpKeyId::SrcId(entry.device_id as u32))
                                        }
                                        0x02 if entry.device_id != 0 => Some(GpKeyId::Ieee {
                                            ieee: entry.device_id,
                                            endpoint: entry.endpoint,
                                        }),
                                        _ => None,
                                    };
                                    if let Some(key_id) = key_id {
                                        if entry.key != [0u8; 16] {
                                            let restored_key_type =
                                                if (entry.sec_key_type & 0x07) != 0 {
                                                    entry.sec_key_type & 0x07
                                                } else if bool::from(entry.key.ct_eq(&snap_key[..]))
                                                {
                                                    1
                                                } else {
                                                    4
                                                };
                                            if let Some(existing) =
                                                self.gp_keys.iter_mut().find(|e| e.id() == key_id)
                                            {
                                                *existing.key = entry.key;
                                                existing.sec_key_type = restored_key_type;
                                            } else {
                                                self.gp_keys.push(GpKeyEntry::new(
                                                    key_id,
                                                    Zeroizing::new(entry.key),
                                                    restored_key_type,
                                                ));
                                            }
                                            if let Some(last_fc) = entry.last_fc {
                                                let (gp_app_id, dev_id, ep) =
                                                    key_id.to_app_device_and_ep();
                                                let is_individual =
                                                    matches!(restored_key_type & 0x07, 4 | 7)
                                                        || (restored_key_type == 0
                                                            && !bool::from(
                                                                entry.key.ct_eq(&snap_key[..]),
                                                            ));
                                                self.gp_replay
                                                    .get_or_insert_with(new_boxed_gp_replay)
                                                    .seed_last_fc_ep_with_key_type(
                                                        gp_app_id,
                                                        dev_id,
                                                        ep,
                                                        last_fc,
                                                        is_individual,
                                                    );
                                            }
                                        }
                                    }
                                }
                                for entry in &staged_gp_replay {
                                    let gp_app_id = match entry.app_id {
                                        0x00 if entry.device_id != 0
                                            && entry.device_id <= u64::from(u32::MAX) =>
                                        {
                                            Some(GpAppId::SrcId)
                                        }
                                        0x02 if entry.device_id != 0 => Some(GpAppId::Ieee),
                                        _ => None,
                                    };
                                    if let Some(gp_app_id) = gp_app_id {
                                        let is_individual = self.gp_keys.iter().any(|k| {
                                            let key_is_individual =
                                                matches!(k.sec_key_type & 0x07, 4 | 7)
                                                    || (k.sec_key_type == 0
                                                        && !bool::from(
                                                            k.key.ct_eq(&snap_key[..]),
                                                        ));
                                            key_is_individual
                                                && match (k.id(), gp_app_id) {
                                                    (GpKeyId::SrcId(src_id), GpAppId::SrcId) => {
                                                        u64::from(src_id) == entry.device_id
                                                    }
                                                    (
                                                        GpKeyId::Ieee { ieee, endpoint },
                                                        GpAppId::Ieee,
                                                    ) => {
                                                        ieee == entry.device_id
                                                            && (endpoint == entry.endpoint
                                                                || endpoint == 0x00
                                                                || endpoint == 0xFF
                                                                || entry.endpoint == 0x00
                                                                || entry.endpoint == 0xFF)
                                                    }
                                                    _ => false,
                                                }
                                        });
                                        self.gp_replay
                                            .get_or_insert_with(new_boxed_gp_replay)
                                            .seed_last_fc_ep_with_key_type(
                                                gp_app_id,
                                                entry.device_id,
                                                entry.endpoint,
                                                entry.last_fc,
                                                is_individual,
                                            );
                                    }
                                }
                            }
                            restored = true;
                        } else {
                            // Snapshot belongs to a different PAN/EPID/key: rebuild clean host.
                            host = ZigbeeHost::new_boxed(build_host_cfg(&fallback_key));
                            init_host_runtime(&mut host);
                            // PP6-1: Even when PAN/EPID/NWK-key changed and full snapshot device
                            // restore is skipped, preserve monotonic APS FC (keyed by coord_ieee)
                            // and NWK FC (when the network key matches) so CCM* nonces are never
                            // reused across re-form/restore.
                            if snap_ext_addr == coord_ieee {
                                if snap_aps_fc > SNAPSHOT_FC_SAFETY_JUMP {
                                    host.raise_aps_frame_counter(snap_aps_fc);
                                }
                                if bool::from(snap_key.ct_eq(&*fallback_key))
                                    && snap_nwk_fc > SNAPSHOT_FC_SAFETY_JUMP
                                {
                                    host.raise_nwk_frame_counter(snap_nwk_fc);
                                }
                            }
                        }
                    }
                }
                #[cfg(feature = "green-power")]
                for entry in &mut staged_gp_keys {
                    entry.key.zeroize();
                }
            }
        }
        let _ = snapshot_io_err;

        // Load NV_NWK_ALTERN_KEY_INFO (0x003B) after `restore_snapshot` so the alternate key is
        // validated against the final resolved active key/sequence number (including u8 wraparound
        // reconciliation) and is never wiped by a snapshot restore.
        // Skip registering it as `previous_network_key` when `NV_ITEM_ALT_KEY_IS_STAGED == [1]`
        // (a staged-next key from `ZDO_EXT_UPDATE_NWK_KEY` awaiting `ZDO_EXT_SWITCH_NWK_KEY`).
        let alt_key_is_staged = match self.server.nv().try_len(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_ALT_KEY_IS_STAGED,
            NV_SUB_ALT_KEY_IS_STAGED,
        ) {
            Err(()) => {
                self.snapshot_write_blocked = true;
                true
            }
            Ok(None) => false,
            Ok(Some(_)) => {
                let mut staged_buf = [0u8; 1];
                match self.server.nv().get_into(
                    NV_SYS_ID_INTERNAL,
                    NV_ITEM_ALT_KEY_IS_STAGED,
                    NV_SUB_ALT_KEY_IS_STAGED,
                    &mut staged_buf,
                ) {
                    Some(n) if n >= 1 => staged_buf[0] == 1,
                    Some(_) => false,
                    None => {
                        self.snapshot_write_blocked = true;
                        true
                    }
                }
            }
        };
        let active_key_seq = host.config().network_key_seq_num;
        let active_key = Zeroizing::new(host.config().network_key);
        if !alt_key_is_staged {
            match self
                .server
                .nv()
                .try_len(NV_SYS_ID_OSAL, NV_NWK_ALTERN_KEY_INFO, NV_OSAL_SUB_ID)
            {
                Err(()) => {
                    self.snapshot_write_blocked = true;
                }
                Ok(None) => {}
                Ok(Some(_)) => {
                    let mut alt_buf = Zeroizing::new([0u8; 17]);
                    match self.server.nv().get_into(
                        NV_SYS_ID_OSAL,
                        NV_NWK_ALTERN_KEY_INFO,
                        NV_OSAL_SUB_ID,
                        &mut alt_buf[..],
                    ) {
                        Some(n) if n >= 17 => {
                            let alt_seq = alt_buf[0];
                            let mut alt_key = Zeroizing::new([0u8; 16]);
                            alt_key.copy_from_slice(&alt_buf[1..17]);
                            if *alt_key != [0u8; 16]
                                && alt_seq != active_key_seq
                                && !bool::from(alt_key.ct_eq(&*active_key))
                            {
                                host.set_previous_network_key(alt_seq, *alt_key);
                            }
                        }
                        Some(_) => {}
                        None => {
                            self.snapshot_write_blocked = true;
                        }
                    }
                }
            }
        }

        // If no internal CoordinatorSnapshot matched (e.g. fresh Z-Stack 3.x backup restore
        // from zigbee-herdsman / zigpy-znp), import paired devices from EX_ADDRMGR
        // (and any per-device APS link keys from EX_TCLK_TABLE / EX_APS_KEY_DATA_TABLE).
        if !restored {
            let mut addrmgr_assoc_shorts: alloc::vec::Vec<u16> = alloc::vec::Vec::new();
            for sub_id in 0u16..256 {
                match self
                    .server
                    .nv()
                    .try_len(NV_SYS_ID_ZSTACK, EX_ADDRMGR, sub_id)
                {
                    Err(()) => {
                        self.snapshot_write_blocked = true;
                        continue;
                    }
                    Ok(None) => continue,
                    Ok(Some(_)) => {}
                }
                let mut buf = [0u8; 11];
                match self
                    .server
                    .nv()
                    .get_into(NV_SYS_ID_ZSTACK, EX_ADDRMGR, sub_id, &mut buf)
                {
                    None => {
                        self.snapshot_write_blocked = true;
                    }
                    Some(n) if n >= 11 => {
                        let user = buf[0];
                        let short_addr = u16::from_le_bytes([buf[1], buf[2]]);
                        let ext_addr = u64::from_le_bytes([
                            buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10],
                        ]);
                        if user != 0
                            && ext_addr != 0
                            && ext_addr != u64::MAX
                            && short_addr != COORD_SHORT_ADDR
                            && short_addr < 0xFFF8
                        {
                            host.import_backup_device(short_addr, ext_addr, None);
                            if (user & 0x01) != 0 {
                                addrmgr_assoc_shorts.push(short_addr);
                            }
                            let before_first = self.server.assoc_devices().first().copied();
                            self.server
                                .register_device_addr(ext_addr.to_le_bytes(), short_addr);
                            self.assoc_device_ieee.insert(short_addr, ext_addr);
                            if let Some(evicted) = before_first {
                                if evicted != short_addr
                                    && !self.server.assoc_devices().contains(&evicted)
                                {
                                    self.assoc_device_ieee.remove(&evicted);
                                }
                            }
                        }
                    }
                    Some(_) => {}
                }
            }
            // Path A (Z-Stack 3.x seed-derived TCLK): scan EX_TCLK_TABLE[0..256] once to
            // collect `backup_max_aps_fc` (`txFrmCntr` at `[0..4]`) and, when `NV_TCLK_SEED`
            // is present, derive per-device TCLKs for verified entries (`keyAttributes == 0x02`).
            // TI Z-Stack `APSME_TCLKDevEntry_t` (19 bytes):
            //   [0..4]=txFrmCntr, [4..8]=rxFrmCntr, [8..16]=extAddr,
            //   [16]=keyAttributes, [17]=keyType, [18]=SeedShift_IcIndex.
            let mut backup_max_aps_fc: u32 = 0;
            let mut tclk_seed = Zeroizing::new([0u8; 16]);
            let has_tclk_seed =
                match self
                    .server
                    .nv()
                    .try_len(NV_SYS_ID_OSAL, NV_TCLK_SEED, NV_OSAL_SUB_ID)
                {
                    Err(()) => {
                        self.snapshot_write_blocked = true;
                        self.fc_needs_reconcile = true;
                        false
                    }
                    Ok(None) => false,
                    Ok(Some(_)) => match self.server.nv().get_into(
                        NV_SYS_ID_OSAL,
                        NV_TCLK_SEED,
                        NV_OSAL_SUB_ID,
                        &mut tclk_seed[..],
                    ) {
                        Some(n) => n >= 16 && *tclk_seed != [0u8; 16],
                        None => {
                            self.snapshot_write_blocked = true;
                            self.fc_needs_reconcile = true;
                            false
                        }
                    },
                };
            for sub_id in 0u16..256 {
                match self
                    .server
                    .nv()
                    .try_len(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, sub_id)
                {
                    Err(()) => {
                        self.snapshot_write_blocked = true;
                        self.fc_needs_reconcile = true;
                        self.aps_backup_fc_needs_reconcile = true;
                        continue;
                    }
                    Ok(None) => continue,
                    Ok(Some(_)) => {}
                }
                let mut tclk_buf = [0u8; 19];
                let Some(n) = self.server.nv().get_into(
                    NV_SYS_ID_ZSTACK,
                    EX_TCLK_TABLE,
                    sub_id,
                    &mut tclk_buf,
                ) else {
                    self.snapshot_write_blocked = true;
                    self.fc_needs_reconcile = true;
                    self.aps_backup_fc_needs_reconcile = true;
                    continue;
                };
                if n < 16 {
                    continue;
                }
                let tx_fc =
                    u32::from_le_bytes([tclk_buf[0], tclk_buf[1], tclk_buf[2], tclk_buf[3]]);
                let rx_fc =
                    u32::from_le_bytes([tclk_buf[4], tclk_buf[5], tclk_buf[6], tclk_buf[7]]);
                let ext_addr = u64::from_le_bytes([
                    tclk_buf[8],
                    tclk_buf[9],
                    tclk_buf[10],
                    tclk_buf[11],
                    tclk_buf[12],
                    tclk_buf[13],
                    tclk_buf[14],
                    tclk_buf[15],
                ]);
                if ext_addr == 0 || ext_addr == u64::MAX {
                    continue;
                }
                backup_max_aps_fc = backup_max_aps_fc.max(tx_fc);
                // 0x02 = ZDSecMgr TCLK verified key (seed-derived when keyType is 0x00/0x01;
                // 0x02 = Global Link Key is NOT seed-derived).
                if has_tclk_seed
                    && n >= 19
                    && tclk_buf[16] == 0x02
                    && matches!(tclk_buf[17], 0x00 | 0x01)
                {
                    let seed_shift = usize::from(tclk_buf[18]) % 16;
                    let short_addr = host.ieee_to_short(ext_addr).unwrap_or(0xFFFE);
                    let ext_le = ext_addr.to_le_bytes();
                    let mut derived = Zeroizing::new([0u8; 16]);
                    for j in 0..16 {
                        derived[j] = tclk_seed[(j + seed_shift) % 16] ^ ext_le[j % 8];
                    }
                    if *derived != [0u8; 16] {
                        host.import_backup_device_with_rx_fc(
                            short_addr,
                            ext_addr,
                            Some(*derived),
                            (rx_fc > 0).then_some(rx_fc),
                        );
                    }
                } else if n >= 19 && (tclk_buf[17] == 0x03 || tclk_buf[16] == 0x03) {
                    // Install-code TCLK stored in EX_TCLK_IC_TABLE[SeedShift_IcIndex].
                    let ic_idx = u16::from(tclk_buf[18]);
                    match self
                        .server
                        .nv()
                        .try_len(NV_SYS_ID_ZSTACK, EX_TCLK_IC_TABLE, ic_idx)
                    {
                        Err(()) => {
                            self.snapshot_write_blocked = true;
                        }
                        Ok(None) => {}
                        Ok(Some(_)) => {
                            let mut ic_key = Zeroizing::new([0u8; 16]);
                            match self.server.nv().get_into(
                                NV_SYS_ID_ZSTACK,
                                EX_TCLK_IC_TABLE,
                                ic_idx,
                                &mut ic_key[..],
                            ) {
                                Some(16) if *ic_key != [0u8; 16] => {
                                    let short_addr = host.ieee_to_short(ext_addr).unwrap_or(0xFFFE);
                                    host.import_backup_device_with_rx_fc(
                                        short_addr,
                                        ext_addr,
                                        Some(*ic_key),
                                        (rx_fc > 0).then_some(rx_fc),
                                    );
                                }
                                Some(_) => {}
                                None => {
                                    self.snapshot_write_blocked = true;
                                }
                            }
                        }
                    }
                }
            }

            // Path B (explicit APS link key): walk `NV_APS_LINK_KEY_TABLE` 5-byte entries
            // `[ami: u16 LE, keyNvId: u16 LE, authOpt: u8]` starting at offset 2, tracking
            // `EX_APS_KEY_DATA_TABLE[keyNvId][16..20]` (`txFrmCntr`) and resolving
            // `EX_ADDRMGR[ami]` -> `extAddr` + `EX_APS_KEY_DATA_TABLE[keyNvId][0..16]`.
            let aps_link_key_table_opt = match self.server.nv().try_len(
                NV_SYS_ID_OSAL,
                NV_APS_LINK_KEY_TABLE,
                NV_OSAL_SUB_ID,
            ) {
                Err(()) => {
                    self.snapshot_write_blocked = true;
                    self.fc_needs_reconcile = true;
                    self.aps_backup_fc_needs_reconcile = true;
                    None
                }
                Ok(None) => None,
                Ok(Some(_)) => match self.server.nv().get_osal(NV_APS_LINK_KEY_TABLE) {
                    Some(t) => Some(t),
                    None => {
                        self.snapshot_write_blocked = true;
                        self.fc_needs_reconcile = true;
                        self.aps_backup_fc_needs_reconcile = true;
                        None
                    }
                },
            };
            if let Some(table) = aps_link_key_table_opt {
                if table.len() >= 2 {
                    let entry_count = usize::from(u16::from_le_bytes([table[0], table[1]]));
                    for (idx, chunk) in table[2..]
                        .as_chunks::<5>()
                        .0
                        .iter()
                        .take(entry_count)
                        .enumerate()
                    {
                        if idx > 0 && *chunk == [0u8; 5] {
                            continue;
                        }
                        let ami = u16::from_le_bytes([chunk[0], chunk[1]]);
                        let key_nv_id = u16::from_le_bytes([chunk[2], chunk[3]]);
                        if ami == 0xFFFE || ami == 0xFFFF || key_nv_id == 0xFFFF {
                            continue;
                        }
                        match self.server.nv().try_len(
                            NV_SYS_ID_ZSTACK,
                            EX_APS_KEY_DATA_TABLE,
                            key_nv_id,
                        ) {
                            Err(()) => {
                                self.snapshot_write_blocked = true;
                                self.fc_needs_reconcile = true;
                                self.aps_backup_fc_needs_reconcile = true;
                                continue;
                            }
                            Ok(None) => continue,
                            Ok(Some(_)) => {}
                        }
                        let mut key_data = Zeroizing::new([0u8; 24]);
                        let Some(key_len) = self.server.nv().get_into(
                            NV_SYS_ID_ZSTACK,
                            EX_APS_KEY_DATA_TABLE,
                            key_nv_id,
                            &mut key_data[..],
                        ) else {
                            self.snapshot_write_blocked = true;
                            self.fc_needs_reconcile = true;
                            self.aps_backup_fc_needs_reconcile = true;
                            continue;
                        };
                        if key_len >= 20 {
                            let tx_fc = u32::from_le_bytes([
                                key_data[16],
                                key_data[17],
                                key_data[18],
                                key_data[19],
                            ]);
                            backup_max_aps_fc = backup_max_aps_fc.max(tx_fc);
                        }
                        if key_len < 16 {
                            continue;
                        }
                        match self.server.nv().try_len(NV_SYS_ID_ZSTACK, EX_ADDRMGR, ami) {
                            Err(()) => {
                                self.snapshot_write_blocked = true;
                                continue;
                            }
                            Ok(None) => continue,
                            Ok(Some(_)) => {}
                        }
                        let mut addr_buf = [0u8; 11];
                        let Some(addr_len) = self.server.nv().get_into(
                            NV_SYS_ID_ZSTACK,
                            EX_ADDRMGR,
                            ami,
                            &mut addr_buf,
                        ) else {
                            self.snapshot_write_blocked = true;
                            continue;
                        };
                        if addr_len < 11 {
                            continue;
                        }
                        let user = addr_buf[0];
                        let addr_short = u16::from_le_bytes([addr_buf[1], addr_buf[2]]);
                        let ext_addr = u64::from_le_bytes([
                            addr_buf[3],
                            addr_buf[4],
                            addr_buf[5],
                            addr_buf[6],
                            addr_buf[7],
                            addr_buf[8],
                            addr_buf[9],
                            addr_buf[10],
                        ]);
                        if user == 0 || ext_addr == 0 || ext_addr == u64::MAX {
                            continue;
                        }
                        let short_addr = host.ieee_to_short(ext_addr).unwrap_or(addr_short);
                        if short_addr == COORD_SHORT_ADDR {
                            continue;
                        }
                        let mut key = Zeroizing::new([0u8; 16]);
                        key.copy_from_slice(&key_data[0..16]);
                        let rx_fc = if key_len >= 24 {
                            u32::from_le_bytes([
                                key_data[20],
                                key_data[21],
                                key_data[22],
                                key_data[23],
                            ])
                        } else {
                            0
                        };
                        if *key != [0u8; 16] {
                            host.import_backup_device_with_rx_fc(
                                short_addr,
                                ext_addr,
                                Some(*key),
                                (rx_fc > 0).then_some(rx_fc),
                            );
                            if short_addr < 0xFFF8 {
                                let before_first = self.server.assoc_devices().first().copied();
                                self.server
                                    .register_device_addr(ext_addr.to_le_bytes(), short_addr);
                                self.assoc_device_ieee.insert(short_addr, ext_addr);
                                if let Some(evicted) = before_first {
                                    if evicted != short_addr
                                        && !self.server.assoc_devices().contains(&evicted)
                                    {
                                        self.assoc_device_ieee.remove(&evicted);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if backup_max_aps_fc > 0 {
                host.raise_aps_frame_counter(
                    backup_max_aps_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP),
                );
            }
            // Restore direct end-device child / sleepy state from EX_DEVICE_LIST
            // (`associated_devices_t`: shortAddr u16 LE [0..2], addrIdx u16 LE [2..4],
            // nodeRelation u8 [4] where CHILD_RFD = 1, CHILD_RFD_RX_IDLE = 2).
            let mut ex_device_list_shorts: alloc::vec::Vec<u16> = alloc::vec::Vec::new();
            for sub_id in 0u16..256 {
                match self
                    .server
                    .nv()
                    .try_len(NV_SYS_ID_ZSTACK, EX_DEVICE_LIST, sub_id)
                {
                    Err(()) => {
                        self.snapshot_write_blocked = true;
                        continue;
                    }
                    Ok(None) => continue,
                    Ok(Some(_)) => {}
                }
                let mut dev_buf = [0u8; UtilAssocFindDeviceRsp::WIRE_LEN];
                match self.server.nv().get_into(
                    NV_SYS_ID_ZSTACK,
                    EX_DEVICE_LIST,
                    sub_id,
                    &mut dev_buf,
                ) {
                    None => {
                        self.snapshot_write_blocked = true;
                    }
                    Some(n) if n >= 5 => {
                        let short_addr = u16::from_le_bytes([dev_buf[0], dev_buf[1]]);
                        let node_relation = dev_buf[4];
                        if node_relation <= 0x05 {
                            self.server
                                .set_assoc_node_relation(short_addr, node_relation);
                        }
                        if short_addr != COORD_SHORT_ADDR && short_addr < 0xFFF8 {
                            ex_device_list_shorts.push(short_addr);
                            if node_relation == 0x01 {
                                host.mark_backup_end_device(short_addr, false);
                            } else if node_relation == 0x02 {
                                host.mark_backup_end_device(short_addr, true);
                            }
                        }
                    }
                    Some(_) => {}
                }
            }
            // Fallback for EX_ADDRMGR entries carrying Assoc (0x01) that were not explicitly
            // listed in EX_DEVICE_LIST: mark them as direct EndDevice children.
            for short_addr in addrmgr_assoc_shorts {
                if !ex_device_list_shorts.contains(&short_addr) {
                    if let Some(ext_addr) = host.short_to_ieee(short_addr) {
                        if !host.is_direct_end_device_child(ext_addr) {
                            host.mark_backup_end_device(short_addr, false);
                        }
                    }
                }
            }
        }

        // Sync any AF endpoints already registered in ZnpServer into ZigbeeHost so OTA
        // Active_EP_req / Simple_Desc_req / Match_Desc_req reflect Z2M's real endpoints.
        for ep in self.server.endpoints().values() {
            host.register_local_endpoint(LocalEndpointDesc {
                endpoint: ep.endpoint,
                profile_id: ep.app_prof_id,
                device_id: ep.app_device_id,
                device_version: ep.app_dev_ver,
                in_clusters: ep.in_clusters.clone(),
                out_clusters: ep.out_clusters.clone(),
            });
        }

        // Apply any install codes registered prior to network formation.
        let pending = core::mem::take(&mut self.pending_install_codes);
        for (format, ieee, code) in pending {
            match format {
                0x01 => {
                    let _ = host.register_install_code(ieee, &code.0);
                }
                0x02 => {
                    if let Ok(key) = <[u8; 16]>::try_from(code.0.as_slice()) {
                        let key = Zeroizing::new(key);
                        host.register_install_code_key(ieee, *key);
                    }
                }
                _ => {}
            }
        }

        // Apply any previously registered StormShaper groups (excluding tainted non-EP1 groups),
        // pruning members whose short address is unbound or reassigned to a different IEEE.
        let group_member_ieee_prev = core::mem::take(&mut self.group_member_ieee);
        let member_valid = |m: u16| -> Option<u64> {
            let cur_ieee = host.short_to_ieee(m)?;
            if group_member_ieee_prev
                .get(&m)
                .is_some_and(|&prev| prev != cur_ieee)
            {
                return None;
            }
            Some(cur_ieee)
        };
        self.group_members.retain(|_, members| {
            members.retain(|&m| {
                if let Some(ieee) = member_valid(m) {
                    self.group_member_ieee.insert(m, ieee);
                    true
                } else {
                    false
                }
            });
            !members.is_empty()
        });
        self.non_ep1_group_members.retain(|_, members| {
            members.retain(|&(m, _)| {
                if let Some(ieee) = member_valid(m) {
                    self.group_member_ieee.insert(m, ieee);
                    true
                } else {
                    false
                }
            });
            !members.is_empty()
        });
        if host.export_device_count() == 0 {
            self.non_ep1_overflowed = false;
        }
        #[cfg(feature = "storm-shaper")]
        for &(group_id, ref members) in self.group_members.iter() {
            if !members.is_empty() && !self.non_ep1_group_members.contains_key(&group_id) {
                host.register_group(group_id, members.iter().copied());
            }
        }

        // Emit Spinel radio setup in stock OT RCP & open-multipan compatible order:
        // PhyEnabled(1) -> MacRawStreamEnabled(1) -> PanId/Saddr/Laddr/MaxChildren/SrcMatch*
        // -> PhyChan -> PhyTxPower -> MacRxOnWhenIdle(1) -> RadioCaps get.
        #[cfg(feature = "spinel-rcp")]
        {
            let init_frames = host.init_spinel_frames();
            self.push_rcp_init_sequence(init_frames, alloc::vec::Vec::new());
        }

        host.sync_clock(now_us);
        self.host = Some(host);
        self.prune_stale_assoc_and_groups();
        self.boot_mtorr_due_us = NonZeroU64::new(now_us.saturating_add(BOOT_MTORR_DELAY_US));
        self.permit_join_was_open = false;
        if (!restored || channel_changed) && !self.snapshot_write_blocked {
            self.save_snapshot_now(now_us);
        }

        // Ensure NV_NWK_ACTIVE_KEY_INFO holds the active key when neither NV_PRECFGKEY
        // nor NV_NWK_ACTIVE_KEY_INFO[1..17] has a non-zero key, so ZNP backup exports
        // (NV_NWK_ACTIVE_KEY_INFO / NV_NWKKEY) and subsequent boots always observe
        // the real active key rather than `[0u8; 16]`.
        if !self.snapshot_write_blocked && !has_precfg_key && !has_active_key {
            let mut active_key_info = Zeroizing::new([0u8; 17]);
            active_key_info[0] = self
                .host
                .as_ref()
                .map_or(network_key_seq_num, |h| h.config().network_key_seq_num);
            active_key_info[1..17].copy_from_slice(&*active_key);
            if !self.server.nv_mut().try_set(
                NV_SYS_ID_OSAL,
                NV_NWK_ACTIVE_KEY_INFO,
                NV_OSAL_SUB_ID,
                &active_key_info[..],
            ) {
                self.snapshot_dirty = true;
            }
        }

        // P0-3: Mirror a 16-byte NV_TCLK_SEED (0x0101) when absent so zigpy-znp's
        // load_network_info() never falsely raises NetworkNotFormed.
        if !self.snapshot_write_blocked
            && matches!(
                self.server
                    .nv()
                    .try_len(NV_SYS_ID_OSAL, NV_TCLK_SEED, NV_OSAL_SUB_ID),
                Ok(None)
            )
        {
            let derived_seed = Zeroizing::new(if let Some(ref seed) = self.tclk_seed {
                derive_domain_key(b"ZIGBEE_TCLK_SEED_V1", seed, coord_ieee)
            } else {
                let mut key_buf = Zeroizing::new([0u8; 32]);
                key_buf[0..16].copy_from_slice(&*active_key);
                key_buf[16..24].copy_from_slice(&coord_ieee.to_le_bytes());
                derive_domain_key(b"ZIGBEE_TCLK_SEED_V1", &key_buf, coord_ieee)
            });
            let _ = self.server.nv_mut().try_set(
                NV_SYS_ID_OSAL,
                NV_TCLK_SEED,
                NV_OSAL_SUB_ID,
                &derived_seed[..],
            );
        }

        // Notify ZnpServer -> emits ZDO_STATE_CHANGE_IND(0x09) +
        // APP_CNF_BDB_COMMISSIONING_NOTIFICATION(SUCCESS) and initializes
        // EX_NWK_SEC_MATERIAL_TABLE on first boot.
        let effective_ext_pan_id = self.host.as_ref().map_or(extended_pan_id, |h| {
            h.config().extended_pan_id.to_le_bytes()
        });
        let formed_inds = self
            .server
            .set_network_formed(pan_id, effective_ext_pan_id, channel);
        for ind in formed_inds {
            self.push_znp_frame(&ind);
        }

        // Commit the restored (+1024) or initial frame counters immediately and mirror
        // into EX_NWK_SEC_MATERIAL_TABLE[0..4] after `set_network_formed`.
        if !self.fc_needs_reconcile {
            let _ = self.persist_host_fc_now(true, now_us);
        }
    }

    #[cold]
    #[inline(never)]
    pub(super) fn read_backup_max_aps_fc(&self) -> (u32, bool) {
        let mut backup_max_aps_fc: u32 = 0;
        let mut io_err = false;
        for sub_id in 0u16..256 {
            match self
                .server
                .nv()
                .try_len(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, sub_id)
            {
                Err(()) => {
                    io_err = true;
                    continue;
                }
                Ok(None) => continue,
                Ok(Some(_)) => {}
            }
            let mut tclk_buf = [0u8; 19];
            let Some(n) =
                self.server
                    .nv()
                    .get_into(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, sub_id, &mut tclk_buf)
            else {
                io_err = true;
                continue;
            };
            if n < 16 {
                continue;
            }
            let tx_fc = u32::from_le_bytes([tclk_buf[0], tclk_buf[1], tclk_buf[2], tclk_buf[3]]);
            let ext_addr = u64::from_le_bytes([
                tclk_buf[8],
                tclk_buf[9],
                tclk_buf[10],
                tclk_buf[11],
                tclk_buf[12],
                tclk_buf[13],
                tclk_buf[14],
                tclk_buf[15],
            ]);
            if ext_addr == 0 || ext_addr == u64::MAX {
                continue;
            }
            backup_max_aps_fc = backup_max_aps_fc.max(tx_fc);
        }
        let aps_link_key_table_opt =
            match self
                .server
                .nv()
                .try_len(NV_SYS_ID_OSAL, NV_APS_LINK_KEY_TABLE, NV_OSAL_SUB_ID)
            {
                Err(()) => {
                    io_err = true;
                    None
                }
                Ok(None) => None,
                Ok(Some(_)) => match self.server.nv().get_osal(NV_APS_LINK_KEY_TABLE) {
                    Some(t) => Some(t),
                    None => {
                        io_err = true;
                        None
                    }
                },
            };
        if let Some(table) = aps_link_key_table_opt {
            if table.len() >= 2 {
                let entry_count = usize::from(u16::from_le_bytes([table[0], table[1]]));
                for (idx, chunk) in table[2..]
                    .as_chunks::<5>()
                    .0
                    .iter()
                    .take(entry_count)
                    .enumerate()
                {
                    if idx > 0 && *chunk == [0u8; 5] {
                        continue;
                    }
                    let ami = u16::from_le_bytes([chunk[0], chunk[1]]);
                    let key_nv_id = u16::from_le_bytes([chunk[2], chunk[3]]);
                    if ami == 0xFFFE || ami == 0xFFFF || key_nv_id == 0xFFFF {
                        continue;
                    }
                    match self.server.nv().try_len(
                        NV_SYS_ID_ZSTACK,
                        EX_APS_KEY_DATA_TABLE,
                        key_nv_id,
                    ) {
                        Err(()) => {
                            io_err = true;
                            continue;
                        }
                        Ok(None) => continue,
                        Ok(Some(_)) => {}
                    }
                    let mut key_data = Zeroizing::new([0u8; 24]);
                    let Some(key_len) = self.server.nv().get_into(
                        NV_SYS_ID_ZSTACK,
                        EX_APS_KEY_DATA_TABLE,
                        key_nv_id,
                        &mut key_data[..],
                    ) else {
                        io_err = true;
                        continue;
                    };
                    if key_len >= 20 {
                        let tx_fc = u32::from_le_bytes([
                            key_data[16],
                            key_data[17],
                            key_data[18],
                            key_data[19],
                        ]);
                        backup_max_aps_fc = backup_max_aps_fc.max(tx_fc);
                    }
                }
            }
        }
        (backup_max_aps_fc, io_err)
    }

    fn derive_default_network_key(&self) -> [u8; 16] {
        if let Some(ref seed) = self.tclk_seed {
            let key = derive_domain_key(b"ZIGBEE_NWK_KEY_V1", seed, self.coordinator_ieee);
            if key != [0u8; 16] {
                return key;
            }
        }
        FALLBACK_NETWORK_KEY
    }
}

/// Extract the lowest IEEE 802.15.4 channel (11..=26) set in `mask`.
#[inline]
pub(crate) fn first_channel_from_mask(mask: u32) -> Option<u8> {
    let valid = mask & 0x07FF_F800;
    (valid != 0).then(|| valid.trailing_zeros() as u8)
}

#[cfg(all(test, feature = "spinel-rcp"))]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use ieee802154_core::frame::{
        build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
        MAX_PSDU_LEN,
    };
    use ieee802154_core::spinel::{
        encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
    };
    use zigbee_host::{
        encode_snapshot, encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType, ApsHeader, HostEvent,
        NwkAuxSecHeader, NwkFrameControl, NwkHeader,
    };
    use zigbee_znp::InMemoryNvStore;

    use super::super::{NV_ITEM_HOST_SNAPSHOT, NV_SUB_HOST_SNAPSHOT};
    use super::*;

    const COORD_IEEE: u64 = 0x0012_4B00_CAFE_0001;
    const PAN_ID: u16 = 0x1A62;
    const CHANNEL: u8 = 15;
    const DEV_SHORT: u16 = 0x2345;
    const DEV_IEEE: u64 = 0x0015_8D00_0001_2345;
    const KEY_0: [u8; 16] = [0x11u8; 16];
    const KEY_1: [u8; 16] = [0x22u8; 16];

    fn build_encrypted_zcl_spinel(
        src_short: u16,
        src_ieee: u64,
        nwk_key: &[u8; 16],
        key_seq: u8,
        nwk_fc: u32,
        nwk_seq: u8,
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
            cluster_id: Some(0x0006),
            profile_id: Some(0x0104),
            src_endpoint: Some(1),
            aps_counter: nwk_seq,
            ext_hdr: None,
        };
        let mut aps_bytes = aps.encode();
        // Minimal ZCL On/Off report-like payload (frame_ctrl=0x18, tsn=1, cmd=0x0A).
        aps_bytes.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);

        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: COORD_SHORT_ADDR,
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
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_buf,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let len = build_frame(&mac, &mut psdu).expect("build mac");

        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..len],
        };
        let mut out = vec![0u8; len + 16];
        let n = encode_spinel_frame(&sp, &mut out).expect("encode spinel");
        out.truncate(n);
        out
    }

    #[test]
    fn nv_altern_key_preserved_across_snapshot_restore_and_decrypts_prev_key_frames() {
        // Prepare a persisted CoordinatorSnapshot with active KEY_1 (seq 1) and paired device.
        let mut seed_cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_1, CHANNEL);
        seed_cfg.network_key_seq_num = 1;
        let mut seed_host = ZigbeeHost::new(seed_cfg);
        seed_host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
        let snap_bytes = encode_snapshot(&seed_host.export_snapshot());

        let mut nv = InMemoryNvStore::new();
        nv.set(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
            &snap_bytes,
        );
        let mut active_info = [0u8; 17];
        active_info[0] = 1;
        active_info[1..17].copy_from_slice(&KEY_1);
        nv.set(
            NV_SYS_ID_OSAL,
            NV_NWK_ACTIVE_KEY_INFO,
            NV_OSAL_SUB_ID,
            &active_info,
        );
        let mut altern_info = [0u8; 17];
        altern_info[0] = 0;
        altern_info[1..17].copy_from_slice(&KEY_0);
        nv.set(
            NV_SYS_ID_OSAL,
            NV_NWK_ALTERN_KEY_INFO,
            NV_OSAL_SUB_ID,
            &altern_info,
        );

        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, None);
        ncp.handle_form_network(
            1u32 << CHANNEL,
            PAN_ID,
            COORD_IEEE.to_le_bytes(),
            None,
            1_000,
        );

        let host = ncp.host_mut().expect("host formed");
        assert_eq!(
            host.ieee_to_short(DEV_IEEE),
            Some(DEV_SHORT),
            "snapshot must have been restored"
        );

        // Frame encrypted under previous key (KEY_0, seq 0) must still decrypt after reboot.
        let prev_frame = build_encrypted_zcl_spinel(DEV_SHORT, DEV_IEEE, &KEY_0, 0, 10, 1);
        let ev_prev = host
            .handle_spinel_rx(&prev_frame, 2_000)
            .expect("frame encrypted under prev_network_key (KEY_0, seq 0) must decrypt after restore_snapshot");
        assert!(
            matches!(
                ev_prev,
                HostEvent::ZclFrame {
                    src_addr: DEV_SHORT,
                    cluster_id: 0x0006,
                    ..
                } | HostEvent::AttributeReports {
                    src_addr: DEV_SHORT,
                    cluster_id: 0x0006,
                    ..
                }
            ),
            "expected decrypted ZclFrame/AttributeReports event under prev key, got {ev_prev:?}"
        );

        // Frame encrypted under active key (KEY_1, seq 1) must also decrypt cleanly.
        let active_frame = build_encrypted_zcl_spinel(DEV_SHORT, DEV_IEEE, &KEY_1, 1, 1, 2);
        let ev_active = host
            .handle_spinel_rx(&active_frame, 3_000)
            .expect("frame encrypted under active key (KEY_1, seq 1) must decrypt");
        assert!(
            matches!(
                ev_active,
                HostEvent::ZclFrame {
                    src_addr: DEV_SHORT,
                    cluster_id: 0x0006,
                    ..
                } | HostEvent::AttributeReports {
                    src_addr: DEV_SHORT,
                    cluster_id: 0x0006,
                    ..
                }
            ),
            "expected decrypted ZclFrame/AttributeReports event under active key, got {ev_active:?}"
        );
    }

    #[test]
    fn nv_altern_key_preserved_across_wraparound_255_to_0_snapshot_restore() {
        // Mid-transition crash: snapshot has KEY_1 (seq 0), NV_PRECFGKEY has KEY_1,
        // legacy NV_NWKKEY still has old seq 255, and NV_NWK_ALTERN_KEY_INFO has (255, KEY_0).
        let mut seed_cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_1, CHANNEL);
        seed_cfg.network_key_seq_num = 0;
        let mut seed_host = ZigbeeHost::new(seed_cfg);
        seed_host.import_backup_device(DEV_SHORT, DEV_IEEE, None);
        let snap_bytes = encode_snapshot(&seed_host.export_snapshot());

        let mut nv = InMemoryNvStore::new();
        nv.set(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
            &snap_bytes,
        );
        nv.set(NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID, &KEY_1);
        let mut legacy_nwkkey = [0u8; 21];
        legacy_nwkkey[0] = 255;
        legacy_nwkkey[1..17].copy_from_slice(&KEY_0);
        nv.set(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID, &legacy_nwkkey);
        let mut altern_info = [0u8; 17];
        altern_info[0] = 255;
        altern_info[1..17].copy_from_slice(&KEY_0);
        nv.set(
            NV_SYS_ID_OSAL,
            NV_NWK_ALTERN_KEY_INFO,
            NV_OSAL_SUB_ID,
            &altern_info,
        );

        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, None);
        ncp.handle_form_network(
            1u32 << CHANNEL,
            PAN_ID,
            COORD_IEEE.to_le_bytes(),
            None,
            1_000,
        );

        let host = ncp.host_mut().expect("host formed");
        assert_eq!(host.config().network_key_seq_num, 0);

        let prev_frame = build_encrypted_zcl_spinel(DEV_SHORT, DEV_IEEE, &KEY_0, 255, 42, 3);
        let ev_prev = host
            .handle_spinel_rx(&prev_frame, 2_000)
            .expect("prev key (seq 255) must decrypt after 255->0 wraparound snapshot restore");
        assert!(matches!(
            ev_prev,
            HostEvent::ZclFrame {
                src_addr: DEV_SHORT,
                cluster_id: 0x0006,
                ..
            } | HostEvent::AttributeReports {
                src_addr: DEV_SHORT,
                cluster_id: 0x0006,
                ..
            }
        ));
    }
}
