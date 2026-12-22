// SPDX-License-Identifier: MIT OR Apache-2.0

//! Coordinator persistent state snapshot & backup/restore helpers
//! (`export_snapshot`, `restore_snapshot`, device/key/child/frame-counter tables).

use alloc::vec::Vec;

use ieee802154_core::aes_ccm::Aes128;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::zigbee_pro_05_3474::ch3_nwk::routing::SOURCE_ROUTE_MAX_AGE_US;
use super::{
    ZigbeeHost, COORDINATOR_SHORT_ADDR, DEV_FLAG_HAS_APS_FC, DEV_FLAG_HAS_NWK_FC,
    DEV_FLAG_SENT_EXT_NONCE, MAX_DEVICES, SNAPSHOT_FC_SAFETY_JUMP,
};
use crate::aps_zcl::ZIGBEE_ALLIANCE_09_KEY;
use crate::nwk::{DeviceType, NeighborEntry, SourceRouteEntry};
use crate::persist::{
    device_tlv_len, gp_key_tlv_len, gp_replay_tlv_len, is_valid_source_route, source_route_tlv_len,
    stream_snapshot_tlvs, validate_snapshot_bytes, CoordinatorSnapshot, DeviceSnapshotEntry,
    GpKeySnapshotEntry, GpReplaySnapshotEntry, NvError, SnapshotScalars, SnapshotStreamWriter,
    SnapshotTlv, SourceRouteSnapshotEntry, MAX_SNAPSHOT_SOURCE_ROUTES, SNAPSHOT_FIXED_OVERHEAD_LEN,
};

impl ZigbeeHost {
    /// Import a device's short<->IEEE binding and optional verified custom TCLK (e.g. from a
    /// Z-Stack / coordinator NV backup restore).
    pub fn import_backup_device(&mut self, short_addr: u16, ieee: u64, tclk: Option<[u8; 16]>) {
        self.import_backup_device_with_rx_fc(short_addr, ieee, tclk, None);
    }

    /// Import a device's short<->IEEE binding, optional verified custom TCLK, and optional
    /// incoming APS frame counter (`rxFrmCntr`) from a Z-Stack backup restore.
    pub fn import_backup_device_with_rx_fc(
        &mut self,
        short_addr: u16,
        ieee: u64,
        mut tclk: Option<[u8; 16]>,
        incoming_aps_fc: Option<u32>,
    ) {
        if !self.devices.contains_key(&ieee) && self.devices.len() >= MAX_DEVICES {
            if let Some(ref mut k) = tclk {
                k.zeroize();
            }
            return;
        }
        if short_addr != COORDINATOR_SHORT_ADDR && short_addr < 0xFFF8 {
            self.bind_short_to_ieee_inner(short_addr, ieee, true, false);
        }
        if let Some(key) = tclk {
            let rec = self.ensure_trusted_device_entry_mut(ieee);
            let key_changed = rec.link_key != Some(key);
            if let Some(ref mut old) = rec.link_key {
                old.zeroize();
            }
            rec.link_key = Some(key);
            if key_changed {
                self.addr_table_dirty = true;
                self.invalidate_export_order();
            }
            self.invalidate_tclk_cipher_cache(ieee);
        }
        if let Some(rx_fc) = incoming_aps_fc.filter(|&fc| fc > 0) {
            let rec = self.ensure_trusted_device_entry_mut(ieee);
            if !rec.has_aps_fc() || rx_fc > rec.incoming_aps_fc {
                rec.incoming_aps_fc = rx_fc;
                rec.flags |= DEV_FLAG_HAS_APS_FC;
                self.rx_fc_dirty = true;
            }
        }
        if let Some(ref mut k) = tclk {
            k.zeroize();
        }
    }

    /// Mark a previously imported backup device (`short_addr` already present in `short_to_ieee`)
    /// as a direct end-device child with the given `rx_on_when_idle` capability (e.g. from
    /// Z-Stack `EX_DEVICE_LIST` during a cold backup restore).
    pub fn mark_backup_end_device(&mut self, short_addr: u16, rx_on_when_idle: bool) -> bool {
        if short_addr == COORDINATOR_SHORT_ADDR || short_addr >= 0xFFF8 {
            return false;
        }
        let Some(&ieee) = self.short_to_ieee.get(&short_addr) else {
            return false;
        };
        let mut child_state_changed = self.add_end_device_child(ieee);
        self.child_keepalive_received.remove(&ieee);
        self.source_routes.remove(short_addr);
        child_state_changed |= self.set_neighbor_rx_on_when_idle(short_addr, rx_on_when_idle);
        if child_state_changed {
            self.addr_table_dirty = true;
        }
        if self
            .neighbors
            .get(short_addr)
            .is_none_or(|n| n.device_type != DeviceType::EndDevice)
        {
            self.upsert_neighbor(NeighborEntry {
                short_addr,
                ext_addr: Some(ieee),
                device_type: DeviceType::EndDevice,
                incoming_cost: 1,
                outgoing_cost: 1,
                age: 0,
                lqi: 255,
                last_seen_us: self.last_tick_us,
            });
        }
        self.restored_children_need_rebase = true;
        true
    }

    /// Return `true` if `ieee` is currently tracked as a direct end-device child of the coordinator.
    #[inline]
    pub fn is_direct_end_device_child(&self, ieee: u64) -> bool {
        self.end_device_children.contains(&ieee)
    }

    /// Count live devices with a verified custom Trust Center Link Key without allocating.
    #[inline]
    pub fn verified_link_key_count(&self) -> usize {
        self.devices
            .values()
            .filter(|rec| rec.link_key.is_some())
            .count()
    }

    /// Rebuild the cached IEEE-sorted export order if invalidated since the last read.
    fn refresh_export_order(&mut self) {
        if !self.export_order_dirty {
            return;
        }
        self.sorted_export_indices.clear();
        self.sorted_link_key_entries.clear();
        self.sorted_direct_ed_entries.clear();
        let has_ed_children = !self.end_device_children.is_empty();
        debug_assert!(self.devices.len() <= MAX_DEVICES);
        for (dev_idx, (&ieee, rec)) in self.devices.iter().enumerate() {
            let has_short = rec.short_opt().is_some();
            let has_key = rec.link_key.is_some();
            if !has_short && !has_key {
                continue;
            }
            let ami_idx = self.sorted_export_indices.len();
            self.sorted_export_indices.push(dev_idx as u8);
            if has_key {
                self.sorted_link_key_entries
                    .push((dev_idx as u8, ami_idx as u8));
            }
            if has_ed_children
                && rec.short_addr != COORDINATOR_SHORT_ADDR
                && rec.short_addr < 0xFFF8
                && self.end_device_children.contains(&ieee)
            {
                self.sorted_direct_ed_entries
                    .push((rec.short_addr, ami_idx as u16));
            }
        }
        self.export_order_dirty = false;
    }

    /// Number of exportable device entries (using the cached IEEE-sorted order).
    pub fn export_device_count(&mut self) -> usize {
        self.refresh_export_order();
        self.sorted_export_indices.len()
    }

    /// Return the `index`-th IEEE-sorted `(short_addr, ieee, verified_tclk)` device entry
    /// in `O(1)` using the cached sorted order (rebuilt lazily after device-table mutations).
    pub fn export_device_entry_at(
        &mut self,
        index: usize,
    ) -> Option<(u16, u64, Option<&[u8; 16]>)> {
        self.refresh_export_order();
        let dev_idx = usize::from(*self.sorted_export_indices.get(index)?);
        let &(ieee, ref rec) = self.devices.get_index(dev_idx)?;
        Some((rec.short_addr, ieee, rec.link_key.as_ref()))
    }

    /// Return the `index`-th IEEE-sorted verified custom Trust Center Link Key in `O(1)`
    /// using the cached sorted link-key order.
    pub fn export_link_key_at(&mut self, index: usize) -> Option<&[u8; 16]> {
        self.refresh_export_order();
        let (dev_idx, _) = *self.sorted_link_key_entries.get(index)?;
        self.devices
            .get_index(usize::from(dev_idx))?
            .1
            .link_key
            .as_ref()
    }

    /// Return the `index`-th IEEE-sorted verified custom Trust Center Link Key together with
    /// its last validated incoming APS frame counter (`rxFrmCntr`, or `0` if none recorded).
    pub fn export_link_key_with_rx_fc_at(&mut self, index: usize) -> Option<(&[u8; 16], u32)> {
        self.refresh_export_order();
        let (dev_idx, _) = *self.sorted_link_key_entries.get(index)?;
        let (_, rec) = self.devices.get_index(usize::from(dev_idx))?;
        let lk = rec.link_key.as_ref()?;
        let rx_fc = if rec.has_aps_fc() {
            rec.incoming_aps_fc
        } else {
            0
        };
        Some((lk, rx_fc))
    }

    /// Slice the live Z-Stack `NV_APS_LINK_KEY_TABLE` (`OSAL 0x004C`) directly into `out`
    /// starting at `offset` without allocating an intermediate table buffer.
    ///
    /// Returns `Some(written)` if `offset <= 2 + cap * 5`, or `None` if `offset` is out of range.
    pub fn export_aps_link_key_table_slice(
        &mut self,
        offset: usize,
        cap: usize,
        out: &mut [u8],
    ) -> Option<usize> {
        self.refresh_export_order();
        let total_len = 2usize.saturating_add(cap.saturating_mul(5));
        if offset > total_len {
            return None;
        }
        let take = (total_len - offset).min(out.len());
        let cap_clamped = cap.min(usize::from(u16::MAX));
        let cap_le = (cap_clamped as u16).to_le_bytes();
        let mut cached_slot = usize::MAX;
        let mut cached_rec = [0xFE, 0xFF, 0xFF, 0xFF, 0x00];
        let mut pos = offset;
        let mut out_idx = 0;
        while pos < 2 && out_idx < take {
            out[out_idx] = cap_le[pos];
            pos += 1;
            out_idx += 1;
        }
        if out_idx < take {
            let mut slot = (pos - 2) / 5;
            let mut field = (pos - 2) % 5;
            for dst in &mut out[out_idx..take] {
                if slot != cached_slot {
                    cached_slot = slot;
                    cached_rec = [0xFE, 0xFF, 0xFF, 0xFF, 0x00];
                    if let Some(&(_, ami_idx)) = self.sorted_link_key_entries.get(slot) {
                        if slot <= usize::from(u16::MAX) {
                            let ami_le = u16::from(ami_idx).to_le_bytes();
                            let key_le = (slot as u16).to_le_bytes();
                            // 0x01 = AuthenticatedCBCK (required by zigpy-znp and Z-Stack 3.x).
                            cached_rec = [ami_le[0], ami_le[1], key_le[0], key_le[1], 0x01];
                        }
                    }
                }
                *dst = cached_rec[field];
                field += 1;
                if field == 5 {
                    field = 0;
                    slot += 1;
                }
            }
        }
        Some(take)
    }

    /// Iterate over all known `(short_addr, ieee, verified_tclk)` device entries for backup
    /// export (e.g., Z-Stack `EX_ADDRMGR` / `EX_TCLK_TABLE` overlay), sorted by `ieee_addr`
    /// (`self.devices` is `BTreeMap`-backed, so iteration is strictly ascending by IEEE).
    pub fn export_device_entries(
        &self,
    ) -> impl Iterator<Item = (u16, u64, Option<&[u8; 16]>)> + '_ {
        self.devices
            .iter()
            .filter(|(_, rec)| rec.short_opt().is_some() || rec.link_key.is_some())
            .map(|(&ieee, rec)| (rec.short_addr, ieee, rec.link_key.as_ref()))
    }

    /// Export the `index`-th live direct end-device child `(short_addr, addr_mgr_idx, rx_on_when_idle)`
    /// for Z-Stack `EX_DEVICE_LIST` (`0x0003`) backup export, where `addr_mgr_idx` matches the
    /// device's position in [`Self::export_device_entries`].
    pub fn export_direct_end_device_entry(&mut self, index: usize) -> Option<(u16, u16, bool)> {
        if index >= self.end_device_children.len() {
            return None;
        }
        self.refresh_export_order();
        let (short_addr, ami_idx) = *self.sorted_direct_ed_entries.get(index)?;
        let rx_on_when_idle = !self.sleepy_neighbors.contains(&short_addr);
        Some((short_addr, ami_idx, rx_on_when_idle))
    }

    /// Export all per-device incoming NWK security frame counters `(source_ieee, frame_counter)`
    /// for NV persistence across coordinator restarts (sorted by IEEE address).
    pub fn export_incoming_frame_counters(&self) -> Vec<(u64, u32)> {
        let count = self.devices.values().filter(|rec| rec.has_nwk_fc()).count();
        let mut out = Vec::with_capacity(count);
        for (&ieee, rec) in &self.devices {
            if rec.has_nwk_fc() {
                out.push((ieee, rec.incoming_nwk_fc));
            }
        }
        debug_assert!(out.windows(2).all(|w| w[0].0 < w[1].0));
        out
    }

    /// Restore per-device incoming NWK security frame counters from NV storage so anti-replay
    /// protection survives coordinator restarts. Never regresses an already-higher counter.
    pub fn restore_incoming_frame_counters(&mut self, entries: &[(u64, u32)]) {
        for &(ieee, fc) in entries {
            if let Some(rec) = self.ensure_device_entry_mut(ieee) {
                if !rec.has_nwk_fc() || fc > rec.incoming_nwk_fc {
                    rec.incoming_nwk_fc = fc;
                    rec.flags |= DEV_FLAG_HAS_NWK_FC;
                }
            }
        }
    }

    /// Export all per-device incoming APS security frame counters `(source_ieee, frame_counter)`
    /// for NV persistence across coordinator restarts (sorted by IEEE address).
    pub fn export_incoming_aps_frame_counters(&self) -> Vec<(u64, u32)> {
        let count = self.devices.values().filter(|rec| rec.has_aps_fc()).count();
        let mut out = Vec::with_capacity(count);
        for (&ieee, rec) in &self.devices {
            if rec.has_aps_fc() {
                out.push((ieee, rec.incoming_aps_fc));
            }
        }
        debug_assert!(out.windows(2).all(|w| w[0].0 < w[1].0));
        out
    }

    /// Restore per-device incoming APS security frame counters from NV storage so APS anti-replay
    /// protection survives coordinator restarts. Never regresses an already-higher counter.
    pub fn restore_incoming_aps_frame_counters(&mut self, entries: &[(u64, u32)]) {
        for &(ieee, fc) in entries {
            if let Some(rec) = self.ensure_device_entry_mut(ieee) {
                if !rec.has_aps_fc() || fc > rec.incoming_aps_fc {
                    rec.incoming_aps_fc = fc;
                    rec.flags |= DEV_FLAG_HAS_APS_FC;
                }
            }
        }
    }

    /// Return `true` if `self` holds any active source routes or symmetric direct router
    /// neighbors that should be captured in a [`CoordinatorSnapshot`] on soft reset.
    pub fn has_persistable_routes(&self) -> bool {
        !self.source_routes.is_empty()
            || self
                .neighbors
                .iter()
                .any(|n| n.device_type == DeviceType::Router && n.outgoing_cost > 0)
    }

    /// Rebase timestamps of snapshot-restored source routes onto `now_us` so they are not
    /// prematurely expired by the first `tick_link_status` when `now_us > SOURCE_ROUTE_MAX_AGE_US`.
    pub(in crate::host) fn rebase_restored_routes(&mut self, now_us: u64) {
        if !self.restored_routes_need_rebase {
            return;
        }
        self.restored_routes_need_rebase = false;
        self.source_routes.rebase_timestamps(now_us);
    }

    /// Export a versioned [`CoordinatorSnapshot`] of all persistent coordinator state and device
    /// table entries (sorted by IEEE address) for NV storage.
    pub fn export_snapshot(&self) -> CoordinatorSnapshot {
        let devices: Vec<DeviceSnapshotEntry> = self
            .devices
            .iter()
            .map(|(&ieee_addr, rec)| {
                let short_opt = rec.short_opt();
                DeviceSnapshotEntry {
                    ieee_addr,
                    short_addr: rec.short_addr,
                    incoming_nwk_fc: if rec.has_nwk_fc() {
                        rec.incoming_nwk_fc
                    } else {
                        0
                    },
                    incoming_aps_fc: if rec.has_aps_fc() {
                        rec.incoming_aps_fc
                    } else {
                        0
                    },
                    link_key: rec.link_key,
                    has_nwk_fc: rec.has_nwk_fc(),
                    has_aps_fc: rec.has_aps_fc(),
                    is_end_device: self.end_device_children.contains(&ieee_addr),
                    rx_on_when_idle: short_opt.is_none_or(|s| !self.sleepy_neighbors.contains(&s)),
                    end_device_timeout_idx: short_opt
                        .and_then(|s| self.end_device_timeouts.get(&s).copied()),
                }
            })
            .collect();
        debug_assert!(devices.windows(2).all(|w| w[0].ieee_addr < w[1].ieee_addr));

        let mut source_routes: Vec<SourceRouteSnapshotEntry> = Vec::new();
        for entry in self.source_routes.iter_primary() {
            if source_routes.len() >= MAX_SNAPSHOT_SOURCE_ROUTES {
                break;
            }
            if !self.restored_routes_need_rebase
                && self.last_tick_us.saturating_sub(entry.updated_us) > SOURCE_ROUTE_MAX_AGE_US
            {
                continue;
            }
            if !is_valid_source_route(entry.dst_addr, entry.relays.as_slice()) {
                continue;
            }
            let is_direct_ed = self
                .short_to_ieee
                .get(&entry.dst_addr)
                .is_some_and(|ieee| self.end_device_children.contains(ieee));
            if is_direct_ed {
                continue;
            }
            source_routes.push(SourceRouteSnapshotEntry {
                dst_addr: entry.dst_addr,
                relays: entry.relays.as_slice().to_vec(),
            });
        }
        // Also persist symmetric 1-hop router neighbors without an explicit Route Record
        // as 0-hop direct routes so post-reboot unicasts with SUPPRESS_ROUTE_DISC_NETWORK
        // transmit directly instead of fast-failing with NWK_NO_ROUTE.
        for nb in self.neighbors.iter() {
            if source_routes.len() >= MAX_SNAPSHOT_SOURCE_ROUTES {
                break;
            }
            if nb.device_type != DeviceType::Router
                || nb.outgoing_cost == 0
                || !is_valid_source_route(nb.short_addr, &[])
                || source_routes.iter().any(|sr| sr.dst_addr == nb.short_addr)
            {
                continue;
            }
            let is_direct_ed = self
                .short_to_ieee
                .get(&nb.short_addr)
                .is_some_and(|ieee| self.end_device_children.contains(ieee));
            if is_direct_ed {
                continue;
            }
            source_routes.push(SourceRouteSnapshotEntry {
                dst_addr: nb.short_addr,
                relays: Vec::new(),
            });
        }
        source_routes.sort_unstable_by_key(|sr| sr.dst_addr);

        CoordinatorSnapshot {
            pan_id: self.config.pan_id,
            extended_pan_id: self.config.extended_pan_id,
            ext_addr: self.config.ext_addr,
            channel: self.config.channel,
            nwk_update_id: self.config.nwk_update_id,
            network_key: self.config.network_key,
            network_key_seq_num: self.config.network_key_seq_num,
            outgoing_nwk_fc: self.nwk_frame_counter,
            tc_link_key: ZIGBEE_ALLIANCE_09_KEY,
            outgoing_aps_fc: self.aps_frame_counter,
            devices,
            gp_keys: Vec::new(),
            gp_replay: Vec::new(),
            source_routes,
        }
    }

    /// Restore coordinator network configuration, AES-128 NWK cipher, device mappings, link keys,
    /// and security frame counters from a [`CoordinatorSnapshot`].
    ///
    /// Applies a [`SNAPSHOT_FC_SAFETY_JUMP`] (`+1024`) offset to restored outgoing NWK/APS frame
    /// counters to prevent AES-CCM* nonce reuse after a crash, and never regresses any counter.
    pub fn restore_snapshot(&mut self, snap: &CoordinatorSnapshot) {
        let scalars = SnapshotScalars {
            pan_id: snap.pan_id,
            extended_pan_id: snap.extended_pan_id,
            ext_addr: snap.ext_addr,
            channel: snap.channel,
            nwk_update_id: snap.nwk_update_id,
            network_key: snap.network_key,
            network_key_seq_num: snap.network_key_seq_num,
            outgoing_nwk_fc: snap.outgoing_nwk_fc,
            tc_link_key: snap.tc_link_key,
            outgoing_aps_fc: snap.outgoing_aps_fc,
        };
        let ts_us = self.last_tick_us;
        self.restore_snapshot_scalars(&scalars, ts_us);
        for dev in snap.devices.iter().take(MAX_DEVICES) {
            self.restore_snapshot_device(dev, ts_us);
        }
        for sr in snap.source_routes.iter().take(MAX_SNAPSHOT_SOURCE_ROUTES) {
            self.restore_snapshot_source_route(sr.dst_addr, &sr.relays, ts_us);
        }
    }

    #[inline]
    fn is_direct_ed_short(&self, short_addr: u16) -> bool {
        self.short_to_ieee
            .get(&short_addr)
            .is_some_and(|ieee| self.end_device_children.contains(ieee))
    }

    #[inline]
    fn is_eligible_primary_route(&self, entry: &SourceRouteEntry) -> bool {
        (self.restored_routes_need_rebase
            || self.last_tick_us.saturating_sub(entry.updated_us) <= SOURCE_ROUTE_MAX_AGE_US)
            && is_valid_source_route(entry.dst_addr, entry.relays.as_slice())
            && !self.is_direct_ed_short(entry.dst_addr)
    }

    #[inline]
    fn is_eligible_direct_router_neighbor(&self, nb: &NeighborEntry) -> bool {
        nb.device_type == DeviceType::Router
            && nb.outgoing_cost > 0
            && is_valid_source_route(nb.short_addr, &[])
            && !self.is_direct_ed_short(nb.short_addr)
            && self
                .source_routes
                .get(nb.short_addr)
                .is_none_or(|sr| !self.is_eligible_primary_route(sr))
    }

    /// Visit every persistable `(dst_addr, relays)` source route in ascending `dst_addr` order
    /// without allocating any intermediate `Vec` (exact parity with [`Self::export_snapshot`]).
    fn for_each_snapshot_source_route<F: FnMut(u16, &[u16])>(&self, mut f: F) {
        let mut n_primary = 0usize;
        for entry in self.source_routes.iter_primary() {
            if n_primary >= MAX_SNAPSHOT_SOURCE_ROUTES {
                break;
            }
            if self.is_eligible_primary_route(entry) {
                n_primary += 1;
            }
        }
        let direct_budget = MAX_SNAPSHOT_SOURCE_ROUTES.saturating_sub(n_primary);

        let mut p_iter = self
            .source_routes
            .iter_primary()
            .filter(|e| self.is_eligible_primary_route(e))
            .take(MAX_SNAPSHOT_SOURCE_ROUTES);
        let mut d_iter = self
            .neighbors
            .iter()
            .filter(|nb| self.is_eligible_direct_router_neighbor(nb))
            .take(direct_budget);
        let mut p_next = p_iter.next();
        let mut d_next = d_iter.next();

        loop {
            match (p_next, d_next) {
                (Some(p), Some(d)) => {
                    if p.dst_addr < d.short_addr {
                        f(p.dst_addr, p.relays.as_slice());
                        p_next = p_iter.next();
                    } else {
                        f(d.short_addr, &[]);
                        d_next = d_iter.next();
                    }
                }
                (Some(p), None) => {
                    f(p.dst_addr, p.relays.as_slice());
                    p_next = p_iter.next();
                }
                (None, Some(d)) => {
                    f(d.short_addr, &[]);
                    d_next = d_iter.next();
                }
                (None, None) => break,
            }
        }
    }

    /// Compute the exact encoded v2 snapshot byte length directly from live tables without
    /// materializing a [`CoordinatorSnapshot`].
    pub fn snapshot_encoded_len_direct(&self) -> usize {
        self.snapshot_encoded_len_direct_with_gp(&[], &[])
    }

    /// Compute the exact encoded v2 snapshot byte length including external Green Power entries
    /// directly from live tables without materializing a [`CoordinatorSnapshot`].
    pub fn snapshot_encoded_len_direct_with_gp(
        &self,
        gp_keys: &[GpKeySnapshotEntry],
        gp_replay: &[GpReplaySnapshotEntry],
    ) -> usize {
        let mut total = SNAPSHOT_FIXED_OVERHEAD_LEN;
        for rec in self.devices.values() {
            total += device_tlv_len(rec.link_key.is_some());
        }
        for gp in gp_keys {
            total += gp_key_tlv_len(gp);
        }
        for entry in gp_replay {
            total += gp_replay_tlv_len(entry);
        }
        self.for_each_snapshot_source_route(|_, relays| {
            total += source_route_tlv_len(relays.len());
        });
        total
    }

    /// Stream the `SNAPSHOT_VERSION = 2` binary TLV snapshot (plus trailing IEEE 802.3
    /// `TAG_CRC32`) directly from `self`'s live tables into `emit` with zero heap allocations.
    ///
    /// Produces byte-for-byte identical output to `encode_snapshot(&self.export_snapshot())`.
    pub fn encode_snapshot_streaming<F: FnMut(&[u8])>(&self, emit: F) {
        self.encode_snapshot_streaming_with_gp(&[], &[], emit);
    }

    /// Stream the `SNAPSHOT_VERSION = 2` binary TLV snapshot (including external Green Power
    /// entries and trailing IEEE 802.3 `TAG_CRC32`) directly from `self`'s live tables into `emit`
    /// with zero heap allocations.
    pub fn encode_snapshot_streaming_with_gp<F: FnMut(&[u8])>(
        &self,
        gp_keys: &[GpKeySnapshotEntry],
        gp_replay: &[GpReplaySnapshotEntry],
        emit: F,
    ) {
        let total_len = self.snapshot_encoded_len_direct_with_gp(gp_keys, gp_replay);
        self.encode_snapshot_streaming_with_len(total_len, gp_keys, gp_replay, emit);
    }

    fn encode_snapshot_streaming_with_len<F: FnMut(&[u8])>(
        &self,
        total_len: usize,
        gp_keys: &[GpKeySnapshotEntry],
        gp_replay: &[GpReplaySnapshotEntry],
        emit: F,
    ) {
        let mut writer = SnapshotStreamWriter::new(total_len, emit);
        let scalars = SnapshotScalars {
            pan_id: self.config.pan_id,
            extended_pan_id: self.config.extended_pan_id,
            ext_addr: self.config.ext_addr,
            channel: self.config.channel,
            nwk_update_id: self.config.nwk_update_id,
            network_key: self.config.network_key,
            network_key_seq_num: self.config.network_key_seq_num,
            outgoing_nwk_fc: self.nwk_frame_counter,
            tc_link_key: ZIGBEE_ALLIANCE_09_KEY,
            outgoing_aps_fc: self.aps_frame_counter,
        };
        writer.write_scalars(&scalars);
        for (&ieee_addr, rec) in &self.devices {
            let short_opt = rec.short_opt();
            writer.write_device(
                ieee_addr,
                rec.short_addr,
                if rec.has_nwk_fc() {
                    rec.incoming_nwk_fc
                } else {
                    0
                },
                if rec.has_aps_fc() {
                    rec.incoming_aps_fc
                } else {
                    0
                },
                rec.link_key.as_ref(),
                rec.has_nwk_fc(),
                rec.has_aps_fc(),
                self.end_device_children.contains(&ieee_addr),
                short_opt.is_none_or(|s| !self.sleepy_neighbors.contains(&s)),
                short_opt.and_then(|s| self.end_device_timeouts.get(&s).copied()),
            );
        }
        for gp in gp_keys {
            writer.write_gp_key(gp);
        }
        for entry in gp_replay {
            writer.write_gp_replay(entry);
        }
        self.for_each_snapshot_source_route(|dst_addr, relays| {
            writer.write_source_route(dst_addr, relays);
        });
        writer.finish();
    }

    /// Encode the `SNAPSHOT_VERSION = 2` binary TLV snapshot directly into `out` without
    /// allocating an intermediate [`CoordinatorSnapshot`], `Vec<DeviceSnapshotEntry>`, or
    /// `Vec<SourceRouteSnapshotEntry>`.
    ///
    /// Clears `out`, reserves exact capacity, and writes byte-for-byte identical output to
    /// `encode_snapshot(&self.export_snapshot())`.
    pub fn encode_snapshot_direct(&self, out: &mut Vec<u8>) {
        self.encode_snapshot_direct_with_gp(&[], &[], out);
    }

    /// Encode the `SNAPSHOT_VERSION = 2` binary TLV snapshot (including external Green Power
    /// entries) directly into `out` without allocating an intermediate [`CoordinatorSnapshot`].
    pub fn encode_snapshot_direct_with_gp(
        &self,
        gp_keys: &[GpKeySnapshotEntry],
        gp_replay: &[GpReplaySnapshotEntry],
        out: &mut Vec<u8>,
    ) {
        let total_len = self.snapshot_encoded_len_direct_with_gp(gp_keys, gp_replay);
        out.clear();
        out.reserve_exact(total_len);
        self.encode_snapshot_streaming_with_len(total_len, gp_keys, gp_replay, |chunk| {
            out.extend_from_slice(chunk);
        });
    }

    /// Validate a serialized snapshot blob (header, TLV framing, and IEEE 802.3 CRC-32) and
    /// populate `self` directly without allocating an intermediate [`CoordinatorSnapshot`].
    ///
    /// Atomic on error: if validation fails, `self` is left completely unmodified.
    pub fn import_snapshot_bytes(&mut self, bytes: &[u8], now_us: u64) -> Result<(), NvError> {
        self.import_snapshot_bytes_with_gp(bytes, now_us, |_| {}, |_| {})
    }

    /// Validate a serialized snapshot blob and populate `self` directly while forwarding decoded
    /// Green Power key and replay entries to `on_gp_key` and `on_gp_replay`, without allocating
    /// an intermediate [`CoordinatorSnapshot`].
    ///
    /// Atomic on error: if validation fails, `self` is left completely unmodified and neither
    /// callback is invoked.
    pub fn import_snapshot_bytes_with_gp<FK, FR>(
        &mut self,
        bytes: &[u8],
        now_us: u64,
        mut on_gp_key: FK,
        mut on_gp_replay: FR,
    ) -> Result<(), NvError>
    where
        FK: FnMut(GpKeySnapshotEntry),
        FR: FnMut(GpReplaySnapshotEntry),
    {
        let scalars = validate_snapshot_bytes(bytes)?;
        let ts_us = now_us.max(self.last_tick_us);
        self.restore_snapshot_scalars(&scalars, ts_us);
        stream_snapshot_tlvs(bytes, |tlv| match tlv {
            SnapshotTlv::Device(dev) => self.restore_snapshot_device(dev, ts_us),
            SnapshotTlv::GpKey(entry) => on_gp_key(entry),
            SnapshotTlv::GpReplay(entry) => on_gp_replay(entry),
            SnapshotTlv::SourceRoute { dst_addr, relays } => {
                self.restore_snapshot_source_route(dst_addr, relays, ts_us)
            }
        });
        Ok(())
    }

    /// Explicitly set the coordinator's active network key sequence number
    /// (e.g. when reconciling a restored snapshot against a newer NV `NV_NWK_ACTIVE_KEY_INFO`
    /// or `NV_NWKKEY` sequence number).
    pub fn set_network_key_seq_num(&mut self, seq: u8) {
        self.config.network_key_seq_num = seq;
        if self
            .prev_network_key
            .as_deref()
            .is_some_and(|(prev_seq, _, _)| *prev_seq == seq)
        {
            self.clear_previous_network_key();
        }
    }

    fn restore_snapshot_scalars(&mut self, snap: &SnapshotScalars, ts_us: u64) {
        #[cfg(feature = "vendor-quirks")]
        {
            self.host_start_or_restore_us = ts_us;
        }
        #[cfg(not(feature = "vendor-quirks"))]
        let _ = ts_us;
        let same_network = self.config.pan_id == snap.pan_id
            && self.config.extended_pan_id == snap.extended_pan_id
            && self.config.ext_addr == snap.ext_addr;
        let same_active_key = bool::from(self.config.network_key.ct_eq(&snap.network_key));
        let keep_prev_key = same_network
            && same_active_key
            && self
                .prev_network_key
                .as_deref()
                .is_some_and(|(prev_seq, prev_key, _)| {
                    *prev_seq != snap.network_key_seq_num
                        && !bool::from(prev_key.ct_eq(&snap.network_key))
                });
        self.config.pan_id = snap.pan_id;
        self.config.extended_pan_id = snap.extended_pan_id;
        self.config.ext_addr = snap.ext_addr;
        self.config.channel = snap.channel;
        self.config.nwk_update_id = snap.nwk_update_id;
        self.config.network_key = snap.network_key;
        self.config.network_key_seq_num = snap.network_key_seq_num;
        self.nwk_cipher = Aes128::new(&self.config.network_key);
        if !keep_prev_key {
            self.clear_previous_network_key();
        }
        self.pending_tclk_keys.clear();
        self.immediate_tx.clear();
        self.pending_join_timeouts.clear();
        self.pending_tclk_cmd_retries.clear();
        self.pending_tunnel_retries.clear();
        self.pending_direct_followups.clear();
        self.pending_aps_enc_acks.clear();
        self.pending_link_status_chunks.clear();
        self.pending_passive_acks.clear();
        self.delayed_broadcast_relays.clear();
        self.passively_seeded_neighbors.clear();
        self.last_confirm_keys.clear();
        if let Some(slots) = self.aps_frag_slots.as_deref_mut() {
            for slot in slots.iter_mut() {
                slot.clear();
            }
        }
        self.child_keepalive_received.clear();
        self.source_routes.clear();
        self.restored_routes_need_rebase = false;
        if !same_network {
            self.devices.clear();
            self.short_to_ieee.clear();
            self.prev_nwk_incoming_fc.clear();
            self.addr_table_dirty = true;
            self.neighbors = crate::nwk::NeighborTable::new();
            self.neighbor_link_costs.clear();
            self.sleepy_neighbors.clear();
            self.no_ack_streak.clear();
            self.end_device_children.clear();
            self.current_end_device_children = 0;
            self.end_device_timeouts.clear();
            self.aged_out_children.clear();
            self.aged_out_leave_last_us.clear();
            #[cfg(feature = "vendor-quirks")]
            self.recently_left_ieees.clear();
            self.install_code_keys.clear();
            #[cfg(feature = "vendor-quirks")]
            {
                self.battery_swap_fc_streak.clear();
                self.battery_swap_leave_last_us.clear();
                self.ed_last_valid_nwk_rx_us.clear();
                self.route_status_failover_last_us.clear();
            }
            self.addr_conflict_last_us.clear();
            self.unsecured_rejoin_last_us.clear();
            self.router_tc_rejoin_last_us.clear();
            self.req_key_last_us.clear();
            self.verify_key_fail_last_us.clear();
            self.update_device_join_last_us.clear();
            self.orphan_realign_last_us.clear();
            self.restored_children_need_rebase = false;
            self.next_child_aging_due_us = 0;
            self.indirect_tx_queue.clear();
            self.next_indirect_tx_expiry_us = u64::MAX;
            self.rejoin_poll_aliases.clear();
            self.pending_rejoin_sleepy.clear();
            self.pending_tc_rejoin_fc_reset.clear();
            self.expired_indirect_tx_confirms.clear();
            self.aps_tx_failures.clear();
            *self.aps_dup_table = crate::aps_zcl::ApsDupTable::new(crate::host::APS_DUP_TTL_US);
            #[cfg(feature = "green-power")]
            {
                self.gp_dup = None;
            }
            self.incoming_btt =
                crate::host::zigbee_pro_05_3474::ch3_nwk::broadcast::IncomingBtt::new();
            *self.route_discovery = crate::host::RouteDiscoveryTable::default();
            *self.shaper = crate::storm_shaper::HostShaper::new(*self.shaper.config());
        }
        for slot in self.tclk_cipher_cache.iter_mut() {
            *slot = None;
        }
        self.tclk_cipher_cache_next = 0;
        self.invalidate_export_order();

        let safe_nwk_fc = snap.outgoing_nwk_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP);
        let safe_aps_fc = snap.outgoing_aps_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP);
        self.nwk_frame_counter = self.nwk_frame_counter.max(safe_nwk_fc);
        self.aps_frame_counter = self.aps_frame_counter.max(safe_aps_fc);
    }

    fn restore_snapshot_device(&mut self, dev: &DeviceSnapshotEntry, ts_us: u64) {
        if !self.devices.contains_key(&dev.ieee_addr) && self.devices.len() >= MAX_DEVICES {
            return;
        }
        let has_valid_short = dev.short_addr != COORDINATOR_SHORT_ADDR && dev.short_addr < 0xFFF8;
        if has_valid_short {
            self.bind_short_to_ieee_inner(dev.short_addr, dev.ieee_addr, true, false);
        }
        let dev_has_nwk_fc = dev.has_nwk_fc || dev.incoming_nwk_fc > 0;
        let dev_has_aps_fc = dev.has_aps_fc || dev.incoming_aps_fc > 0;
        if dev_has_nwk_fc || dev_has_aps_fc || dev.link_key.is_some() || has_valid_short {
            let rec = self.ensure_trusted_device_entry_mut(dev.ieee_addr);
            if dev_has_nwk_fc && (!rec.has_nwk_fc() || dev.incoming_nwk_fc > rec.incoming_nwk_fc) {
                rec.incoming_nwk_fc = dev.incoming_nwk_fc;
                rec.flags |= DEV_FLAG_HAS_NWK_FC;
            }
            if dev_has_nwk_fc || has_valid_short {
                rec.flags |= DEV_FLAG_SENT_EXT_NONCE;
            }
            if dev_has_aps_fc && (!rec.has_aps_fc() || dev.incoming_aps_fc > rec.incoming_aps_fc) {
                rec.incoming_aps_fc = dev.incoming_aps_fc;
                rec.flags |= DEV_FLAG_HAS_APS_FC;
            }
            if let Some(key) = dev.link_key {
                if let Some(ref mut old) = rec.link_key {
                    old.zeroize();
                }
                rec.link_key = Some(key);
            }
        }
        if dev.is_end_device && has_valid_short {
            self.add_end_device_child(dev.ieee_addr);
            self.child_keepalive_received.remove(&dev.ieee_addr);
            #[cfg(feature = "vendor-quirks")]
            self.ed_last_valid_nwk_rx_us.remove(&dev.ieee_addr);
            self.source_routes.remove(dev.short_addr);
            self.set_neighbor_rx_on_when_idle(dev.short_addr, dev.rx_on_when_idle);
            if self
                .neighbors
                .get(dev.short_addr)
                .is_none_or(|n| n.device_type != DeviceType::EndDevice)
            {
                self.upsert_neighbor(NeighborEntry {
                    short_addr: dev.short_addr,
                    ext_addr: Some(dev.ieee_addr),
                    device_type: DeviceType::EndDevice,
                    incoming_cost: 1,
                    outgoing_cost: 1,
                    age: 0,
                    lqi: 255,
                    last_seen_us: ts_us,
                });
            }
            self.restored_children_need_rebase = true;
            if let Some(idx) = dev.end_device_timeout_idx {
                self.end_device_timeouts.insert(dev.short_addr, idx);
            }
        }
    }

    fn restore_snapshot_source_route(&mut self, dst_addr: u16, relays: &[u16], ts_us: u64) {
        if !is_valid_source_route(dst_addr, relays) {
            return;
        }
        if self.is_direct_ed_short(dst_addr) {
            return;
        }
        self.source_routes.insert_slice(dst_addr, relays, ts_us);
        self.restored_routes_need_rebase = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::ZigbeeHostConfig;

    const PAN_ID: u16 = 0x1A62;
    const COORD_IEEE: u64 = 0x0012_4B00_1234_5678;
    const KEY_0: [u8; 16] = [0x11u8; 16];
    const KEY_1: [u8; 16] = [0x22u8; 16];

    #[test]
    fn restore_snapshot_preserves_prev_network_key_for_same_network_and_active_key() {
        let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_1, 15);
        cfg.network_key_seq_num = 1;
        let mut host = ZigbeeHost::new(cfg);
        let snap = host.export_snapshot();

        host.set_previous_network_key(0, KEY_0);
        assert!(host.prev_network_key.is_some());

        host.restore_snapshot(&snap);

        let (prev_seq, prev_key, _) = host
            .prev_network_key
            .as_deref()
            .expect("prev_network_key must survive same-network/same-key restore_snapshot");
        assert_eq!(*prev_seq, 0);
        assert_eq!(**prev_key, KEY_0);
    }

    #[test]
    fn restore_snapshot_clears_prev_network_key_when_active_key_seq_or_network_differs() {
        let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_0, 15);
        cfg.network_key_seq_num = 0;
        let mut host = ZigbeeHost::new(cfg);
        let snap_k0 = host.export_snapshot();

        // Rotate K0 -> K1 (prev = K0, seq 0), then restore snap_k0 (different active key).
        host.rotate_network_key(KEY_1, 1).unwrap();
        assert!(host.prev_network_key.is_some());
        host.restore_snapshot(&snap_k0);
        assert!(
            host.prev_network_key.is_none(),
            "restore_snapshot with different active key must clear prev_network_key"
        );

        // Same active key, but snapshot has different PAN ID -> must clear prev_network_key.
        let mut cfg1 = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_1, 15);
        cfg1.network_key_seq_num = 1;
        let mut host2 = ZigbeeHost::new(cfg1);
        let mut snap_other_pan = host2.export_snapshot();
        snap_other_pan.pan_id = PAN_ID.wrapping_add(1);
        host2.set_previous_network_key(0, KEY_0);
        host2.restore_snapshot(&snap_other_pan);
        assert!(
            host2.prev_network_key.is_none(),
            "restore_snapshot with different PAN ID must clear prev_network_key"
        );

        // Same network & key, but snapshot seq collides with prev_seq -> must clear prev_network_key.
        let mut cfg2 = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_1, 15);
        cfg2.network_key_seq_num = 1;
        let mut host3 = ZigbeeHost::new(cfg2);
        let mut snap_same_seq = host3.export_snapshot();
        snap_same_seq.network_key_seq_num = 0;
        host3.set_previous_network_key(0, KEY_0);
        host3.restore_snapshot(&snap_same_seq);
        assert!(
            host3.prev_network_key.is_none(),
            "restore_snapshot whose seq matches prev_seq must clear prev_network_key"
        );
    }

    #[test]
    fn restore_snapshot_clears_pending_followups_aps_enc_acks_and_link_status_chunks() {
        let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_0, 15);
        let mut host = ZigbeeHost::new(cfg);
        let snap = host.export_snapshot();

        host.enqueue_pending_direct_followup(0x1122_3344_5566_7788, alloc::vec![0xAA, 0xBB], 1_000);
        host.record_pending_aps_enc_ack(
            0x1234,
            7,
            0x0006,
            1,
            2,
            false,
            30,
            alloc::vec![0xCC, 0xDD],
            1_000,
        );
        host.pending_link_status_chunks
            .push(alloc::vec![crate::nwk::NWK_CMD_LINK_STATUS, 0x20]);

        assert!(!host.pending_direct_followups.is_empty());
        assert!(!host.pending_aps_enc_acks.is_empty());
        assert!(!host.pending_link_status_chunks.is_empty());

        host.restore_snapshot(&snap);

        assert!(
            host.pending_direct_followups.is_empty(),
            "restore_snapshot must clear pending_direct_followups"
        );
        assert!(
            host.pending_aps_enc_acks.is_empty(),
            "restore_snapshot must clear pending_aps_enc_acks"
        );
        assert!(
            host.pending_link_status_chunks.is_empty(),
            "restore_snapshot must clear pending_link_status_chunks"
        );
    }

    #[test]
    fn export_and_restore_snapshot_preserves_source_routes_and_direct_routers_with_rebase() {
        let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_0, 15);
        let mut host = ZigbeeHost::new(cfg.clone());
        host.import_backup_device(0x3CF5, 0x0017_8801_0DC9_6052, None);
        host.import_backup_device(0x1059, 0x60B6_47FF_FE26_6E91, None);
        host.import_backup_device(0x2222, 0x0015_8D00_0000_2222, None);
        host.import_backup_device(0x3333, 0x0015_8D00_0000_3333, None);
        assert!(host.mark_backup_end_device(0x2222, false));

        // 1. Multi-hop source route for 0x3CF5 via 0x1680.
        host.seed_source_route(0x3CF5, &[0x1680], 10_000);
        // 2. Symmetric 1-hop direct router 0x1059 (no explicit Route Record).
        host.upsert_neighbor(NeighborEntry {
            short_addr: 0x1059,
            ext_addr: Some(0x60B6_47FF_FE26_6E91),
            device_type: DeviceType::Router,
            incoming_cost: 2,
            outgoing_cost: 2,
            age: 0,
            lqi: 130,
            last_seen_us: 10_000,
        });
        // 3. Asymmetric 1-hop router 0x3333 (outgoing_cost == 0) must NOT be persisted as 0-hop.
        host.upsert_neighbor(NeighborEntry {
            short_addr: 0x3333,
            ext_addr: Some(0x0015_8D00_0000_3333),
            device_type: DeviceType::Router,
            incoming_cost: 2,
            outgoing_cost: 0,
            age: 0,
            lqi: 100,
            last_seen_us: 10_000,
        });

        assert!(host.has_persistable_routes());
        let snap = host.export_snapshot();
        assert_eq!(snap.source_routes.len(), 2);
        assert_eq!(snap.source_routes[0].dst_addr, 0x1059);
        assert!(snap.source_routes[0].relays.is_empty());
        assert_eq!(snap.source_routes[1].dst_addr, 0x3CF5);
        assert_eq!(snap.source_routes[1].relays.as_slice(), &[0x1680]);

        // Restore into a fresh host whose clock is 0, then advance clock past 30-min route TTL
        // (simulating long-uptime ESP32-S3 soft reset).
        let mut restored = ZigbeeHost::new(cfg);
        restored.restore_snapshot(&snap);
        let long_uptime_us = 3_600_000_000u64; // 60 minutes > SOURCE_ROUTE_MAX_AGE_US (30 min)
        restored.sync_clock(long_uptime_us);
        let _ = restored.tick_link_status(long_uptime_us);

        let sr_direct = restored
            .source_routes()
            .get(0x1059)
            .expect("0-hop direct router route must survive restore + clock rebase");
        assert!(sr_direct.relays.is_empty());
        assert_eq!(
            restored.source_routes().get_relays(0x3CF5),
            Some(&[0x1680][..]),
            "multi-hop source route must survive restore + clock rebase"
        );
        assert!(
            restored.source_routes().get(0x2222).is_none(),
            "direct end-device child must not be placed in source_routes"
        );
        assert!(
            restored.source_routes().get(0x3333).is_none(),
            "asymmetric router must not be persisted as a 0-hop route"
        );
    }

    #[test]
    fn tick_rebases_restored_routes_without_sync_clock_and_preserves_new_route_timestamps() {
        let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_0, 15);
        let mut host = ZigbeeHost::new(cfg.clone());
        host.seed_source_route(0x3CF5, &[0x1680], 10_000);
        let snap = host.export_snapshot();

        // Restore into a fresh host and drive it directly via `tick(now_us)` without `sync_clock`.
        let mut restored = ZigbeeHost::new(cfg);
        restored.set_periodic_link_status(true);
        restored.restore_snapshot(&snap);
        let long_uptime_us = 3_600_000_000u64; // 60 min > SOURCE_ROUTE_MAX_AGE_US
        let _ = restored.tick(long_uptime_us);

        let entry = restored
            .source_routes()
            .get(0x3CF5)
            .expect("restored route must be rebased by tick() before tick_link_status()");
        assert_eq!(entry.relays.as_slice(), &[0x1680]);
        assert_eq!(entry.updated_us, long_uptime_us);
        assert!(
            !restored.restored_routes_need_rebase,
            "tick() must clear restored_routes_need_rebase"
        );

        // A newly learned route must NOT have its timestamp overwritten by later sync_clock/tick.
        let t_new = long_uptime_us + 10_000_000;
        restored.seed_source_route(0x4001, &[0x1680], t_new);
        restored.sync_clock(t_new + 50_000_000);
        let _ = restored.tick(t_new + 60_000_000);
        assert_eq!(
            restored.source_routes().get(0x4001).unwrap().updated_us,
            t_new,
            "newly learned route timestamp must not be overwritten after initial rebase"
        );
    }

    #[test]
    fn export_snapshot_skips_expired_source_routes() {
        let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_0, 15);
        let mut host = ZigbeeHost::new(cfg);
        host.seed_source_route(0x3CF5, &[0x1680], 10_000);
        host.seed_source_route(0x4001, &[0x1680], 10_000 + SOURCE_ROUTE_MAX_AGE_US);
        // Advance clock past 0x3CF5's TTL without running tick_link_status.
        host.sync_clock(10_000 + SOURCE_ROUTE_MAX_AGE_US + 1);

        let snap = host.export_snapshot();
        assert_eq!(snap.source_routes.len(), 1);
        assert_eq!(snap.source_routes[0].dst_addr, 0x4001);
        assert_eq!(snap.source_routes[0].relays.as_slice(), &[0x1680]);
    }

    #[test]
    fn seed_source_route_rejects_invalid_routes() {
        let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_0, 15);
        let mut host = ZigbeeHost::new(cfg);
        // Invalid dst_addr
        host.seed_source_route(0x0000, &[], 1_000);
        host.seed_source_route(0xFFF8, &[], 1_000);
        // Invalid hops: coordinator, broadcast, self-loop, duplicate, > MAX_SOURCE_ROUTE_HOPS
        host.seed_source_route(0x1111, &[0x0000], 1_000);
        host.seed_source_route(0x1112, &[0xFFF8], 1_000);
        host.seed_source_route(0x1113, &[0x1113], 1_000);
        host.seed_source_route(0x1114, &[0x2001, 0x2001], 1_000);
        let too_long: Vec<u16> = (0x3001..=0x300D).collect();
        host.seed_source_route(0x1115, &too_long, 1_000);
        assert!(host.source_routes().is_empty());

        // Valid route still accepted.
        host.seed_source_route(0x3CF5, &[0x1680], 1_000);
        assert_eq!(host.source_routes().get_relays(0x3CF5), Some(&[0x1680][..]));
    }

    #[test]
    fn export_snapshot_exports_live_1hop_router_when_cached_route_expired() {
        let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_0, 15);
        let mut host = ZigbeeHost::new(cfg);
        let router = 0x1059u16;
        let router_ieee = 0x60B6_47FF_FE26_6E91u64;
        host.import_backup_device(router, router_ieee, None);
        // Seed a multi-hop cached route that will expire, while keeping router as a live
        // symmetric 1-hop neighbor.
        host.seed_source_route(router, &[0x1680], 10_000);
        host.upsert_neighbor(NeighborEntry {
            short_addr: router,
            ext_addr: Some(router_ieee),
            device_type: DeviceType::Router,
            incoming_cost: 2,
            outgoing_cost: 2,
            age: 0,
            lqi: 140,
            last_seen_us: 10_000 + SOURCE_ROUTE_MAX_AGE_US,
        });
        // Advance clock past the cached route's TTL without running tick_link_status.
        host.sync_clock(10_000 + SOURCE_ROUTE_MAX_AGE_US + 1);

        let snap = host.export_snapshot();
        assert_eq!(
            snap.source_routes.len(),
            1,
            "live symmetric 1-hop router whose cached source route expired must still be exported as a 0-hop route"
        );
        assert_eq!(snap.source_routes[0].dst_addr, router);
        assert!(snap.source_routes[0].relays.is_empty());
    }

    #[test]
    fn encode_snapshot_direct_and_streaming_match_legacy_byte_for_byte_with_devices_routes_and_gp()
    {
        use crate::persist::{decode_snapshot, encode_snapshot};

        let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_1, 20);
        cfg.extended_pan_id = 0xDEAD_BEEF_CAFE_0001;
        cfg.nwk_update_id = 3;
        cfg.network_key_seq_num = 2;
        let mut host = ZigbeeHost::new(cfg);
        host.nwk_frame_counter = 0x0001_2345;
        host.aps_frame_counter = 0x0000_6789;

        // 1. Router with custom TCLK + incoming NWK/APS FCs.
        host.import_backup_device_with_rx_fc(
            0x3CF5,
            0x0017_8801_0DC9_6052,
            Some([0x5A; 16]),
            Some(42),
        );
        host.restore_incoming_frame_counters(&[(0x0017_8801_0DC9_6052, 999)]);
        // 2. Direct router without custom TCLK.
        host.import_backup_device(0x1059, 0x60B6_47FF_FE26_6E91, None);
        // 3. Sleepy direct end-device child with custom TCLK + ED timeout index.
        host.import_backup_device_with_rx_fc(
            0x2222,
            0x0015_8D00_0000_2222,
            Some([0xA5; 16]),
            Some(7),
        );
        assert!(host.mark_backup_end_device(0x2222, false));
        host.end_device_timeouts.insert(0x2222, 8);
        // 4. Non-sleepy direct end-device child without link key.
        host.import_backup_device(0x2223, 0x0015_8D00_0000_2223, None);
        assert!(host.mark_backup_end_device(0x2223, true));
        // 5. Asymmetric router (must NOT be exported as 0-hop route).
        host.import_backup_device(0x3333, 0x0015_8D00_0000_3333, None);

        // Multi-hop primary source routes (including one that will expire) + direct symmetric routers.
        host.seed_source_route(0x3CF5, &[0x1680, 0x2001], 100_000);
        host.seed_source_route(0x4C64, &[0x83D1], 100_000);
        host.seed_source_route(0x0500, &[0x1680], 10); // will expire once clock advances
        host.upsert_neighbor(NeighborEntry {
            short_addr: 0x1059,
            ext_addr: Some(0x60B6_47FF_FE26_6E91),
            device_type: DeviceType::Router,
            incoming_cost: 2,
            outgoing_cost: 2,
            age: 0,
            lqi: 130,
            last_seen_us: 100_000,
        });
        host.upsert_neighbor(NeighborEntry {
            short_addr: 0x4000,
            ext_addr: None,
            device_type: DeviceType::Router,
            incoming_cost: 1,
            outgoing_cost: 1,
            age: 0,
            lqi: 160,
            last_seen_us: 100_000,
        });
        host.upsert_neighbor(NeighborEntry {
            short_addr: 0x3333,
            ext_addr: Some(0x0015_8D00_0000_3333),
            device_type: DeviceType::Router,
            incoming_cost: 2,
            outgoing_cost: 0,
            age: 0,
            lqi: 100,
            last_seen_us: 100_000,
        });
        host.sync_clock(10 + SOURCE_ROUTE_MAX_AGE_US + 1);

        // Plain host snapshot (no GP entries): byte-for-byte parity.
        let legacy_snap = host.export_snapshot();
        let legacy_bytes = encode_snapshot(&legacy_snap);

        let mut direct_bytes = alloc::vec![0xFF; 128]; // pre-filled to verify clear()
        host.encode_snapshot_direct(&mut direct_bytes);
        assert_eq!(direct_bytes.len(), host.snapshot_encoded_len_direct());
        assert_eq!(
            direct_bytes, legacy_bytes,
            "encode_snapshot_direct must match encode_snapshot(&export_snapshot()) byte-for-byte"
        );

        let mut streamed_bytes = Vec::new();
        host.encode_snapshot_streaming(|chunk| streamed_bytes.extend_from_slice(chunk));
        assert_eq!(
            streamed_bytes, legacy_bytes,
            "encode_snapshot_streaming must match encode_snapshot(&export_snapshot()) byte-for-byte"
        );

        // With GP keys & GP replay entries (all optional field combinations): byte-for-byte parity.
        let gp_keys = alloc::vec![
            GpKeySnapshotEntry {
                app_id: 0x00,
                device_id: 0x0102_0304,
                endpoint: 0,
                key: [0x11; 16],
                last_fc: None,
                sec_key_type: 0,
            },
            GpKeySnapshotEntry {
                app_id: 0x02,
                device_id: 0x0015_8D00_0102_0304,
                endpoint: 2,
                key: [0x22; 16],
                last_fc: Some(0xDEAD_BEEF),
                sec_key_type: 7,
            },
            GpKeySnapshotEntry {
                app_id: 0x02,
                device_id: 0x0015_8D00_0506_0708,
                endpoint: 3,
                key: [0x33; 16],
                last_fc: None,
                sec_key_type: 0,
            },
        ];
        let gp_replay = alloc::vec![
            GpReplaySnapshotEntry {
                app_id: 0x00,
                device_id: 0x0102_0304,
                endpoint: 0,
                last_fc: 77,
            },
            GpReplaySnapshotEntry {
                app_id: 0x02,
                device_id: 0x0015_8D00_0102_0304,
                endpoint: 2,
                last_fc: 0xDEAD_BEEF,
            },
        ];

        let mut legacy_gp_snap = legacy_snap;
        legacy_gp_snap.gp_keys = gp_keys.clone();
        legacy_gp_snap.gp_replay = gp_replay.clone();
        let legacy_gp_bytes = encode_snapshot(&legacy_gp_snap);

        let mut direct_gp_bytes = Vec::new();
        host.encode_snapshot_direct_with_gp(&gp_keys, &gp_replay, &mut direct_gp_bytes);
        assert_eq!(
            direct_gp_bytes, legacy_gp_bytes,
            "encode_snapshot_direct_with_gp must match encode_snapshot byte-for-byte"
        );
        assert_eq!(decode_snapshot(&direct_gp_bytes).unwrap(), legacy_gp_snap);
    }

    #[test]
    fn import_snapshot_bytes_roundtrip_parity_with_devices_keys_routes_and_gp() {
        use crate::persist::decode_snapshot;

        let mut src_cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_1, 15);
        src_cfg.extended_pan_id = 0x1122_3344_5566_7788;
        src_cfg.nwk_update_id = 4;
        src_cfg.network_key_seq_num = 1;
        let mut src = ZigbeeHost::new(src_cfg);
        src.nwk_frame_counter = 5_000;
        src.aps_frame_counter = 900;

        src.import_backup_device_with_rx_fc(
            0x3CF5,
            0x0017_8801_0DC9_6052,
            Some([0x77; 16]),
            Some(33),
        );
        src.restore_incoming_frame_counters(&[(0x0017_8801_0DC9_6052, 888)]);
        src.import_backup_device(0x2222, 0x0015_8D00_0000_2222, Some([0x88; 16]));
        assert!(src.mark_backup_end_device(0x2222, false));
        src.end_device_timeouts.insert(0x2222, 6);
        src.seed_source_route(0x3CF5, &[0x1680], 10_000);
        src.upsert_neighbor(NeighborEntry {
            short_addr: 0x1059,
            ext_addr: Some(0x60B6_47FF_FE26_6E91),
            device_type: DeviceType::Router,
            incoming_cost: 2,
            outgoing_cost: 2,
            age: 0,
            lqi: 130,
            last_seen_us: 10_000,
        });

        let gp_keys = alloc::vec![GpKeySnapshotEntry {
            app_id: 0x02,
            device_id: 0x0015_8D00_AAAA_BBBB,
            endpoint: 4,
            key: [0xCD; 16],
            last_fc: Some(1234),
            sec_key_type: 4,
        }];
        let gp_replay = alloc::vec![GpReplaySnapshotEntry {
            app_id: 0x02,
            device_id: 0x0015_8D00_AAAA_BBBB,
            endpoint: 4,
            last_fc: 1234,
        }];

        let mut blob = Vec::new();
        src.encode_snapshot_direct_with_gp(&gp_keys, &gp_replay, &mut blob);

        // Restore via legacy decode_snapshot + restore_snapshot.
        let fresh_cfg = ZigbeeHostConfig::new(0x0001, 0x0000_0000_0000_0001, KEY_0, 11);
        let mut legacy_dst = ZigbeeHost::new(fresh_cfg.clone());
        let decoded = decode_snapshot(&blob).unwrap();
        legacy_dst.restore_snapshot(&decoded);

        // Restore via zero-intermediate-struct import_snapshot_bytes_with_gp.
        let mut direct_dst = ZigbeeHost::new(fresh_cfg);
        let mut got_gp_keys = Vec::new();
        let mut got_gp_replay = Vec::new();
        direct_dst
            .import_snapshot_bytes_with_gp(
                &blob,
                0,
                |k| got_gp_keys.push(k),
                |r| got_gp_replay.push(r),
            )
            .expect("import_snapshot_bytes_with_gp must succeed");

        assert_eq!(got_gp_keys, gp_keys);
        assert_eq!(got_gp_replay, gp_replay);
        assert_eq!(
            direct_dst.export_snapshot(),
            legacy_dst.export_snapshot(),
            "import_snapshot_bytes_with_gp must produce identical coordinator state to decode+restore"
        );
        assert_eq!(
            direct_dst.nwk_frame_counter,
            5_000 + SNAPSHOT_FC_SAFETY_JUMP
        );
        assert_eq!(direct_dst.aps_frame_counter, 900 + SNAPSHOT_FC_SAFETY_JUMP);
        assert!(direct_dst.is_direct_end_device_child(0x0015_8D00_0000_2222));
        assert_eq!(
            direct_dst.source_routes().get_relays(0x3CF5),
            Some(&[0x1680][..])
        );
        assert!(direct_dst.source_routes().get(0x1059).is_some());

        // Plain import_snapshot_bytes also works and rebases routes on later tick.
        let mut plain_dst = ZigbeeHost::new(ZigbeeHostConfig::new(0x0001, 1, KEY_0, 11));
        plain_dst
            .import_snapshot_bytes(&blob, 50_000)
            .expect("import_snapshot_bytes must succeed");
        let long_uptime_us = 3_600_000_000u64;
        let _ = plain_dst.tick(long_uptime_us);
        assert_eq!(
            plain_dst.source_routes().get_relays(0x3CF5),
            Some(&[0x1680][..])
        );
    }

    #[test]
    fn import_snapshot_bytes_rejects_corrupt_blobs_atomically() {
        let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_0, 15));
        host.import_backup_device(0x1234, 0x0015_8D00_0000_1234, Some([0x44; 16]));
        let before = host.export_snapshot();

        let mut valid_blob = Vec::new();
        let mut other = ZigbeeHost::new(ZigbeeHostConfig::new(0x2222, COORD_IEEE + 1, KEY_1, 20));
        other.import_backup_device(0x5678, 0x0015_8D00_0000_5678, None);
        other.encode_snapshot_direct(&mut valid_blob);

        // 1. Corrupted CRC-32 byte.
        let mut bad_crc = valid_blob.clone();
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 0x01;
        assert_eq!(
            host.import_snapshot_bytes(&bad_crc, 0),
            Err(NvError::BackendError)
        );
        assert_eq!(host.export_snapshot(), before);

        // 2. Bad magic.
        let mut bad_magic = valid_blob.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            host.import_snapshot_bytes(&bad_magic, 0),
            Err(NvError::BackendError)
        );
        assert_eq!(host.export_snapshot(), before);

        // 3. Truncated blob.
        assert_eq!(
            host.import_snapshot_bytes(&valid_blob[..valid_blob.len() - 5], 0),
            Err(NvError::BackendError)
        );
        assert_eq!(host.export_snapshot(), before);

        // 4. Unsupported version (version = 99).
        let mut bad_ver = valid_blob.clone();
        bad_ver[4..6].copy_from_slice(&99u16.to_le_bytes());
        assert_eq!(
            host.import_snapshot_bytes(&bad_ver, 0),
            Err(NvError::BackendError)
        );
        assert_eq!(host.export_snapshot(), before);
    }

    #[test]
    fn restore_snapshot_invalidates_cached_export_order_for_link_keys() {
        let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, KEY_0, 15);
        let dev_ieee = 0x0015_8D00_0000_7777;
        let tclk = [0xAB; 16];

        // Build a snapshot containing a device with a verified TCLK.
        let mut src = ZigbeeHost::new(cfg.clone());
        src.import_backup_device(0x1234, dev_ieee, Some(tclk));
        let snap = src.export_snapshot();
        let mut blob = Vec::new();
        src.encode_snapshot_direct(&mut blob);

        // Pre-populate destination with the same device (no TCLK) and warm the export cache.
        let mut dst = ZigbeeHost::new(cfg.clone());
        dst.import_backup_device(0x1234, dev_ieee, None);
        assert_eq!(dst.export_device_count(), 1);
        assert_eq!(dst.export_link_key_at(0), None);

        // restore_snapshot must invalidate the cached export order so export_link_key_at sees tclk.
        dst.restore_snapshot(&snap);
        assert_eq!(
            dst.export_link_key_at(0),
            Some(&tclk),
            "export_link_key_at must see newly restored TCLK after prior export call"
        );

        // Same check for import_snapshot_bytes.
        let mut dst2 = ZigbeeHost::new(cfg);
        dst2.import_backup_device(0x1234, dev_ieee, None);
        assert_eq!(dst2.export_link_key_at(0), None);
        dst2.import_snapshot_bytes(&blob, 0).unwrap();
        assert_eq!(
            dst2.export_link_key_at(0),
            Some(&tclk),
            "export_link_key_at must see TCLK restored via import_snapshot_bytes"
        );
    }

    #[test]
    fn tr_r1_restore_snapshot_clears_transient_and_different_network_tables() {
        let cfg_a = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, KEY_0, 15);
        let cfg_b = ZigbeeHostConfig::new(0x2B73, COORD_IEEE, KEY_1, 20);

        let mut host = ZigbeeHost::new(cfg_a.clone());
        let old_ieee = 0x0015_8D00_0000_AAAA;
        host.import_backup_device(0x1111, old_ieee, Some([0x11; 16]));
        host.add_end_device_child(old_ieee);
        host.sleepy_neighbors.insert(0x1111);
        host.end_device_timeouts.insert(0x1111, 8);
        host.passively_seeded_neighbors.insert(0x1111);
        host.upsert_neighbor(NeighborEntry {
            short_addr: 0x1111,
            ext_addr: Some(old_ieee),
            device_type: DeviceType::EndDevice,
            incoming_cost: 1,
            outgoing_cost: 1,
            age: 0,
            lqi: 200,
            last_seen_us: 1_000,
        });
        assert!(host.enqueue_indirect_tx_inner(old_ieee, alloc::vec![0x01, 0x02], 1_000, Some(7)));
        let nwk_hdr = crate::nwk::NwkHeader {
            frame_ctrl: crate::nwk::NwkFrameControl::data_secured(),
            dst_addr: 0xFFFC,
            src_addr: 0x1111,
            radius: 30,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        host.pending_passive_acks
            .push(crate::host::PendingBroadcastPassiveAck {
                nwk_hdr: nwk_hdr.clone(),
                nwk_payload: alloc::vec![0x01],
                expected_relayers: alloc::vec![0x1111],
                quorum_remaining: 1,
                retries_left: 1,
                next_retry_us: 50_000,
            });
        host.delayed_broadcast_relays
            .push(crate::host::DelayedBroadcastRelay {
                nwk_hdr,
                nwk_payload: alloc::vec![0x01],
                due_us: 50_000,
                passive_ack: false,
                expected_relayers: Vec::new(),
                quorum_remaining: 0,
            });

        // 1. Same-network restore clears pending_passive_acks, delayed_broadcast_relays,
        //    immediate_tx, and passively_seeded_neighbors while keeping existing network devices.
        host.push_immediate_tx_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(host.immediate_tx.len(), 1);
        let snap_same = host.export_snapshot();
        host.restore_snapshot(&snap_same);
        assert_eq!(host.immediate_tx.len(), 0);
        assert!(host.pending_passive_acks.is_empty());
        assert!(host.delayed_broadcast_relays.is_empty());
        assert!(host.passively_seeded_neighbors.is_empty());
        assert_eq!(host.ieee_to_short(old_ieee), Some(0x1111));

        // 2. Different-network restore clears all network-scoped device, neighbor, child,
        //    indirect-TX, dedup, and BTT tables before restoring the new snapshot.
        let mut host_b = ZigbeeHost::new(cfg_b);
        let new_ieee = 0x0015_8D00_0000_BBBB;
        host_b.import_backup_device(0x2222, new_ieee, Some([0x22; 16]));
        let snap_other = host_b.export_snapshot();

        host.passively_seeded_neighbors.insert(0x1111);
        host.restore_snapshot(&snap_other);
        assert!(host.passively_seeded_neighbors.is_empty());
        assert_eq!(host.ieee_to_short(old_ieee), None);
        assert_eq!(host.short_to_ieee(0x1111), None);
        assert!(host.neighbors.get(0x1111).is_none());
        assert!(host.end_device_children.is_empty());
        assert_eq!(host.current_end_device_children, 0);
        assert!(host.sleepy_neighbors.is_empty());
        assert!(host.end_device_timeouts.is_empty());
        assert!(host.indirect_tx_queue.is_empty());
        assert_eq!(host.next_indirect_tx_expiry_us, u64::MAX);
        assert_eq!(host.ieee_to_short(new_ieee), Some(0x2222));
    }
}
