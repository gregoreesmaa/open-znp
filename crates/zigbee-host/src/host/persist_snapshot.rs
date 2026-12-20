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
use crate::nwk::{DeviceType, NeighborEntry};
use crate::persist::{
    is_valid_source_route, CoordinatorSnapshot, DeviceSnapshotEntry, SourceRouteSnapshotEntry,
    MAX_SNAPSHOT_SOURCE_ROUTES,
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
        self.pending_join_timeouts.clear();
        self.pending_tclk_cmd_retries.clear();
        self.pending_tunnel_retries.clear();
        self.pending_direct_followups.clear();
        self.pending_aps_enc_acks.clear();
        self.pending_link_status_chunks.clear();
        self.last_confirm_keys.clear();
        if let Some(slots) = self.aps_frag_slots.as_deref_mut() {
            for slot in slots.iter_mut() {
                slot.clear();
            }
        }
        self.child_keepalive_received.clear();
        self.source_routes.clear();
        self.restored_routes_need_rebase = false;
        for slot in self.tclk_cipher_cache.iter_mut() {
            *slot = None;
        }
        self.tclk_cipher_cache_next = 0;

        let safe_nwk_fc = snap.outgoing_nwk_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP);
        let safe_aps_fc = snap.outgoing_aps_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP);
        self.nwk_frame_counter = self.nwk_frame_counter.max(safe_nwk_fc);
        self.aps_frame_counter = self.aps_frame_counter.max(safe_aps_fc);
        for dev in snap.devices.iter().take(MAX_DEVICES) {
            if !self.devices.contains_key(&dev.ieee_addr) && self.devices.len() >= MAX_DEVICES {
                continue;
            }
            let has_valid_short =
                dev.short_addr != COORDINATOR_SHORT_ADDR && dev.short_addr < 0xFFF8;
            if has_valid_short {
                self.bind_short_to_ieee_inner(dev.short_addr, dev.ieee_addr, true, false);
            }
            let dev_has_nwk_fc = dev.has_nwk_fc || dev.incoming_nwk_fc > 0;
            let dev_has_aps_fc = dev.has_aps_fc || dev.incoming_aps_fc > 0;
            if dev_has_nwk_fc || dev_has_aps_fc || dev.link_key.is_some() || has_valid_short {
                let rec = self.ensure_trusted_device_entry_mut(dev.ieee_addr);
                if dev_has_nwk_fc
                    && (!rec.has_nwk_fc() || dev.incoming_nwk_fc > rec.incoming_nwk_fc)
                {
                    rec.incoming_nwk_fc = dev.incoming_nwk_fc;
                    rec.flags |= DEV_FLAG_HAS_NWK_FC;
                }
                if dev_has_nwk_fc || has_valid_short {
                    rec.flags |= DEV_FLAG_SENT_EXT_NONCE;
                }
                if dev_has_aps_fc
                    && (!rec.has_aps_fc() || dev.incoming_aps_fc > rec.incoming_aps_fc)
                {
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
                        last_seen_us: self.last_tick_us,
                    });
                }
                self.restored_children_need_rebase = true;
                if let Some(idx) = dev.end_device_timeout_idx {
                    self.end_device_timeouts.insert(dev.short_addr, idx);
                }
            }
        }
        for sr in snap.source_routes.iter().take(MAX_SNAPSHOT_SOURCE_ROUTES) {
            if !is_valid_source_route(sr.dst_addr, &sr.relays) {
                continue;
            }
            let is_direct_ed = self
                .short_to_ieee
                .get(&sr.dst_addr)
                .is_some_and(|ieee| self.end_device_children.contains(ieee));
            if is_direct_ed {
                continue;
            }
            self.source_routes
                .insert_slice(sr.dst_addr, &sr.relays, self.last_tick_us);
            self.restored_routes_need_rebase = true;
        }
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
}
