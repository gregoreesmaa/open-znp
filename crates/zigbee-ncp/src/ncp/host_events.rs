// SPDX-License-Identifier: MIT OR Apache-2.0

//! `HostEvent` -> ZNP AREQ translation and device/group table synchronization helpers.

use alloc::vec::Vec;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
use zigbee_host::security::ZIGBEE_ALLIANCE_09_KEY;
use zigbee_host::{
    HostEvent, RxApsMeta, UpdateDeviceStatus, ZigbeeHost, MAC_ASSOC_STATUS_SUCCESS,
    NWK_CMD_ROUTE_RECORD, NWK_CMD_ROUTE_REPLY,
};
use zigbee_znp::{NvStore, ZnpStatus};

use super::{SmallMap, ZigbeeNcp, COORD_SHORT_ADDR, MAX_GROUPS};
use crate::zstack_mt_swra198::mt_af::emit_af_incoming_into;
use crate::zstack_mt_swra198::mt_zdo::emit_zdo_incoming_rsp_into;

impl<N: NvStore> ZigbeeNcp<N> {
    /// Register a Zigbee group and its member short addresses for onboard
    /// `StormShaper` ZCL On/Off, Level & Color groupcast coalescing.
    pub fn register_group(&mut self, group_id: u16, members: impl IntoIterator<Item = u16>) {
        register_group_in(
            &mut self.group_members,
            &self.non_ep1_group_members,
            self.non_ep1_overflowed,
            self.host.as_deref_mut(),
            group_id,
            members,
        );
        if let Some(host) = self.host.as_ref() {
            if let Some(list) = self.group_members.get(&group_id) {
                for &m in list {
                    if let Some(ieee) = host.short_to_ieee(m) {
                        self.group_member_ieee.insert(m, ieee);
                    }
                }
            }
        }
    }

    pub(crate) fn remove_from_all_groups(&mut self, member: u16) {
        self.group_member_ieee.remove(&member);
        remove_from_all_groups_in(
            &mut self.group_members,
            &mut self.non_ep1_group_members,
            self.host.as_deref_mut(),
            member,
        );
    }

    // -----------------------------------------------------------------------
    // HostEvent -> ZNP AREQ translation
    // -----------------------------------------------------------------------

    pub(super) fn handle_host_event(
        &mut self,
        event: &HostEvent,
        now_us: u64,
        link_quality: u8,
        rx_rssi: Option<i8>,
        aps_meta: Option<RxApsMeta>,
    ) {
        match event {
            HostEvent::AssociationResponded {
                device_ieee,
                assigned_short,
                status,
            } => {
                if *status == MAC_ASSOC_STATUS_SUCCESS {
                    self.remove_from_all_groups(*assigned_short);
                    // Defense-in-depth: never send Transport-Key encrypted with the default
                    // ZigBeeAlliance09 key when bdbJoinUsesInstallCodeKey is active.
                    let refused_missing_ic = self.host.as_ref().is_some_and(|host| {
                        host.join_uses_install_code_key()
                            && bool::from(
                                host.device_link_key(*device_ieee)
                                    .ct_eq(&ZIGBEE_ALLIANCE_09_KEY),
                            )
                    });
                    if !refused_missing_ic && !self.check_or_retry_fc_persist_blocked(now_us) {
                        // Send APS-encrypted Transport-Key using a synchronized APS frame counter
                        // allocated directly from ZigbeeHost so CCM* nonces never collide, and
                        // queue it behind Association Response in indirect_tx_queue.
                        if let Some(aps_fc) = self.alloc_host_aps_fc() {
                            if let Some(host) = self.host.as_mut() {
                                let tc_key =
                                    Zeroizing::new(host.initial_join_link_key(*device_ieee));
                                if let Ok(tk) = host.build_transport_key_spinel(
                                    *assigned_short,
                                    *device_ieee,
                                    aps_fc,
                                    &tc_key,
                                ) {
                                    host.enqueue_assoc_transport_key_for_ieee(
                                        *device_ieee,
                                        *assigned_short,
                                        tk,
                                        now_us,
                                    );
                                }
                            }
                        }
                    }
                    self.push_zdo_tc_dev_ind(
                        *assigned_short,
                        device_ieee.to_le_bytes(),
                        COORD_SHORT_ADDR,
                    );
                    if let Some(host) = self.host.as_mut() {
                        let _ = host.take_addr_table_dirty();
                    }
                    self.save_snapshot_ota(now_us);
                }
            }
            HostEvent::RejoinResponded {
                device_ieee,
                assigned_short,
                status,
                secured,
            } => {
                if *status == MAC_ASSOC_STATUS_SUCCESS && *secured {
                    self.push_zdo_tc_dev_ind(
                        *assigned_short,
                        device_ieee.to_le_bytes(),
                        COORD_SHORT_ADDR,
                    );
                    if self
                        .host
                        .as_deref_mut()
                        .is_some_and(ZigbeeHost::take_addr_table_dirty)
                    {
                        self.prune_stale_assoc_and_groups();
                        self.save_snapshot_ota(now_us);
                    }
                } else if *status == MAC_ASSOC_STATUS_SUCCESS
                    && self
                        .host
                        .as_ref()
                        .is_some_and(|h| h.short_to_ieee(*assigned_short) == Some(*device_ieee))
                {
                    self.register_device_addr_synced(device_ieee.to_le_bytes(), *assigned_short);
                }
            }
            HostEvent::UpdateDevice { parent_short, cmd } => {
                if cmd.status != UpdateDeviceStatus::DeviceLeft {
                    if cmd.status == UpdateDeviceStatus::StandardUnsecuredJoin
                        && !self
                            .host
                            .as_ref()
                            .is_some_and(|h| h.has_verified_tclk(cmd.device_ieee))
                    {
                        self.remove_from_all_groups(cmd.device_short);
                    }
                    if self
                        .host
                        .as_ref()
                        .is_some_and(|h| h.short_to_ieee(cmd.device_short) == Some(cmd.device_ieee))
                    {
                        self.push_zdo_tc_dev_ind(
                            cmd.device_short,
                            cmd.device_ieee.to_le_bytes(),
                            *parent_short,
                        );
                    }
                    if self
                        .host
                        .as_deref_mut()
                        .is_some_and(ZigbeeHost::take_addr_table_dirty)
                    {
                        self.prune_stale_assoc_and_groups();
                        self.save_snapshot_ota(now_us);
                    }
                } else {
                    self.remove_device_on_leave(cmd.device_short, cmd.device_ieee);
                }
            }
            HostEvent::ApsAck {
                src_addr,
                aps_counter,
                matched_in_flight,
            } => {
                if *matched_in_flight {
                    self.resolve_pending_af_confirms(
                        *src_addr,
                        *aps_counter,
                        ZnpStatus::Success.as_u8(),
                    );
                } else {
                    // Intermediate APS fragment block ACKs emit `matched_in_flight = false`
                    // while the multi-block transfer is still progressing; refresh `enqueued_at_us`
                    // so healthy multi-block transfers do not hit the 15 s wall-clock timeout.
                    self.refresh_pending_af_confirms(*src_addr, *aps_counter, now_us);
                }
            }
            HostEvent::DeviceAnnounced(annce) => {
                if self
                    .host
                    .as_ref()
                    .is_some_and(|h| h.short_to_ieee(annce.nwk_addr) == Some(annce.ieee_addr))
                {
                    self.emit_zdo_device_announced(annce, now_us);
                }
            }
            HostEvent::ZdoRequestReplied {
                src_addr,
                cluster_id,
                tsn,
            } => {
                self.emit_zdo_request_cb_incoming(*src_addr, *cluster_id, *tsn, aps_meta.as_ref());
            }
            HostEvent::DeviceLeft {
                short_addr,
                ieee,
                rejoin,
            } => {
                self.emit_zdo_leave_ind(*short_addr, *ieee, *rejoin, now_us);
            }
            HostEvent::TclkVerified { device_ieee } => {
                if self
                    .host
                    .as_deref_mut()
                    .is_some_and(ZigbeeHost::take_addr_table_dirty)
                {
                    self.prune_stale_assoc_and_groups();
                    if let Some(new_short) = self
                        .host
                        .as_ref()
                        .and_then(|h| h.ieee_to_short(*device_ieee))
                    {
                        if !self.server.assoc_devices().contains(&new_short) {
                            let parent_short = self
                                .host
                                .as_ref()
                                .and_then(|h| {
                                    h.source_routes()
                                        .get_relays(new_short)
                                        .and_then(|r| r.first().copied())
                                })
                                .unwrap_or(COORD_SHORT_ADDR);
                            self.push_zdo_tc_dev_ind(
                                new_short,
                                device_ieee.to_le_bytes(),
                                parent_short,
                            );
                        }
                    }
                    self.save_snapshot_now(now_us);
                }
            }
            HostEvent::NwkCommand { src_addr, cmd_id } => {
                let emit_src_rtg = (*cmd_id == NWK_CMD_ROUTE_RECORD
                    && self
                        .host
                        .as_deref()
                        .is_some_and(ZigbeeHost::last_route_record_accepted))
                    || (*cmd_id == NWK_CMD_ROUTE_REPLY
                        && self
                            .host
                            .as_deref()
                            .is_some_and(|h| h.source_routes().get(*src_addr).is_some()));
                if emit_src_rtg {
                    self.emit_zdo_src_rtg_ind(*src_addr);
                }
            }
            HostEvent::ZclFrame {
                src_addr,
                src_ep,
                cluster_id,
                payload,
            } => {
                let payload_slice: &[u8] = if payload.is_empty() {
                    self.host
                        .as_deref()
                        .map_or(payload.as_slice(), ZigbeeHost::last_rx_zcl_payload)
                } else {
                    payload.as_slice()
                };
                if *src_ep == 0 {
                    emit_zdo_incoming_rsp_into(
                        &self.server,
                        &mut self.znp_tx,
                        *src_addr,
                        *cluster_id,
                        payload_slice,
                        aps_meta.as_ref(),
                    );
                } else {
                    emit_af_incoming_into(
                        &self.server,
                        &mut self.znp_tx,
                        *src_addr,
                        *src_ep,
                        *cluster_id,
                        payload_slice,
                        link_quality,
                        now_us,
                        aps_meta.as_ref(),
                    );
                }
            }
            HostEvent::InterPanFrame {
                src_pan_id,
                src_ieee,
                src_short,
                cluster_id,
                profile_id: _,
                group_id,
                was_broadcast,
                payload,
            } => {
                self.emit_af_interpan_incoming(
                    *src_pan_id,
                    *src_ieee,
                    *src_short,
                    *cluster_id,
                    *group_id,
                    *was_broadcast,
                    payload,
                    link_quality,
                    now_us,
                );
            }
            #[cfg(feature = "green-power")]
            HostEvent::GreenPowerFrame {
                seq_num,
                src_addr_mode,
                src_addr,
                gp_mpdu,
                ..
            } => {
                self.handle_green_power_rx_event(
                    *seq_num,
                    *src_addr_mode,
                    *src_addr,
                    gp_mpdu,
                    link_quality,
                    rx_rssi,
                    now_us,
                );
            }
            #[cfg(not(feature = "green-power"))]
            HostEvent::GreenPowerFrame { .. } => {
                let _ = rx_rssi;
            }
            HostEvent::Disassociated { short_addr, .. } => {
                if let Some(short) = *short_addr {
                    self.server.remove_assoc_short_addr(short);
                    self.assoc_device_ieee.remove(&short);
                    self.remove_from_all_groups(short);
                }
            }
            HostEvent::PanIdConflictReported {
                epid,
                conflicting_pan_ids,
                ..
            } => {
                let _ = self.handle_pan_id_conflict_reported(*epid, conflicting_pan_ids, now_us);
            }
            #[cfg(feature = "radio-spinel")]
            HostEvent::SpinelControl { .. } => {}
            HostEvent::BeaconRequestReplied { .. }
            | HostEvent::BeaconRequestThrottled
            | HostEvent::IndirectPoll { .. }
            | HostEvent::OrphanRealigned { .. }
            | HostEvent::DuplicateApsFrame { .. }
            | HostEvent::TclkRequested { .. }
            | HostEvent::TclkVerifyFailed { .. }
            | HostEvent::AttributeReports { .. }
            | HostEvent::ReadAttributesResponse { .. }
            | HostEvent::ApsFragmentReceived { .. }
            | HostEvent::IgnoredMacFrame(_) => {}
        }
    }

    /// Handle an authenticated `NWK_CMD_NETWORK_REPORT` (`0x09`) PAN ID conflict report
    /// (`05-3474-23` §3.4.9–§3.4.10, §3.6.7.2).
    ///
    /// Selects a fresh non-colliding 16-bit PAN ID in `0x0001..=0xFFFE`, increments
    /// `nwkUpdateId`, broadcasts `NWK_CMD_NETWORK_UPDATE` (`0x0A`, PAN ID update) under
    /// the **old** PAN ID, persists `nwkUpdateId` and snapshot state to NV, and arms a
    /// 9 s (`nwkNetworkBroadcastDeliveryTime`) deferred PAN ID switch in
    /// `self.pending_pan_id_switch` (with a 30 s storm rate-limit cooldown).
    #[cold]
    #[inline(never)]
    pub(crate) fn handle_pan_id_conflict_reported(
        &mut self,
        epid: u64,
        conflicting_pan_ids: &[u16],
        now_us: u64,
    ) -> Option<u16> {
        const NWK_PAN_ID_SWITCH_DELAY_US: u64 = 9_000_000;
        const PAN_ID_CONFLICT_COOLDOWN_US: u64 = 30_000_000;

        let (current_pan_id, current_update_id) = {
            let host = self.host.as_ref()?;
            let cfg = host.config();
            if epid != cfg.extended_pan_id {
                return None;
            }
            (cfg.pan_id, cfg.nwk_update_id)
        };
        if !conflicting_pan_ids.contains(&current_pan_id) {
            return None;
        }
        if self.pending_pan_id_switch.is_some() {
            return None;
        }
        if self
            .last_pan_id_conflict_us
            .is_some_and(|last| now_us.saturating_sub(last) < PAN_ID_CONFLICT_COOLDOWN_US)
        {
            return None;
        }
        if self.check_or_retry_fc_persist_blocked(now_us) {
            return None;
        }
        let interpan_off_channel = self
            .server
            .interpan_channel()
            .is_some_and(|ch| self.host.as_ref().is_none_or(|h| ch != h.config().channel));
        if interpan_off_channel {
            return None;
        }
        let new_pan_id = select_non_colliding_pan_id(
            current_pan_id,
            epid,
            current_update_id,
            now_us,
            conflicting_pan_ids,
        )?;
        let (upd_frame, new_update_id) = {
            let host = self.host.as_mut()?;
            let frame = host
                .build_network_update_pan_id_spinel(new_pan_id, now_us)
                .ok()?;
            (frame, host.config().nwk_update_id)
        };
        self.push_spinel_tx(&upd_frame);
        self.persist_nwk_update_fields(new_update_id, None, None);
        self.save_snapshot_now(now_us);
        self.last_pan_id_conflict_us = Some(now_us);
        self.pending_pan_id_switch = core::num::NonZeroU16::new(new_pan_id)
            .map(|p| (p, now_us.saturating_add(NWK_PAN_ID_SWITCH_DELAY_US)));
        Some(new_pan_id)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn remove_device_on_leave(&mut self, short_addr: u16, ieee: u64) {
        let matching_shorts: Vec<u16> = self
            .group_member_ieee
            .iter()
            .filter_map(|&(s, e)| (e == ieee).then_some(s))
            .collect();
        for old_short in matching_shorts {
            self.remove_from_all_groups(old_short);
            if self
                .host
                .as_ref()
                .is_none_or(|h| h.short_to_ieee(old_short).is_none_or(|e| e == ieee))
            {
                self.server.remove_assoc_short_addr(old_short);
                self.assoc_device_ieee.remove(&old_short);
            }
        }
        let host_allows = self
            .host
            .as_ref()
            .is_none_or(|h| h.short_to_ieee(short_addr).is_none_or(|e| e == ieee));
        let group_allows = self
            .group_member_ieee
            .get(&short_addr)
            .is_none_or(|&e| e == ieee);
        if host_allows && group_allows {
            self.remove_from_all_groups(short_addr);
            self.server.remove_assoc_short_addr(short_addr);
            self.assoc_device_ieee.remove(&short_addr);
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn prune_stale_assoc_and_groups(&mut self) {
        let invalidated = self.collect_and_prune_stale_assoc(None);
        for stale in invalidated {
            self.remove_from_all_groups(stale);
        }
    }

    #[cold]
    #[inline(never)]
    fn collect_and_prune_stale_assoc(&mut self, keep_short: Option<u16>) -> Vec<u16> {
        let mut invalidated: Vec<u16> = Vec::new();
        if let Some(host) = self.host.as_ref() {
            // Single O(N) pass over `assoc_devices` with one `short_to_ieee` lookup per entry.
            for &existing in self.server.assoc_devices() {
                if keep_short == Some(existing) {
                    continue;
                }
                let is_stale = match host.short_to_ieee(existing) {
                    None => true,
                    Some(cur) => self
                        .assoc_device_ieee
                        .get(&existing)
                        .is_some_and(|&prev| prev != cur),
                };
                if is_stale && !invalidated.contains(&existing) {
                    invalidated.push(existing);
                }
            }
            for &stale in &invalidated {
                self.server.remove_assoc_short_addr(stale);
                self.assoc_device_ieee.remove(&stale);
            }
            self.assoc_device_ieee
                .retain(|s, _| self.server.assoc_devices().contains(s));
            for members in self.group_members.values() {
                for &m in members {
                    if keep_short == Some(m) || invalidated.contains(&m) {
                        continue;
                    }
                    let is_stale = match host.short_to_ieee(m) {
                        None => true,
                        Some(cur) => self
                            .group_member_ieee
                            .get(&m)
                            .is_some_and(|&prev| prev != cur),
                    };
                    if is_stale {
                        invalidated.push(m);
                    }
                }
            }
            for members in self.non_ep1_group_members.values() {
                for &(m, _) in members {
                    if keep_short == Some(m) || invalidated.contains(&m) {
                        continue;
                    }
                    let is_stale = match host.short_to_ieee(m) {
                        None => true,
                        Some(cur) => self
                            .group_member_ieee
                            .get(&m)
                            .is_some_and(|&prev| prev != cur),
                    };
                    if is_stale {
                        invalidated.push(m);
                    }
                }
            }
        }
        invalidated
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn register_device_addr_synced(&mut self, ext_addr: [u8; 8], short_addr: u16) {
        if short_addr == COORD_SHORT_ADDR || short_addr >= 0xFFF8 {
            return;
        }
        let ieee = u64::from_le_bytes(ext_addr);
        let mut invalidated = self.collect_and_prune_stale_assoc(Some(short_addr));
        if let Some(&(old_short, _)) = self
            .group_member_ieee
            .iter()
            .find(|&&(s, e)| e == ieee && s != short_addr)
        {
            if !invalidated.contains(&old_short) {
                invalidated.push(old_short);
            }
        }
        if let Some(&prev_ieee) = self.group_member_ieee.get(&short_addr) {
            if prev_ieee != ieee && !invalidated.contains(&short_addr) {
                invalidated.push(short_addr);
            }
        }
        if self
            .assoc_device_ieee
            .get(&short_addr)
            .is_some_and(|&prev| prev != ieee)
        {
            self.server.remove_assoc_short_addr(short_addr);
            self.assoc_device_ieee.remove(&short_addr);
        }
        let evicted = self
            .server
            .register_device_addr_evicted(ext_addr, short_addr);
        self.assoc_device_ieee.insert(short_addr, ieee);
        if let Some(evicted) = evicted {
            if evicted != short_addr {
                self.assoc_device_ieee.remove(&evicted);
                if self
                    .host
                    .as_ref()
                    .is_none_or(|h| h.short_to_ieee(evicted).is_none())
                    && !invalidated.contains(&evicted)
                {
                    invalidated.push(evicted);
                }
            }
        }
        for stale in invalidated {
            self.remove_from_all_groups(stale);
        }
    }

    /// Allocate the next APS security frame counter directly from [`ZigbeeHost`]
    /// so CCM* nonces never collide across host and NCP TX paths.
    fn alloc_host_aps_fc(&mut self) -> Option<u32> {
        self.host.as_mut()?.next_aps_frame_counter().ok()
    }
}

#[cold]
#[inline(never)]
fn sync_group_to_host(
    group_members: &SmallMap<u16, Vec<u16>>,
    non_ep1_group_members: &SmallMap<u16, Vec<(u16, u8)>>,
    host: Option<&mut ZigbeeHost>,
    group_id: u16,
) {
    #[cfg(not(feature = "multipan-shaper"))]
    let _ = (group_members, non_ep1_group_members, host, group_id);
    #[cfg(feature = "multipan-shaper")]
    {
        let Some(host) = host else {
            return;
        };
        if non_ep1_group_members
            .get(&group_id)
            .is_some_and(|v| v.iter().any(|&(m, _)| host.short_to_ieee(m).is_some()))
        {
            host.register_group(group_id, core::iter::empty());
        } else {
            let members = group_members
                .get(&group_id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let valid: Vec<u16> = members
                .iter()
                .copied()
                .filter(|&m| host.short_to_ieee(m).is_some())
                .collect();
            host.register_group(group_id, valid);
        }
    }
}

pub(crate) fn register_group_in(
    group_members: &mut SmallMap<u16, Vec<u16>>,
    non_ep1_group_members: &SmallMap<u16, Vec<(u16, u8)>>,
    non_ep1_overflowed: bool,
    host: Option<&mut ZigbeeHost>,
    group_id: u16,
    members: impl IntoIterator<Item = u16>,
) {
    if !group_members.contains_key(&group_id)
        && (non_ep1_overflowed || group_members.len() >= MAX_GROUPS)
    {
        return;
    }
    let entry = group_members.get_or_insert_default(group_id);
    for m in members {
        if m != COORD_SHORT_ADDR
            && m < 0xFFF8
            && !entry.contains(&m)
            && !host
                .as_deref()
                .is_some_and(|h| h.short_to_ieee(m).is_none())
        {
            entry.push(m);
        }
    }
    sync_group_to_host(group_members, non_ep1_group_members, host, group_id);
}

#[cold]
#[inline(never)]
pub(crate) fn register_group_member_ep_in(
    group_members: &mut SmallMap<u16, Vec<u16>>,
    non_ep1_group_members: &mut SmallMap<u16, Vec<(u16, u8)>>,
    non_ep1_overflowed: &mut bool,
    host: Option<&mut ZigbeeHost>,
    group_id: u16,
    member: u16,
    dst_ep: u8,
) {
    if member == COORD_SHORT_ADDR || member >= 0xFFF8 {
        return;
    }
    if host
        .as_deref()
        .is_some_and(|h| h.short_to_ieee(member).is_none())
    {
        return;
    }
    if dst_ep == 1 {
        register_group_in(
            group_members,
            non_ep1_group_members,
            *non_ep1_overflowed,
            host,
            group_id,
            [member],
        );
        return;
    }
    if !non_ep1_group_members.contains_key(&group_id) && non_ep1_group_members.len() >= MAX_GROUPS {
        *non_ep1_overflowed = true;
        group_members.remove(&group_id);
        #[cfg(feature = "multipan-shaper")]
        if let Some(h) = host {
            h.register_group(group_id, core::iter::empty());
        }
        return;
    }
    let entry = non_ep1_group_members.get_or_insert_default(group_id);
    if !entry.contains(&(member, dst_ep)) {
        entry.push((member, dst_ep));
    }
    sync_group_to_host(group_members, non_ep1_group_members, host, group_id);
}

#[cold]
#[inline(never)]
pub(crate) fn remove_from_group_ep_in(
    group_members: &mut SmallMap<u16, Vec<u16>>,
    non_ep1_group_members: &mut SmallMap<u16, Vec<(u16, u8)>>,
    host: Option<&mut ZigbeeHost>,
    group_id: u16,
    member: u16,
    dst_ep: u8,
) {
    let mut changed = false;
    if dst_ep == 1 {
        if let Some(entry) = group_members.get_mut(&group_id) {
            let before = entry.len();
            entry.retain(|&m| m != member);
            if entry.len() != before {
                changed = true;
                if entry.is_empty() {
                    group_members.remove(&group_id);
                }
            }
        }
    } else if let Some(entry) = non_ep1_group_members.get_mut(&group_id) {
        let before = entry.len();
        entry.retain(|&(m, ep)| !(m == member && ep == dst_ep));
        if entry.len() != before {
            changed = true;
            if entry.is_empty() {
                non_ep1_group_members.remove(&group_id);
            }
        }
    }
    if changed {
        sync_group_to_host(group_members, non_ep1_group_members, host, group_id);
    }
}

#[cold]
#[inline(never)]
pub(crate) fn remove_from_all_groups_ep_in(
    group_members: &mut SmallMap<u16, Vec<u16>>,
    non_ep1_group_members: &mut SmallMap<u16, Vec<(u16, u8)>>,
    mut host: Option<&mut ZigbeeHost>,
    member: u16,
    dst_ep: u8,
) {
    if (dst_ep == 1 && group_members.is_empty())
        || (dst_ep != 1 && non_ep1_group_members.is_empty())
    {
        return;
    }
    let mut affected = Vec::new();
    if dst_ep == 1 {
        for (&group_id, entry) in group_members.iter_mut() {
            let before = entry.len();
            entry.retain(|&m| m != member);
            if entry.len() != before {
                affected.push(group_id);
            }
        }
        group_members.retain(|_, v| !v.is_empty());
    } else {
        for (&group_id, entry) in non_ep1_group_members.iter_mut() {
            let before = entry.len();
            entry.retain(|&(m, ep)| !(m == member && ep == dst_ep));
            if entry.len() != before {
                affected.push(group_id);
            }
        }
        non_ep1_group_members.retain(|_, v| !v.is_empty());
    }
    for group_id in affected {
        sync_group_to_host(
            group_members,
            non_ep1_group_members,
            host.as_deref_mut(),
            group_id,
        );
    }
}

#[cold]
#[inline(never)]
pub(crate) fn remove_from_all_groups_in(
    group_members: &mut SmallMap<u16, Vec<u16>>,
    non_ep1_group_members: &mut SmallMap<u16, Vec<(u16, u8)>>,
    mut host: Option<&mut ZigbeeHost>,
    member: u16,
) {
    if group_members.is_empty() && non_ep1_group_members.is_empty() {
        return;
    }
    let mut affected = Vec::new();
    for (&group_id, entry) in group_members.iter_mut() {
        let before = entry.len();
        entry.retain(|&m| m != member);
        if entry.len() != before {
            affected.push(group_id);
        }
    }
    group_members.retain(|_, v| !v.is_empty());
    for (&group_id, entry) in non_ep1_group_members.iter_mut() {
        let before = entry.len();
        entry.retain(|&(m, _)| m != member);
        if entry.len() != before && !affected.contains(&group_id) {
            affected.push(group_id);
        }
    }
    non_ep1_group_members.retain(|_, v| !v.is_empty());
    for group_id in affected {
        sync_group_to_host(
            group_members,
            non_ep1_group_members,
            host.as_deref_mut(),
            group_id,
        );
    }
}

/// Select a fresh 16-bit PAN ID in `0x0001..=0xFFFE` that differs from `current_pan_id`
/// and every entry in `conflicting_pan_ids` (`05-3474-23` §3.6.7.2).
pub(crate) fn select_non_colliding_pan_id(
    current_pan_id: u16,
    extended_pan_id: u64,
    nwk_update_id: u8,
    now_us: u64,
    conflicting_pan_ids: &[u16],
) -> Option<u16> {
    let mut mix = extended_pan_id
        ^ now_us.rotate_left(17)
        ^ (u64::from(current_pan_id) << 32)
        ^ u64::from(nwk_update_id);
    mix = mix.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    mix ^= mix >> 30;
    mix = mix.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mix ^= mix >> 27;

    const VALID_PAN_COUNT: u32 = 0xFFFE; // 0x0001..=0xFFFE
    let start = ((mix as u32) ^ ((mix >> 16) as u32)) % VALID_PAN_COUNT;
    for offset in 0..VALID_PAN_COUNT {
        let cand = (1 + ((start + offset) % VALID_PAN_COUNT)) as u16;
        if cand != current_pan_id && !conflicting_pan_ids.contains(&cand) {
            return Some(cand);
        }
    }
    None
}

#[cfg(all(test, feature = "radio-spinel"))]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec;
    use alloc::vec::Vec;

    use ieee802154_core::frame::parse_frame;
    use ieee802154_core::spinel::{decode_spinel_frame, SpinelCmd, SpinelProp};
    use zigbee_host::nwk::{
        decrypt_nwk_frame, parse_network_update_cmd, NwkFrameType, NWK_UPDATE_TYPE_PAN_ID_UPDATE,
    };
    use zigbee_host::{HostEvent, ZigbeeHost, ZigbeeHostConfig};
    use zigbee_znp::nv::{InMemoryNvStore, NV_NIB, NV_OSAL_SUB_ID, NV_PANID, NV_SYS_ID_OSAL};
    use zigbee_znp::{MtCmdType, MtFrameDecoder, MtSubsys, NvStore};

    use super::{select_non_colliding_pan_id, ZigbeeNcp};

    const TEST_PAN_ID: u16 = 0x1A62;
    const TEST_COORD_IEEE: u64 = 0x0012_4B00_1234_5678;
    const TEST_NWK_KEY: [u8; 16] = [
        0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C,
        0x0E,
    ];
    const TEST_CHANNEL: u8 = 15;

    fn make_formed_ncp() -> ZigbeeNcp<InMemoryNvStore> {
        let mut nv = InMemoryNvStore::new();
        let mut nib = [0u8; 110];
        nib[33..35].copy_from_slice(&TEST_PAN_ID.to_le_bytes());
        nib[109] = 0;
        nv.set(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &nib);

        let mut ncp = ZigbeeNcp::new(nv, TEST_COORD_IEEE, None);
        let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, TEST_COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
        ncp.host = Some(Box::new(ZigbeeHost::new(cfg)));
        ncp
    }

    #[test]
    fn select_non_colliding_pan_id_avoids_reserved_current_and_reported() {
        let conflicts = [0x0000, 0xFFFF, TEST_PAN_ID, 0x1A63, 0x1A64, 0x2222];
        for step in 0u8..32 {
            let chosen = select_non_colliding_pan_id(
                TEST_PAN_ID,
                TEST_COORD_IEEE,
                step,
                1_000_000 + u64::from(step) * 123_456,
                &conflicts,
            )
            .expect("must find a valid PAN ID");
            assert_ne!(chosen, 0x0000);
            assert_ne!(chosen, 0xFFFF);
            assert_ne!(chosen, TEST_PAN_ID);
            assert!(!conflicts.contains(&chosen));
        }
    }

    #[test]
    fn select_non_colliding_pan_id_probes_past_initial_collision() {
        let first =
            select_non_colliding_pan_id(TEST_PAN_ID, TEST_COORD_IEEE, 0, 42_000, &[TEST_PAN_ID])
                .expect("must find initial candidate");
        let second = select_non_colliding_pan_id(
            TEST_PAN_ID,
            TEST_COORD_IEEE,
            0,
            42_000,
            &[TEST_PAN_ID, first],
        )
        .expect("must probe past initial collision");
        assert_ne!(second, first);
        assert_ne!(second, TEST_PAN_ID);
        assert_ne!(second, 0x0000);
        assert_ne!(second, 0xFFFF);
    }

    #[test]
    fn pan_id_conflict_reported_broadcasts_network_update_and_persists_update_id() {
        let mut ncp = make_formed_ncp();
        let conflicts = vec![TEST_PAN_ID, 0x1A63, 0x4444];
        let event = HostEvent::PanIdConflictReported {
            src_addr: 0x3333,
            epid: TEST_COORD_IEEE,
            conflicting_pan_ids: conflicts.clone(),
        };

        ncp.handle_host_event(&event, 2_000_000, 200, None, None);

        // 1. nwk_update_id incremented in host and persisted to NV_NIB[109].
        assert_eq!(ncp.host().unwrap().config().nwk_update_id, 1);
        let nib = ncp
            .server()
            .nv()
            .get(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID)
            .expect("NV_NIB present");
        assert_eq!(nib[109], 1);

        // 2. NWK_CMD_NETWORK_UPDATE (0x0A) broadcast emitted under the OLD PAN ID.
        let tx_frames: Vec<Vec<u8>> = ncp.drain_spinel_tx();
        assert_eq!(tx_frames.len(), 1, "expected one Network Update broadcast");
        let sp = decode_spinel_frame(&tx_frames[0]).expect("valid Spinel frame");
        let mac = parse_frame(sp.payload).expect("valid 802.15.4 MAC frame");
        assert_eq!(
            mac.prefix.dst_pan_id,
            Some(TEST_PAN_ID),
            "Network Update MUST be broadcast on old PAN ID per 05-3474-23 §3.4.10.1"
        );
        let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(TEST_COORD_IEEE))
            .expect("valid NWK-encrypted frame");
        assert_eq!(dec.header.frame_ctrl.frame_type, NwkFrameType::Command);
        assert_eq!(dec.header.dst_addr, 0xFFFF);
        let upd = parse_network_update_cmd(&dec.payload).expect("valid Network Update command");
        assert_eq!(upd.update_type, NWK_UPDATE_TYPE_PAN_ID_UPDATE);
        assert_eq!(upd.epid, TEST_COORD_IEEE);
        assert_eq!(upd.update_id, 1);
        assert_ne!(upd.new_pan_id, 0x0000);
        assert_ne!(upd.new_pan_id, 0xFFFF);
        assert!(!conflicts.contains(&upd.new_pan_id));
        let new_pan_id = upd.new_pan_id;

        // 3. Before 9 s delay expires, PAN ID MUST remain on old TEST_PAN_ID.
        ncp.tick(2_000_000 + 8_999_999);
        assert_eq!(ncp.host().unwrap().config().pan_id, TEST_PAN_ID);
        assert_eq!(ncp.server().pan_id(), TEST_PAN_ID);
        let _ = ncp.drain_spinel_tx();
        let _ = ncp.drain_znp_tx();

        // 4. At 9 s (`nwkNetworkBroadcastDeliveryTime`), host, server, NV_PANID, NV_NIB[33..35],
        //    RCP `Mac154PanId`, and `ZDO_STATE_CHANGE_IND(0x09)` all switch to `new_pan_id`.
        ncp.tick(2_000_000 + 9_000_000);
        assert_eq!(ncp.host().unwrap().config().pan_id, new_pan_id);
        assert_eq!(ncp.server().pan_id(), new_pan_id);
        let nv_pan = ncp
            .server()
            .nv()
            .get(NV_SYS_ID_OSAL, NV_PANID, NV_OSAL_SUB_ID)
            .expect("NV_PANID persisted");
        assert_eq!(nv_pan, new_pan_id.to_le_bytes());
        let nib_after = ncp
            .server()
            .nv()
            .get(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID)
            .expect("NV_NIB present");
        assert_eq!(&nib_after[33..35], &new_pan_id.to_le_bytes());

        let spinel_after = ncp.drain_spinel_tx();
        assert!(
            spinel_after.iter().any(|raw| {
                decode_spinel_frame(raw).is_ok_and(|f| {
                    f.cmd == SpinelCmd::PropValueSet
                        && f.prop == Some(SpinelProp::Mac154PanId)
                        && f.payload == new_pan_id.to_le_bytes()
                })
            }),
            "expected Spinel PropValueSet(Mac154PanId, new_pan_id)"
        );

        let znp_after = ncp.drain_znp_tx();
        let mut dec_znp = MtFrameDecoder::new();
        let mut saw_state_change = false;
        for raw in &znp_after {
            for frame in dec_znp.feed(raw) {
                if frame.cmd_type == MtCmdType::Areq
                    && frame.subsys == MtSubsys::Zdo
                    && frame.cmd1 == zigbee_znp::zdo_cmd::STATE_CHANGE_IND
                    && frame.payload == [0x09]
                {
                    saw_state_change = true;
                }
            }
        }
        assert!(
            saw_state_change,
            "expected ZDO_STATE_CHANGE_IND(0x09) after deferred PAN ID switch"
        );
    }

    #[test]
    fn pan_id_conflict_rate_limited_during_pending_switch_and_30s_cooldown() {
        let mut ncp = make_formed_ncp();
        let t0 = 5_000_000u64;
        let ev1 = HostEvent::PanIdConflictReported {
            src_addr: 0x3333,
            epid: TEST_COORD_IEEE,
            conflicting_pan_ids: vec![TEST_PAN_ID],
        };
        ncp.handle_host_event(&ev1, t0, 200, None, None);
        assert_eq!(ncp.host().unwrap().config().nwk_update_id, 1);
        let first_tx = ncp.drain_spinel_tx();
        assert_eq!(first_tx.len(), 1);
        let sp = decode_spinel_frame(&first_tx[0]).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(TEST_COORD_IEEE)).unwrap();
        let pan1 = parse_network_update_cmd(&dec.payload).unwrap().new_pan_id;

        // Second report while switch is still pending (at t0 + 1 s) -> ignored.
        ncp.handle_host_event(&ev1, t0 + 1_000_000, 200, None, None);
        assert_eq!(ncp.host().unwrap().config().nwk_update_id, 1);
        assert!(ncp.drain_spinel_tx().is_empty());

        // Complete the 9 s deferred switch to pan1.
        ncp.tick(t0 + 9_000_000);
        assert_eq!(ncp.host().unwrap().config().pan_id, pan1);
        let _ = ncp.drain_spinel_tx();
        let _ = ncp.drain_znp_tx();

        // Report for pan1 while inside 30 s cooldown (at t0 + 20 s) -> ignored.
        let ev2 = HostEvent::PanIdConflictReported {
            src_addr: 0x3333,
            epid: TEST_COORD_IEEE,
            conflicting_pan_ids: vec![pan1],
        };
        ncp.handle_host_event(&ev2, t0 + 20_000_000, 200, None, None);
        assert_eq!(ncp.host().unwrap().config().nwk_update_id, 1);
        assert!(ncp.drain_spinel_tx().is_empty());

        // After 30 s cooldown (at t0 + 30 s) -> accepted, switches to pan2 after 9 s.
        ncp.handle_host_event(&ev2, t0 + 30_000_000, 200, None, None);
        assert_eq!(ncp.host().unwrap().config().nwk_update_id, 2);
        let second_tx = ncp.drain_spinel_tx();
        assert_eq!(second_tx.len(), 1);
        let sp2 = decode_spinel_frame(&second_tx[0]).unwrap();
        let mac2 = parse_frame(sp2.payload).unwrap();
        assert_eq!(mac2.prefix.dst_pan_id, Some(pan1));
        let dec2 = decrypt_nwk_frame(mac2.payload, &TEST_NWK_KEY, Some(TEST_COORD_IEEE)).unwrap();
        let pan2 = parse_network_update_cmd(&dec2.payload).unwrap().new_pan_id;
        assert_ne!(pan2, pan1);

        ncp.tick(t0 + 39_000_000);
        assert_eq!(ncp.host().unwrap().config().pan_id, pan2);
        assert_eq!(ncp.server().pan_id(), pan2);
    }

    #[test]
    fn pan_id_conflict_reported_ignores_wrong_epid_or_non_matching_pan_list() {
        let mut ncp = make_formed_ncp();

        // Wrong EPID -> ignored.
        let wrong_epid = HostEvent::PanIdConflictReported {
            src_addr: 0x3333,
            epid: TEST_COORD_IEEE ^ 1,
            conflicting_pan_ids: vec![TEST_PAN_ID],
        };
        ncp.handle_host_event(&wrong_epid, 2_000_000, 200, None, None);
        assert_eq!(ncp.host().unwrap().config().nwk_update_id, 0);
        assert!(ncp.drain_spinel_tx().is_empty());

        // Report does not contain current PAN ID (e.g. stale report) -> ignored.
        let stale = HostEvent::PanIdConflictReported {
            src_addr: 0x3333,
            epid: TEST_COORD_IEEE,
            conflicting_pan_ids: vec![0x2222, 0x3333],
        };
        ncp.handle_host_event(&stale, 3_000_000, 200, None, None);
        assert_eq!(ncp.host().unwrap().config().nwk_update_id, 0);
        assert!(ncp.drain_spinel_tx().is_empty());
    }
}
