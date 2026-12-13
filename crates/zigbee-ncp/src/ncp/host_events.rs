//! `HostEvent` -> ZNP AREQ translation and device/group table synchronization helpers.

use alloc::vec::Vec;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
use zigbee_host::security::ZIGBEE_ALLIANCE_09_KEY;
use zigbee_host::{
    HostEvent, RxApsMeta, UpdateDeviceStatus, ZigbeeHost, MAC_ASSOC_STATUS_SUCCESS,
    NWK_CMD_ROUTE_RECORD,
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
                if *cmd_id == NWK_CMD_ROUTE_RECORD
                    && self
                        .host
                        .as_deref()
                        .is_some_and(ZigbeeHost::last_route_record_accepted)
                {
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
            HostEvent::Disassociated { short_addr, .. } => {
                if let Some(short) = *short_addr {
                    self.server.remove_assoc_short_addr(short);
                    self.assoc_device_ieee.remove(&short);
                    self.remove_from_all_groups(short);
                }
            }
            HostEvent::SpinelControl { .. }
            | HostEvent::BeaconRequestReplied { .. }
            | HostEvent::BeaconRequestThrottled
            | HostEvent::IndirectPoll { .. }
            | HostEvent::OrphanRealigned { .. }
            | HostEvent::DuplicateApsFrame { .. }
            | HostEvent::TclkRequested { .. }
            | HostEvent::TclkVerifyFailed { .. }
            | HostEvent::AttributeReports { .. }
            | HostEvent::ReadAttributesResponse { .. }
            | HostEvent::ApsFragmentReceived { .. }
            | HostEvent::PanIdConflictReported { .. }
            | HostEvent::IgnoredMacFrame(_) => {}
        }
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
        let before_first = self.server.assoc_devices().first().copied();
        self.server.register_device_addr(ext_addr, short_addr);
        self.assoc_device_ieee.insert(short_addr, ieee);
        if let Some(evicted) = before_first {
            if evicted != short_addr && !self.server.assoc_devices().contains(&evicted) {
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
