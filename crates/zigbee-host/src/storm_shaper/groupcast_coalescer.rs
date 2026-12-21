// SPDX-License-Identifier: MIT OR Apache-2.0

//! Semantic APS Groupcast coalescing, multi-bulb stampede coalescer,
//! light state cache, and post-groupcast verification sweeps.

use alloc::vec::Vec;

use crate::aps_zcl::{
    OnOffCmd, ZclHeader, CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
};
use crate::fxhash::insertion_sort_by_key;

use super::types::{
    record_superseded_bcast_confirm, remove_sorted_in_place, BroadcastClass,
    CoalescedGroupcastPayload, CoalescedZclCmd, ColorSubKind, GroupcastKind, GroupcastSemantics,
    InlinePayload, PendingVerification, QueuedGroupcast, DEFAULT_VERIFICATION_TIMEOUT_US,
    MAX_KNOWN_LIGHT_STATES,
};
use super::StormShaper;

impl StormShaper {
    /// Return `true` if `short_addr` belongs to at least one registered Zigbee group.
    pub fn is_in_registered_group(&self, short_addr: u16) -> bool {
        self.member_to_groups.contains_key(&short_addr)
    }

    /// Register a Zigbee Group and its member short addresses for automatic burst coalescing.
    pub fn register_group(&mut self, group_id: u16, members: impl IntoIterator<Item = u16>) {
        // Remove stale reverse-index entries if re-registering an existing group.
        if let Some(old_members) = self.groups.remove(&group_id) {
            for old_m in old_members {
                if let Some(gids) = self.member_to_groups.get_mut(&old_m) {
                    gids.retain_not(group_id);
                    if gids.is_empty() {
                        self.member_to_groups.remove(&old_m);
                    }
                }
            }
        }
        let mut new_members: Vec<u16> = members.into_iter().collect();
        insertion_sort_by_key(&mut new_members, |&x| x);
        new_members.dedup();
        for &m in &new_members {
            self.member_to_groups.entry(m).or_default().push(group_id);
        }
        if !new_members.is_empty() {
            self.groups.insert(group_id, new_members);
        }
    }

    /// Record a light's known On/Off state at `self.last_tick_us` (backwards-compatible wrapper
    /// around [`Self::update_light_state_at`]).
    pub fn update_light_state(&mut self, short_addr: u16, is_on: bool) {
        self.update_light_state_at(short_addr, is_on, self.last_tick_us);
    }

    /// Record a light's known On/Off state with an explicit timestamp `now_us` for TTL-bounded
    /// deduplication.
    pub fn update_light_state_at(&mut self, short_addr: u16, is_on: bool, now_us: u64) {
        if self.known_light_states.len() >= MAX_KNOWN_LIGHT_STATES
            && !self.known_light_states.contains_key(&short_addr)
        {
            self.evict_known_light_states_at_cap(now_us);
        }
        self.known_light_states.insert(short_addr, (is_on, now_us));
    }

    #[cold]
    #[inline(never)]
    fn evict_known_light_states_at_cap(&mut self, now_us: u64) {
        let ttl = self.config.state_ttl_us;
        if ttl > 0 {
            self.known_light_states
                .retain(|_, &mut (_, ts)| now_us.saturating_sub(ts) < ttl);
        }
        if self.known_light_states.len() >= MAX_KNOWN_LIGHT_STATES {
            if let Some(oldest_addr) = self
                .known_light_states
                .iter()
                .min_by_key(|(_, &(_, ts))| ts)
                .map(|(&addr, _)| addr)
            {
                self.known_light_states.remove(&oldest_addr);
            }
        }
    }

    /// Evict a light's cached On/Off state so the next command is never deduplicated.
    pub fn invalidate_light_state(&mut self, short_addr: u16) {
        self.known_light_states.remove(&short_addr);
    }

    /// Configure the deduplication state cache TTL in microseconds (`0` disables dedup).
    pub fn set_state_ttl_us(&mut self, ttl_us: u64) {
        self.config.state_ttl_us = ttl_us;
    }

    /// Enable or disable the optional post-Groupcast staggered unicast verification sweep.
    ///
    /// When enabled, emitting an APS Groupcast `On`/`Off` schedules ZCL `ReadAttributes(OnOff)`
    /// probes for every member of that group spaced by `delay_us + idx * stagger_us`.
    /// Disabling clears any pending verifications.
    pub fn set_verification_sweep(&mut self, enabled: bool, delay_us: u64, stagger_us: u64) {
        self.config.verification_sweep_enabled = enabled;
        self.config.verification_delay_us = delay_us;
        self.config.verification_stagger_us = stagger_us;
        if !enabled {
            let mut removed_in_flight = false;
            for v in &self.pending_verifications {
                if let Some(cnt) = v.probe_aps_counter {
                    if matches!(
                        self.in_flight.get(&(v.dst_addr, cnt)),
                        Some(tx) if tx.cluster_id == CLUSTER_ON_OFF && tx.dst_ep == 1
                    ) {
                        self.in_flight.remove(&(v.dst_addr, cnt));
                        removed_in_flight = true;
                    }
                }
            }
            if removed_in_flight {
                self.recompute_next_in_flight_timeout(self.last_tick_us);
            }
            self.pending_verifications.clear();
            self.unsent_verifications = 0;
            self.next_verification_due_us = u64::MAX;
            self.next_verification_expiry_us = u64::MAX;
        }
    }

    pub(super) fn refresh_verification_wakeup(&mut self) {
        let mut unsent = 0usize;
        let mut min_due = u64::MAX;
        let mut min_expiry = u64::MAX;
        for v in &self.pending_verifications {
            if !v.probe_sent {
                unsent += 1;
                if v.due_at_us < min_due {
                    min_due = v.due_at_us;
                }
            } else if v.probe_aps_counter.is_none() {
                min_expiry = min_expiry.min(
                    v.probe_sent_at_us
                        .saturating_add(DEFAULT_VERIFICATION_TIMEOUT_US),
                );
            }
        }
        self.unsent_verifications = unsent;
        self.next_verification_due_us = min_due;
        self.next_verification_expiry_us = min_expiry;
    }

    /// Return the number of unconfirmed post-Groupcast verification entries currently tracked.
    pub fn pending_verifications(&self) -> usize {
        self.pending_verifications.len()
    }

    /// Report a light's actual observed On/Off state at `now_us` (e.g., from a ZCL
    /// `ReadAttributesResponse` or `ReportAttributes`).
    ///
    /// Updates `known_light_states` and resolves any pending post-Groupcast verification for
    /// `short_addr`: if `actual_on == expected_on`, the pending verification is cancelled;
    /// if `actual_on != expected_on`, a corrective unicast `OnOff` command is enqueued.
    pub fn confirm_light_state(&mut self, short_addr: u16, actual_on: bool, now_us: u64) {
        self.update_light_state_at(short_addr, actual_on, now_us);
        if let Some(pos) = self
            .pending_verifications
            .iter()
            .position(|v| v.dst_addr == short_addr)
        {
            let pending = self.pending_verifications.swap_remove(pos);
            if let Some(cnt) = pending.probe_aps_counter {
                if matches!(
                    self.in_flight.get(&(short_addr, cnt)),
                    Some(tx) if tx.cluster_id == CLUSTER_ON_OFF && tx.dst_ep == 1
                ) {
                    self.in_flight.remove(&(short_addr, cnt));
                    if self.in_flight.is_empty() {
                        self.next_in_flight_timeout_us = u64::MAX;
                    }
                }
            }
            if self.pending_verifications.is_empty() {
                self.unsent_verifications = 0;
                self.next_verification_due_us = u64::MAX;
                self.next_verification_expiry_us = u64::MAX;
            } else if !pending.probe_sent {
                self.unsent_verifications = self.unsent_verifications.saturating_sub(1);
                if self.unsent_verifications == 0 {
                    self.next_verification_due_us = u64::MAX;
                } else if pending.due_at_us == self.next_verification_due_us {
                    self.refresh_verification_wakeup();
                }
            } else if pending.probe_aps_counter.is_none()
                && pending
                    .probe_sent_at_us
                    .saturating_add(DEFAULT_VERIFICATION_TIMEOUT_US)
                    == self.next_verification_expiry_us
            {
                self.refresh_verification_wakeup();
            }
            if actual_on != pending.expected_on {
                let tsn = self.alloc_zcl_tsn();
                let cmd = if pending.expected_on {
                    OnOffCmd::On
                } else {
                    OnOffCmd::Off
                };
                let zcl = Self::encode_zcl_on_off_inline(tsn, cmd);
                if self.enqueue_unicast(short_addr, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl) {
                    self.stats.verification_retries_enqueued += 1;
                }
            }
        }
    }

    pub fn known_light_state(&self, short_addr: u16) -> Option<bool> {
        self.known_light_states.get(&short_addr).map(|&(on, _)| on)
    }

    #[inline]
    fn has_opposing_queued_groupcast(&self, short_addr: u16, target_on: bool) -> bool {
        if self.pending_groupcasts.is_empty() && self.broadcast_queue.is_empty() {
            return false;
        }
        let Some(groups) = self.member_to_groups.get(&short_addr) else {
            return false;
        };
        let kind_opposes = |kind: GroupcastKind| {
            if target_on {
                matches!(kind, GroupcastKind::Off)
            } else {
                matches!(
                    kind,
                    GroupcastKind::On | GroupcastKind::Level { with_on_off: true }
                )
            }
        };
        for &gid in groups.as_slice() {
            if self
                .pending_groupcasts
                .iter()
                .any(|q| q.group_id == gid && kind_opposes(q.kind))
            {
                return true;
            }
            if self.broadcast_queue.iter().any(|q| {
                matches!(
                    q.groupcast,
                    Some(GroupcastSemantics { group_id, kind })
                        if group_id == gid && kind_opposes(kind)
                ) || matches!(
                    q.group_state_mutation,
                    Some((group_id, expected_on))
                        if group_id == gid && expected_on.is_none_or(|t| t != target_on)
                )
            }) {
                return true;
            }
        }
        false
    }

    /// O(M + T) two-pointer safety check over sorted `members` and sorted `targets`:
    /// every group member must be either in `targets` or freshly known (within `state_ttl_us`)
    /// to be in `target_on` and NOT commanded to the opposite polarity in the same window.
    pub(super) fn group_safe_two_pointer(
        &self,
        members: &[u16],
        targets: &[u16],
        opposite_targets: &[u16],
        target_on: bool,
        now_us: u64,
    ) -> bool {
        let mut mi = 0;
        let mut ti = 0;
        while mi < members.len() {
            let m = members[mi];
            while ti < targets.len() && targets[ti] < m {
                ti += 1;
            }
            if ti < targets.len() && targets[ti] == m {
                ti += 1;
            } else {
                if !opposite_targets.is_empty() && opposite_targets.binary_search(&m).is_ok() {
                    return false;
                }
                let Some(&(state, updated_at_us)) = self.known_light_states.get(&m) else {
                    return false;
                };
                if self.config.state_ttl_us == 0
                    || state != target_on
                    || now_us.saturating_sub(updated_at_us) >= self.config.state_ttl_us
                {
                    return false;
                }
                if self.has_opposing_queued_groupcast(m, target_on) {
                    return false;
                }
                if self.unicast_queue.iter().any(|tx| {
                    tx.dst_addr == m
                        && ((tx.cluster_id == CLUSTER_ON_OFF && tx.dst_ep == 1)
                            || Self::is_level_with_on_off_cmd(tx))
                }) {
                    return false;
                }
                if self.in_flight.range_for_addr(m).iter().any(|(_, tx)| {
                    Self::is_state_mutating_on_off_or_level(tx.cluster_id, tx.dst_ep, &tx.payload)
                }) {
                    return false;
                }
                if self
                    .pending_verifications
                    .iter()
                    .any(|v| v.dst_addr == m && v.expected_on != target_on)
                {
                    return false;
                }
                if self.pending_zcl.iter().any(|(addr, _, cmd)| {
                    *addr == m
                        && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                        && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                        && cmd.payload_len >= 1
                        && (cmd.payload[0] > 0) != target_on
                }) {
                    return false;
                }
            }
            mi += 1;
        }
        true
    }

    #[inline]
    fn is_fresh_state_match(&self, short_addr: u16, target_on: bool, now_us: u64) -> bool {
        if self.config.state_ttl_us == 0 || self.known_light_states.is_empty() {
            return false;
        }
        if !matches!(
            self.known_light_states.get(&short_addr),
            Some(&(state, updated_at_us))
                if state == target_on
                    && now_us.saturating_sub(updated_at_us) < self.config.state_ttl_us
        ) {
            return false;
        }
        if self.has_opposing_queued_groupcast(short_addr, target_on) {
            return false;
        }
        let on_off_barrier = self.unicast_barrier_start(short_addr, 1, CLUSTER_ON_OFF);
        if self.unicast_queue.iter().enumerate().any(|(idx, tx)| {
            tx.dst_addr == short_addr
                && if idx < on_off_barrier {
                    Self::is_state_mutating_on_off_or_level(tx.cluster_id, tx.dst_ep, &tx.payload)
                } else {
                    Self::is_uncancelled_state_mutating_tx(tx)
                }
        }) {
            return false;
        }
        if self
            .in_flight
            .range_for_addr(short_addr)
            .iter()
            .any(|(_, tx)| {
                Self::is_state_mutating_on_off_or_level(tx.cluster_id, tx.dst_ep, &tx.payload)
            })
        {
            return false;
        }
        true
    }

    pub(super) fn cancel_pending_verifications_for(
        &mut self,
        short_addr: u16,
        pred: impl Fn(&PendingVerification) -> bool,
    ) {
        if self.pending_verifications.is_empty() {
            return;
        }
        let before = self.pending_verifications.len();
        let in_flight = &mut self.in_flight;
        let next_timeout = &mut self.next_in_flight_timeout_us;
        self.pending_verifications.retain(|v| {
            let remove = v.dst_addr == short_addr && pred(v);
            if remove {
                if let Some(cnt) = v.probe_aps_counter {
                    if matches!(
                        in_flight.get(&(short_addr, cnt)),
                        Some(tx) if tx.cluster_id == CLUSTER_ON_OFF && tx.dst_ep == 1
                    ) {
                        in_flight.remove(&(short_addr, cnt));
                        if in_flight.is_empty() {
                            *next_timeout = u64::MAX;
                        }
                    }
                }
            }
            !remove
        });
        if self.pending_verifications.len() != before {
            self.refresh_verification_wakeup();
        }
    }

    pub(super) fn cancel_group_verifications_if(
        &mut self,
        group_id: u16,
        pred: impl Fn(&PendingVerification) -> bool,
    ) {
        if self.pending_verifications.is_empty() {
            return;
        }
        let Some(members) = self.groups.get(&group_id) else {
            return;
        };
        let before = self.pending_verifications.len();
        let in_flight = &mut self.in_flight;
        let next_timeout = &mut self.next_in_flight_timeout_us;
        self.pending_verifications.retain(|v| {
            let remove = pred(v) && members.binary_search(&v.dst_addr).is_ok();
            if remove {
                if let Some(cnt) = v.probe_aps_counter {
                    if matches!(
                        in_flight.get(&(v.dst_addr, cnt)),
                        Some(tx) if tx.cluster_id == CLUSTER_ON_OFF && tx.dst_ep == 1
                    ) {
                        in_flight.remove(&(v.dst_addr, cnt));
                        if in_flight.is_empty() {
                            *next_timeout = u64::MAX;
                        }
                    }
                }
            }
            !remove
        });
        if self.pending_verifications.len() != before {
            self.refresh_verification_wakeup();
        }
    }

    /// Enqueue a light `OnOff` command into the coalescing window.
    ///
    /// Returns `false` if deduplicated because the light is freshly known (within `state_ttl_us`)
    /// to be in state `on`.
    #[inline]
    pub fn enqueue_light_on_off(&mut self, short_addr: u16, on: bool, now_us: u64) -> bool {
        let fresh_match = self.is_fresh_state_match(short_addr, on, now_us);
        if !fresh_match && !self.member_to_groups.contains_key(&short_addr) {
            // Ungrouped lights can never coalesce into an APS Groupcast: bypass the
            // 100 ms coalesce window and enqueue directly to the paced unicast queue.
            // Check capacity first so a full queue with nothing to cancel/supersede
            // returns `false` without mutating state. Otherwise cancel superseded
            // cross-cluster unicasts BEFORE `enqueue_unicast` so `barrier_start` no
            // longer blocks same-cluster OnOff superseding.
            let incoming_cmd_id = if on { 0x01 } else { 0x00 };
            let level_barrier = self.unicast_barrier_start(short_addr, 1, CLUSTER_LEVEL_CONTROL);
            let color_barrier = if !on {
                self.unicast_barrier_start(short_addr, 1, CLUSTER_COLOR_CONTROL)
            } else {
                self.unicast_queue.len()
            };
            let has_slot = self.unicast_queue.len() < self.config.max_unicast_queue
                || if !on {
                    self.unicast_queue.iter().skip(level_barrier).any(|tx| {
                        tx.dst_addr == short_addr
                            && tx.dst_ep == 1
                            && tx.cluster_id == CLUSTER_LEVEL_CONTROL
                            && Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                    }) || self.unicast_queue.iter().skip(color_barrier).any(|tx| {
                        tx.dst_addr == short_addr
                            && tx.dst_ep == 1
                            && tx.cluster_id == CLUSTER_COLOR_CONTROL
                            && Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                    })
                } else {
                    self.unicast_queue
                        .iter()
                        .skip(level_barrier)
                        .rev()
                        .find(|tx| {
                            tx.dst_addr == short_addr
                                && tx.dst_ep == 1
                                && tx.cluster_id == CLUSTER_LEVEL_CONTROL
                        })
                        .is_some_and(|tx| {
                            Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                                && tx.payload[2] == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                                && tx.payload.get(3) == Some(&0)
                        })
                }
                || self.has_supersedeable_queued_unicast(
                    short_addr,
                    1,
                    1,
                    CLUSTER_ON_OFF,
                    PROFILE_HA,
                    incoming_cmd_id,
                );
            if !has_slot {
                return false;
            }
            if !on {
                if !self.pending_zcl.is_empty() {
                    let before = self.pending_zcl.len();
                    self.pending_zcl.retain(|(addr, _, _)| *addr != short_addr);
                    self.stats.deduped_commands += (before - self.pending_zcl.len()) as u64;
                }
                self.cancel_off_superseded_unicasts(short_addr);
            } else {
                if !self.pending_zcl.is_empty() {
                    let before = self.pending_zcl.len();
                    self.pending_zcl.retain(|(addr, _, cmd)| {
                        !(*addr == short_addr
                            && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                            && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                            && cmd.payload_len >= 1
                            && cmd.payload[0] == 0)
                    });
                    self.stats.deduped_commands += (before - self.pending_zcl.len()) as u64;
                }
                self.cancel_on_superseded_unicasts(short_addr);
            }
            if self.pending_on_off.is_empty() && self.pending_zcl.is_empty() {
                self.coalesce_window_start_us = None;
            }
            let tsn = self.alloc_zcl_tsn();
            let cmd = if on { OnOffCmd::On } else { OnOffCmd::Off };
            let zcl = Self::encode_zcl_on_off_inline(tsn, cmd);
            return self.enqueue_unicast(short_addr, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl);
        }
        if !on {
            if !self.pending_zcl.is_empty() {
                let before = self.pending_zcl.len();
                self.pending_zcl.retain(|(addr, _, _)| *addr != short_addr);
                self.stats.deduped_commands += (before - self.pending_zcl.len()) as u64;
            }
            self.cancel_off_superseded_unicasts(short_addr);
        } else {
            if !self.pending_zcl.is_empty() {
                let before = self.pending_zcl.len();
                self.pending_zcl.retain(|(addr, _, cmd)| {
                    !(*addr == short_addr
                        && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                        && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                        && cmd.payload_len >= 1
                        && cmd.payload[0] == 0)
                });
                self.stats.deduped_commands += (before - self.pending_zcl.len()) as u64;
            }
            self.cancel_on_superseded_unicasts(short_addr);
        }
        if fresh_match {
            self.cancel_pending_verifications_for(short_addr, |v| {
                v.expected_on != on || v.probe_sent
            });
            self.pending_on_off.remove(short_addr);
            if self.pending_on_off.is_empty() && self.pending_zcl.is_empty() {
                self.coalesce_window_start_us = None;
            }
            self.stats.deduped_commands += 1;
            return false;
        }
        self.cancel_pending_verifications_for(short_addr, |_| true);
        if self.coalesce_window_start_us.is_none() {
            self.coalesce_window_start_us = Some(now_us);
        }
        if self.pending_on_off.insert(short_addr, on) {
            self.stats.deduped_commands += 1;
        }
        true
    }

    /// Encode a ZCL `OnOff` (`0x0006`) command directly into an inline payload without heap allocation.
    #[inline]
    fn encode_zcl_on_off_inline(tsn: u8, cmd: OnOffCmd) -> InlinePayload {
        let mut hdr = [0u8; 5];
        let len = ZclHeader::cluster_cmd(tsn, cmd as u8).encode_into(&mut hdr);
        InlinePayload::from_slice(&hdr[..len])
    }

    /// Encode a cluster-specific ZCL command (`disable_default_response = true` per ZCL §2.5.12.2)
    /// directly into an inline payload without heap allocation.
    fn encode_coalesced_zcl(&mut self, cmd: &CoalescedZclCmd) -> InlinePayload {
        let tsn = self.alloc_zcl_tsn();
        let body = cmd.payload_slice();
        let mut hdr = [0u8; 5];
        let hdr_len = ZclHeader::cluster_cmd(tsn, cmd.cmd_id).encode_into(&mut hdr);
        let mut buf = [0u8; 13];
        let total = hdr_len + body.len();
        buf[..hdr_len].copy_from_slice(&hdr[..hdr_len]);
        buf[hdr_len..total].copy_from_slice(body);
        InlinePayload::from_slice(&buf[..total])
    }

    fn invalidate_state_for_level_with_on_off(&mut self, short_addr: u16, cmd: &CoalescedZclCmd) {
        if cmd.cluster_id == CLUSTER_LEVEL_CONTROL
            && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
            && cmd.payload_len >= 1
        {
            let implied_on = cmd.payload[0] > 0;
            if matches!(
                self.known_light_states.get(&short_addr),
                Some(&(st, _)) if st != implied_on
            ) {
                self.known_light_states.remove(&short_addr);
            }
            self.cancel_pending_verifications_for(short_addr, |v| v.expected_on != implied_on);
        }
    }

    /// Enqueue a light Level (`0x0008`) or Color (`0x0300`) cluster command into the
    /// full-group coalescing window.
    ///
    /// Coalesces into an APS Groupcast (`disable_default_response = true`) ONLY when 100% of
    /// a registered group's members (`matched == members.len()`, `matched >= 2`) receive the
    /// exact same `(src_ep, cmd)` within the coalescing window. Ungrouped lights bypass the
    /// window and enqueue directly to the paced unicast queue.
    pub fn enqueue_light_zcl(
        &mut self,
        short_addr: u16,
        src_ep: u8,
        cmd: CoalescedZclCmd,
        now_us: u64,
    ) -> bool {
        if !self.member_to_groups.contains_key(&short_addr) {
            let is_level_with_on_off = cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                && cmd.payload_len >= 1;
            let on_off_barrier = if is_level_with_on_off {
                self.unicast_barrier_start(short_addr, 1, CLUSTER_ON_OFF)
            } else {
                self.unicast_queue.len()
            };
            let has_slot = self.unicast_queue.len() < self.config.max_unicast_queue
                || (is_level_with_on_off
                    && self
                        .unicast_queue
                        .iter()
                        .skip(on_off_barrier)
                        .rev()
                        .find(|tx| {
                            tx.dst_addr == short_addr
                                && tx.dst_ep == 1
                                && tx.cluster_id == CLUSTER_ON_OFF
                        })
                        .is_some_and(|tx| {
                            Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                                && if cmd.payload[0] > 0 {
                                    matches!(tx.payload[2], 0x00 | 0x40)
                                } else {
                                    tx.payload[2] == 0x01
                                }
                        }))
                || self.has_supersedeable_queued_unicast(
                    short_addr,
                    1,
                    src_ep,
                    cmd.cluster_id,
                    PROFILE_HA,
                    cmd.cmd_id,
                );
            if !has_slot {
                return false;
            }
            self.invalidate_state_for_level_with_on_off(short_addr, &cmd);
            if is_level_with_on_off {
                let is_on = cmd.payload[0] > 0;
                if is_on {
                    if self.pending_on_off.remove_if_off(short_addr) {
                        self.stats.deduped_commands += 1;
                    }
                } else {
                    self.pending_on_off.remove(short_addr);
                }
                Self::cancel_actuator_unicasts_multi_in(
                    &mut self.unicast_queue,
                    &mut self.in_flight,
                    &mut self.next_in_flight_timeout_us,
                    &mut self.canceled_tx_confirms,
                    short_addr,
                    |tx| {
                        (tx.cluster_id == CLUSTER_ON_OFF
                            && if is_on {
                                matches!(tx.payload[2], 0x00 | 0x40)
                            } else {
                                tx.payload[2] == 0x01
                            })
                            || (tx.cluster_id == CLUSTER_LEVEL_CONTROL
                                && Self::zcl_cmd_supersedes(
                                    CLUSTER_LEVEL_CONTROL,
                                    cmd.cmd_id,
                                    tx.payload[2],
                                ))
                    },
                );
            }
            let zcl = self.encode_coalesced_zcl(&cmd);
            return self.enqueue_unicast(short_addr, 1, src_ep, cmd.cluster_id, PROFILE_HA, zcl);
        }
        self.invalidate_state_for_level_with_on_off(short_addr, &cmd);
        let is_level_with_on_off = cmd.cluster_id == CLUSTER_LEVEL_CONTROL
            && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
            && cmd.payload_len >= 1;
        if is_level_with_on_off {
            let is_on = cmd.payload[0] > 0;
            if is_on {
                if self.pending_on_off.remove_if_off(short_addr) {
                    self.stats.deduped_commands += 1;
                }
            } else {
                self.pending_on_off.remove(short_addr);
            }
            Self::cancel_actuator_unicasts_multi_in(
                &mut self.unicast_queue,
                &mut self.in_flight,
                &mut self.next_in_flight_timeout_us,
                &mut self.canceled_tx_confirms,
                short_addr,
                |tx| {
                    (tx.cluster_id == CLUSTER_ON_OFF
                        && if is_on {
                            matches!(tx.payload[2], 0x00 | 0x40)
                        } else {
                            tx.payload[2] == 0x01
                        })
                        || (tx.cluster_id == CLUSTER_LEVEL_CONTROL
                            && Self::zcl_cmd_supersedes(
                                CLUSTER_LEVEL_CONTROL,
                                cmd.cmd_id,
                                tx.payload[2],
                            ))
                },
            );
        } else {
            // Supersede any stale in-flight or queued unicast for the same (short_addr, ep=1, cluster)
            // whose command axis is superseded by `cmd` (preserving orthogonal Hue vs Saturation),
            // respecting per-endpoint ordering barriers.
            self.cancel_actuator_unicasts_for_cluster(short_addr, cmd.cluster_id, |tx| {
                Self::zcl_cmd_supersedes(cmd.cluster_id, cmd.cmd_id, tx.payload[2])
            });
        }
        if self.coalesce_window_start_us.is_none() {
            self.coalesce_window_start_us = Some(now_us);
        }
        let mut replaced = false;
        let mut write = 0usize;
        for read in 0..self.pending_zcl.len() {
            let entry = self.pending_zcl[read];
            if entry.0 == short_addr
                && ((entry.1 == src_ep && entry.2 == cmd)
                    || (entry.2.cluster_id == cmd.cluster_id
                        && Self::zcl_cmd_supersedes(cmd.cluster_id, cmd.cmd_id, entry.2.cmd_id)))
            {
                if !replaced {
                    self.pending_zcl[write] = (short_addr, src_ep, cmd);
                    write += 1;
                    replaced = true;
                }
                self.stats.deduped_commands += 1;
            } else {
                self.pending_zcl[write] = entry;
                write += 1;
            }
        }
        self.pending_zcl.truncate(write);
        if !replaced {
            self.pending_zcl.push((short_addr, src_ep, cmd));
        }
        true
    }

    /// Prune only those pending coalescer entries for `dst_addr` that are semantically
    /// superseded by a cluster-specific ZCL unicast `(cluster_id, payload)` on EP 1.
    ///
    /// Global ZCL commands (e.g., `ReadAttributes`, `ConfigureReporting`, `WriteAttributes`)
    /// and unrelated clusters MUST NOT wipe pending `OnOff` / `LevelControl` / `ColorControl`
    /// coalescer entries.
    pub(super) fn prune_coalesced_for_unicast(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        cluster_id: u16,
        payload: &[u8],
    ) {
        if dst_ep != 1
            || payload.len() < 3
            || (payload[0] & 0x0B) != 0x01
            || (self.pending_on_off.is_empty() && self.pending_zcl.is_empty())
        {
            return;
        }
        // Manufacturer-specific cluster-specific client->server command (bit 2 set):
        // prune pending coalesced entries for `dst_addr` on this cluster so an older
        // buffered MoveToLevel / Color / OnOff never overtakes a manuf-specific command
        // (e.g. Aqara 0x115F / IKEA 0x117C).
        if (payload[0] & 0x04) != 0 {
            if payload.len() < 5 {
                return;
            }
            if cluster_id == CLUSTER_ON_OFF {
                self.pending_on_off.remove(dst_addr);
            }
            if !self.pending_zcl.is_empty() {
                self.pending_zcl
                    .retain(|(addr, _, cmd)| !(*addr == dst_addr && cmd.cluster_id == cluster_id));
            }
            if self.pending_on_off.is_empty() && self.pending_zcl.is_empty() {
                self.coalesce_window_start_us = None;
            }
            return;
        }
        let cmd_id = payload[2];
        match cluster_id {
            CLUSTER_ON_OFF => match cmd_id {
                0x00 | 0x40 => {
                    self.pending_on_off.remove(dst_addr);
                    if !self.pending_zcl.is_empty() {
                        self.pending_zcl.retain(|(addr, _, _)| *addr != dst_addr);
                    }
                }
                0x01 | 0x41 | 0x42 => {
                    self.pending_on_off.remove(dst_addr);
                    if !self.pending_zcl.is_empty() {
                        self.pending_zcl.retain(|(addr, _, cmd)| {
                            !(*addr == dst_addr
                                && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                                && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                                && cmd.payload_slice().first().copied() == Some(0))
                        });
                    }
                }
                0x02 => {
                    self.pending_on_off.remove(dst_addr);
                }
                _ => return,
            },
            CLUSTER_LEVEL_CONTROL => match cmd_id {
                0x04 if payload.len() >= 4 => {
                    if payload[3] > 0 {
                        self.pending_on_off.remove_if_off(dst_addr);
                    } else {
                        self.pending_on_off.remove(dst_addr);
                    }
                    if !self.pending_zcl.is_empty() {
                        self.pending_zcl.retain(|(addr, _, cmd)| {
                            !(*addr == dst_addr
                                && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                                && Self::zcl_cmd_supersedes(
                                    CLUSTER_LEVEL_CONTROL,
                                    cmd_id,
                                    cmd.cmd_id,
                                ))
                        });
                    }
                }
                0x00 => {
                    if !self.pending_zcl.is_empty() {
                        self.pending_zcl.retain(|(addr, _, cmd)| {
                            !(*addr == dst_addr
                                && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                                && Self::zcl_cmd_supersedes(
                                    CLUSTER_LEVEL_CONTROL,
                                    cmd_id,
                                    cmd.cmd_id,
                                ))
                        });
                    }
                }
                0x01..=0x03 => {
                    // Move / Step / Stop (without OnOff) invalidate any pending coalesced Level cmd.
                    if !self.pending_zcl.is_empty() {
                        self.pending_zcl.retain(|(addr, _, cmd)| {
                            !(*addr == dst_addr && cmd.cluster_id == CLUSTER_LEVEL_CONTROL)
                        });
                    }
                }
                0x05..=0x07 => {
                    self.pending_on_off.remove(dst_addr);
                    if !self.pending_zcl.is_empty() {
                        self.pending_zcl.retain(|(addr, _, cmd)| {
                            !(*addr == dst_addr && cmd.cluster_id == CLUSTER_LEVEL_CONTROL)
                        });
                    }
                }
                _ => return,
            },
            CLUSTER_COLOR_CONTROL if !self.pending_zcl.is_empty() => {
                if ColorSubKind::from_cmd_id(cmd_id).is_some() {
                    self.pending_zcl.retain(|(addr, _, cmd)| {
                        !(*addr == dst_addr
                            && cmd.cluster_id == CLUSTER_COLOR_CONTROL
                            && Self::zcl_cmd_supersedes(CLUSTER_COLOR_CONTROL, cmd_id, cmd.cmd_id))
                    });
                } else if matches!(
                    cmd_id,
                    0x01 | 0x02 | 0x04 | 0x05 | 0x08 | 0x09 | 0x47 | 0x4B | 0x4C
                ) {
                    // Move / Step / StopMoveStep invalidate any pending coalesced Color cmd.
                    self.pending_zcl.retain(|(addr, _, cmd)| {
                        !(*addr == dst_addr && cmd.cluster_id == CLUSTER_COLOR_CONTROL)
                    });
                } else {
                    return;
                }
            }
            _ => return,
        }
        if self.pending_on_off.is_empty() && self.pending_zcl.is_empty() {
            self.coalesce_window_start_us = None;
        }
    }

    pub(super) fn prune_group_members_for_groupcast(&mut self, sem: GroupcastSemantics) {
        let Some(members) = self.groups.get(&sem.group_id) else {
            return;
        };
        let mut deduped = 0u64;
        match sem.kind {
            GroupcastKind::Off => {
                if !self.pending_on_off.is_empty() {
                    let before = self.pending_on_off.len();
                    for &member in members {
                        self.pending_on_off.remove(member);
                    }
                    deduped += before.saturating_sub(self.pending_on_off.len()) as u64;
                }
                if !self.pending_zcl.is_empty() {
                    let before = self.pending_zcl.len();
                    self.pending_zcl
                        .retain(|(addr, _, _)| members.binary_search(addr).is_err());
                    deduped += before.saturating_sub(self.pending_zcl.len()) as u64;
                }
                if !self.unicast_queue.is_empty() || !self.in_flight.is_empty() {
                    for &member in members {
                        Self::cancel_actuator_unicasts_multi_in(
                            &mut self.unicast_queue,
                            &mut self.in_flight,
                            &mut self.next_in_flight_timeout_us,
                            &mut self.canceled_tx_confirms,
                            member,
                            |tx| {
                                matches!(
                                    tx.cluster_id,
                                    CLUSTER_ON_OFF | CLUSTER_LEVEL_CONTROL | CLUSTER_COLOR_CONTROL
                                )
                            },
                        );
                    }
                }
                self.cancel_group_verifications_if(sem.group_id, |v| v.expected_on);
            }
            GroupcastKind::On => {
                if !self.pending_on_off.is_empty() {
                    let before = self.pending_on_off.len();
                    for &member in members {
                        self.pending_on_off.remove(member);
                    }
                    deduped += before.saturating_sub(self.pending_on_off.len()) as u64;
                }
                if !self.pending_zcl.is_empty() {
                    let before = self.pending_zcl.len();
                    self.pending_zcl.retain(|(addr, _, cmd)| {
                        !(members.binary_search(addr).is_ok()
                            && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                            && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                            && cmd.payload_len >= 1
                            && cmd.payload[0] == 0)
                    });
                    deduped += before.saturating_sub(self.pending_zcl.len()) as u64;
                }
                if !self.unicast_queue.is_empty() || !self.in_flight.is_empty() {
                    for &member in members {
                        Self::cancel_actuator_unicasts_multi_in(
                            &mut self.unicast_queue,
                            &mut self.in_flight,
                            &mut self.next_in_flight_timeout_us,
                            &mut self.canceled_tx_confirms,
                            member,
                            |tx| {
                                tx.cluster_id == CLUSTER_ON_OFF
                                    || (tx.cluster_id == CLUSTER_LEVEL_CONTROL
                                        && tx.payload[2] == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                                        && tx.payload.get(3) == Some(&0))
                            },
                        );
                    }
                }
                self.cancel_group_verifications_if(sem.group_id, |v| !v.expected_on);
            }
            GroupcastKind::Level { with_on_off: true } => {
                if !self.pending_on_off.is_empty() {
                    for &member in members {
                        if self.pending_on_off.remove_if_off(member) {
                            deduped += 1;
                        }
                    }
                }
                if !self.pending_zcl.is_empty() {
                    let before = self.pending_zcl.len();
                    self.pending_zcl.retain(|(addr, _, cmd)| {
                        !(members.binary_search(addr).is_ok()
                            && cmd.cluster_id == CLUSTER_LEVEL_CONTROL)
                    });
                    deduped += before.saturating_sub(self.pending_zcl.len()) as u64;
                }
                if !self.unicast_queue.is_empty() || !self.in_flight.is_empty() {
                    for &member in members {
                        Self::cancel_actuator_unicasts_multi_in(
                            &mut self.unicast_queue,
                            &mut self.in_flight,
                            &mut self.next_in_flight_timeout_us,
                            &mut self.canceled_tx_confirms,
                            member,
                            |tx| {
                                (tx.cluster_id == CLUSTER_ON_OFF
                                    && matches!(tx.payload[2], 0x00 | 0x40))
                                    || tx.cluster_id == CLUSTER_LEVEL_CONTROL
                            },
                        );
                    }
                }
                self.cancel_group_verifications_if(sem.group_id, |v| !v.expected_on);
            }
            GroupcastKind::Level { with_on_off: false } => {
                if !self.pending_zcl.is_empty() {
                    let before = self.pending_zcl.len();
                    self.pending_zcl.retain(|(addr, _, cmd)| {
                        !(members.binary_search(addr).is_ok()
                            && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                            && cmd.cmd_id == 0x00)
                    });
                    deduped += before.saturating_sub(self.pending_zcl.len()) as u64;
                }
                if !self.unicast_queue.is_empty() || !self.in_flight.is_empty() {
                    for &member in members {
                        Self::cancel_actuator_unicasts_in(
                            &mut self.unicast_queue,
                            &mut self.in_flight,
                            &mut self.next_in_flight_timeout_us,
                            &mut self.canceled_tx_confirms,
                            member,
                            CLUSTER_LEVEL_CONTROL,
                            |tx| tx.payload[2] == 0x00,
                        );
                    }
                }
            }
            GroupcastKind::Color(sub) => {
                if !self.pending_zcl.is_empty() {
                    let before = self.pending_zcl.len();
                    self.pending_zcl.retain(|(addr, _, cmd)| {
                        !(members.binary_search(addr).is_ok()
                            && cmd.cluster_id == CLUSTER_COLOR_CONTROL
                            && ColorSubKind::from_cmd_id(cmd.cmd_id)
                                .is_some_and(|ext| sub.supersedes(ext)))
                    });
                    deduped += before.saturating_sub(self.pending_zcl.len()) as u64;
                }
                if !self.unicast_queue.is_empty() || !self.in_flight.is_empty() {
                    for &member in members {
                        Self::cancel_actuator_unicasts_in(
                            &mut self.unicast_queue,
                            &mut self.in_flight,
                            &mut self.next_in_flight_timeout_us,
                            &mut self.canceled_tx_confirms,
                            member,
                            CLUSTER_COLOR_CONTROL,
                            |tx| {
                                ColorSubKind::from_cmd_id(tx.payload[2])
                                    .is_some_and(|ext| sub.supersedes(ext))
                            },
                        );
                    }
                }
            }
        }
        self.stats.deduped_commands += deduped;
        if self.pending_on_off.is_empty() && self.pending_zcl.is_empty() {
            self.coalesce_window_start_us = None;
        }
    }

    pub(super) fn prune_group_members_for_state_mutation(
        &mut self,
        gid: u16,
        expected_on: Option<bool>,
    ) {
        let Some(members) = self.groups.get(&gid) else {
            return;
        };
        let mut deduped = 0u64;
        for &member in members {
            self.known_light_states.remove(&member);
        }
        if !self.pending_on_off.is_empty() {
            let before = self.pending_on_off.len();
            for &member in members {
                self.pending_on_off.remove(member);
            }
            deduped += before.saturating_sub(self.pending_on_off.len()) as u64;
        }
        if (expected_on == Some(false) || expected_on.is_none()) && !self.pending_zcl.is_empty() {
            let before = self.pending_zcl.len();
            self.pending_zcl
                .retain(|(addr, _, _)| members.binary_search(addr).is_err());
            deduped += before.saturating_sub(self.pending_zcl.len()) as u64;
        }
        if expected_on == Some(false) {
            if !self.unicast_queue.is_empty() || !self.in_flight.is_empty() {
                for &member in members {
                    Self::cancel_actuator_unicasts_multi_in(
                        &mut self.unicast_queue,
                        &mut self.in_flight,
                        &mut self.next_in_flight_timeout_us,
                        &mut self.canceled_tx_confirms,
                        member,
                        |tx| {
                            matches!(
                                tx.cluster_id,
                                CLUSTER_ON_OFF | CLUSTER_LEVEL_CONTROL | CLUSTER_COLOR_CONTROL
                            )
                        },
                    );
                }
            }
        } else if expected_on == Some(true) {
            if !self.pending_zcl.is_empty() {
                let before = self.pending_zcl.len();
                self.pending_zcl.retain(|(addr, _, cmd)| {
                    !(members.binary_search(addr).is_ok()
                        && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                        && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                        && cmd.payload_len >= 1
                        && cmd.payload[0] == 0)
                });
                deduped += before.saturating_sub(self.pending_zcl.len()) as u64;
            }
            if !self.unicast_queue.is_empty() || !self.in_flight.is_empty() {
                for &member in members {
                    Self::cancel_actuator_unicasts_multi_in(
                        &mut self.unicast_queue,
                        &mut self.in_flight,
                        &mut self.next_in_flight_timeout_us,
                        &mut self.canceled_tx_confirms,
                        member,
                        |tx| {
                            tx.cluster_id == CLUSTER_ON_OFF
                                || (tx.cluster_id == CLUSTER_LEVEL_CONTROL
                                    && tx.payload[2] == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                                    && tx.payload.get(3) == Some(&0))
                        },
                    );
                }
            }
        }
        if let Some(exp) = expected_on {
            self.cancel_group_verifications_if(gid, |v| v.expected_on != exp);
        } else {
            self.cancel_group_verifications_if(gid, |_| true);
        }
        self.stats.deduped_commands += deduped;
        if self.pending_on_off.is_empty() && self.pending_zcl.is_empty() {
            self.coalesce_window_start_us = None;
        }
    }

    fn enqueue_coalesced_groupcast(
        &mut self,
        group_id: u16,
        payload: CoalescedGroupcastPayload,
        now_us: u64,
    ) -> bool {
        let kind = match payload {
            CoalescedGroupcastPayload::OnOff { on } => {
                if on {
                    GroupcastKind::On
                } else {
                    GroupcastKind::Off
                }
            }
            CoalescedGroupcastPayload::Zcl { cmd, .. } => match cmd.cluster_id {
                CLUSTER_LEVEL_CONTROL if cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF => {
                    if cmd.payload_len >= 1 && cmd.payload[0] == 0 {
                        GroupcastKind::Off
                    } else {
                        GroupcastKind::Level { with_on_off: true }
                    }
                }
                CLUSTER_LEVEL_CONTROL => GroupcastKind::Level { with_on_off: false },
                _ => GroupcastKind::Color(
                    ColorSubKind::from_cmd_id(cmd.cmd_id).unwrap_or(ColorSubKind::Full),
                ),
            },
        };
        let class = if matches!(kind, GroupcastKind::Off | GroupcastKind::On) {
            BroadcastClass::Priority
        } else {
            BroadcastClass::Interactive
        };

        let barrier_start = self
            .broadcast_queue
            .iter()
            .rposition(|q| q.is_group_barrier_for(group_id))
            .map_or(0, |idx| idx + 1);
        let min_cancel_pg_seq = if barrier_start > 0 {
            self.broadcast_queue[barrier_start - 1].seq
        } else {
            0
        };

        if self.pending_groupcasts.len() >= self.config.max_broadcast_queue {
            let will_replace_or_remove_in_pg = match kind {
                GroupcastKind::Off => self
                    .pending_groupcasts
                    .iter()
                    .any(|q| q.group_id == group_id && q.seq > min_cancel_pg_seq),
                GroupcastKind::On => self.pending_groupcasts.iter().any(|q| {
                    q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Off | GroupcastKind::On)
                }),
                GroupcastKind::Level { with_on_off: true } => {
                    self.pending_groupcasts.iter().any(|q| {
                        q.group_id == group_id
                            && q.seq > min_cancel_pg_seq
                            && matches!(q.kind, GroupcastKind::Off | GroupcastKind::Level { .. })
                    })
                }
                GroupcastKind::Level { with_on_off: false } => {
                    self.pending_groupcasts.iter().any(|q| {
                        q.group_id == group_id
                            && q.seq > min_cancel_pg_seq
                            && matches!(q.kind, GroupcastKind::Level { with_on_off: false })
                    })
                }
                GroupcastKind::Color(sub) => self.pending_groupcasts.iter().any(|q| {
                    q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Color(ext) if sub.supersedes(ext))
                }),
            };
            if !will_replace_or_remove_in_pg {
                self.stats.broadcasts_throttled += 1;
                return false;
            }
        }

        let seq = self.next_bcast_seq();

        match kind {
            GroupcastKind::Off => {
                // Cross-cancel any stale Level, Color, or On/Off in broadcast_queue after `barrier_start`.
                let mut i = barrier_start;
                while i < self.broadcast_queue.len() {
                    if matches!(
                        self.broadcast_queue[i].groupcast,
                        Some(GroupcastSemantics { group_id: gid, .. }) if gid == group_id
                    ) {
                        if let Some(cnt) =
                            self.broadcast_queue.remove(i).and_then(|q| q.aps_counter)
                        {
                            record_superseded_bcast_confirm(&mut self.canceled_tx_confirms, cnt);
                        }
                        self.stats.deduped_commands += 1;
                    } else {
                        i += 1;
                    }
                }
                let before = self.pending_groupcasts.len();
                self.pending_groupcasts.retain(|q| {
                    !(q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(
                            q.kind,
                            GroupcastKind::Level { .. } | GroupcastKind::Color(_)
                        ))
                });
                self.stats.deduped_commands += (before - self.pending_groupcasts.len()) as u64;
                if let Some(existing) = self.pending_groupcasts.iter_mut().find(|q| {
                    q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Off | GroupcastKind::On)
                }) {
                    existing.payload = payload;
                    existing.class = class;
                    existing.kind = kind;
                    existing.enqueued_at_us = now_us;
                    existing.seq = seq;
                    self.stats.deduped_commands += 1;
                    return true;
                }
            }
            GroupcastKind::On => {
                // Cross-cancel any stale On/Off in broadcast_queue after `barrier_start` (never Level/Color).
                let mut i = barrier_start;
                while i < self.broadcast_queue.len() {
                    if matches!(
                        self.broadcast_queue[i].groupcast,
                        Some(GroupcastSemantics {
                            group_id: gid,
                            kind: GroupcastKind::Off | GroupcastKind::On,
                        }) if gid == group_id
                    ) {
                        if let Some(cnt) =
                            self.broadcast_queue.remove(i).and_then(|q| q.aps_counter)
                        {
                            record_superseded_bcast_confirm(&mut self.canceled_tx_confirms, cnt);
                        }
                        self.stats.deduped_commands += 1;
                    } else {
                        i += 1;
                    }
                }
                if let Some(existing) = self.pending_groupcasts.iter_mut().find(|q| {
                    q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Off | GroupcastKind::On)
                }) {
                    existing.payload = payload;
                    existing.class = class;
                    existing.kind = kind;
                    existing.enqueued_at_us = now_us;
                    existing.seq = seq;
                    self.stats.deduped_commands += 1;
                    return true;
                }
            }
            GroupcastKind::Level { with_on_off: true } => {
                // Cross-cancel any stale Off or Level in broadcast_queue after `barrier_start`.
                let mut i = barrier_start;
                while i < self.broadcast_queue.len() {
                    if matches!(
                        self.broadcast_queue[i].groupcast,
                        Some(GroupcastSemantics {
                            group_id: gid,
                            kind: GroupcastKind::Off | GroupcastKind::Level { .. },
                        }) if gid == group_id
                    ) {
                        if let Some(cnt) =
                            self.broadcast_queue.remove(i).and_then(|q| q.aps_counter)
                        {
                            record_superseded_bcast_confirm(&mut self.canceled_tx_confirms, cnt);
                        }
                        self.stats.deduped_commands += 1;
                    } else {
                        i += 1;
                    }
                }
                let before = self.pending_groupcasts.len();
                self.pending_groupcasts.retain(|q| {
                    !(q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Off))
                });
                self.stats.deduped_commands += (before - self.pending_groupcasts.len()) as u64;
                if let Some(idx) = self.pending_groupcasts.iter().position(|q| {
                    q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Level { .. })
                }) {
                    let existing = &mut self.pending_groupcasts[idx];
                    existing.payload = payload;
                    existing.class = class;
                    existing.kind = kind;
                    existing.enqueued_at_us = now_us;
                    existing.seq = seq;
                    self.stats.deduped_commands += 1;
                    let mut i = idx + 1;
                    while i < self.pending_groupcasts.len() {
                        let q = &self.pending_groupcasts[i];
                        if q.group_id == group_id
                            && q.seq > min_cancel_pg_seq
                            && matches!(q.kind, GroupcastKind::Level { .. })
                        {
                            self.pending_groupcasts.remove(i);
                            self.stats.deduped_commands += 1;
                        } else {
                            i += 1;
                        }
                    }
                    return true;
                }
            }
            GroupcastKind::Level { with_on_off: false } => {
                let mut i = barrier_start;
                while i < self.broadcast_queue.len() {
                    if matches!(
                        self.broadcast_queue[i].groupcast,
                        Some(GroupcastSemantics {
                            group_id: gid,
                            kind: GroupcastKind::Level { with_on_off: false },
                        }) if gid == group_id
                    ) {
                        if let Some(cnt) =
                            self.broadcast_queue.remove(i).and_then(|q| q.aps_counter)
                        {
                            record_superseded_bcast_confirm(&mut self.canceled_tx_confirms, cnt);
                        }
                        self.stats.deduped_commands += 1;
                    } else {
                        i += 1;
                    }
                }
                if let Some(existing) = self.pending_groupcasts.iter_mut().find(|q| {
                    q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Level { with_on_off: false })
                }) {
                    existing.payload = payload;
                    existing.class = class;
                    existing.kind = kind;
                    existing.enqueued_at_us = now_us;
                    existing.seq = seq;
                    self.stats.deduped_commands += 1;
                    return true;
                }
            }
            GroupcastKind::Color(sub) => {
                let mut i = barrier_start;
                while i < self.broadcast_queue.len() {
                    if matches!(
                        self.broadcast_queue[i].groupcast,
                        Some(GroupcastSemantics {
                            group_id: gid,
                            kind: GroupcastKind::Color(ext),
                        }) if gid == group_id && sub.supersedes(ext)
                    ) {
                        if let Some(cnt) =
                            self.broadcast_queue.remove(i).and_then(|q| q.aps_counter)
                        {
                            record_superseded_bcast_confirm(&mut self.canceled_tx_confirms, cnt);
                        }
                        self.stats.deduped_commands += 1;
                    } else {
                        i += 1;
                    }
                }
                if let Some(idx) = self.pending_groupcasts.iter().position(|q| {
                    q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Color(ext) if sub.supersedes(ext))
                }) {
                    self.pending_groupcasts[idx].payload = payload;
                    self.pending_groupcasts[idx].class = class;
                    self.pending_groupcasts[idx].kind = kind;
                    self.pending_groupcasts[idx].enqueued_at_us = now_us;
                    self.pending_groupcasts[idx].seq = seq;
                    self.stats.deduped_commands += 1;
                    if sub == ColorSubKind::Full {
                        let mut i = idx + 1;
                        while i < self.pending_groupcasts.len() {
                            if self.pending_groupcasts[i].group_id == group_id
                                && self.pending_groupcasts[i].seq > min_cancel_pg_seq
                                && matches!(
                                    self.pending_groupcasts[i].kind,
                                    GroupcastKind::Color(_)
                                )
                            {
                                self.pending_groupcasts.remove(i);
                                self.stats.deduped_commands += 1;
                            } else {
                                i += 1;
                            }
                        }
                    }
                    return true;
                }
            }
        }

        if self.pending_groupcasts.len() >= self.config.max_broadcast_queue {
            self.stats.broadcasts_throttled += 1;
            return false;
        }
        let item = QueuedGroupcast {
            group_id,
            payload,
            class,
            kind,
            enqueued_at_us: now_us,
            throttled_counted: false,
            seq,
        };
        if class == BroadcastClass::Priority {
            let insert_pos = self
                .pending_groupcasts
                .iter()
                .position(|q| q.class != BroadcastClass::Priority)
                .unwrap_or(self.pending_groupcasts.len());
            self.pending_groupcasts.insert(insert_pos, item);
        } else {
            self.pending_groupcasts.push_back(item);
        }
        true
    }

    pub(super) fn schedule_group_verifications(
        &mut self,
        group_id: u16,
        expected_on: bool,
        now_us: u64,
    ) {
        if !self.config.verification_sweep_enabled {
            return;
        }
        let Some(members) = self.groups.get(&group_id) else {
            return;
        };
        let base_due = now_us.saturating_add(self.config.verification_delay_us);
        let stagger = self.config.verification_stagger_us;
        let mut need_refresh = false;
        let mut need_in_flight_recompute = false;
        for (idx, &dst_addr) in members.iter().enumerate() {
            let due_at_us = base_due.saturating_add((idx as u64).saturating_mul(stagger));
            if let Some(existing) = self
                .pending_verifications
                .iter_mut()
                .find(|v| v.dst_addr == dst_addr)
            {
                if let Some(old_cnt) = existing.probe_aps_counter {
                    if self.in_flight.remove(&(dst_addr, old_cnt)).is_some() {
                        need_in_flight_recompute = true;
                    }
                } else if existing.probe_sent {
                    need_refresh = true;
                }
                if existing.probe_sent {
                    self.unsent_verifications += 1;
                } else if existing.due_at_us == self.next_verification_due_us
                    && due_at_us > existing.due_at_us
                {
                    need_refresh = true;
                }
                existing.expected_on = expected_on;
                existing.due_at_us = due_at_us;
                existing.probe_sent = false;
                existing.probe_sent_at_us = 0;
                existing.probe_aps_counter = None;
                self.next_verification_due_us = self.next_verification_due_us.min(due_at_us);
            } else {
                self.pending_verifications.push(PendingVerification {
                    dst_addr,
                    expected_on,
                    due_at_us,
                    probe_sent: false,
                    probe_sent_at_us: 0,
                    probe_aps_counter: None,
                });
                self.unsent_verifications += 1;
                self.next_verification_due_us = self.next_verification_due_us.min(due_at_us);
            }
        }
        if need_in_flight_recompute {
            self.recompute_next_in_flight_timeout(now_us);
        }
        if need_refresh {
            self.refresh_verification_wakeup();
        }
    }

    pub(super) fn flush_coalescer(&mut self, now_us: u64) {
        self.coalesce_window_start_us = None;

        if !self.pending_on_off.is_empty() {
            self.targets_off_scratch.clear();
            self.targets_on_scratch.clear();
            self.pending_on_off
                .drain_split(&mut self.targets_off_scratch, &mut self.targets_on_scratch);

            let mut targets_off = core::mem::take(&mut self.targets_off_scratch);
            let mut targets_on = core::mem::take(&mut self.targets_on_scratch);
            let mixed = !targets_off.is_empty() && !targets_on.is_empty();
            if mixed {
                insertion_sort_by_key(&mut targets_off, |&x| x);
                insertion_sort_by_key(&mut targets_on, |&x| x);
            }

            if mixed {
                let off_orig = targets_off.clone();
                self.coalesce_polarity(false, now_us, &mut targets_off, &targets_on, true);
                self.coalesce_polarity(true, now_us, &mut targets_on, &off_orig, true);
            } else if !targets_off.is_empty() {
                self.coalesce_polarity(false, now_us, &mut targets_off, &[], false);
            } else if !targets_on.is_empty() {
                self.coalesce_polarity(true, now_us, &mut targets_on, &[], false);
            }

            targets_off.clear();
            targets_on.clear();
            self.targets_off_scratch = targets_off;
            self.targets_on_scratch = targets_on;
        }

        if !self.pending_zcl.is_empty() {
            self.flush_pending_zcl(now_us);
        }

        // If unicast_queue backpressure retained any unflushed targets back in
        // `pending_on_off`/`pending_zcl`, re-arm the coalescing window so they are
        // retried on a subsequent tick instead of being silently dropped. When
        // `coalesce_window_us == 0`, push the re-arm strictly into the future so
        // `next_wakeup_us(now_us)` cannot busy-spin at `now_us`.
        if !self.pending_on_off.is_empty() || !self.pending_zcl.is_empty() {
            self.coalesce_window_start_us = Some(if self.config.coalesce_window_us == 0 {
                now_us.saturating_add(self.config.unicast_pacing_us.max(1_000))
            } else {
                now_us
            });
        }
    }

    fn flush_pending_zcl(&mut self, now_us: u64) {
        let mut pending = core::mem::take(&mut self.pending_zcl);
        let mut bucket_targets = core::mem::take(&mut self.targets_off_scratch);
        let mut retained: Vec<(u16, u8, CoalescedZclCmd)> = Vec::new();
        while let Some((first_addr, src_ep, cmd)) = pending.first().copied() {
            bucket_targets.clear();
            bucket_targets.push(first_addr);
            let mut write = 0usize;
            for read in 1..pending.len() {
                let entry = pending[read];
                if entry.1 == src_ep && entry.2 == cmd {
                    bucket_targets.push(entry.0);
                } else {
                    pending[write] = entry;
                    write += 1;
                }
            }
            pending.truncate(write);

            let mut targets_sorted = false;
            loop {
                self.cand_scratch.clear();
                for &addr in bucket_targets.iter() {
                    if let Some(gids) = self.member_to_groups.get(&addr) {
                        for &gid in gids.as_slice() {
                            if let Some(last) = self.cand_scratch.last_mut() {
                                if last.0 == gid {
                                    last.1 += 1;
                                    continue;
                                }
                            } else {
                                self.cand_scratch.push((gid, 1));
                                continue;
                            }
                            match self.cand_scratch.binary_search_by_key(&gid, |&(g, _)| g) {
                                Ok(pos) => self.cand_scratch[pos].1 += 1,
                                Err(pos) => self.cand_scratch.insert(pos, (gid, 1)),
                            }
                        }
                    }
                }

                // Strict 100% full-group exact (src_ep, cmd) match only (matched == members.len(), matched >= 2).
                let mut best_group: Option<(usize, u16)> = None;
                for &(gid, matched) in &self.cand_scratch {
                    if matched < 2 {
                        continue;
                    }
                    if let Some((best_matched, _)) = best_group {
                        if matched < best_matched {
                            continue;
                        }
                    }
                    let Some(members) = self.groups.get(&gid) else {
                        continue;
                    };
                    if matched == members.len() {
                        best_group = Some((matched, gid));
                    }
                }

                match best_group {
                    Some((matched, gid)) => {
                        if !self.enqueue_coalesced_groupcast(
                            gid,
                            CoalescedGroupcastPayload::Zcl { src_ep, cmd },
                            now_us,
                        ) {
                            break;
                        }
                        self.stats.coalesced_groupcasts += 1;
                        self.stats.coalesced_commands_saved += (matched.saturating_sub(1)) as u64;
                        if matched == bucket_targets.len() {
                            bucket_targets.clear();
                            break;
                        }
                        if !targets_sorted {
                            insertion_sort_by_key(&mut bucket_targets, |&x| x);
                            targets_sorted = true;
                        }
                        if let Some(members) = self.groups.get(&gid) {
                            remove_sorted_in_place(&mut bucket_targets, members);
                        }
                    }
                    None => break,
                }
            }

            if !bucket_targets.is_empty() {
                if !targets_sorted {
                    insertion_sort_by_key(&mut bucket_targets, |&x| x);
                }
                for &addr in bucket_targets.iter() {
                    let zcl = self.encode_coalesced_zcl(&cmd);
                    if !self.enqueue_unicast(addr, 1, src_ep, cmd.cluster_id, PROFILE_HA, zcl) {
                        retained.push((addr, src_ep, cmd));
                    }
                }
            }
        }
        bucket_targets.clear();
        self.targets_off_scratch = bucket_targets;
        pending.clear();
        if !retained.is_empty() {
            pending.extend(retained);
        }
        self.pending_zcl = pending;
    }

    fn coalesce_polarity(
        &mut self,
        target_on: bool,
        now_us: u64,
        targets: &mut Vec<u16>,
        opposite_targets: &[u16],
        mut targets_sorted: bool,
    ) {
        // Greedily collapse matching registered groups (largest coverage first)
        // using the reverse member->groups index, O(1) full-group fast paths, and
        // O(M + T) two-pointer merges for partial groups.
        loop {
            self.cand_scratch.clear();
            for &addr in targets.iter() {
                if let Some(gids) = self.member_to_groups.get(&addr) {
                    for &gid in gids.as_slice() {
                        if let Some(last) = self.cand_scratch.last_mut() {
                            if last.0 == gid {
                                last.1 += 1;
                                continue;
                            }
                        } else {
                            self.cand_scratch.push((gid, 1));
                            continue;
                        }
                        match self.cand_scratch.binary_search_by_key(&gid, |&(g, _)| g) {
                            Ok(pos) => self.cand_scratch[pos].1 += 1,
                            Err(pos) => self.cand_scratch.insert(pos, (gid, 1)),
                        }
                    }
                }
            }

            let mut best_group: Option<(usize, u16)> = None;
            for &(gid, matched) in &self.cand_scratch {
                if matched < 2 {
                    continue;
                }
                if let Some((best_matched, _)) = best_group {
                    if matched < best_matched {
                        continue;
                    }
                }
                let Some(members) = self.groups.get(&gid) else {
                    continue;
                };
                let safe = if matched == members.len() {
                    true
                } else {
                    if !targets_sorted {
                        insertion_sort_by_key(targets, |&x| x);
                        targets_sorted = true;
                    }
                    self.group_safe_two_pointer(
                        members,
                        targets,
                        opposite_targets,
                        target_on,
                        now_us,
                    )
                };
                if safe {
                    best_group = Some((matched, gid));
                }
            }

            match best_group {
                Some((matched, gid)) => {
                    if !self.enqueue_coalesced_groupcast(
                        gid,
                        CoalescedGroupcastPayload::OnOff { on: target_on },
                        now_us,
                    ) {
                        break;
                    }
                    self.stats.coalesced_groupcasts += 1;
                    self.stats.coalesced_commands_saved += (matched.saturating_sub(1)) as u64;
                    if let Some(members) = self.groups.get(&gid) {
                        for &addr in members {
                            if matches!(self.known_light_states.get(&addr), Some(&(st, _)) if st != target_on)
                            {
                                self.known_light_states.remove(&addr);
                            }
                            Self::cancel_actuator_unicasts_in(
                                &mut self.unicast_queue,
                                &mut self.in_flight,
                                &mut self.next_in_flight_timeout_us,
                                &mut self.canceled_tx_confirms,
                                addr,
                                CLUSTER_ON_OFF,
                                |_| true,
                            );
                        }
                    }
                    if matched == targets.len() {
                        targets.clear();
                        break;
                    }
                    if !targets_sorted {
                        insertion_sort_by_key(targets, |&x| x);
                        targets_sorted = true;
                    }
                    if let Some(members) = self.groups.get(&gid) {
                        remove_sorted_in_place(targets, members);
                    }
                }
                None => break,
            }
        }

        // Remaining lights not covered by a groupcast go to the paced unicast queue
        // in deterministic sorted short-address order.
        if !targets.is_empty() {
            if !targets_sorted {
                insertion_sort_by_key(targets, |&x| x);
            }
            for &addr in targets.iter() {
                if matches!(self.known_light_states.get(&addr), Some(&(st, _)) if st != target_on) {
                    self.known_light_states.remove(&addr);
                }
                let tsn = self.alloc_zcl_tsn();
                let cmd = if target_on {
                    OnOffCmd::On
                } else {
                    OnOffCmd::Off
                };
                let zcl = Self::encode_zcl_on_off_inline(tsn, cmd);
                if !self.enqueue_unicast(addr, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl) {
                    self.pending_on_off.insert(addr, target_on);
                }
            }
        }
    }
}
