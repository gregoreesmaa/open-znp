// SPDX-License-Identifier: MIT OR Apache-2.0

//! Two-Gear 9-second BTT sliding-window NWK broadcast governor.

use zeroize::Zeroize;

use super::types::{
    record_superseded_bcast_confirm, BroadcastClass, BroadcastTx, ColorSubKind, GroupcastKind,
    GroupcastSemantics, ParsedBroadcastMeta, QueuedBroadcast, BTT_MAX_ACTIVE, BTT_WINDOW_US,
    GENERAL_BCAST_MAX_ACTIVE, GENERAL_BCAST_SPACING_US, INTERACTIVE_GEAR1_SPACING_US,
    INTERACTIVE_GEAR2_SPACING_US, INTERACTIVE_SETTLE_IDLE_US, LINK_STATUS_SPACING_US,
    PRIORITY_BCAST_FAST_SPACING_US, PRIORITY_BCAST_SPACING_US,
};
use super::StormShaper;

impl StormShaper {
    /// Prune expired timestamps (`now_us - ts >= BTT_WINDOW_US`) from `btt_tx_us`.
    #[inline]
    pub(super) fn prune_btt(&mut self, now_us: u64) {
        let mut first_valid = 0usize;
        while first_valid < self.btt_tx_len
            && now_us.saturating_sub(self.btt_tx_us[first_valid]) >= BTT_WINDOW_US
        {
            first_valid += 1;
        }
        if first_valid > 0 {
            self.btt_tx_us.copy_within(first_valid..self.btt_tx_len, 0);
            self.btt_tx_len -= first_valid;
        }
    }

    /// Return the slice of `btt_tx_us` timestamps still active within the last `BTT_WINDOW_US`.
    #[inline]
    fn active_btt_slice(&self, now_us: u64) -> &[u64] {
        let mut first_valid = 0usize;
        while first_valid < self.btt_tx_len
            && now_us.saturating_sub(self.btt_tx_us[first_valid]) >= BTT_WINDOW_US
        {
            first_valid += 1;
        }
        &self.btt_tx_us[first_valid..self.btt_tx_len]
    }

    /// Record a coordinator multi-hop broadcast transmission in the 9 s BTT sliding window.
    #[inline]
    pub(super) fn record_multihop_bcast(&mut self, now_us: u64) {
        self.prune_btt(now_us);
        if self.btt_tx_len >= BTT_MAX_ACTIVE {
            self.btt_tx_us.copy_within(1..BTT_MAX_ACTIVE, 0);
            self.btt_tx_len = BTT_MAX_ACTIVE - 1;
        }
        self.btt_tx_us[self.btt_tx_len] = now_us;
        self.btt_tx_len += 1;
        self.last_multihop_bcast_us = Some(now_us);
        self.last_any_bcast_us = Some(now_us);
    }

    /// Compute the exact timestamp at which a broadcast of `class` becomes eligible to transmit
    /// under the Two-Gear 9-second BTT sliding-window governor.
    ///
    /// Returns a value `<= now_us` if and only if it can transmit immediately at `now_us`.
    pub(super) fn btt_eligible_at_us(
        &self,
        class: BroadcastClass,
        enqueued_at_us: Option<u64>,
        now_us: u64,
    ) -> u64 {
        match class {
            BroadcastClass::LinkStatus1Hop => self
                .last_any_bcast_us
                .map_or(0, |last| last.saturating_add(LINK_STATUS_SPACING_US)),
            BroadcastClass::Priority => {
                let active = self.active_btt_slice(now_us);
                let fast_at = self.last_multihop_bcast_us.map_or(0, |last| {
                    last.saturating_add(PRIORITY_BCAST_FAST_SPACING_US)
                });
                let spacing_at = if active.len() < 3 {
                    fast_at
                } else {
                    let normal_at = self
                        .last_multihop_bcast_us
                        .map_or(0, |last| last.saturating_add(PRIORITY_BCAST_SPACING_US));
                    let drop_to_2 = active[active.len() - 3]
                        .saturating_add(BTT_WINDOW_US)
                        .max(fast_at);
                    normal_at.min(drop_to_2)
                };
                if active.len() < BTT_MAX_ACTIVE {
                    spacing_at
                } else {
                    let slot_free_at =
                        active[active.len() - BTT_MAX_ACTIVE].saturating_add(BTT_WINDOW_US);
                    spacing_at.max(slot_free_at)
                }
            }
            BroadcastClass::Interactive => {
                let active = self.active_btt_slice(now_us);
                let gear1_at = self
                    .last_multihop_bcast_us
                    .map_or(0, |last| last.saturating_add(INTERACTIVE_GEAR1_SPACING_US));
                let gear2_at = self
                    .last_multihop_bcast_us
                    .map_or(0, |last| last.saturating_add(INTERACTIVE_GEAR2_SPACING_US));
                let enq = enqueued_at_us.unwrap_or(now_us);
                let settle_at = enq.saturating_add(INTERACTIVE_SETTLE_IDLE_US).max(gear1_at);
                match active.len() {
                    0..=3 => gear1_at,
                    4 | 5 => {
                        let drop_to_3 = active[active.len() - 4]
                            .saturating_add(BTT_WINDOW_US)
                            .max(gear1_at);
                        gear2_at.min(drop_to_3)
                    }
                    6 => {
                        let leave_6_at = active[0].saturating_add(BTT_WINDOW_US);
                        let drop_to_5 = leave_6_at.max(gear2_at);
                        let drop_to_3 = active[active.len() - 4]
                            .saturating_add(BTT_WINDOW_US)
                            .max(gear1_at);
                        if settle_at < leave_6_at {
                            settle_at
                        } else {
                            drop_to_5.min(drop_to_3)
                        }
                    }
                    _ => {
                        const _: () = assert!(BTT_MAX_ACTIVE <= 7);
                        let drop_to_6 = active
                            .get(active.len().saturating_sub(BTT_MAX_ACTIVE))
                            .copied()
                            .unwrap_or(now_us)
                            .saturating_add(BTT_WINDOW_US);
                        let leave_6_at = active[active.len() - 6].saturating_add(BTT_WINDOW_US);
                        let drop_to_5 = leave_6_at.max(gear2_at);
                        let drop_to_3 = active[active.len() - 4]
                            .saturating_add(BTT_WINDOW_US)
                            .max(gear1_at);
                        let in_6_at = drop_to_6.max(settle_at);
                        if in_6_at < leave_6_at {
                            in_6_at
                        } else {
                            drop_to_5.min(drop_to_3)
                        }
                    }
                }
            }
            BroadcastClass::General => {
                let active = self.active_btt_slice(now_us);
                let spacing_at = self
                    .last_multihop_bcast_us
                    .map_or(0, |last| last.saturating_add(GENERAL_BCAST_SPACING_US));
                if active.len() < GENERAL_BCAST_MAX_ACTIVE {
                    spacing_at
                } else {
                    let slot_free_at = active[active.len() - GENERAL_BCAST_MAX_ACTIVE]
                        .saturating_add(BTT_WINDOW_US);
                    spacing_at.max(slot_free_at)
                }
            }
        }
    }

    #[inline]
    pub(super) fn broadcast_item_eligible_at_us(&self, item: &QueuedBroadcast, now_us: u64) -> u64 {
        self.btt_eligible_at_us(item.class, item.enqueued_at_us, now_us)
    }

    /// Return `true` if `class` is currently blocked by BTT budget (spacing satisfied, but
    /// sliding-window cap prevents emission).
    #[inline]
    pub(super) fn is_btt_throttled(&self, class: BroadcastClass, now_us: u64) -> bool {
        let active_len = self.active_btt_slice(now_us).len();
        let since_last = self
            .last_multihop_bcast_us
            .map_or(u64::MAX, |last| now_us.saturating_sub(last));
        match class {
            BroadcastClass::LinkStatus1Hop => false,
            BroadcastClass::Priority => {
                active_len >= BTT_MAX_ACTIVE && since_last >= PRIORITY_BCAST_SPACING_US
            }
            BroadcastClass::Interactive => {
                active_len >= BTT_MAX_ACTIVE && since_last >= INTERACTIVE_GEAR1_SPACING_US
            }
            BroadcastClass::General => {
                active_len >= GENERAL_BCAST_MAX_ACTIVE && since_last >= GENERAL_BCAST_SPACING_US
            }
        }
    }

    #[inline]
    pub(super) fn is_broadcast_btt_throttled(&self, item: &QueuedBroadcast, now_us: u64) -> bool {
        self.is_btt_throttled(item.class, now_us)
    }

    #[inline]
    pub(super) fn next_bcast_seq(&mut self) -> u64 {
        self.bcast_seq = self.bcast_seq.wrapping_add(1);
        self.bcast_seq
    }

    /// Return the number of coordinator multi-hop broadcasts currently active in the
    /// 9-second BTT sliding window at `now_us`.
    pub fn active_btt_count(&self, now_us: u64) -> usize {
        self.active_btt_slice(now_us).len()
    }

    /// Enqueue a NWK broadcast frame subject to the Two-Gear 9-second BTT governor and
    /// absolute-only semantic APS Groupcast coalescing.
    ///
    /// Duplicate queued `Link Status` (`0x08`), `MTORR` (`0x01` with `many_to_one != 0`),
    /// and absolute APS Groupcast actuator commands (`Off`, `On`, `MoveToLevel`,
    /// `MoveToLevelWithOnOff`, absolute `ColorControl`) coalesce in place and return `true`
    /// even when the queue is at `max_broadcast_queue`.
    pub fn enqueue_broadcast(&mut self, tx: BroadcastTx) -> bool {
        self.enqueue_broadcast_inner(tx, None)
    }

    /// Timestamped variant of [`Self::enqueue_broadcast`] that records `enqueued_at_us = Some(now_us)`
    /// immediately (for exact finger-lift settle timing and `next_wakeup_us` before the next `tick`).
    pub fn enqueue_broadcast_at(&mut self, tx: BroadcastTx, now_us: u64) -> bool {
        self.enqueue_broadcast_inner(tx, Some(now_us))
    }

    fn enqueue_broadcast_inner(
        &mut self,
        mut tx: BroadcastTx,
        enqueued_at_us: Option<u64>,
    ) -> bool {
        if let Some(kind) = Self::coalesceable_nwk_bcast_kind(&tx) {
            if let Some(idx) = self
                .broadcast_queue
                .iter()
                .position(|q| Self::coalesceable_nwk_bcast_kind(&q.tx) == Some(kind))
            {
                let seq = self.next_bcast_seq();
                let existing = &mut self.broadcast_queue[idx];
                existing.tx = tx;
                existing.enqueued_at_us = enqueued_at_us;
                existing.seq = seq;
                return true;
            }
        }

        let ParsedBroadcastMeta {
            class,
            groupcast,
            group_state_mutation,
            non_coalesceable_group_id,
            aps_counter,
        } = Self::classify_aps_broadcast(&tx);

        if let Some(sem) = groupcast {
            let barrier_start = self
                .broadcast_queue
                .iter()
                .rposition(|q| q.is_group_barrier_for(sem.group_id))
                .map_or(0, |idx| idx + 1);
            let min_cancel_pg_seq = if barrier_start > 0 {
                self.broadcast_queue[barrier_start - 1].seq
            } else {
                0
            };
            // If `broadcast_queue` is full and this incoming groupcast will neither replace
            // nor evict an entry in `broadcast_queue[barrier_start..]`, reject immediately
            // BEFORE pruning `pending_groupcasts` so a throttled broadcast cannot silently
            // drop queued work.
            if self.broadcast_queue.len() >= self.config.max_broadcast_queue {
                let will_replace_or_remove_in_bq = match sem.kind {
                    GroupcastKind::Off => {
                        self.broadcast_queue.iter().skip(barrier_start).any(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics { group_id, .. }) if group_id == sem.group_id
                            )
                        })
                    }
                    GroupcastKind::On => {
                        self.broadcast_queue.iter().skip(barrier_start).any(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Off | GroupcastKind::On,
                                }) if group_id == sem.group_id
                            )
                        })
                    }
                    GroupcastKind::Level { with_on_off: true } => {
                        self.broadcast_queue.iter().skip(barrier_start).any(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Off | GroupcastKind::Level { .. },
                                }) if group_id == sem.group_id
                            )
                        })
                    }
                    GroupcastKind::Level { with_on_off: false } => {
                        self.broadcast_queue.iter().skip(barrier_start).any(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Level { with_on_off: false },
                                }) if group_id == sem.group_id
                            )
                        })
                    }
                    GroupcastKind::Color(sub) => {
                        self.broadcast_queue.iter().skip(barrier_start).any(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Color(ext),
                                }) if group_id == sem.group_id && sub.supersedes(ext)
                            )
                        })
                    }
                };
                if !will_replace_or_remove_in_bq {
                    self.stats.broadcasts_throttled += 1;
                    tx.payload.zeroize();
                    return false;
                }
            }
            self.prune_group_members_for_groupcast(sem);
            let seq = self.next_bcast_seq();
            match sem.kind {
                GroupcastKind::Off => {
                    // Cross-cancel any stale queued Level, Color, or On/Off in pending_groupcasts
                    // that were enqueued after the latest group barrier.
                    if !self.pending_groupcasts.is_empty() {
                        let before_pg = self.pending_groupcasts.len();
                        self.pending_groupcasts
                            .retain(|q| !(q.group_id == sem.group_id && q.seq > min_cancel_pg_seq));
                        self.stats.deduped_commands +=
                            before_pg.saturating_sub(self.pending_groupcasts.len()) as u64;
                    }
                    // Remove any stale queued Level AND Color groupcasts after `barrier_start`.
                    let mut i = barrier_start;
                    while i < self.broadcast_queue.len() {
                        if matches!(
                            self.broadcast_queue[i].groupcast,
                            Some(GroupcastSemantics {
                                group_id,
                                kind: GroupcastKind::Level { .. } | GroupcastKind::Color(_),
                            }) if group_id == sem.group_id
                        ) {
                            if let Some(cnt) =
                                self.broadcast_queue.remove(i).and_then(|q| q.aps_counter)
                            {
                                record_superseded_bcast_confirm(
                                    &mut self.canceled_tx_confirms,
                                    cnt,
                                );
                            }
                            self.stats.deduped_commands += 1;
                        } else {
                            i += 1;
                        }
                    }

                    // Replace any existing queued OnOff (Off or On) after `barrier_start` in place.
                    if let Some(existing) = self
                        .broadcast_queue
                        .iter_mut()
                        .skip(barrier_start)
                        .find(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Off | GroupcastKind::On,
                                }) if group_id == sem.group_id
                            )
                        })
                    {
                        if let Some(old_cnt) = existing.aps_counter {
                            record_superseded_bcast_confirm(
                                &mut self.canceled_tx_confirms,
                                old_cnt,
                            );
                        }
                        existing.tx = tx;
                        existing.class = class;
                        existing.groupcast = groupcast;
                        existing.aps_counter = aps_counter;
                        existing.enqueued_at_us = enqueued_at_us;
                        existing.seq = seq;
                        self.stats.deduped_commands += 1;
                        return true;
                    }
                }
                GroupcastKind::On => {
                    // NEVER cancel queued Level or Color!
                    // Cross-cancel any stale queued On/Off in pending_groupcasts after the latest barrier.
                    if !self.pending_groupcasts.is_empty() {
                        let before_pg = self.pending_groupcasts.len();
                        self.pending_groupcasts.retain(|q| {
                            !(q.group_id == sem.group_id
                                && q.seq > min_cancel_pg_seq
                                && matches!(q.kind, GroupcastKind::Off | GroupcastKind::On))
                        });
                        self.stats.deduped_commands +=
                            before_pg.saturating_sub(self.pending_groupcasts.len()) as u64;
                    }
                    // Replace any existing queued OnOff (Off or On) after `barrier_start` in place.
                    if let Some(existing) = self
                        .broadcast_queue
                        .iter_mut()
                        .skip(barrier_start)
                        .find(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Off | GroupcastKind::On,
                                }) if group_id == sem.group_id
                            )
                        })
                    {
                        if let Some(old_cnt) = existing.aps_counter {
                            record_superseded_bcast_confirm(
                                &mut self.canceled_tx_confirms,
                                old_cnt,
                            );
                        }
                        existing.tx = tx;
                        existing.class = class;
                        existing.groupcast = groupcast;
                        existing.aps_counter = aps_counter;
                        existing.enqueued_at_us = enqueued_at_us;
                        existing.seq = seq;
                        self.stats.deduped_commands += 1;
                        return true;
                    }
                }
                GroupcastKind::Level { with_on_off: true } => {
                    // Cross-cancel any stale Off or Level in pending_groupcasts after the latest barrier.
                    if !self.pending_groupcasts.is_empty() {
                        let before_pg = self.pending_groupcasts.len();
                        self.pending_groupcasts.retain(|q| {
                            !(q.group_id == sem.group_id
                                && q.seq > min_cancel_pg_seq
                                && matches!(
                                    q.kind,
                                    GroupcastKind::Off | GroupcastKind::Level { .. }
                                ))
                        });
                        self.stats.deduped_commands +=
                            before_pg.saturating_sub(self.pending_groupcasts.len()) as u64;
                    }
                    // Cancel any stale queued Off after `barrier_start` (prevents dark-flash
                    // reversal when dragging back up from 0%).
                    let mut i = barrier_start;
                    while i < self.broadcast_queue.len() {
                        if matches!(
                            self.broadcast_queue[i].groupcast,
                            Some(GroupcastSemantics {
                                group_id,
                                kind: GroupcastKind::Off,
                            }) if group_id == sem.group_id
                        ) {
                            if let Some(cnt) =
                                self.broadcast_queue.remove(i).and_then(|q| q.aps_counter)
                            {
                                record_superseded_bcast_confirm(
                                    &mut self.canceled_tx_confirms,
                                    cnt,
                                );
                            }
                            self.stats.deduped_commands += 1;
                        } else {
                            i += 1;
                        }
                    }

                    // Replace any existing queued Level after `barrier_start` in place,
                    // and prune any additional trailing Level entries for the same group_id.
                    if let Some(rel) =
                        self.broadcast_queue
                            .iter()
                            .skip(barrier_start)
                            .position(|q| {
                                matches!(
                                    q.groupcast,
                                    Some(GroupcastSemantics {
                                        group_id,
                                        kind: GroupcastKind::Level { .. },
                                    }) if group_id == sem.group_id
                                )
                            })
                    {
                        let idx = barrier_start + rel;
                        let existing = &mut self.broadcast_queue[idx];
                        if let Some(old_cnt) = existing.aps_counter {
                            record_superseded_bcast_confirm(
                                &mut self.canceled_tx_confirms,
                                old_cnt,
                            );
                        }
                        existing.tx = tx;
                        existing.class = class;
                        existing.groupcast = groupcast;
                        existing.aps_counter = aps_counter;
                        existing.enqueued_at_us = enqueued_at_us;
                        existing.seq = seq;
                        self.stats.deduped_commands += 1;
                        let mut i = idx + 1;
                        while i < self.broadcast_queue.len() {
                            if matches!(
                                self.broadcast_queue[i].groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Level { .. },
                                }) if group_id == sem.group_id
                            ) {
                                if let Some(cnt) =
                                    self.broadcast_queue.remove(i).and_then(|q| q.aps_counter)
                                {
                                    record_superseded_bcast_confirm(
                                        &mut self.canceled_tx_confirms,
                                        cnt,
                                    );
                                }
                                self.stats.deduped_commands += 1;
                            } else {
                                i += 1;
                            }
                        }
                        return true;
                    }
                }
                GroupcastKind::Level { with_on_off: false } => {
                    if !self.pending_groupcasts.is_empty() {
                        let before_pg = self.pending_groupcasts.len();
                        self.pending_groupcasts.retain(|q| {
                            !(q.group_id == sem.group_id
                                && q.seq > min_cancel_pg_seq
                                && matches!(q.kind, GroupcastKind::Level { with_on_off: false }))
                        });
                        self.stats.deduped_commands +=
                            before_pg.saturating_sub(self.pending_groupcasts.len()) as u64;
                    }
                    if let Some(existing) = self
                        .broadcast_queue
                        .iter_mut()
                        .skip(barrier_start)
                        .find(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Level { with_on_off: false },
                                }) if group_id == sem.group_id
                            )
                        })
                    {
                        if let Some(old_cnt) = existing.aps_counter {
                            record_superseded_bcast_confirm(
                                &mut self.canceled_tx_confirms,
                                old_cnt,
                            );
                        }
                        existing.tx = tx;
                        existing.class = class;
                        existing.groupcast = groupcast;
                        existing.aps_counter = aps_counter;
                        existing.enqueued_at_us = enqueued_at_us;
                        existing.seq = seq;
                        self.stats.deduped_commands += 1;
                        return true;
                    }
                }
                GroupcastKind::Color(sub) => {
                    if !self.pending_groupcasts.is_empty() {
                        let before_pg = self.pending_groupcasts.len();
                        self.pending_groupcasts.retain(|q| {
                            !(q.group_id == sem.group_id
                                && q.seq > min_cancel_pg_seq
                                && matches!(q.kind, GroupcastKind::Color(ext) if sub.supersedes(ext)))
                        });
                        self.stats.deduped_commands +=
                            before_pg.saturating_sub(self.pending_groupcasts.len()) as u64;
                    }
                    if let Some(rel) =
                        self.broadcast_queue
                            .iter()
                            .skip(barrier_start)
                            .position(|q| {
                                matches!(
                                    q.groupcast,
                                    Some(GroupcastSemantics {
                                        group_id,
                                        kind: GroupcastKind::Color(ext),
                                    }) if group_id == sem.group_id && sub.supersedes(ext)
                                )
                            })
                    {
                        let idx = barrier_start + rel;
                        if let Some(old_cnt) = self.broadcast_queue[idx].aps_counter {
                            record_superseded_bcast_confirm(
                                &mut self.canceled_tx_confirms,
                                old_cnt,
                            );
                        }
                        self.broadcast_queue[idx].tx = tx;
                        self.broadcast_queue[idx].class = class;
                        self.broadcast_queue[idx].groupcast = groupcast;
                        self.broadcast_queue[idx].aps_counter = aps_counter;
                        self.broadcast_queue[idx].enqueued_at_us = enqueued_at_us;
                        self.broadcast_queue[idx].seq = seq;
                        self.stats.deduped_commands += 1;
                        if sub == ColorSubKind::Full {
                            let mut i = idx + 1;
                            while i < self.broadcast_queue.len() {
                                if matches!(
                                    self.broadcast_queue[i].groupcast,
                                    Some(GroupcastSemantics {
                                        group_id,
                                        kind: GroupcastKind::Color(_),
                                    }) if group_id == sem.group_id
                                ) {
                                    if let Some(cnt) =
                                        self.broadcast_queue.remove(i).and_then(|q| q.aps_counter)
                                    {
                                        record_superseded_bcast_confirm(
                                            &mut self.canceled_tx_confirms,
                                            cnt,
                                        );
                                    }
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
        }

        if self.broadcast_queue.len() >= self.config.max_broadcast_queue {
            self.stats.broadcasts_throttled += 1;
            tx.payload.zeroize();
            return false;
        }
        if let Some((gid, expected_on)) = group_state_mutation {
            self.prune_group_members_for_state_mutation(gid, expected_on);
        }

        let seq = self.next_bcast_seq();
        let item = QueuedBroadcast {
            tx,
            class,
            groupcast,
            group_state_mutation,
            non_coalesceable_group_id,
            aps_counter,
            enqueued_at_us,
            throttled_counted: false,
            seq,
        };

        if class == BroadcastClass::Priority {
            // Jump ahead of non-priority queued broadcasts, behind any earlier priority broadcasts,
            // and strictly after any earlier group ordering barrier for the same group_id.
            let mut insert_pos = self
                .broadcast_queue
                .iter()
                .position(|q| q.class != BroadcastClass::Priority)
                .unwrap_or(self.broadcast_queue.len());
            if let Some(gid) = item.group_barrier_id() {
                if let Some(last_same_group_idx) = self
                    .broadcast_queue
                    .iter()
                    .rposition(|q| q.target_group_id() == Some(gid))
                {
                    insert_pos = insert_pos.max(last_same_group_idx + 1);
                }
            } else if let Some(gid) = item.groupcast.map(|sem| sem.group_id) {
                if let Some(last_barrier_idx) = self
                    .broadcast_queue
                    .iter()
                    .rposition(|q| q.is_group_barrier_for(gid))
                {
                    insert_pos = insert_pos.max(last_barrier_idx + 1);
                }
            }
            self.broadcast_queue.insert(insert_pos, item);
        } else {
            self.broadcast_queue.push_back(item);
        }
        true
    }
}

#[cfg(test)]
mod btt_priority_wakeup_tests {
    use super::*;
    use crate::storm_shaper::StormShaperConfig;

    #[test]
    fn priority_bcast_wakeup_accounts_for_btt_drop_below_3() {
        let mut s = StormShaper::new(StormShaperConfig::default());
        s.record_multihop_bcast(0);
        s.record_multihop_bcast(8_900_000);
        s.record_multihop_bcast(8_950_000);
        // At 8_990_000, active.len() == 3; at 9_000_000, slot 0 expires leaving 2 < 3
        // and fast spacing (8_950_000 + 40_000 = 8_990_000) is already met.
        assert_eq!(
            s.btt_eligible_at_us(BroadcastClass::Priority, None, 8_990_000),
            9_000_000
        );

        let mut s7 = StormShaper::new(StormShaperConfig::default());
        for _ in 0..5 {
            s7.record_multihop_bcast(0);
        }
        s7.record_multihop_bcast(8_950_000);
        s7.record_multihop_bcast(8_960_000);
        // At 8_990_000, active.len() == 7; at 9_000_000 all five 0-slots expire leaving 2 < 3
        // and fast spacing (8_960_000 + 40_000 = 9_000_000) is met immediately at 9_000_000.
        assert_eq!(
            s7.btt_eligible_at_us(BroadcastClass::Priority, None, 8_990_000),
            9_000_000
        );
    }

    #[test]
    fn interactive_bcast_wakeup_avoids_spurious_early_wakeup_at_6_and_7() {
        let mut s6 = StormShaper::new(StormShaperConfig::default());
        for ts in [0, 8_000_000, 8_100_000, 8_200_000, 8_300_000, 8_900_000] {
            s6.record_multihop_bcast(ts);
        }
        let pred6 = s6.btt_eligible_at_us(BroadcastClass::Interactive, Some(8_950_000), 8_950_000);
        assert_eq!(pred6, 10_100_000);
        assert!(
            s6.btt_eligible_at_us(BroadcastClass::Interactive, Some(8_950_000), pred6) <= pred6
        );

        let mut s7 = StormShaper::new(StormShaperConfig::default());
        for ts in [0, 0, 8_000_000, 8_100_000, 8_200_000, 8_300_000, 8_900_000] {
            s7.record_multihop_bcast(ts);
        }
        let pred7 = s7.btt_eligible_at_us(BroadcastClass::Interactive, Some(8_950_000), 8_950_000);
        assert_eq!(pred7, 10_100_000);
        assert!(
            s7.btt_eligible_at_us(BroadcastClass::Interactive, Some(8_950_000), pred7) <= pred7
        );
    }
}
