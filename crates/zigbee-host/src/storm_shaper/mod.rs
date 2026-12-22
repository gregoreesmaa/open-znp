// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zigbee Burst & Storm Shaper:
//! - Two-Gear 9-second BTT sliding-window NWK broadcast governor (<= 7 multi-hop broadcasts / 9 s)
//! - Absolute-only semantic APS Groupcast coalescing (Off/On/Level/Color, preserving relative commands)
//! - Multi-bulb Groupcast Coalescer (collapses e.g. 20-light Siri stampede within 100 ms into 1 APS Groupcast)
//! - State-aware command deduplication (skips lights already known to be in the target state)
//! - Paced unicast TX queue with APS ACK tracking, bounded retries (max 3 retries, 1,500 ms timeout), and dedup

#[cfg(feature = "multipan-shaper")]
mod btt_governor;
#[cfg(feature = "multipan-shaper")]
mod groupcast_coalescer;
#[cfg(not(feature = "multipan-shaper"))]
mod tx_pacer;
mod types;
#[cfg(feature = "multipan-shaper")]
mod unicast_queue;

#[cfg(feature = "multipan-shaper")]
use alloc::collections::VecDeque;
#[cfg(feature = "multipan-shaper")]
use alloc::vec::Vec;

#[cfg(feature = "multipan-shaper")]
use crate::aps_zcl::{
    ZclHeader, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA, ZCL_ATTR_ON_OFF,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, ZCL_CMD_READ_ATTRIBUTES,
};
#[cfg(feature = "multipan-shaper")]
use crate::host::SmallSortedMap;

pub(crate) use types::HostScheduledTx;
#[cfg(feature = "multipan-shaper")]
use types::{
    record_canceled_tx_confirm, remove_in_flight_for_addr, BroadcastClass,
    CoalescedGroupcastPayload, GroupcastKind, PendingVerification, QueuedBroadcast,
    QueuedGroupcast, QueuedUnicast, ScheduledSink,
};
pub use types::{
    BroadcastTx, CanceledTxConfirm, CoalescedZclCmd, InlinePayload, ScheduledTx, StormShaperConfig,
    StormShaperStats, UnicastTx, BTT_MAX_ACTIVE, BTT_WINDOW_US, DEFAULT_STATE_TTL_US,
    DEFAULT_VERIFICATION_DELAY_US, DEFAULT_VERIFICATION_STAGGER_US,
    DEFAULT_VERIFICATION_TIMEOUT_US, GENERAL_BCAST_MAX_ACTIVE, GENERAL_BCAST_SPACING_US,
    INLINE_PAYLOAD_CAP, INTERACTIVE_GEAR1_SPACING_US, INTERACTIVE_GEAR2_SPACING_US,
    INTERACTIVE_SETTLE_IDLE_US, LINK_STATUS_SPACING_US, MAX_FAST_CCA_RETRIES,
    MAX_KNOWN_LIGHT_STATES, PRIORITY_BCAST_FAST_SPACING_US, PRIORITY_BCAST_SPACING_US,
    STORM_SHAPER_MAX_IN_FLIGHT,
};
#[cfg(feature = "multipan-shaper")]
pub(crate) use types::{PendingOnOffMap, SmallGroupList};

#[cfg(not(feature = "multipan-shaper"))]
pub use tx_pacer::{TxPacer, TX_PACER_MAX_APS_RETRIES, TX_PACER_MAX_UNICAST_QUEUE};

// VENDOR-QUIRK(tuya): Per-destination in-flight cap preventing a single non-ACKing peer
// (e.g. Tuya 0xEF00 devices) from exhausting the global in-flight table.
/// Maximum concurrent in-flight ACK-tracked unicasts per destination address
/// (`4` in `tables-128`, `8` in `tables-256`) so a single non-ACKing peer cannot
/// saturate the global in-flight table and head-of-line block healthy peers.
#[cfg(all(feature = "tables-128", not(feature = "tables-256")))]
pub const MAX_IN_FLIGHT_PER_DEST: usize = 4;
/// Maximum concurrent in-flight ACK-tracked unicasts per destination address
/// (`4` in `tables-128`, `8` in `tables-256`) so a single non-ACKing peer cannot
/// saturate the global in-flight table and head-of-line block healthy peers.
#[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
pub const MAX_IN_FLIGHT_PER_DEST: usize = 8;

#[cfg(feature = "multipan-shaper")]
pub(crate) type HostShaper = StormShaper;
#[cfg(not(feature = "multipan-shaper"))]
pub(crate) type HostShaper = TxPacer;

/// Zigbee Burst & Storm Shaper.
#[cfg(feature = "multipan-shaper")]
#[derive(Clone, Debug)]
pub struct StormShaper {
    config: StormShaperConfig,
    /// Sliding-window timestamps (sorted ascending) of coordinator multi-hop broadcasts
    /// emitted within the last `BTT_WINDOW_US` (9 s), capped at `BTT_MAX_ACTIVE` (7).
    btt_tx_us: [u64; BTT_MAX_ACTIVE],
    btt_tx_len: usize,
    broadcast_queue: VecDeque<QueuedBroadcast>,
    /// Coalesced APS Groupcasts awaiting Two-Gear 9 s BTT eligibility.
    pending_groupcasts: VecDeque<QueuedGroupcast>,
    /// Monotonic sequence counter ordering `pending_groupcasts` and `broadcast_queue` entries.
    bcast_seq: u64,
    /// Timestamp of most recent coordinator multi-hop broadcast (excludes 1-hop `Link Status`).
    last_multihop_bcast_us: Option<u64>,
    /// Timestamp of most recent broadcast of any kind (used for 50 ms `Link Status` radio spacing).
    last_any_bcast_us: Option<u64>,
    /// Registered Zigbee groups: `group_id -> sorted, deduped member short addresses`.
    groups: SmallSortedMap<u16, Vec<u16>>,
    /// Reverse index: `member short address -> registered group_ids`.
    member_to_groups: SmallSortedMap<u16, SmallGroupList>,
    /// Known light On/Off states `(is_on, updated_at_us)` for TTL-bounded state deduplication.
    known_light_states: SmallSortedMap<u16, (bool, u64)>,
    /// Timestamp of the most recent [`Self::tick_into`] call (used by [`Self::update_light_state`]).
    last_tick_us: u64,
    /// Pending `OnOff` commands collected in the current coalescing window.
    pending_on_off: PendingOnOffMap,
    /// Pending Level/Color ZCL commands collected in the current coalescing window.
    pending_zcl: Vec<(u16, u8, CoalescedZclCmd)>,
    coalesce_window_start_us: Option<u64>,
    /// Paced unicast queue awaiting initial TX.
    unicast_queue: VecDeque<QueuedUnicast>,
    last_unicast_tx_us: Option<u64>,
    prev_last_unicast_tx_us: Option<u64>,
    /// In-flight unicasts awaiting APS ACK, keyed by `(dst_addr, aps_counter)`.
    in_flight: SmallSortedMap<(u16, u8), UnicastTx>,
    /// Earliest timeout timestamp across `in_flight` (`u64::MAX` when empty) for O(1) idle ticks.
    next_in_flight_timeout_us: u64,
    /// Optional post-Groupcast staggered unicast verification probes.
    pending_verifications: Vec<PendingVerification>,
    /// Count of `pending_verifications` entries with `!probe_sent`.
    unsent_verifications: usize,
    /// Earliest `due_at_us` across unsent `pending_verifications` (`u64::MAX` when none).
    next_verification_due_us: u64,
    /// Earliest expiry timestamp across ACKed `pending_verifications` (`u64::MAX` when none).
    next_verification_expiry_us: u64,
    next_aps_counter: u8,
    next_zcl_tsn: u8,
    stats: StormShaperStats,
    /// Reusable scratch buffer for `Off` target short addresses during `flush_coalescer`.
    targets_off_scratch: Vec<u16>,
    /// Reusable scratch buffer for `On` target short addresses during `flush_coalescer`.
    targets_on_scratch: Vec<u16>,
    /// Reusable sorted scratch buffer for `(group_id, matched_count)` during `flush_coalescer`.
    cand_scratch: Vec<(u16, usize)>,
    /// Unified queue of superseded, purged, buffered, or failed TX confirms (both
    /// `ack_request == true` unicasts and non-ACK unicasts / APS broadcasts) awaiting
    /// host-side `AF_DATA_CONFIRM` resolution.
    canceled_tx_confirms: Vec<CanceledTxConfirm>,
}

#[cfg(feature = "multipan-shaper")]
impl StormShaper {
    pub fn new(config: StormShaperConfig) -> Self {
        Self {
            config,
            btt_tx_us: [0; BTT_MAX_ACTIVE],
            btt_tx_len: 0,
            broadcast_queue: VecDeque::new(),
            pending_groupcasts: VecDeque::new(),
            bcast_seq: 0,
            last_multihop_bcast_us: None,
            last_any_bcast_us: None,
            groups: SmallSortedMap::new(),
            member_to_groups: SmallSortedMap::new(),
            known_light_states: SmallSortedMap::new(),
            last_tick_us: 0,
            pending_on_off: PendingOnOffMap::default(),
            pending_zcl: Vec::new(),
            coalesce_window_start_us: None,
            unicast_queue: VecDeque::new(),
            last_unicast_tx_us: None,
            prev_last_unicast_tx_us: None,
            in_flight: SmallSortedMap::new(),
            next_in_flight_timeout_us: u64::MAX,
            pending_verifications: Vec::new(),
            unsent_verifications: 0,
            next_verification_due_us: u64::MAX,
            next_verification_expiry_us: u64::MAX,
            next_aps_counter: 1,
            next_zcl_tsn: 1,
            stats: StormShaperStats::default(),
            targets_off_scratch: Vec::new(),
            targets_on_scratch: Vec::new(),
            cand_scratch: Vec::new(),
            canceled_tx_confirms: Vec::new(),
        }
    }

    /// Record a canceled, superseded, buffered, or failed TX confirm.
    pub fn record_canceled_tx_confirm(&mut self, entry: CanceledTxConfirm) {
        record_canceled_tx_confirm(&mut self.canceled_tx_confirms, entry);
    }

    /// Drain all pending [`CanceledTxConfirm`] notifications so callers (e.g. ZNP
    /// `PendingAfConfirm` / `PendingNonAckAfConfirm`) can resolve them immediately.
    pub fn take_canceled_tx_confirms(&mut self) -> Vec<CanceledTxConfirm> {
        core::mem::take(&mut self.canceled_tx_confirms)
    }

    pub fn config(&self) -> &StormShaperConfig {
        &self.config
    }

    pub fn stats(&self) -> StormShaperStats {
        self.stats
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    pub fn queued_broadcast_count(&self) -> usize {
        self.broadcast_queue.len()
    }

    pub fn queued_unicast_count(&self) -> usize {
        self.unicast_queue.len()
    }

    /// Purge all buffered, in-flight, coalescing, verification, and cached-state entries
    /// associated with `short_addr` (e.g., when a device leaves or its short address is reassigned),
    /// including removing `short_addr` from all registered groups.
    pub fn purge_device(&mut self, short_addr: u16) {
        if let Some(gids) = self.member_to_groups.remove(&short_addr) {
            for &gid in gids.as_slice() {
                let mut remove_group = false;
                if let Some(members) = self.groups.get_mut(&gid) {
                    if let Ok(pos) = members.binary_search(&short_addr) {
                        members.remove(pos);
                    }
                    remove_group = members.is_empty();
                }
                if remove_group {
                    self.groups.remove(&gid);
                }
            }
        }
        self.purge_device_queues_keep_groups(short_addr);
    }

    /// Purge all buffered, in-flight, coalescing, verification, and cached-state entries
    /// associated with `short_addr` while preserving `groups`/`member_to_groups` membership
    /// (e.g., on Trust Center Rejoin so `ZigbeeNcp::group_members` and `StormShaper::groups`
    /// stay in sync).
    pub fn purge_device_queues_keep_groups(&mut self, short_addr: u16) {
        self.known_light_states.remove(&short_addr);
        self.pending_on_off.remove(short_addr);
        if !self.pending_zcl.is_empty() {
            self.pending_zcl.retain(|(addr, _, _)| *addr != short_addr);
        }
        if self.pending_on_off.is_empty() && self.pending_zcl.is_empty() {
            self.coalesce_window_start_us = None;
        }
        if !self.unicast_queue.is_empty() {
            let canceled = &mut self.canceled_tx_confirms;
            self.unicast_queue.retain(|tx| {
                let remove = tx.dst_addr == short_addr;
                if remove {
                    record_canceled_tx_confirm(
                        canceled,
                        CanceledTxConfirm {
                            is_ack: tx.ack_request,
                            is_broadcast: false,
                            dst_addr: tx.dst_addr,
                            aps_counter: tx.aps_counter,
                            is_superseded: false,
                        },
                    );
                }
                !remove
            });
        }
        remove_in_flight_for_addr(
            &mut self.in_flight,
            &mut self.next_in_flight_timeout_us,
            &mut self.canceled_tx_confirms,
            false,
            short_addr,
            |_| true,
        );
        self.recompute_next_in_flight_timeout(self.last_tick_us);
        if !self.pending_verifications.is_empty() {
            let before = self.pending_verifications.len();
            self.pending_verifications
                .retain(|v| v.dst_addr != short_addr);
            if self.pending_verifications.len() != before {
                self.refresh_verification_wakeup();
            }
        }
    }

    /// Return `true` if `dst_addr` belongs to any registered group that has an older queued
    /// APS groupcast in `broadcast_queue` or `pending_groupcasts` (`gc.seq < unicast_seq`).
    fn unicast_blocked_by_older_groupcast(&self, dst_addr: u16, unicast_seq: u64) -> bool {
        if self.broadcast_queue.is_empty() && self.pending_groupcasts.is_empty() {
            return false;
        }
        let Some(gids) = self.member_to_groups.get(&dst_addr) else {
            return false;
        };
        let gids = gids.as_slice();
        if gids.is_empty() {
            return false;
        }
        self.pending_groupcasts
            .iter()
            .any(|pg| pg.seq < unicast_seq && gids.contains(&pg.group_id))
            || self.broadcast_queue.iter().any(|qb| {
                qb.seq < unicast_seq && qb.target_group_id().is_some_and(|gid| gids.contains(&gid))
            })
    }

    // VENDOR-QUIRK(tuya): Cap per-destination in-flight ACK-tracked unicasts so a single
    // non-ACKing peer cannot saturate the global in-flight table.
    #[cfg(feature = "vendor-quirks")]
    fn in_flight_count_for_dest(&self, dst_addr: u16) -> usize {
        self.in_flight
            .keys()
            .filter(|(addr, _)| *addr == dst_addr)
            .count()
    }

    /// Return the index of the first unicast in `unicast_queue` that is not blocked by
    /// the global/per-destination in-flight cap, an older pending APS groupcast for one of its
    /// groups, or an earlier queued unicast to the same destination address.
    fn next_eligible_unicast_index(&self) -> Option<usize> {
        let in_flight_full = self.in_flight.len() >= STORM_SHAPER_MAX_IN_FLIGHT;
        for (idx, u) in self.unicast_queue.iter().enumerate() {
            #[cfg(feature = "vendor-quirks")]
            let per_dest_full = self.in_flight_count_for_dest(u.dst_addr) >= MAX_IN_FLIGHT_PER_DEST;
            #[cfg(not(feature = "vendor-quirks"))]
            let per_dest_full = false;
            if u.ack_request && (in_flight_full || per_dest_full) {
                continue;
            }
            if self
                .unicast_queue
                .iter()
                .take(idx)
                .any(|prev| prev.dst_addr == u.dst_addr)
            {
                continue;
            }
            if !self.unicast_blocked_by_older_groupcast(u.dst_addr, u.seq) {
                return Some(idx);
            }
        }
        None
    }

    /// Return the exact next timestamp (in microseconds) when [`Self::tick`] will have
    /// scheduled work to perform (broadcast eligibility, coalescing flush, unicast pacing,
    /// in-flight retry timeout, or verification probe/expiry), or `None` when completely idle.
    pub fn next_wakeup_us(&self, now_us: u64) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        #[inline]
        fn consider(earliest: &mut Option<u64>, ts: u64) {
            *earliest = Some(match *earliest {
                Some(cur) => cur.min(ts),
                None => ts,
            });
        }

        if let Some(start) = self.coalesce_window_start_us {
            consider(
                &mut earliest,
                start.saturating_add(self.config.coalesce_window_us),
            );
        }
        for item in &self.pending_groupcasts {
            let eligible_at =
                self.btt_eligible_at_us(item.class, Some(item.enqueued_at_us), now_us);
            if earliest.is_some_and(|e| eligible_at >= e) {
                continue;
            }
            let blocked_by_barrier = self
                .broadcast_queue
                .iter()
                .any(|q| q.is_group_barrier_for(item.group_id) && q.seq < item.seq);
            if !blocked_by_barrier {
                consider(&mut earliest, eligible_at);
            }
        }
        for (idx, item) in self.broadcast_queue.iter().enumerate() {
            let eligible_at = self.broadcast_item_eligible_at_us(item, now_us);
            if earliest.is_some_and(|e| eligible_at >= e) {
                continue;
            }
            let blocked_by_barrier = item.groupcast.is_some_and(|sem| {
                self.broadcast_queue
                    .iter()
                    .take(idx)
                    .any(|q| q.is_group_barrier_for(sem.group_id))
            }) || item.group_barrier_id().is_some_and(|gid| {
                self.pending_groupcasts
                    .iter()
                    .any(|pg| pg.group_id == gid && pg.seq < item.seq)
                    || self.broadcast_queue.iter().take(idx).any(|q| {
                        q.groupcast.is_some_and(|sem| sem.group_id == gid)
                            || q.is_group_barrier_for(gid)
                    })
            });
            if !blocked_by_barrier {
                consider(&mut earliest, eligible_at);
            }
        }
        if self.next_eligible_unicast_index().is_some() {
            let unicast_at = if self.in_flight.is_empty() {
                now_us
            } else {
                self.last_unicast_tx_us.map_or(now_us, |last| {
                    last.saturating_add(self.config.unicast_pacing_us)
                })
            };
            consider(&mut earliest, unicast_at);
        }
        if self.next_in_flight_timeout_us != u64::MAX {
            consider(&mut earliest, self.next_in_flight_timeout_us);
        }
        if self.unsent_verifications > 0
            && self.in_flight.len() < STORM_SHAPER_MAX_IN_FLIGHT
            && self.next_verification_due_us != u64::MAX
        {
            let unicast_at = if self.in_flight.is_empty() {
                0
            } else {
                self.last_unicast_tx_us
                    .map_or(0, |last| last.saturating_add(self.config.unicast_pacing_us))
            };
            consider(&mut earliest, self.next_verification_due_us.max(unicast_at));
        }
        if self.next_verification_expiry_us != u64::MAX {
            consider(&mut earliest, self.next_verification_expiry_us);
        }

        earliest.map(|ts| ts.max(now_us))
    }

    fn invalidate_group_light_states(&mut self, group_id: u16, expected_on: bool) {
        if self.known_light_states.is_empty() {
            return;
        }
        if let Some(members) = self.groups.get(&group_id) {
            for &member in members {
                self.known_light_states
                    .remove_if(&member, |&(st, _)| st != expected_on);
            }
        }
    }

    /// Advance the shaper to `now_us` and append all frames ready for transmission into `out`.
    pub fn tick_into(&mut self, now_us: u64, out: &mut Vec<ScheduledTx>) {
        self.tick_core(now_us, out);
    }

    /// Zero-clone tick path for [`crate::ZigbeeHost::tick`].
    pub(crate) fn tick_host_into(&mut self, now_us: u64, out: &mut Vec<HostScheduledTx>) {
        self.tick_core(now_us, out);
    }

    fn tick_core(&mut self, now_us: u64, out: &mut dyn ScheduledSink) {
        self.last_tick_us = now_us;

        // 0. Expire stale post-Groupcast PendingVerification entries whose APS ACK arrived
        //    but whose ZCL ReadAttributesResponse was lost over the air (> 2 s), so they never
        //    permanently block `group_safe_two_pointer`. Gated in O(1) on `next_verification_expiry_us`.
        if now_us >= self.next_verification_expiry_us {
            let mut next_expiry = u64::MAX;
            self.pending_verifications.retain(|v| {
                if v.probe_sent && v.probe_aps_counter.is_none() {
                    if now_us.saturating_sub(v.probe_sent_at_us) >= DEFAULT_VERIFICATION_TIMEOUT_US
                    {
                        return false;
                    }
                    next_expiry = next_expiry.min(
                        v.probe_sent_at_us
                            .saturating_add(DEFAULT_VERIFICATION_TIMEOUT_US),
                    );
                }
                true
            });
            self.next_verification_expiry_us = next_expiry;
        }

        // 1. Flush multi-bulb coalescing window if elapsed (before retry timeout checks so
        //    any superseded CLUSTER_ON_OFF in-flight unicast is cancelled before retrying).
        if let Some(start) = self.coalesce_window_start_us {
            if now_us >= start.saturating_add(self.config.coalesce_window_us) {
                self.flush_coalescer(now_us);
            }
        }

        // 2. Check in-flight APS unicasts for retry timeouts in a single pass (O(1) gated),
        //    pacing retries via `can_send_unicast` (at most 1 retry per tick) so bursts never
        //    starve concurrent Thread CSL windows. Bypass `unicast_pacing_us` when `in_flight`
        //    is empty so sequential interactive unicasts have 0 ms artificial pacing delay.
        let mut can_send_unicast = self.in_flight.is_empty()
            || match self.last_unicast_tx_us {
                None => true,
                Some(last) => now_us.saturating_sub(last) >= self.config.unicast_pacing_us,
            };
        let mut sent_retry_this_tick = false;
        if !self.in_flight.is_empty() && now_us >= self.next_in_flight_timeout_us {
            let ack_timeout_us = self.config.aps_ack_timeout_us;
            let unicast_pacing_us = self.config.unicast_pacing_us;
            let max_retries = self.config.max_aps_retries;
            let stats = &mut self.stats;
            let pending_verifications = &mut self.pending_verifications;
            let last_unicast_tx_us = &mut self.last_unicast_tx_us;
            let prev_last_unicast_tx_us = &mut self.prev_last_unicast_tx_us;
            let mut next_timeout = u64::MAX;
            self.in_flight.retain(|_, tx| {
                let deadline_us = tx
                    .next_retry_us
                    .unwrap_or_else(|| tx.last_tx_us.saturating_add(ack_timeout_us));
                if now_us >= deadline_us {
                    if tx.pending_cca_retry {
                        if !sent_retry_this_tick {
                            tx.pending_cca_retry = false;
                            tx.cca_retries = tx.cca_retries.saturating_add(1);
                            tx.next_retry_us = None;
                            tx.last_tx_us = now_us;
                            *prev_last_unicast_tx_us = *last_unicast_tx_us;
                            *last_unicast_tx_us = Some(now_us);
                            can_send_unicast = false;
                            sent_retry_this_tick = true;
                            next_timeout = next_timeout.min(now_us.saturating_add(ack_timeout_us));
                            stats.aps_retries_sent += 1;
                            out.push_unicast_retry(tx);
                        } else {
                            let retry_ready_at = (*last_unicast_tx_us)
                                .map_or(now_us, |last| last.saturating_add(unicast_pacing_us));
                            next_timeout = next_timeout.min(retry_ready_at);
                        }
                        true
                    } else if tx.retries < max_retries {
                        if can_send_unicast {
                            tx.retries += 1;
                            tx.next_retry_us = None;
                            tx.last_tx_us = now_us;
                            *prev_last_unicast_tx_us = *last_unicast_tx_us;
                            *last_unicast_tx_us = Some(now_us);
                            can_send_unicast = false;
                            sent_retry_this_tick = true;
                            next_timeout = next_timeout.min(now_us.saturating_add(ack_timeout_us));
                            stats.aps_retries_sent += 1;
                            if tx.retries >= 1 {
                                out.on_route_failover(tx.dst_addr);
                            }
                            out.push_unicast_retry(tx);
                        } else {
                            let retry_ready_at = (*last_unicast_tx_us)
                                .map_or(now_us, |last| last.saturating_add(unicast_pacing_us));
                            next_timeout = next_timeout.min(retry_ready_at);
                        }
                        true
                    } else {
                        stats.aps_tx_failures += 1;
                        out.on_route_failover(tx.dst_addr);
                        out.on_aps_tx_failed(tx.dst_addr, tx.aps_counter);
                        if tx.cluster_id == CLUSTER_ON_OFF
                            && tx.dst_ep == 1
                            && !pending_verifications.is_empty()
                        {
                            let dst = tx.dst_addr;
                            let cnt = tx.aps_counter;
                            pending_verifications.retain(|v| {
                                !(v.dst_addr == dst && v.probe_aps_counter == Some(cnt))
                            });
                        }
                        false
                    }
                } else {
                    next_timeout = next_timeout.min(deadline_us);
                    true
                }
            });
            self.next_in_flight_timeout_us = next_timeout;
        }

        // 2.5 & 3. Arbitrate BTT-governed coalesced APS Groupcasts (`pending_groupcasts`) and
        //          NWK broadcasts (`broadcast_queue`) under the Two-Gear 9-second BTT governor
        //          so a `Priority` (`Off`/`On`) item in `broadcast_queue` is never preempted by
        //          an `Interactive` (`Level`/`Color`) item in `pending_groupcasts`.
        if !self.pending_groupcasts.is_empty() || !self.broadcast_queue.is_empty() {
            self.prune_btt(now_us);
            for item in &mut self.broadcast_queue {
                if item.enqueued_at_us.is_none() {
                    item.enqueued_at_us = Some(now_us);
                }
            }
            #[inline]
            fn class_rank(class: BroadcastClass) -> u8 {
                match class {
                    BroadcastClass::Priority => 0,
                    BroadcastClass::Interactive => 1,
                    BroadcastClass::General => 2,
                    BroadcastClass::LinkStatus1Hop => 3,
                }
            }

            let pg_eligible = self.pending_groupcasts.iter().position(|item| {
                if self.btt_eligible_at_us(item.class, Some(item.enqueued_at_us), now_us) > now_us {
                    return false;
                }
                !self
                    .broadcast_queue
                    .iter()
                    .any(|q| q.is_group_barrier_for(item.group_id) && q.seq < item.seq)
            });
            let mut bq_eligible: Option<(usize, u8)> = None;
            for (idx, item) in self.broadcast_queue.iter().enumerate() {
                let rank = class_rank(item.class);
                if bq_eligible.is_some_and(|(_, best_rank)| rank >= best_rank) {
                    continue;
                }
                if self.broadcast_item_eligible_at_us(item, now_us) > now_us {
                    continue;
                }
                let blocked_by_barrier = item.groupcast.is_some_and(|sem| {
                    self.broadcast_queue
                        .iter()
                        .take(idx)
                        .any(|q| q.is_group_barrier_for(sem.group_id))
                }) || item.group_barrier_id().is_some_and(|gid| {
                    self.pending_groupcasts
                        .iter()
                        .any(|pg| pg.group_id == gid && pg.seq < item.seq)
                        || self.broadcast_queue.iter().take(idx).any(|q| {
                            q.groupcast.is_some_and(|sem| sem.group_id == gid)
                                || q.is_group_barrier_for(gid)
                        })
                });
                if !blocked_by_barrier {
                    bq_eligible = Some((idx, rank));
                    if rank == 0 {
                        break;
                    }
                }
            }
            let bq_eligible = bq_eligible.map(|(idx, _)| idx);

            let pick_bq = match (pg_eligible, bq_eligible) {
                (Some(pi), Some(bi)) => {
                    let bq_rank = class_rank(self.broadcast_queue[bi].class);
                    let pg_rank = class_rank(self.pending_groupcasts[pi].class);
                    bq_rank < pg_rank
                        || (bq_rank == pg_rank
                            && self.broadcast_queue[bi].seq < self.pending_groupcasts[pi].seq)
                }
                (None, Some(_)) => true,
                _ => false,
            };

            if pick_bq {
                if let Some(bi) = bq_eligible {
                    if let Some(item) = self.broadcast_queue.remove(bi) {
                        if item.class == BroadcastClass::LinkStatus1Hop {
                            self.last_any_bcast_us = Some(now_us);
                        } else {
                            self.record_multihop_bcast(now_us);
                        }
                        if let Some(sem) = item.groupcast {
                            let target_on = match sem.kind {
                                GroupcastKind::Off => Some(false),
                                GroupcastKind::On | GroupcastKind::Level { with_on_off: true } => {
                                    Some(true)
                                }
                                GroupcastKind::Level { with_on_off: false }
                                | GroupcastKind::Color(_) => None,
                            };
                            if let Some(expected_on) = target_on {
                                self.invalidate_group_light_states(sem.group_id, expected_on);
                                self.cancel_group_verifications_if(sem.group_id, |v| {
                                    v.expected_on != expected_on
                                });
                            }
                        } else if let Some((group_id, expected_on_opt)) = item.group_state_mutation
                        {
                            if let Some(expected_on) = expected_on_opt {
                                self.invalidate_group_light_states(group_id, expected_on);
                                self.cancel_group_verifications_if(group_id, |v| {
                                    v.expected_on != expected_on
                                });
                            } else {
                                if !self.known_light_states.is_empty() {
                                    if let Some(members) = self.groups.get(&group_id) {
                                        for &member in members {
                                            self.known_light_states.remove(&member);
                                        }
                                    }
                                }
                                self.cancel_group_verifications_if(group_id, |_| true);
                            }
                        }
                        self.stats.broadcasts_sent += 1;
                        out.push_broadcast(item.tx);
                    }
                }
            } else if let Some(pi) = pg_eligible {
                if let Some(item) = self.pending_groupcasts.remove(pi) {
                    self.record_multihop_bcast(now_us);
                    match item.payload {
                        CoalescedGroupcastPayload::OnOff { on } => {
                            self.invalidate_group_light_states(item.group_id, on);
                            out.push_groupcast(item.group_id, on);
                            self.schedule_group_verifications(item.group_id, on, now_us);
                        }
                        CoalescedGroupcastPayload::Zcl { src_ep, cmd } => {
                            if cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                                && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                                && cmd.payload_len >= 1
                            {
                                let expected_on = cmd.payload[0] > 0;
                                self.cancel_group_verifications_if(item.group_id, |v| {
                                    v.expected_on != expected_on
                                });
                                self.invalidate_group_light_states(item.group_id, expected_on);
                            }
                            out.push_groupcast_zcl(item.group_id, src_ep, cmd);
                        }
                    }
                }
            } else {
                for idx in 0..self.pending_groupcasts.len() {
                    let throttled = !self.pending_groupcasts[idx].throttled_counted
                        && self.is_btt_throttled(self.pending_groupcasts[idx].class, now_us);
                    if throttled {
                        self.pending_groupcasts[idx].throttled_counted = true;
                        self.stats.broadcasts_throttled += 1;
                    }
                }
                for idx in 0..self.broadcast_queue.len() {
                    let throttled = !self.broadcast_queue[idx].throttled_counted
                        && self.is_broadcast_btt_throttled(&self.broadcast_queue[idx], now_us);
                    if throttled {
                        self.broadcast_queue[idx].throttled_counted = true;
                        self.stats.broadcasts_throttled += 1;
                    }
                }
            }
        }

        // 4. Drain paced unicast queue (or emit a due post-Groupcast verification probe).
        let has_due_verification = self.unsent_verifications > 0
            && self.in_flight.len() < STORM_SHAPER_MAX_IN_FLIGHT
            && now_us >= self.next_verification_due_us;
        let eligible_unicast_idx = if can_send_unicast {
            self.next_eligible_unicast_index()
        } else {
            None
        };
        if can_send_unicast && (eligible_unicast_idx.is_some() || has_due_verification) {
            if let Some(mut tx) = eligible_unicast_idx
                .and_then(|idx| self.unicast_queue.remove(idx))
                .map(|q| q.tx)
            {
                if tx.dst_ep == 1 && tx.payload.len() >= 3 && (tx.payload[0] & 0x0F) == 0x01 {
                    if !self.known_light_states.is_empty() {
                        let cmd_id = tx.payload[2];
                        let cluster_id = tx.cluster_id;
                        let payload_byte3 = tx.payload.get(3).copied();
                        self.known_light_states.remove_if(
                            &tx.dst_addr,
                            |&(st, _)| match cluster_id {
                                CLUSTER_ON_OFF => match cmd_id {
                                    0x00 | 0x40 => st,
                                    0x01 | 0x41 | 0x42 => !st,
                                    0x02 => true,
                                    _ => false,
                                },
                                CLUSTER_LEVEL_CONTROL if cmd_id == 0x04 => {
                                    payload_byte3.is_some_and(|lvl| st != (lvl > 0))
                                }
                                CLUSTER_LEVEL_CONTROL if matches!(cmd_id, 0x05 | 0x06) => true,
                                _ => false,
                            },
                        );
                    }
                    if Self::is_state_mutating_on_off_or_level(
                        tx.cluster_id,
                        tx.dst_ep,
                        &tx.payload,
                    ) {
                        self.cancel_pending_verifications_for(tx.dst_addr, |_| true);
                    }
                }
                tx.last_tx_us = now_us;
                self.prev_last_unicast_tx_us = self.last_unicast_tx_us;
                self.last_unicast_tx_us = Some(now_us);
                self.stats.unicasts_sent += 1;
                if tx.ack_request {
                    self.next_in_flight_timeout_us = self
                        .next_in_flight_timeout_us
                        .min(now_us.saturating_add(self.config.aps_ack_timeout_us));
                    out.insert_and_push_unicast(&mut self.in_flight, tx);
                } else {
                    out.push_unicast_no_ack(tx);
                }
            } else if has_due_verification {
                let mut best_idx: Option<usize> = None;
                for (i, v) in self.pending_verifications.iter().enumerate() {
                    if !v.probe_sent && now_us >= v.due_at_us {
                        match best_idx {
                            None => best_idx = Some(i),
                            Some(bi) if v.due_at_us < self.pending_verifications[bi].due_at_us => {
                                best_idx = Some(i);
                            }
                            _ => {}
                        }
                    }
                }
                if let Some(idx) = best_idx {
                    let dst_addr = self.pending_verifications[idx].dst_addr;
                    let tsn = self.alloc_zcl_tsn();
                    let aps_counter = self.alloc_aps_counter_for(dst_addr);
                    self.pending_verifications[idx].probe_sent = true;
                    self.pending_verifications[idx].probe_sent_at_us = now_us;
                    self.pending_verifications[idx].probe_aps_counter = Some(aps_counter);
                    self.unsent_verifications = self.unsent_verifications.saturating_sub(1);
                    if self.unsent_verifications == 0 {
                        self.next_verification_due_us = u64::MAX;
                    } else {
                        self.refresh_verification_wakeup();
                    }
                    let mut hdr = [0u8; 5];
                    let hdr_len =
                        ZclHeader::global_cmd(tsn, ZCL_CMD_READ_ATTRIBUTES).encode_into(&mut hdr);
                    let mut probe_buf = [0u8; 7];
                    probe_buf[..hdr_len].copy_from_slice(&hdr[..hdr_len]);
                    probe_buf[hdr_len..hdr_len + 2].copy_from_slice(&ZCL_ATTR_ON_OFF.to_le_bytes());
                    let payload = InlinePayload::from_slice(&probe_buf[..hdr_len + 2]);
                    let tx = UnicastTx {
                        dst_addr,
                        dst_ep: 1,
                        src_ep: 1,
                        cluster_id: CLUSTER_ON_OFF,
                        profile_id: PROFILE_HA,
                        aps_counter,
                        ack_request: true,
                        skip_routing: false,
                        radius: 30,
                        payload,
                        retries: 0,
                        last_tx_us: now_us,
                        next_retry_us: None,
                        cca_retries: 0,
                        pending_cca_retry: false,
                    };
                    self.prev_last_unicast_tx_us = self.last_unicast_tx_us;
                    self.last_unicast_tx_us = Some(now_us);
                    self.stats.unicasts_sent += 1;
                    self.stats.verification_probes_sent += 1;
                    self.next_in_flight_timeout_us = self
                        .next_in_flight_timeout_us
                        .min(now_us.saturating_add(self.config.aps_ack_timeout_us));
                    out.insert_and_push_unicast(&mut self.in_flight, tx);
                }
            }
        }
    }

    /// Advance the shaper to `now_us` and return all frames ready for transmission.
    pub fn tick(&mut self, now_us: u64) -> Vec<ScheduledTx> {
        let mut out = Vec::new();
        self.tick_into(now_us, &mut out);
        out
    }

    /// Allocate the next monotonic APS counter.
    /// Allocate an APS counter for broadcast/groupcast frames that does not collide with
    /// any currently queued broadcast/groupcast in `broadcast_queue` (probing up to 256 values).
    pub fn alloc_aps_counter(&mut self) -> u8 {
        for _ in 0..256 {
            let c = self.next_aps_counter;
            self.next_aps_counter = self.next_aps_counter.wrapping_add(1);
            let busy = self
                .broadcast_queue
                .iter()
                .any(|q| q.aps_counter == Some(c));
            if !busy {
                return c;
            }
        }
        let c = self.next_aps_counter;
        self.next_aps_counter = self.next_aps_counter.wrapping_add(1);
        c
    }

    /// Allocate an APS counter for `dst_addr` that does not collide with any currently
    /// in-flight or queued unicast to `dst_addr` (probing up to 256 values).
    fn alloc_aps_counter_for(&mut self, dst_addr: u16) -> u8 {
        for _ in 0..256 {
            let c = self.next_aps_counter;
            self.next_aps_counter = self.next_aps_counter.wrapping_add(1);
            let busy = self.in_flight.contains_key(&(dst_addr, c))
                || self
                    .unicast_queue
                    .iter()
                    .any(|u| u.dst_addr == dst_addr && u.aps_counter == c);
            if !busy {
                return c;
            }
        }
        self.alloc_aps_counter()
    }

    /// Allocate the next monotonic ZCL transaction sequence number.
    pub fn alloc_zcl_tsn(&mut self) -> u8 {
        let t = self.next_zcl_tsn;
        self.next_zcl_tsn = self.next_zcl_tsn.wrapping_add(1);
        t
    }
}

#[cfg(all(test, feature = "multipan-shaper"))]
mod tests {
    use super::*;
    use crate::aps_zcl::{build_zcl_read_attributes, OnOffCmd};
    use alloc::vec;

    #[test]
    fn zh8_default_state_ttl_does_not_silently_swallow_retries_after_1s() {
        assert_eq!(DEFAULT_STATE_TTL_US, 1_000_000);
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.update_light_state_at(0x2001, true, 0);

        // User retry 1 s later (e.g., bulb missed unacked groupcast or wall-switch toggle)
        // must NOT be silently swallowed under default config (previously dropped for 30 s).
        assert!(
            shaper.enqueue_light_on_off(0x2001, true, 1_000_000),
            "retry at 1 s must not be silently swallowed under default config"
        );
        let out = shaper.tick(1_000_000);
        assert_eq!(out.len(), 1);
        match &out[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.dst_addr, 0x2001);
                assert_eq!(u.cluster_id, CLUSTER_ON_OFF);
                assert!(u.payload.is_inline());
                assert_eq!(u.payload[2], OnOffCmd::On as u8);
            }
            other => panic!("expected Unicast On retry, got {other:?}"),
        }

        // Setting state_ttl_us = 0 disables state-based dedup completely even at dt = 0.
        let mut shaper_zero = StormShaper::new(StormShaperConfig {
            state_ttl_us: 0,
            ..StormShaperConfig::default()
        });
        shaper_zero.update_light_state_at(0x2002, false, 5_000);
        assert!(
            shaper_zero.enqueue_light_on_off(0x2002, false, 5_000),
            "state_ttl_us = 0 must never swallow immediate Off retry"
        );

        // Explicit 30 s TTL still deduplicates within 30 s when opted in.
        let mut shaper_30s = StormShaper::new(StormShaperConfig {
            state_ttl_us: 30_000_000,
            ..StormShaperConfig::default()
        });
        shaper_30s.update_light_state_at(0x2003, true, 0);
        assert!(!shaper_30s.enqueue_light_on_off(0x2003, true, 15_000_000));
        assert_eq!(shaper_30s.stats().deduped_commands, 1);
    }

    #[test]
    fn zh8_inline_payload_zero_alloc_and_lossless_heap_fallback() {
        let small = InlinePayload::from_slice(&[0x11, 0x05, 0x01]);
        assert!(small.is_inline());
        assert_eq!(small.as_slice(), &[0x11, 0x05, 0x01]);
        assert_eq!(small, vec![0x11, 0x05, 0x01]);
        assert_eq!(small, [0x11, 0x05, 0x01]);

        let exact_cap = InlinePayload::from(vec![0xAB; INLINE_PAYLOAD_CAP]);
        assert!(exact_cap.is_inline());
        assert_eq!(exact_cap.len(), INLINE_PAYLOAD_CAP);
        assert!(exact_cap.iter().all(|&b| b == 0xAB));

        let oversized = InlinePayload::from(vec![0xCD; INLINE_PAYLOAD_CAP + 5]);
        assert!(!oversized.is_inline());
        assert_eq!(oversized.len(), INLINE_PAYLOAD_CAP + 5);
        assert!(oversized.iter().all(|&b| b == 0xCD));
    }

    #[test]
    fn zh8_unicast_and_verification_probe_emit_inline_payloads() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.set_verification_sweep(true, 150_000, 25_000);
        shaper.register_group(0x1001, [0x3001, 0x3002]);

        assert!(shaper.enqueue_light_on_off(0x3001, true, 0));
        assert!(shaper.enqueue_light_on_off(0x3002, true, 1_000));
        assert_eq!(shaper.tick(100_000).len(), 1);

        let probes = shaper.tick(250_000);
        assert_eq!(probes.len(), 1);
        match &probes[0] {
            ScheduledTx::Unicast(u) => {
                assert!(u.payload.is_inline());
                let expected = build_zcl_read_attributes(u.payload[1], &[ZCL_ATTR_ON_OFF]);
                assert_eq!(u.payload, expected);
            }
            other => panic!("expected verification probe unicast, got {other:?}"),
        }
    }

    #[test]
    fn r2_coalescer_backpressure_zero_window_next_wakeup_no_busyspin() {
        // Case A: `coalesce_window_us == 0`, `unicast_pacing_us == 40_000`, `max_unicast_queue == 1`.
        let mut shaper = StormShaper::new(StormShaperConfig {
            coalesce_window_us: 0,
            unicast_pacing_us: 40_000,
            max_unicast_queue: 1,
            ..StormShaperConfig::default()
        });
        shaper.register_group(0x1002, [0x2003, 0x2004]);
        let now_us = 1_000_000u64;
        // Send one unicast at `now_us` so `last_unicast_tx_us = Some(now_us)` and fill the
        // single `unicast_queue` slot with a second unicast.
        assert!(shaper.enqueue_unicast(
            0x2001,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            InlinePayload::from_slice(&[0x01, 0x01, 0x01]),
        ));
        assert_eq!(shaper.tick(now_us).len(), 1);
        assert!(shaper.enqueue_unicast(
            0x2002,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            InlinePayload::from_slice(&[0x01, 0x02, 0x01]),
        ));

        // Enqueue a coalesced light command and tick at `now_us`: `unicast_queue` is full, so
        // `flush_coalescer` retains the entry in `pending_on_off` and re-arms the coalescer.
        assert!(shaper.enqueue_light_on_off(0x2003, true, now_us));
        let out = shaper.tick(now_us);
        assert!(out.is_empty());

        let wake = shaper
            .next_wakeup_us(now_us)
            .expect("retained coalescer target must schedule a wakeup");
        assert!(
            wake > now_us,
            "next_wakeup_us must be strictly > now_us under backpressure with coalesce_window_us=0 (now={now_us}, wake={wake})"
        );
        assert_eq!(wake, now_us + 40_000);

        // Ticking before the backoff expires must not spin or flush prematurely.
        assert!(shaper.tick(now_us + 10_000).is_empty());
        assert_eq!(
            shaper.next_wakeup_us(now_us + 10_000),
            Some(now_us + 40_000)
        );

        // Case B: `coalesce_window_us == 0` AND `unicast_pacing_us == 0` still uses the 1 ms floor.
        let mut shaper_zero = StormShaper::new(StormShaperConfig {
            coalesce_window_us: 0,
            unicast_pacing_us: 0,
            max_unicast_queue: 1,
            ..StormShaperConfig::default()
        });
        shaper_zero.register_group(0x1001, [0x3001, 0x3002]);
        shaper_zero.register_group(0x1003, [0x3099, 0x309A]);
        let t = 2_000_000u64;
        // Hold a pending groupcast for group 0x1001 in `pending_groupcasts` (throttled via recent
        // BTT history) so the queued unicast to 0x3001 stays blocked in `unicast_queue` (cap=1).
        for i in 0..8u64 {
            shaper_zero.record_multihop_bcast(t.saturating_sub((8 - i) * 50_000));
        }
        assert!(shaper_zero.enqueue_light_on_off(0x3001, true, t));
        assert!(shaper_zero.enqueue_light_on_off(0x3002, true, t));
        assert!(shaper_zero.tick(t).is_empty());
        assert_eq!(shaper_zero.pending_groupcasts.len(), 1);
        assert!(shaper_zero.enqueue_unicast(
            0x3001,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            InlinePayload::from_slice(&[0x01, 0x03, 0x01]),
        ));
        assert!(shaper_zero.enqueue_light_on_off(0x3099, true, t));
        let _ = shaper_zero.tick(t);
        let wake_zero = shaper_zero
            .next_wakeup_us(t)
            .expect("retained coalescer target must schedule a wakeup when pacing=0");
        assert!(
            wake_zero >= t + 1_000,
            "next_wakeup_us must respect 1 ms floor when coalesce_window_us=0 and unicast_pacing_us=0 (t={t}, wake={wake_zero})"
        );
    }

    #[test]
    fn rel4_accelerate_in_flight_retry_cca_backoff_capped_at_2_and_no_ack_40ms() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        let cnt = shaper
            .enqueue_unicast_with_options(
                0x2101,
                1,
                1,
                CLUSTER_ON_OFF,
                PROFILE_HA,
                true,
                30,
                InlinePayload::from_slice(&[0x11, 0x01, 0x01]),
            )
            .expect("enqueue unicast");
        let t0 = 100_000u64;
        let out0 = shaper.tick(t0);
        assert_eq!(out0.len(), 1);
        assert_eq!(shaper.in_flight_count(), 1);

        // 1st fast CCA backoff (8 ms): must fire at t0 + 8 ms without incrementing APS retries.
        assert!(shaper.accelerate_in_flight_retry(0x2101, cnt, 8_000, true, t0));
        assert_eq!(shaper.next_wakeup_us(t0), Some(t0 + 8_000));
        assert!(shaper.tick(t0 + 7_999).is_empty());
        let cca1 = shaper.tick(t0 + 8_000);
        assert_eq!(cca1.len(), 1);
        match &cca1[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.retries, 0, "CCA backoff must not burn APS retries")
            }
            other => panic!("expected Unicast retry, got {other:?}"),
        }

        // 2nd fast CCA backoff (12 ms): still does not burn APS retries.
        let t1 = t0 + 8_000;
        assert!(shaper.accelerate_in_flight_retry(0x2101, cnt, 12_000, true, t1));
        let cca2 = shaper.tick(t1 + 12_000);
        assert_eq!(cca2.len(), 1);
        match &cca2[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.retries, 0, "2nd CCA backoff must not burn APS retries")
            }
            other => panic!("expected Unicast retry, got {other:?}"),
        }

        // 3rd fast CCA backoff must be rejected (capped at 2 per in-flight entry).
        let t2 = t1 + 12_000;
        assert!(
            !shaper.accelerate_in_flight_retry(0x2101, cnt, 10_000, true, t2),
            "CCA backoff must be capped at 2 fast retries"
        );

        // NO_ACK acceleration (40 ms, count_as_cca_backoff = false): fires at t2 + 40 ms and increments retries.
        assert!(shaper.accelerate_in_flight_retry(0x2101, cnt, 40_000, false, t2));
        assert!(shaper.tick(t2 + 39_999).is_empty());
        let no_ack_retry = shaper.tick(t2 + 40_000);
        assert_eq!(no_ack_retry.len(), 1);
        match &no_ack_retry[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.retries, 1, "NO_ACK retry must increment APS retries")
            }
            other => panic!("expected Unicast retry, got {other:?}"),
        }
    }

    #[test]
    fn rel4_adaptive_unicast_pacing_zero_when_idle_and_paced_under_burst() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        let t0 = 1_000_000u64;

        // Sequential interactive unicast #1 -> ACKed immediately so in_flight becomes empty.
        let c1 = shaper
            .enqueue_unicast_with_options(
                0x3001,
                1,
                1,
                CLUSTER_ON_OFF,
                PROFILE_HA,
                true,
                30,
                InlinePayload::from_slice(&[0x11, 0x01, 0x01]),
            )
            .unwrap();
        assert_eq!(shaper.tick(t0).len(), 1);
        assert!(shaper.on_aps_ack_at(0x3001, c1, t0 + 2_000));
        assert_eq!(shaper.in_flight_count(), 0);

        // Sequential interactive unicast #2 just 2 ms later (well under 20 ms pacing):
        // in_flight is empty, so it MUST emit immediately with 0 ms artificial pacing delay!
        let _c2 = shaper
            .enqueue_unicast_with_options(
                0x3002,
                1,
                1,
                CLUSTER_ON_OFF,
                PROFILE_HA,
                true,
                30,
                InlinePayload::from_slice(&[0x11, 0x02, 0x01]),
            )
            .unwrap();
        assert_eq!(shaper.next_wakeup_us(t0 + 2_000), Some(t0 + 2_000));
        assert_eq!(shaper.tick(t0 + 2_000).len(), 1);
        assert_eq!(shaper.in_flight_count(), 1);

        // Concurrent burst unicast #3 while #2 is still in flight: MUST be paced by 6 ms!
        let _c3 = shaper
            .enqueue_unicast_with_options(
                0x3003,
                1,
                1,
                CLUSTER_ON_OFF,
                PROFILE_HA,
                true,
                30,
                InlinePayload::from_slice(&[0x11, 0x03, 0x01]),
            )
            .unwrap();
        assert_eq!(shaper.next_wakeup_us(t0 + 5_000), Some(t0 + 8_000));
        assert!(shaper.tick(t0 + 6_000).is_empty());
        assert_eq!(shaper.tick(t0 + 8_000).len(), 1);
    }

    #[test]
    fn tr_r1_storm_shaper_in_flight_cap_blocks_ack_allows_no_ack_and_avoids_busy_spin() {
        let cfg = StormShaperConfig {
            unicast_pacing_us: 1_000,
            ..StormShaperConfig::default()
        };
        assert_eq!(cfg.aps_ack_timeout_us, 750_000);
        let mut shaper = StormShaper::new(cfg);
        let mut now_us = 100_000u64;

        // Fill in_flight to STORM_SHAPER_MAX_IN_FLIGHT.
        let mut first_cnt = 0u8;
        for i in 0..STORM_SHAPER_MAX_IN_FLIGHT {
            let dst = 0x4000u16 + i as u16;
            let cnt = shaper
                .enqueue_unicast_with_options(
                    dst,
                    1,
                    1,
                    CLUSTER_ON_OFF,
                    PROFILE_HA,
                    true,
                    30,
                    InlinePayload::from_slice(&[0x11, i as u8, 0x01]),
                )
                .unwrap();
            if i == 0 {
                first_cnt = cnt;
            }
            let out = shaper.tick(now_us);
            assert_eq!(out.len(), 1);
            now_us += 2_000;
        }
        assert_eq!(shaper.in_flight_count(), STORM_SHAPER_MAX_IN_FLIGHT);

        // Enqueue one more ACK-requested unicast and one non-ACK unicast to another dst.
        let _blocked_ack = shaper
            .enqueue_unicast_with_options(
                0x5001,
                1,
                1,
                CLUSTER_ON_OFF,
                PROFILE_HA,
                true,
                30,
                InlinePayload::from_slice(&[0x11, 0xAA, 0x01]),
            )
            .unwrap();
        let _no_ack = shaper
            .enqueue_unicast_with_options(
                0x5002,
                1,
                1,
                CLUSTER_ON_OFF,
                PROFILE_HA,
                false,
                30,
                InlinePayload::from_slice(&[0x11, 0xBB, 0x01]),
            )
            .unwrap();

        // Non-ACK unicast MUST drain even when in_flight is full.
        let out = shaper.tick(now_us);
        assert_eq!(out.len(), 1);
        match &out[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.dst_addr, 0x5002);
                assert!(!u.ack_request);
            }
            other => panic!("expected non-ACK unicast, got {other:?}"),
        }
        assert_eq!(shaper.in_flight_count(), STORM_SHAPER_MAX_IN_FLIGHT);
        assert_eq!(shaper.queued_unicast_count(), 1);

        // With only the ACK-requested unicast queued and in_flight full, tick emits nothing
        // and next_wakeup_us MUST jump to the earliest in-flight timeout (no busy-spin at now_us).
        now_us += 5_000;
        assert!(shaper.tick(now_us).is_empty());
        let wake = shaper
            .next_wakeup_us(now_us)
            .expect("in-flight timeout wakeup");
        assert!(
            wake > now_us,
            "next_wakeup_us must wait for in_flight timeout when full (now={now_us}, wake={wake})"
        );

        // Once one in-flight slot frees via APS ACK, the queued ACK unicast drains.
        assert!(shaper.on_aps_ack_at(0x4000, first_cnt, now_us));
        assert_eq!(shaper.in_flight_count(), STORM_SHAPER_MAX_IN_FLIGHT - 1);
        let out2 = shaper.tick(now_us);
        assert_eq!(out2.len(), 1);
        assert_eq!(shaper.in_flight_count(), STORM_SHAPER_MAX_IN_FLIGHT);
        assert_eq!(shaper.queued_unicast_count(), 0);
    }
}
