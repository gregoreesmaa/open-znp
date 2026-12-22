// SPDX-License-Identifier: MIT OR Apache-2.0

//! Lean, drop-in TX pacer used when the `multipan-shaper` feature is disabled.
//!
//! Provides the minimal TX scheduling surface [`crate::host::ZigbeeHost`] needs on
//! RAM/flash-constrained targets (e.g. Connect ZBT-1 / EFR32MG21 with 64 KB SRAM):
//! - Paced unicast queue capped at [`TX_PACER_MAX_UNICAST_QUEUE`] (`16`) entries
//! - APS ACK tracking with bounded retries (max [`TX_PACER_MAX_APS_RETRIES`] = `3`)
//! - Simple broadcast pacing (50 ms for 1-hop `Link Status`, 550 ms for multi-hop broadcasts)
//!
//! Omits `known_light_states[256]`, `PendingOnOffMap`, multi-bulb groupcast coalescing,
//! verification sweeps, and the two-gear 9 s BTT sliding-window governor.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::host::SmallSortedMap;
use crate::nwk::NWK_CMD_LINK_STATUS;

use super::types::{
    record_canceled_tx_confirm, remove_in_flight_for_addr, BroadcastTx, CanceledTxConfirm,
    HostScheduledTx, InlinePayload, StormShaperConfig, StormShaperStats, UnicastTx,
    GENERAL_BCAST_SPACING_US, LINK_STATUS_SPACING_US, MAX_FAST_CCA_RETRIES,
};

/// Maximum queued unicasts in the lean [`TxPacer`] (`16` entries).
pub const TX_PACER_MAX_UNICAST_QUEUE: usize = 16;

/// Maximum concurrent in-flight ACK-tracked unicasts in the lean [`TxPacer`] (`16` entries).
pub const TX_PACER_MAX_IN_FLIGHT: usize = 16;

/// Maximum APS unicast retries in the lean [`TxPacer`] (`3`).
pub const TX_PACER_MAX_APS_RETRIES: u8 = 3;

/// Lean drop-in replacement for `StormShaper` when `feature = "multipan-shaper"` is disabled.
#[derive(Clone, Debug)]
pub struct TxPacer {
    config: StormShaperConfig,
    broadcast_queue: VecDeque<BroadcastTx>,
    last_multihop_bcast_us: Option<u64>,
    last_any_bcast_us: Option<u64>,
    unicast_queue: VecDeque<UnicastTx>,
    last_unicast_tx_us: Option<u64>,
    prev_last_unicast_tx_us: Option<u64>,
    in_flight: SmallSortedMap<(u16, u8), UnicastTx>,
    next_in_flight_timeout_us: u64,
    last_tick_us: u64,
    next_aps_counter: u8,
    next_zcl_tsn: u8,
    stats: StormShaperStats,
    canceled_tx_confirms: Vec<CanceledTxConfirm>,
}

impl TxPacer {
    /// Create a new lean [`TxPacer`] from `config`.
    pub fn new(config: StormShaperConfig) -> Self {
        Self {
            config,
            broadcast_queue: VecDeque::new(),
            last_multihop_bcast_us: None,
            last_any_bcast_us: None,
            unicast_queue: VecDeque::new(),
            last_unicast_tx_us: None,
            prev_last_unicast_tx_us: None,
            in_flight: SmallSortedMap::new(),
            next_in_flight_timeout_us: u64::MAX,
            last_tick_us: 0,
            next_aps_counter: 1,
            next_zcl_tsn: 1,
            stats: StormShaperStats::default(),
            canceled_tx_confirms: Vec::new(),
        }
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

    pub fn record_canceled_tx_confirm(&mut self, entry: CanceledTxConfirm) {
        record_canceled_tx_confirm(&mut self.canceled_tx_confirms, entry);
    }

    pub fn take_canceled_tx_confirms(&mut self) -> Vec<CanceledTxConfirm> {
        core::mem::take(&mut self.canceled_tx_confirms)
    }

    pub fn alloc_aps_counter(&mut self) -> u8 {
        let c = self.next_aps_counter;
        self.next_aps_counter = if c == u8::MAX { 1 } else { c + 1 };
        c
    }

    fn alloc_aps_counter_for(&mut self, dst_addr: u16) -> u8 {
        for _ in 0..255 {
            let c = self.alloc_aps_counter();
            let in_use = self.in_flight.contains_key(&(dst_addr, c))
                || self
                    .unicast_queue
                    .iter()
                    .any(|u| u.dst_addr == dst_addr && u.aps_counter == c);
            if !in_use {
                return c;
            }
        }
        self.alloc_aps_counter()
    }

    pub fn alloc_zcl_tsn(&mut self) -> u8 {
        let t = self.next_zcl_tsn;
        self.next_zcl_tsn = if t == u8::MAX { 1 } else { t + 1 };
        t
    }

    pub fn purge_device(&mut self, short_addr: u16) {
        self.purge_device_queues_keep_groups(short_addr);
    }

    pub fn purge_device_queues_keep_groups(&mut self, short_addr: u16) {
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
    }

    pub fn enqueue_broadcast(&mut self, tx: BroadcastTx) -> bool {
        if self.broadcast_queue.len() >= self.config.max_broadcast_queue {
            self.stats.broadcasts_throttled += 1;
            return false;
        }
        self.broadcast_queue.push_back(tx);
        true
    }

    pub fn enqueue_unicast(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        src_ep: u8,
        cluster_id: u16,
        profile_id: u16,
        payload: impl Into<InlinePayload>,
    ) -> bool {
        self.enqueue_unicast_with_options(
            dst_addr, dst_ep, src_ep, cluster_id, profile_id, true, 30, payload,
        )
        .is_some()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_unicast_with_options(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        src_ep: u8,
        cluster_id: u16,
        profile_id: u16,
        ack_request: bool,
        radius: u8,
        payload: impl Into<InlinePayload>,
    ) -> Option<u8> {
        self.enqueue_unicast_with_skip_routing(
            dst_addr,
            dst_ep,
            src_ep,
            cluster_id,
            profile_id,
            ack_request,
            false,
            radius,
            payload,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_unicast_with_skip_routing(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        src_ep: u8,
        cluster_id: u16,
        profile_id: u16,
        ack_request: bool,
        skip_routing: bool,
        radius: u8,
        payload: impl Into<InlinePayload>,
    ) -> Option<u8> {
        let cap = self
            .config
            .max_unicast_queue
            .min(TX_PACER_MAX_UNICAST_QUEUE);
        if self.unicast_queue.len() >= cap {
            return None;
        }
        let payload: InlinePayload = payload.into();
        let effective_radius = if radius == 0 { 30 } else { radius };
        let aps_counter = self.alloc_aps_counter_for(dst_addr);
        self.unicast_queue.push_back(UnicastTx {
            dst_addr,
            dst_ep,
            src_ep,
            cluster_id,
            profile_id,
            aps_counter,
            ack_request,
            skip_routing,
            radius: effective_radius,
            payload,
            retries: 0,
            last_tx_us: 0,
            next_retry_us: None,
            cca_retries: 0,
            pending_cca_retry: false,
        });
        Some(aps_counter)
    }

    pub fn on_aps_data_ack_at(
        &mut self,
        src_addr: u16,
        aps_counter: u8,
        cluster_id: u16,
        src_endpoint: u8,
        dst_endpoint: u8,
        _now_us: u64,
    ) -> bool {
        if self.in_flight.remove_if(&(src_addr, aps_counter), |tx| {
            tx.cluster_id == cluster_id && tx.dst_ep == src_endpoint && tx.src_ep == dst_endpoint
        }) {
            if self.in_flight.is_empty() {
                self.next_in_flight_timeout_us = u64::MAX;
            }
            self.stats.aps_acks_received += 1;
            true
        } else {
            false
        }
    }

    pub fn on_aps_ack_at(&mut self, src_addr: u16, aps_counter: u8, _now_us: u64) -> bool {
        if self.in_flight.remove(&(src_addr, aps_counter)).is_some() {
            if self.in_flight.is_empty() {
                self.next_in_flight_timeout_us = u64::MAX;
            }
            self.stats.aps_acks_received += 1;
            true
        } else {
            false
        }
    }

    #[inline]
    pub(crate) fn get_in_flight(&self, dst_addr: u16, aps_counter: u8) -> Option<&UnicastTx> {
        self.in_flight.get(&(dst_addr, aps_counter))
    }

    pub(crate) fn abort_in_flight(&mut self, dst_addr: u16, aps_counter: u8) -> bool {
        let mut removed = false;
        if let Some(pos) = self
            .unicast_queue
            .iter()
            .position(|u| u.dst_addr == dst_addr && u.aps_counter == aps_counter)
        {
            self.unicast_queue.remove(pos);
            removed = true;
        }
        if self.in_flight.remove(&(dst_addr, aps_counter)).is_some() {
            removed = true;
            self.recompute_next_in_flight_timeout(self.last_tick_us);
        }
        removed
    }

    pub fn accelerate_in_flight_retry(
        &mut self,
        dst_addr: u16,
        aps_counter: u8,
        delay_us: u64,
        count_as_cca_backoff: bool,
        now_us: u64,
    ) -> bool {
        let Some(tx) = self.in_flight.get_mut(&(dst_addr, aps_counter)) else {
            return false;
        };
        if count_as_cca_backoff {
            if tx.cca_retries >= MAX_FAST_CCA_RETRIES {
                return false;
            }
            tx.pending_cca_retry = true;
        } else {
            tx.pending_cca_retry = false;
        }
        let target_us = now_us.saturating_add(delay_us);
        tx.next_retry_us = Some(match tx.next_retry_us {
            Some(existing) => existing.min(target_us),
            None => target_us,
        });
        self.recompute_next_in_flight_timeout(now_us);
        true
    }

    pub fn defer_in_flight_retry(&mut self, dst_addr: u16, aps_counter: u8, now_us: u64) {
        if let Some(tx) = self.in_flight.get_mut(&(dst_addr, aps_counter)) {
            if tx.retries > 0 {
                tx.retries -= 1;
                self.stats.aps_retries_sent = self.stats.aps_retries_sent.saturating_sub(1);
            }
            if self.last_unicast_tx_us == Some(now_us) {
                self.last_unicast_tx_us = self.prev_last_unicast_tx_us;
            }
            tx.last_tx_us = now_us;
            tx.next_retry_us = None;
            tx.pending_cca_retry = false;
            self.recompute_next_in_flight_timeout(now_us);
        }
    }

    /// Reset the per-block retry budget and ACK timeout timer of an in-flight APS unicast
    /// (used when an intermediate APS fragmentation block is acknowledged) without modifying
    /// `stats.aps_retries_sent` or `last_unicast_tx_us`.
    pub fn reset_in_flight_block_timer(&mut self, dst_addr: u16, aps_counter: u8, now_us: u64) {
        if let Some(tx) = self.in_flight.get_mut(&(dst_addr, aps_counter)) {
            tx.retries = 0;
            tx.cca_retries = 0;
            tx.pending_cca_retry = false;
            tx.next_retry_us = None;
            tx.last_tx_us = now_us;
            self.recompute_next_in_flight_timeout(now_us);
        }
    }

    fn recompute_next_in_flight_timeout(&mut self, now_us: u64) {
        if self.in_flight.is_empty() {
            self.next_in_flight_timeout_us = u64::MAX;
            return;
        }
        let ack_timeout_us = self.config.aps_ack_timeout_us;
        let pacing_us = self.config.unicast_pacing_us;
        let last_tx = self.last_unicast_tx_us;
        self.next_in_flight_timeout_us = self
            .in_flight
            .values()
            .map(|entry| {
                let raw = entry
                    .next_retry_us
                    .unwrap_or_else(|| entry.last_tx_us.saturating_add(ack_timeout_us));
                if raw <= now_us && !entry.pending_cca_retry {
                    last_tx.map_or(raw, |last| raw.max(last.saturating_add(pacing_us)))
                } else {
                    raw
                }
            })
            .min()
            .unwrap_or(u64::MAX);
    }

    #[inline]
    fn is_link_status_1hop(tx: &BroadcastTx) -> bool {
        tx.is_nwk_command && tx.radius == 1 && tx.payload.first() == Some(&NWK_CMD_LINK_STATUS)
    }

    #[inline]
    fn broadcast_eligible_at_us(&self, tx: &BroadcastTx, now_us: u64) -> u64 {
        if Self::is_link_status_1hop(tx) {
            self.last_any_bcast_us
                .map_or(now_us, |last| last.saturating_add(LINK_STATUS_SPACING_US))
        } else {
            self.last_multihop_bcast_us
                .map_or(now_us, |last| last.saturating_add(GENERAL_BCAST_SPACING_US))
        }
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

    fn next_eligible_unicast_index(&self) -> Option<usize> {
        let in_flight_full = self.in_flight.len() >= TX_PACER_MAX_IN_FLIGHT;
        for (idx, u) in self.unicast_queue.iter().enumerate() {
            #[cfg(feature = "vendor-quirks")]
            let per_dest_full =
                self.in_flight_count_for_dest(u.dst_addr) >= super::MAX_IN_FLIGHT_PER_DEST;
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
            return Some(idx);
        }
        None
    }

    pub fn next_wakeup_us(&self, now_us: u64) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        let mut consider = |t: u64| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(t),
                None => t,
            });
        };

        if let Some(front) = self.broadcast_queue.front() {
            consider(self.broadcast_eligible_at_us(front, now_us));
        }

        if self.next_eligible_unicast_index().is_some() {
            let due = if self.in_flight.is_empty() {
                now_us
            } else {
                match self.last_unicast_tx_us {
                    None => now_us,
                    Some(last) => last.saturating_add(self.config.unicast_pacing_us),
                }
            };
            consider(due);
        }

        if self.next_in_flight_timeout_us != u64::MAX {
            consider(self.next_in_flight_timeout_us);
        }

        earliest.map(|ts| ts.max(now_us))
    }

    pub(crate) fn tick_host_into(&mut self, now_us: u64, out: &mut Vec<HostScheduledTx>) {
        self.last_tick_us = self.last_tick_us.max(now_us);
        let unicast_pacing_us = self.config.unicast_pacing_us;
        let mut can_send_unicast = self.in_flight.is_empty()
            || self
                .last_unicast_tx_us
                .is_none_or(|last| now_us.saturating_sub(last) >= unicast_pacing_us);
        let mut sent_retry_this_tick = false;

        // 1. Check in-flight APS ACK timeouts & bounded retries.
        if !self.in_flight.is_empty() && now_us >= self.next_in_flight_timeout_us {
            let ack_timeout_us = self.config.aps_ack_timeout_us;
            let max_retries = self.config.max_aps_retries.min(TX_PACER_MAX_APS_RETRIES);
            let mut next_timeout = u64::MAX;
            let last_unicast_tx_us = &mut self.last_unicast_tx_us;
            let prev_last_unicast_tx_us = &mut self.prev_last_unicast_tx_us;
            let stats = &mut self.stats;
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
                            out.push(HostScheduledTx::InFlightUnicast {
                                dst_addr: tx.dst_addr,
                                aps_counter: tx.aps_counter,
                            });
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
                                out.push(HostScheduledTx::RouteFailover(tx.dst_addr));
                            }
                            out.push(HostScheduledTx::InFlightUnicast {
                                dst_addr: tx.dst_addr,
                                aps_counter: tx.aps_counter,
                            });
                        } else {
                            let retry_ready_at = (*last_unicast_tx_us)
                                .map_or(now_us, |last| last.saturating_add(unicast_pacing_us));
                            next_timeout = next_timeout.min(retry_ready_at);
                        }
                        true
                    } else {
                        stats.aps_tx_failures += 1;
                        out.push(HostScheduledTx::RouteFailover(tx.dst_addr));
                        out.push(HostScheduledTx::ApsTxFailed {
                            dst_addr: tx.dst_addr,
                            aps_counter: tx.aps_counter,
                        });
                        false
                    }
                } else {
                    next_timeout = next_timeout.min(deadline_us);
                    true
                }
            });
            self.next_in_flight_timeout_us = next_timeout;
        }

        // 2. Simple paced broadcast drain (1-hop Link Status uses `last_any_bcast_us`;
        //    multi-hop broadcasts use `last_multihop_bcast_us` so Link Status never stalls them).
        if let Some(front) = self.broadcast_queue.front() {
            if self.broadcast_eligible_at_us(front, now_us) <= now_us {
                if let Some(bcast) = self.broadcast_queue.pop_front() {
                    if Self::is_link_status_1hop(&bcast) {
                        self.last_any_bcast_us = Some(now_us);
                    } else {
                        self.last_multihop_bcast_us = Some(now_us);
                        self.last_any_bcast_us = Some(now_us);
                    }
                    self.stats.broadcasts_sent += 1;
                    out.push(HostScheduledTx::Broadcast(bcast));
                }
            }
        }

        // 3. Paced unicast drain.
        if can_send_unicast {
            if let Some(idx) = self.next_eligible_unicast_index() {
                if let Some(mut tx) = self.unicast_queue.remove(idx) {
                    tx.last_tx_us = now_us;
                    self.prev_last_unicast_tx_us = self.last_unicast_tx_us;
                    self.last_unicast_tx_us = Some(now_us);
                    self.stats.unicasts_sent += 1;
                    if tx.ack_request {
                        let dst_addr = tx.dst_addr;
                        let aps_counter = tx.aps_counter;
                        self.next_in_flight_timeout_us = self
                            .next_in_flight_timeout_us
                            .min(now_us.saturating_add(self.config.aps_ack_timeout_us));
                        self.in_flight.insert((dst_addr, aps_counter), tx);
                        out.push(HostScheduledTx::InFlightUnicast {
                            dst_addr,
                            aps_counter,
                        });
                    } else {
                        out.push(HostScheduledTx::UnicastNoAck(tx));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_flight_bounded_under_40_unresponsive_unicasts_and_no_busy_wakeup() {
        let cfg = StormShaperConfig::default();
        let pacing_us = cfg.unicast_pacing_us;
        let ack_timeout_us = cfg.aps_ack_timeout_us;
        let mut pacer = TxPacer::new(cfg);

        let mut remaining = 40usize;
        let mut dst_seq = 0x1000u16;
        let mut now_us = 1_000u64;
        let mut out = Vec::new();
        let mut saw_saturated = false;

        // Drive the pacer through all 40 unresponsive unicasts (each exhausting retries)
        // and verify `in_flight` never exceeds `TX_PACER_MAX_IN_FLIGHT`.
        for _ in 0..2_000 {
            while remaining > 0
                && pacer.enqueue_unicast(dst_seq, 1, 1, 0x0006, 0x0104, [0x01, 0x02, 0x03])
            {
                dst_seq = dst_seq.wrapping_add(1);
                remaining -= 1;
            }

            out.clear();
            pacer.tick_host_into(now_us, &mut out);
            assert!(
                pacer.in_flight_count() <= TX_PACER_MAX_IN_FLIGHT,
                "in_flight {} exceeded TX_PACER_MAX_IN_FLIGHT ({})",
                pacer.in_flight_count(),
                TX_PACER_MAX_IN_FLIGHT
            );

            if pacer.in_flight_count() == TX_PACER_MAX_IN_FLIGHT
                && pacer.queued_unicast_count() > 0
                && !saw_saturated
            {
                saw_saturated = true;
                // When in_flight is full and front queued unicast needs ACK, next_wakeup_us
                // must sleep until the earliest in-flight timeout instead of busy-waking at
                // unicast_pacing_us.
                let next_wake = pacer
                    .next_wakeup_us(now_us)
                    .expect("saturated pacer must schedule in-flight timeout wakeup");
                assert!(
                    next_wake > now_us.saturating_add(pacing_us),
                    "expected sleep until in-flight timeout (>{}), got {}",
                    now_us.saturating_add(pacing_us),
                    next_wake
                );
                assert!(
                    next_wake <= now_us.saturating_add(ack_timeout_us),
                    "expected wakeup within ack_timeout_us, got {}",
                    next_wake
                );
            }

            if remaining == 0 && pacer.queued_unicast_count() == 0 && pacer.in_flight_count() == 0 {
                break;
            }

            let next_wake = pacer
                .next_wakeup_us(now_us)
                .expect("active pacer must have a next wakeup");
            now_us = next_wake.max(now_us + 1);
        }

        assert!(saw_saturated, "test must saturate TX_PACER_MAX_IN_FLIGHT");
        assert_eq!(remaining, 0);
        assert_eq!(pacer.queued_unicast_count(), 0);
        assert_eq!(pacer.in_flight_count(), 0);
        assert_eq!(pacer.stats().unicasts_sent, 40);
        assert_eq!(pacer.stats().aps_tx_failures, 40);
    }

    #[test]
    fn rel4_tx_pacer_link_status_1hop_does_not_stall_multihop_groupcast() {
        let mut pacer = TxPacer::new(StormShaperConfig::default());
        let t0 = 1_000_000u64;

        // Enqueue and emit a 1-hop NWK Link Status broadcast at t0.
        assert!(pacer.enqueue_broadcast(BroadcastTx {
            dst_addr: crate::nwk::NWK_BROADCAST_ROUTERS,
            is_nwk_command: true,
            radius: 1,
            payload: alloc::vec![NWK_CMD_LINK_STATUS, 0x60],
        }));
        let mut out = Vec::new();
        pacer.tick_host_into(t0, &mut out);
        assert_eq!(out.len(), 1);

        // Immediately enqueue a multi-hop APS groupcast 5 ms later.
        assert!(pacer.enqueue_broadcast(BroadcastTx {
            dst_addr: crate::nwk::NWK_BROADCAST_ALL,
            is_nwk_command: false,
            radius: 30,
            payload: alloc::vec![
                0x0C, 0x01, 0x00, 0x06, 0x00, 0x04, 0x01, 0x01, 0x01, 0x11, 0x01, 0x01
            ],
        }));
        // Must NOT be stalled by 550 ms GENERAL_BCAST_SPACING_US from the 1-hop Link Status!
        assert_eq!(pacer.next_wakeup_us(t0 + 5_000), Some(t0 + 5_000));
        out.clear();
        pacer.tick_host_into(t0 + 5_000, &mut out);
        assert_eq!(
            out.len(),
            1,
            "1-hop Link Status must not stall multi-hop groupcast by 550 ms"
        );
    }

    #[test]
    fn rel4_tx_pacer_accelerate_in_flight_retry_and_adaptive_pacing() {
        let mut pacer = TxPacer::new(StormShaperConfig::default());
        let t0 = 500_000u64;
        let c1 = pacer
            .enqueue_unicast_with_options(
                0x2201,
                1,
                1,
                0x0006,
                0x0104,
                true,
                30,
                [0x11, 0x01, 0x01],
            )
            .unwrap();
        let mut out = Vec::new();
        pacer.tick_host_into(t0, &mut out);
        assert_eq!(out.len(), 1);

        // 2 fast CCA retries allowed without burning APS retries; 3rd rejected.
        assert!(pacer.accelerate_in_flight_retry(0x2201, c1, 6_000, true, t0));
        out.clear();
        pacer.tick_host_into(t0 + 6_000, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(pacer.get_in_flight(0x2201, c1).unwrap().retries, 0);

        assert!(pacer.accelerate_in_flight_retry(0x2201, c1, 6_000, true, t0 + 6_000));
        out.clear();
        pacer.tick_host_into(t0 + 12_000, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(pacer.get_in_flight(0x2201, c1).unwrap().retries, 0);
        assert!(!pacer.accelerate_in_flight_retry(0x2201, c1, 6_000, true, t0 + 12_000));

        // NO_ACK acceleration at 40 ms increments retries and triggers RouteFailover.
        assert!(pacer.accelerate_in_flight_retry(0x2201, c1, 40_000, false, t0 + 12_000));
        out.clear();
        pacer.tick_host_into(t0 + 52_000, &mut out);
        assert!(out
            .iter()
            .any(|x| matches!(x, HostScheduledTx::RouteFailover(0x2201))));
        assert_eq!(pacer.get_in_flight(0x2201, c1).unwrap().retries, 1);

        // ACK completes c1 -> in_flight is empty -> next unicast emits with 0 ms pacing delay.
        assert!(pacer.on_aps_ack_at(0x2201, c1, t0 + 54_000));
        assert!(pacer.enqueue_unicast(0x2202, 1, 1, 0x0006, 0x0104, [0x11, 0x02, 0x01]));
        out.clear();
        pacer.tick_host_into(t0 + 54_000, &mut out);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn tr_r1_tx_pacer_next_wakeup_us_clamps_past_timestamps_to_now() {
        let mut pacer = TxPacer::new(StormShaperConfig::default());
        let t0 = 1_000_000u64;
        let _c1 = pacer
            .enqueue_unicast_with_options(
                0x2210,
                1,
                1,
                0x0006,
                0x0104,
                true,
                30,
                [0x11, 0x01, 0x01],
            )
            .unwrap();
        let mut out = Vec::new();
        pacer.tick_host_into(t0, &mut out);
        assert_eq!(out.len(), 1);

        // Query well past aps_ack_timeout_us (750 ms): next_wakeup_us must clamp to now_us.
        let late_now = t0 + 5_000_000;
        assert_eq!(pacer.next_wakeup_us(late_now), Some(late_now));
    }
}
