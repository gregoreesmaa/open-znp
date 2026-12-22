// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zigbee PRO Network Layer Routing (`05-3474-23` §3.6.3, `docs/SPEC_INDEX.md` #1):
//! - `Route Request` / `Route Reply`, `Route Record`, source routing & fallback routes.
//! - `Network Status` failover, `Link Status` periodic TX/RX, and `MTORR`.

use alloc::vec::Vec;

use ieee802154_core::frame::Addr;

use crate::host::{HostError, ZigbeeHost, COORDINATOR_SHORT_ADDR, MAC_ASSOC_STATUS_SUCCESS};
use crate::nwk::{
    build_link_status_cmd, build_mtorr_cmd, build_rejoin_response_cmd, build_route_reply_cmd_into,
    build_route_request_cmd, find_link_status_entry_for_addr, parse_network_status_cmd,
    parse_route_record_cmd_into, parse_route_reply_cmd, parse_route_request_cmd, DeviceType,
    LinkStatusEntry, NeighborEntry, NwkHeader, RejoinResponseCmd, RouteReplyCmd, RouteRequestCmd,
    SourceRouteCache, LINK_STATUS_MAX_ENTRIES, LINK_STATUS_MAX_MISSED, LINK_STATUS_PERIOD_US,
    MAX_SOURCE_ROUTE_HOPS, NWK_BROADCAST_ROUTERS, NWK_STATUS_ADDRESS_CONFLICT,
    NWK_STATUS_LEGACY_LINK_FAILURE, NWK_STATUS_LINK_FAILURE, NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE,
    NWK_STATUS_NO_ROUTE_AVAILABLE, NWK_STATUS_PARENT_LINK_FAILURE, NWK_STATUS_SOURCE_ROUTE_FAILURE,
    NWK_STATUS_TARGET_ADDRESS_UNALLOCATED, NWK_STATUS_TARGET_DEVICE_UNAVAILABLE,
};
use crate::storm_shaper::BroadcastTx;

/// Source route stale expiration age (`30 min` = `1_800_000_000` us).
pub(in crate::host) const SOURCE_ROUTE_MAX_AGE_US: u64 = 1_800_000_000;

/// Bounded 16-entry NWK Route Discovery Table capacity & 10 s TTL (Zigbee PRO §3.6.3.5).
pub(in crate::host) const ROUTE_DISCOVERY_CAP: usize = 16;
/// Maximum number of active [`RouteDiscoveryTable`] slots a single `src_addr` may occupy.
pub(in crate::host) const MAX_ROUTE_DISCOVERY_PER_SRC: usize = 4;
pub(in crate::host) const ROUTE_DISCOVERY_TTL_US: u64 = 10_000_000;

/// when no cached source route remains for a destination (30 seconds).
pub(in crate::host) const ROUTE_FAILOVER_MTORR_COOLDOWN_US: u64 = 30_000_000;

#[derive(Clone, Copy, Debug, Default)]
struct RouteDiscoveryEntry {
    src_addr: u16,
    route_req_id: u8,
    dst_addr: u16,
    best_path_cost: u16,
    occupied: bool,
    updated_at_us: u64,
}

#[derive(Clone, Debug)]
pub(in crate::host) struct RouteDiscoveryTable {
    entries: [RouteDiscoveryEntry; ROUTE_DISCOVERY_CAP],
}

impl Default for RouteDiscoveryTable {
    fn default() -> Self {
        Self {
            entries: [RouteDiscoveryEntry::default(); ROUTE_DISCOVERY_CAP],
        }
    }
}

impl RouteDiscoveryTable {
    /// Return `true` if `(src_addr, route_req_id)` is unseen (or expired) or arrived with a
    /// strictly lower `path_cost` than the best seen within [`ROUTE_DISCOVERY_TTL_US`] (10 s).
    pub(in crate::host) fn should_reply(
        &mut self,
        src_addr: u16,
        route_req_id: u8,
        path_cost: u16,
        now_us: u64,
    ) -> bool {
        let mut first_free: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;
        let mut src_count = 0usize;
        let mut src_oldest_idx = 0usize;
        let mut src_oldest_ts = u64::MAX;
        let mut existing_idx: Option<usize> = None;

        for (i, entry) in self.entries.iter_mut().enumerate() {
            if entry.occupied {
                if now_us.saturating_sub(entry.updated_at_us) >= ROUTE_DISCOVERY_TTL_US {
                    entry.occupied = false;
                    if first_free.is_none() {
                        first_free = Some(i);
                    }
                    continue;
                }
                if entry.src_addr == src_addr {
                    src_count += 1;
                    if entry.updated_at_us < src_oldest_ts {
                        src_oldest_ts = entry.updated_at_us;
                        src_oldest_idx = i;
                    }
                    if entry.route_req_id == route_req_id {
                        existing_idx = Some(i);
                    }
                }
                if entry.updated_at_us < oldest_ts {
                    oldest_ts = entry.updated_at_us;
                    oldest_idx = i;
                }
            } else if first_free.is_none() {
                first_free = Some(i);
            }
        }

        if let Some(idx) = existing_idx {
            if path_cost < self.entries[idx].best_path_cost {
                self.entries[idx].best_path_cost = path_cost;
                self.entries[idx].updated_at_us = now_us;
                return true;
            }
            return false;
        }

        let target = if src_count >= MAX_ROUTE_DISCOVERY_PER_SRC {
            src_oldest_idx
        } else {
            first_free.unwrap_or(oldest_idx)
        };
        self.entries[target] = RouteDiscoveryEntry {
            src_addr,
            route_req_id,
            dst_addr: COORDINATOR_SHORT_ADDR,
            best_path_cost: path_cost,
            occupied: true,
            updated_at_us: now_us,
        };
        true
    }

    /// Record a coordinator-originated unicast Route Request (`05-3474-23` §3.6.4.5.1 /
    /// §3.4.1.3.1.2) with `best_residual_cost = u16::MAX` and 10 s TTL.
    pub(in crate::host) fn record_originated(
        &mut self,
        route_req_id: u8,
        dst_addr: u16,
        now_us: u64,
    ) {
        let mut first_free: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;
        let mut coord_count = 0usize;
        let mut coord_oldest_idx = 0usize;
        let mut coord_oldest_ts = u64::MAX;
        let mut existing_idx: Option<usize> = None;

        for (i, entry) in self.entries.iter_mut().enumerate() {
            if entry.occupied {
                if now_us.saturating_sub(entry.updated_at_us) >= ROUTE_DISCOVERY_TTL_US {
                    entry.occupied = false;
                    if first_free.is_none() {
                        first_free = Some(i);
                    }
                    continue;
                }
                if entry.src_addr == COORDINATOR_SHORT_ADDR {
                    coord_count += 1;
                    if entry.updated_at_us < coord_oldest_ts {
                        coord_oldest_ts = entry.updated_at_us;
                        coord_oldest_idx = i;
                    }
                    if entry.route_req_id == route_req_id && entry.dst_addr == dst_addr {
                        existing_idx = Some(i);
                    }
                }
                if entry.updated_at_us < oldest_ts {
                    oldest_ts = entry.updated_at_us;
                    oldest_idx = i;
                }
            } else if first_free.is_none() {
                first_free = Some(i);
            }
        }

        let target = existing_idx.unwrap_or_else(|| {
            if coord_count >= MAX_ROUTE_DISCOVERY_PER_SRC {
                coord_oldest_idx
            } else {
                first_free.unwrap_or(oldest_idx)
            }
        });
        self.entries[target] = RouteDiscoveryEntry {
            src_addr: COORDINATOR_SHORT_ADDR,
            route_req_id,
            dst_addr,
            best_path_cost: u16::MAX,
            occupied: true,
            updated_at_us: now_us,
        };
    }

    /// Check whether a non-expired coordinator-originated discovery entry exists for
    /// `(route_req_id, responder_addr)` without lowering `best_path_cost`.
    pub(in crate::host) fn has_active_originated(
        &mut self,
        route_req_id: u8,
        responder_addr: u16,
        now_us: u64,
    ) -> bool {
        for entry in self.entries.iter_mut() {
            if entry.occupied {
                if now_us.saturating_sub(entry.updated_at_us) >= ROUTE_DISCOVERY_TTL_US {
                    entry.occupied = false;
                    continue;
                }
                if entry.src_addr == COORDINATOR_SHORT_ADDR
                    && entry.route_req_id == route_req_id
                    && entry.dst_addr == responder_addr
                {
                    return true;
                }
            }
        }
        false
    }

    /// Match an incoming Route Reply against a non-expired coordinator-originated discovery
    /// entry and accept only strictly lower `total_return_cost` (`05-3474-23` §3.6.4.5.2).
    pub(in crate::host) fn accept_reply(
        &mut self,
        route_req_id: u8,
        responder_addr: u16,
        total_return_cost: u16,
        now_us: u64,
    ) -> bool {
        for entry in self.entries.iter_mut() {
            if entry.occupied {
                if now_us.saturating_sub(entry.updated_at_us) >= ROUTE_DISCOVERY_TTL_US {
                    entry.occupied = false;
                    continue;
                }
                if entry.src_addr == COORDINATOR_SHORT_ADDR
                    && entry.route_req_id == route_req_id
                    && entry.dst_addr == responder_addr
                {
                    if total_return_cost < entry.best_path_cost {
                        entry.best_path_cost = total_return_cost;
                        entry.updated_at_us = now_us;
                        return true;
                    }
                    return false;
                }
            }
        }
        false
    }
}

#[inline]
pub(in crate::host) const fn lqi_to_link_cost(lqi: u8) -> u8 {
    match lqi {
        193..=255 => 1,
        129..=192 => 2,
        97..=128 => 3,
        65..=96 => 4,
        33..=64 => 5,
        17..=32 => 6,
        0..=16 => 7,
    }
}

impl ZigbeeHost {
    /// Enable or disable automatic periodic 15 s Top-20 FFD Link Status broadcasts in [`Self::tick`].
    pub fn set_periodic_link_status(&mut self, enabled: bool) {
        self.periodic_link_status_enabled = enabled;
    }

    /// Configure deterministic `±max_jitter_us` jitter applied to [`LINK_STATUS_PERIOD_US`]
    /// in [`Self::tick_link_status`] (e.g., [`crate::host::LINK_STATUS_JITTER_US`] = `1_000_000` us for ±1 s
    /// per Zigbee PRO §3.4.8). Defaults to `0` (exact 15 s period).
    pub fn set_link_status_jitter_us(&mut self, max_jitter_us: u64) {
        self.link_status_jitter_us = max_jitter_us;
        if let Some(last) = self.last_link_status_tx_us {
            self.next_link_status_due_us = Some(self.compute_next_link_status_due(last));
        }
    }

    pub(in crate::host) fn compute_next_link_status_due(&self, now_us: u64) -> u64 {
        if self.link_status_jitter_us == 0 {
            return now_us.saturating_add(LINK_STATUS_PERIOD_US);
        }
        let seed = (u64::from(self.nwk_seq) << 8)
            ^ u64::from(self.mac_seq)
            ^ (self.config.ext_addr.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32);
        let mix = seed.wrapping_mul(0x517C_C1B7_2722_0A95) ^ (seed >> 17);
        let span = self
            .link_status_jitter_us
            .saturating_mul(2)
            .saturating_add(1);
        let offset = mix % span;
        now_us
            .saturating_add(LINK_STATUS_PERIOD_US)
            .saturating_add(offset)
            .saturating_sub(self.link_status_jitter_us)
    }

    /// Advance the 15 s periodic Link Status timer: ages FFD routers, evicts stale routers after
    /// [`LINK_STATUS_MAX_MISSED`] (`3`) misses, expires stale source routes (> 30 min), and
    /// enqueues a Top-20 ascending FFD Link Status broadcast when due. Returns `true` if a Link
    /// Status broadcast was enqueued.
    // EDGE-CASE: Filter RFDs, evict stale routers after 3 misses, cap to Top-20 sorted ascending by short addr per PRO §3.4.8.
    #[inline(never)]
    pub fn tick_link_status(&mut self, now_us: u64) -> bool {
        const LINK_STATUS_WARMUP_1_US: u64 = 2_500_000;
        const LINK_STATUS_WARMUP_2_US: u64 = 6_000_000;
        if self.boot_time_us.is_none() {
            self.boot_time_us = Some(now_us);
        }
        self.rebase_restored_children(now_us);
        self.rebase_restored_routes(now_us);
        let periodic_due = self
            .next_link_status_due_us
            .is_none_or(|due_us| now_us >= due_us);
        if !periodic_due {
            if let Some(warmup_due_us) = self.link_status_warmup_due_us {
                if now_us >= warmup_due_us {
                    let router_count = self
                        .neighbors
                        .iter()
                        .filter(|n| n.device_type == DeviceType::Router)
                        .count()
                        .min(u16::MAX as usize) as u16;
                    let stage = self.link_status_warmup_stage;
                    if stage == 1 {
                        self.link_status_warmup_stage = 2;
                        let boot = self.boot_time_us.unwrap_or(now_us);
                        self.link_status_warmup_due_us =
                            Some(boot.saturating_add(LINK_STATUS_WARMUP_2_US));
                        let prev_count = self.link_status_warmup_router_count;
                        self.link_status_warmup_router_count = router_count;
                        if prev_count == 0 || router_count > prev_count {
                            self.last_link_status_tx_us = Some(now_us);
                            return self.enqueue_link_status();
                        }
                        return false;
                    } else if stage == 2 {
                        self.link_status_warmup_stage = 3;
                        self.link_status_warmup_due_us = None;
                        let prev_count = self.link_status_warmup_router_count;
                        self.link_status_warmup_router_count = router_count;
                        if router_count > prev_count {
                            self.last_link_status_tx_us = Some(now_us);
                            return self.enqueue_link_status();
                        }
                        return false;
                    }
                    self.link_status_warmup_due_us = None;
                }
            }
            return false;
        }
        self.last_link_status_tx_us = Some(now_us);
        self.next_link_status_due_us = Some(self.compute_next_link_status_due(now_us));
        self.source_routes
            .expire_stale(now_us, SOURCE_ROUTE_MAX_AGE_US);
        let evicted = self
            .neighbors
            .age_and_evict_stale_routers(LINK_STATUS_MAX_MISSED);
        for short_addr in evicted {
            self.neighbor_link_costs.remove(&short_addr);
            self.passively_seeded_neighbors.remove(&short_addr);
            self.source_routes.invalidate_addr(short_addr);
            if !self.pending_passive_acks.is_empty() {
                self.pending_passive_acks.retain_mut(|pending| {
                    pending.expected_relayers.retain(|&a| a != short_addr);
                    let cap = pending.expected_relayers.len().min(u8::MAX as usize) as u8;
                    pending.quorum_remaining = pending.quorum_remaining.min(cap);
                    pending.quorum_remaining > 0 && !pending.expected_relayers.is_empty()
                });
            }
            for relay in &mut self.delayed_broadcast_relays {
                relay.expected_relayers.retain(|&a| a != short_addr);
            }
        }
        if !self.neighbor_link_costs.is_empty() {
            for nb in self.neighbors.iter() {
                if nb.device_type == DeviceType::Router
                    && nb.age > LINK_STATUS_MAX_MISSED
                    && nb.outgoing_cost == 0
                {
                    if let Some(costs) = self.neighbor_link_costs.get_mut(&nb.short_addr) {
                        costs.0 = 0;
                        costs.1 = 0;
                    }
                }
            }
        }
        // Age out direct end-device children whose last_seen_us exceeded their negotiated
        // End Device Timeout (Zigbee PRO §3.6.11).
        self.tick_child_aging(now_us);
        if self.link_status_warmup_stage == 0 {
            self.link_status_warmup_stage = 1;
            self.link_status_warmup_router_count = self
                .neighbors
                .iter()
                .filter(|n| n.device_type == DeviceType::Router)
                .count()
                .min(u16::MAX as usize) as u16;
            self.link_status_warmup_due_us = Some(now_us.saturating_add(LINK_STATUS_WARMUP_1_US));
        } else {
            self.link_status_warmup_stage = 3;
            self.link_status_warmup_due_us = None;
        }
        self.enqueue_link_status()
    }

    pub fn source_routes(&self) -> &SourceRouteCache {
        &self.source_routes
    }

    /// Upsert a caller-provided source route for `dst_short` into the source route cache.
    pub fn seed_source_route(&mut self, dst_short: u16, relays: &[u16], now_us: u64) {
        if crate::persist::is_valid_source_route(dst_short, relays) {
            self.source_routes.insert_slice(dst_short, relays, now_us);
        }
    }

    /// Configure or disable periodic concentrator Many-to-One Route Request (`MTORR`) broadcasts
    /// in [`Self::tick`] (`05-3474-23` §3.6.4.5.1 / `nwkConcentratorDiscoveryTime`).
    pub fn set_periodic_mtorr_us(&mut self, period_us: Option<u64>) {
        self.config.mtorr_period_us = period_us;
        if period_us.is_none_or(|p| p == 0) {
            self.next_mtorr_due_us = None;
        }
    }

    /// Schedule the next periodic `MTORR` deadline explicitly (e.g., to defer periodic
    /// `MTORR` until after a one-shot post-boot `MTORR` has fired).
    pub fn set_next_mtorr_due_us(&mut self, due_us: u64) {
        self.next_mtorr_due_us = Some(due_us);
    }

    /// Advance the periodic concentrator `MTORR` timer (`05-3474-23` §3.6.4.5.1):
    /// enqueues an `MTORR` broadcast when `mtorr_period_us` is configured (`Some(p)` with `p > 0`)
    /// and due. Returns `true` if an `MTORR` was enqueued.
    pub fn tick_mtorr(&mut self, now_us: u64) -> bool {
        let Some(period_us) = self.config.mtorr_period_us.filter(|&p| p > 0) else {
            return false;
        };
        if let Some(due_us) = self.next_mtorr_due_us {
            if now_us < due_us {
                return false;
            }
        }
        if self.enqueue_mtorr(true) {
            self.next_mtorr_due_us = Some(now_us.saturating_add(period_us));
            true
        } else {
            self.next_mtorr_due_us =
                Some(now_us.saturating_add(crate::storm_shaper::GENERAL_BCAST_SPACING_US));
            false
        }
    }

    /// Originate a unicast NWK `Route Request` (`0x01`) broadcast for `dst_addr` (`05-3474-23`
    /// §3.4.1, `ZDO_EXT_ROUTE_DISC`) stamped with `last_tick_us`.
    pub fn enqueue_route_request(&mut self, dst_addr: u16, options: u8, radius: u8) -> bool {
        self.enqueue_route_request_at(dst_addr, options, radius, self.last_tick_us)
    }

    /// Originate a unicast NWK `Route Request` (`0x01`) broadcast for `dst_addr` (`05-3474-23`
    /// §3.4.1, `ZDO_EXT_ROUTE_DISC`) stamped with `now_us`.
    pub fn enqueue_route_request_at(
        &mut self,
        dst_addr: u16,
        _options: u8,
        radius: u8,
        now_us: u64,
    ) -> bool {
        let req_id = self.route_req_id;
        self.route_req_id = self.route_req_id.wrapping_add(1);
        let payload = build_route_request_cmd(&RouteRequestCmd {
            options: 0,
            route_req_id: req_id,
            dst_addr,
            path_cost: 0,
            dst_ieee: self.short_to_ieee.get(&dst_addr).copied(),
        });
        let effective_radius = if radius == 0 { 30 } else { radius };
        let enqueued = self.shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: NWK_BROADCAST_ROUTERS,
            is_nwk_command: true,
            radius: effective_radius,
            payload,
        });
        if enqueued {
            self.route_discovery
                .record_originated(req_id, dst_addr, now_us);
        }
        enqueued
    }

    /// Prune cached backup source routes for `dst_addr` whose first hop from the
    /// coordinator (`relays.last()`) is a known neighbor with `outgoing_cost == 0`
    /// (asymmetric / 1-way link) so failover never promotes a dead backup and
    /// suppresses `MTORR`.
    pub(in crate::host) fn prune_asymmetric_backups_for(&mut self, dst_addr: u16) {
        let neighbors = &self.neighbors;
        self.source_routes.retain_backups(dst_addr, |relays| {
            relays.last().copied().is_none_or(|first_hop| {
                !neighbors
                    .get(first_hop)
                    .is_some_and(|n| n.outgoing_cost == 0)
            })
        });
    }

    /// Demote/fail over all cached source routes whose primary first hop from the
    /// coordinator (`relays.last()`) is `first_hop` (whose `outgoing_cost` is now `0`).
    /// Healthy backups (`outgoing_cost > 0` or unknown) are promoted; destinations with
    /// no healthy backup have their primary route cleared and trigger a failover `MTORR`.
    fn demote_routes_with_asymmetric_first_hop(&mut self, first_hop: u16, now_us: u64) {
        let mut affected_dsts = Vec::new();
        for entry in self.source_routes.iter_primary() {
            if entry
                .relays
                .as_slice()
                .last()
                .copied()
                .unwrap_or(entry.dst_addr)
                == first_hop
            {
                affected_dsts.push((entry.dst_addr, !entry.relays.is_empty()));
            }
        }
        if affected_dsts.is_empty() {
            return;
        }
        let mut need_mtorr = false;
        for (dst_addr, was_multi_hop) in affected_dsts {
            self.prune_asymmetric_backups_for(dst_addr);
            let is_sym_neighbor = self
                .neighbors
                .get(dst_addr)
                .is_some_and(|n| n.outgoing_cost > 0);
            let has_backup = if is_sym_neighbor {
                self.source_routes.failover(dst_addr)
            } else {
                self.source_routes.failover_non_empty(dst_addr)
            };
            if was_multi_hop && !has_backup && !self.is_sleepy_direct_neighbor(dst_addr) {
                need_mtorr = true;
            }
        }
        if need_mtorr {
            self.maybe_enqueue_failover_mtorr(now_us);
        }
    }

    /// Immediately trigger source-route failover when the RCP reports `SPINEL_STATUS_NO_ACK`
    /// for a unicast frame to `dst_addr`.
    ///
    /// To prevent transient collisions (especially within 250 ms of a coordinator broadcast) from
    /// dropping a healthy sole route or triggering a network-wide `MTORR` storm, a sole route
    /// whose first hop is not known asymmetric is retained on the 1st `NO_ACK` and only dropped /
    /// `MTORR`-recovered on `>= 2` consecutive `NO_ACK`s.
    pub fn handle_mac_no_ack_for_dst(&mut self, dst_addr: u16, now_us: u64) {
        const NO_ACK_STREAK_RESET_US: u64 = 10_000_000;
        const COORD_BCAST_NO_ACK_GUARD_US: u64 = 250_000;
        self.prune_asymmetric_backups_for(dst_addr);
        let primary_first_hop_asymmetric = self
            .source_routes
            .get(dst_addr)
            .map(|e| e.relays.as_slice().last().copied().unwrap_or(dst_addr))
            .is_some_and(|first_hop| {
                self.neighbors
                    .get(first_hop)
                    .is_some_and(|n| n.outgoing_cost == 0)
            });
        let consecutive = match self.no_ack_streak.get_mut(&dst_addr) {
            Some(entry) if now_us.saturating_sub(entry.1) < NO_ACK_STREAK_RESET_US => {
                entry.0 = entry.0.saturating_add(1);
                entry.1 = now_us;
                entry.0
            }
            Some(entry) => {
                entry.0 = 1;
                entry.1 = now_us;
                1
            }
            None => {
                if self.no_ack_streak.len() >= 64 {
                    self.no_ack_streak
                        .retain(|_, v| now_us.saturating_sub(v.1) < NO_ACK_STREAK_RESET_US);
                    if self.no_ack_streak.len() >= 64 {
                        if let Some(&oldest_dst) = self
                            .no_ack_streak
                            .iter()
                            .min_by_key(|(_, &(_, ts))| ts)
                            .map(|(k, _)| k)
                        {
                            self.no_ack_streak.remove(&oldest_dst);
                        }
                    }
                }
                self.no_ack_streak.insert(dst_addr, (1, now_us));
                1
            }
        };
        let near_coord_bcast = self
            .last_coord_bcast_us
            .is_some_and(|t| now_us.saturating_sub(t) < COORD_BCAST_NO_ACK_GUARD_US);
        let is_sym_neighbor = self
            .neighbors
            .get(dst_addr)
            .is_some_and(|n| n.outgoing_cost > 0);
        if primary_first_hop_asymmetric {
            let has_backup = if is_sym_neighbor {
                self.source_routes.failover(dst_addr)
            } else {
                self.source_routes
                    .failover_or_drop_dead_sole(dst_addr, true)
            };
            if !has_backup && !self.is_sleepy_direct_neighbor(dst_addr) {
                self.maybe_enqueue_failover_mtorr(now_us);
            }
            return;
        }
        if consecutive < 2 || near_coord_bcast {
            // 1st transient NO_ACK (or within 250 ms of a coordinator broadcast):
            // failover primary -> healthy backup if one exists, but NEVER drop a sole route
            // or fire a network-wide MTORR broadcast.
            if is_sym_neighbor {
                let _ = self.source_routes.failover_if_backup(dst_addr);
            } else {
                let _ = self
                    .source_routes
                    .failover_or_drop_dead_sole(dst_addr, false);
            }
            return;
        }
        let has_backup = if is_sym_neighbor {
            self.source_routes.failover(dst_addr)
        } else {
            self.source_routes
                .failover_or_drop_dead_sole(dst_addr, true)
        };
        if !has_backup && !self.is_sleepy_direct_neighbor(dst_addr) {
            self.maybe_enqueue_failover_mtorr(now_us);
        }
    }

    /// Enqueue a Zigbee PRO Many-to-One Route Request (`MTORR`) through the broadcast rate limiter.
    pub fn enqueue_mtorr(&mut self, with_route_record_table: bool) -> bool {
        self.enqueue_mtorr_with_radius(with_route_record_table, 30)
    }

    /// Enqueue a Zigbee PRO Many-to-One Route Request (`MTORR`) with an explicit NWK radius.
    pub fn enqueue_mtorr_with_radius(&mut self, with_route_record_table: bool, radius: u8) -> bool {
        let req_id = self.route_req_id;
        self.route_req_id = self.route_req_id.wrapping_add(1);
        let payload = build_mtorr_cmd(req_id, with_route_record_table);
        self.shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: NWK_BROADCAST_ROUTERS,
            is_nwk_command: true,
            radius: if radius == 0 { 30 } else { radius },
            payload,
        })
    }

    /// Enqueue a Many-to-One Route Request (`MTORR`) for route failover/recovery,
    /// rate-limited by `ROUTE_FAILOVER_MTORR_COOLDOWN_US`.
    pub(in crate::host) fn maybe_enqueue_failover_mtorr(&mut self, now_us: u64) {
        let cooldown_elapsed = self
            .last_failover_mtorr_us
            .is_none_or(|last| now_us.saturating_sub(last) >= ROUTE_FAILOVER_MTORR_COOLDOWN_US);
        if cooldown_elapsed && self.enqueue_mtorr(true) {
            self.last_failover_mtorr_us = Some(now_us);
        }
    }

    /// Enqueue one or more Zigbee PRO `Link Status` (`0x08`) broadcasts covering all active FFD
    /// router neighbors sorted ascending by short address (`05-3474-23` §3.4.8).
    ///
    /// When more than [`LINK_STATUS_MAX_ENTRIES`] (20) routers are present, the sorted table is
    /// split across multiple frames with `first_frame = (chunk_idx == 0)` and
    /// `last_frame = (chunk_idx + 1 == num_chunks)`.
    pub fn enqueue_link_status(&mut self) -> bool {
        self.pending_link_status_chunks.clear();
        let mut stack_entries = [LinkStatusEntry {
            neighbor_addr: 0,
            incoming_cost: 0,
            outgoing_cost: 0,
        }; LINK_STATUS_MAX_ENTRIES];
        if let Some(count) = self
            .neighbors
            .fill_all_router_link_status_entries(&mut stack_entries)
        {
            let payload = build_link_status_cmd(&stack_entries[..count], true, true);
            // Zigbee PRO spec 3.4.8: Link Status (0x08) MUST be transmitted with NWK radius = 1 (single-hop).
            return self.shaper.enqueue_broadcast(BroadcastTx {
                dst_addr: NWK_BROADCAST_ROUTERS,
                is_nwk_command: true,
                radius: 1,
                payload,
            });
        }
        let entries = self.neighbors.all_router_link_status_entries();
        let num_chunks = entries.len().div_ceil(LINK_STATUS_MAX_ENTRIES);
        let mut chunks = entries.chunks(LINK_STATUS_MAX_ENTRIES).enumerate();
        let Some((0, first_chunk)) = chunks.next() else {
            return false;
        };
        let first_payload = build_link_status_cmd(first_chunk, true, num_chunks == 1);
        // Zigbee PRO spec 3.4.8: Link Status (0x08) MUST be transmitted with NWK radius = 1 (single-hop).
        let enqueued = self.shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: NWK_BROADCAST_ROUTERS,
            is_nwk_command: true,
            radius: 1,
            payload: first_payload,
        });
        if enqueued {
            // Stage remaining chunks (>20 routers) so StormShaper's single-slot Link Status
            // coalescer does not overwrite chunk 0 before it transmits; each subsequent chunk is
            // fed into the broadcast governor as soon as the prior chunk drains.
            for (chunk_idx, chunk) in chunks {
                let last_frame = chunk_idx + 1 == num_chunks;
                self.pending_link_status_chunks
                    .push(build_link_status_cmd(chunk, false, last_frame));
            }
        }
        enqueued
    }

    pub(in crate::host) fn fill_fallback_source_route_from_parent(
        &self,
        parent_short: u16,
        child_short: u16,
        out: &mut [u16; MAX_SOURCE_ROUTE_HOPS],
    ) -> usize {
        if parent_short == COORDINATOR_SHORT_ADDR
            || parent_short >= 0xFFF8
            || child_short == COORDINATOR_SHORT_ADDR
            || child_short >= 0xFFF8
            || parent_short == child_short
        {
            return 0;
        }
        if let Some(parent_relays) = self.source_routes.get_relays(parent_short) {
            let total = 1 + parent_relays.len();
            if total <= MAX_SOURCE_ROUTE_HOPS && !parent_relays.contains(&child_short) {
                out[0] = parent_short;
                out[1..total].copy_from_slice(parent_relays);
                return total;
            }
            if self.neighbors.get(parent_short).is_some() {
                out[0] = parent_short;
                return 1;
            }
            return 0;
        }
        out[0] = parent_short;
        1
    }

    /// Seed a fallback source route for `child_short` behind `parent_short` by prepending
    /// `parent_short` to `parent_short`'s cached source route (or `[parent_short]` if
    /// `parent_short` is a known 1-hop neighbor router).
    // EDGE-CASE: Fallback source-route seeding from mac.src_short on routed incoming frames and
    // on Update-Device (prepending parent16) so the coordinator can reach a newly joined/roamed
    // child before the parent sends an explicit NWK Route Record.
    pub(in crate::host) fn seed_fallback_source_route_from_parent(
        &mut self,
        parent_short: u16,
        child_short: u16,
        now_us: u64,
    ) {
        if parent_short == COORDINATOR_SHORT_ADDR
            || parent_short >= 0xFFF8
            || child_short == COORDINATOR_SHORT_ADDR
            || child_short >= 0xFFF8
            || parent_short == child_short
        {
            return;
        }
        if let Some(parent_relays) = self.source_routes.get_relays(parent_short) {
            let total = 1 + parent_relays.len();
            if total <= MAX_SOURCE_ROUTE_HOPS && !parent_relays.contains(&child_short) {
                let mut relays = [0u16; MAX_SOURCE_ROUTE_HOPS];
                relays[0] = parent_short;
                relays[1..total].copy_from_slice(parent_relays);
                self.source_routes
                    .insert_slice(child_short, &relays[..total], now_us);
                return;
            }
            if self.neighbors.get(parent_short).is_some() {
                self.source_routes
                    .insert_slice(child_short, &[parent_short], now_us);
            }
            return;
        }
        self.source_routes
            .insert_slice(child_short, &[parent_short], now_us);
    }

    /// Handle incoming NWK `Route Record` (`0x05`) per `05-3474-23` §3.4.5.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn handle_nwk_route_record_rx(
        &mut self,
        src_addr: u16,
        mac_src: Addr,
        _auth_src_ieee: u64,
        nwk_src_ieee: Option<u64>,
        nwk_payload: &[u8],
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) -> Result<(), HostError> {
        self.last_route_record_accepted = false;
        let Addr::Short(mac_hop) = mac_src else {
            return Ok(());
        };
        if !rx_ctx.mac_src_ok {
            return Ok(());
        }
        if nwk_src_ieee.is_some_and(|e| self.short_to_ieee.get(&src_addr).is_some_and(|&b| b != e))
        {
            return Ok(());
        }
        let mut relays = [0u16; MAX_SOURCE_ROUTE_HOPS];
        let count = parse_route_record_cmd_into(nwk_payload, &mut relays)?;
        let last_hop_matches = if count == 0 {
            src_addr == mac_hop
        } else {
            relays[count - 1] == mac_hop
        };
        if !last_hop_matches {
            return Ok(());
        }
        if src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
            && relays[..count]
                .iter()
                .all(|&r| r != COORDINATOR_SHORT_ADDR && r < 0xFFF8 && r != src_addr)
            && (0..count).all(|i| !relays[i + 1..count].contains(&relays[i]))
        {
            // Do not let a Route Record arriving via an asymmetric/dying 1-hop router
            // (`outgoing_cost == 0`) overwrite a working primary source route.
            let first_hop_asymmetric = self
                .neighbors
                .get(mac_hop)
                .is_some_and(|n| n.outgoing_cost == 0);
            if first_hop_asymmetric {
                self.source_routes
                    .insert_slice_backup_only(src_addr, &relays[..count], now_us);
                for i in 0..count {
                    self.source_routes.insert_slice_backup_only(
                        relays[i],
                        &relays[i + 1..count],
                        now_us,
                    );
                }
            } else {
                self.source_routes
                    .insert_slice(src_addr, &relays[..count], now_us);
                for i in 0..count {
                    self.source_routes
                        .insert_slice(relays[i], &relays[i + 1..count], now_us);
                }
            }
            self.last_route_record_accepted = true;
        }

        Ok(())
    }

    /// Handle incoming NWK `Route Request` (`0x01`) per `05-3474-23` §3.6.4.5.1.2 (R22 §3.6.3.5).
    ///
    /// Replies with `Route Reply` (`0x02`) when a unicast `Route Request` targets either the
    /// coordinator (`0x0000`) or one of its direct end-device children (`end_device_children`).
    pub(in crate::host) fn handle_nwk_route_request_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        nwk_payload: &[u8],
        incoming_cost: u8,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) -> Result<(), HostError> {
        let src_addr = nwk_header.src_addr;
        if src_addr >= 0xFFF8 {
            return Ok(());
        }
        let req = parse_route_request_cmd(nwk_payload)?;
        // Reject Many-to-One (bits 3..4 = 0x18) AND Multicast (bit 6 = 0x40) Route Requests.
        if (req.options & 0x58) != 0 {
            return Ok(());
        }
        if !rx_ctx.mac_src_ok {
            return Ok(());
        }
        let Addr::Short(nb_short) = mac_src else {
            return Ok(());
        };
        const COLD_START_RREQ_GRACE_US: u64 = 30_000_000;
        let explicit_asymmetric = self
            .neighbor_link_costs
            .get(&nb_short)
            .is_some_and(|&(c, _)| c == 0);
        let outgoing_cost = if let Some(&(c, _)) = self.neighbor_link_costs.get(&nb_short) {
            c
        } else if let Some(nb) = self.neighbors.get(nb_short) {
            nb.outgoing_cost
        } else {
            return Ok(());
        };
        let link_cost = if outgoing_cost == 0 {
            let within_boot_grace = self
                .boot_time_us
                .is_none_or(|boot| now_us.saturating_sub(boot) < COLD_START_RREQ_GRACE_US);
            let is_known_bound_router = self
                .short_to_ieee
                .get(&nb_short)
                .is_some_and(|ieee| !self.end_device_children.contains(ieee));
            if !explicit_asymmetric
                && within_boot_grace
                && is_known_bound_router
                && incoming_cost <= 3
            {
                incoming_cost.max(1)
            } else {
                return Ok(());
            }
        } else {
            incoming_cost.max(outgoing_cost).max(1)
        };
        let responder = if req.dst_addr == COORDINATOR_SHORT_ADDR {
            Some((COORDINATOR_SHORT_ADDR, self.config.ext_addr))
        } else if req.dst_addr < 0xFFF8 {
            self.short_to_ieee
                .get(&req.dst_addr)
                .copied()
                .filter(|ieee| self.end_device_children.contains(ieee))
                .map(|ieee| (req.dst_addr, ieee))
        } else {
            None
        }
        .filter(|&(_, ieee)| req.dst_ieee.is_none_or(|expected| expected == ieee));
        if let Some((responder_addr, responder_ieee_val)) = responder {
            let mac_dst = match mac_src {
                Addr::Short(s) => s,
                _ => src_addr,
            };
            if mac_dst == COORDINATOR_SHORT_ADDR || mac_dst >= 0xFFF8 {
                return Ok(());
            }
            const ROUTE_REPLY_WINDOW_US: u64 = 1_000_000;
            const ROUTE_REPLY_MAX_PER_SEC: u8 = 16;
            const ROUTE_REPLY_MAX_PER_SRC_PER_SEC: u8 = 4;
            if !self.is_sleepy_reply_target(mac_dst, now_us)
                && self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
            {
                return Ok(());
            }
            if now_us.saturating_sub(self.route_reply_window_start_us) >= ROUTE_REPLY_WINDOW_US {
                self.route_reply_window_start_us = now_us;
                self.route_reply_window_count = 0;
                self.route_reply_per_src = [(0, 0); 16];
            }
            if self.route_reply_window_count >= ROUTE_REPLY_MAX_PER_SEC {
                return Ok(());
            }
            if self
                .route_reply_per_src
                .iter()
                .any(|&(s, c)| c > 0 && s == src_addr && c >= ROUTE_REPLY_MAX_PER_SRC_PER_SEC)
            {
                return Ok(());
            }
            let total_cost = u16::from(req.path_cost) + u16::from(link_cost);
            if self
                .route_discovery
                .should_reply(src_addr, req.route_req_id, total_cost, now_us)
            {
                if let Some(slot) = self
                    .route_reply_per_src
                    .iter_mut()
                    .find(|&&mut (s, c)| c > 0 && s == src_addr)
                {
                    slot.1 = slot.1.saturating_add(1);
                } else if let Some(slot) = self
                    .route_reply_per_src
                    .iter_mut()
                    .find(|&&mut (_, c)| c == 0)
                {
                    *slot = (src_addr, 1);
                }
                let originator_ieee = nwk_header
                    .src_ieee
                    .or_else(|| self.short_to_ieee.get(&src_addr).copied());
                // (`05-3474-23` §3.6.4.5.1.5): Enter the link cost of the hop back to the
                // RREQ sender in `RouteReplyCmd.path_cost`.
                let reply = RouteReplyCmd {
                    options: 0,
                    route_req_id: req.route_req_id,
                    originator_addr: src_addr,
                    responder_addr,
                    path_cost: link_cost,
                    originator_ieee,
                    responder_ieee: Some(responder_ieee_val),
                };
                let mut reply_buf = [0u8; 24];
                let reply_len = build_route_reply_cmd_into(&reply, &mut reply_buf);
                let dst_ieee = self
                    .short_to_ieee
                    .get(&mac_dst)
                    .copied()
                    .or_else(|| (mac_dst == src_addr).then_some(originator_ieee).flatten());
                if let Ok(frame) = self.build_encrypted_nwk_command_spinel_with_options(
                    mac_dst,
                    mac_dst,
                    dst_ieee,
                    Some(self.config.ext_addr),
                    30,
                    &reply_buf[..reply_len],
                ) {
                    self.route_reply_window_count = self.route_reply_window_count.saturating_add(1);
                    self.enqueue_reply_spinel(mac_dst, frame, now_us);
                }
            }
        }

        Ok(())
    }

    /// Handle incoming NWK `Route Reply` (`0x02`) per `05-3474-23` §3.4.2 & §3.6.4.5.2.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn handle_nwk_route_reply_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        _auth_src_ieee: u64,
        nwk_payload: &[u8],
        _incoming_cost: u8,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) -> Result<(), HostError> {
        let reply = parse_route_reply_cmd(nwk_payload)?;
        let Addr::Short(mac_hop) = mac_src else {
            return Ok(());
        };
        if !rx_ctx.mac_src_ok {
            return Ok(());
        }
        if reply.originator_addr == COORDINATOR_SHORT_ADDR
            && reply.responder_addr != COORDINATOR_SHORT_ADDR
            && reply.responder_addr < 0xFFF8
        {
            // (`05-3474-23` §3.6.4.5.2): Validate source-route hops and asymmetry
            // BEFORE mutating `route_discovery.best_path_cost`, so a malformed or asymmetric
            // Route Reply cannot poison discovery cost and block a subsequent valid reply.
            let first_hop_asymmetric = self
                .neighbors
                .get(mac_hop)
                .is_some_and(|n| n.outgoing_cost == 0);
            let mut relays = [0u16; MAX_SOURCE_ROUTE_HOPS];
            let mut count = 0usize;
            let direct_zero_hop: bool;
            if let Some(sr) = nwk_header.source_route.as_ref() {
                direct_zero_hop = false;
                for &hop in sr.relays.iter().rev() {
                    if count >= MAX_SOURCE_ROUTE_HOPS {
                        return Ok(());
                    }
                    if hop == COORDINATOR_SHORT_ADDR
                        || hop >= 0xFFF8
                        || hop == reply.responder_addr
                        || relays[..count].contains(&hop)
                    {
                        return Ok(());
                    }
                    relays[count] = hop;
                    count += 1;
                }
                if mac_hop != COORDINATOR_SHORT_ADDR
                    && mac_hop < 0xFFF8
                    && mac_hop != reply.responder_addr
                    && !relays[..count].contains(&mac_hop)
                {
                    if count >= MAX_SOURCE_ROUTE_HOPS {
                        return Ok(());
                    }
                    relays[count] = mac_hop;
                    count += 1;
                }
                if count == 0 {
                    return Ok(());
                }
            } else if mac_hop != COORDINATOR_SHORT_ADDR
                && mac_hop < 0xFFF8
                && mac_hop != reply.responder_addr
            {
                direct_zero_hop = false;
                relays[0] = mac_hop;
                count = 1;
            } else if mac_hop == reply.responder_addr && !first_hop_asymmetric {
                // Direct 0-hop Route Reply from responder promotes `&[]` direct route.
                direct_zero_hop = true;
            } else {
                return Ok(());
            }

            if first_hop_asymmetric {
                if !self.route_discovery.has_active_originated(
                    reply.route_req_id,
                    reply.responder_addr,
                    now_us,
                ) {
                    return Ok(());
                }
                self.source_routes.insert_slice_backup_only(
                    reply.responder_addr,
                    &relays[..count],
                    now_us,
                );
            } else {
                // / OO4-2 (`05-3474-23` §3.6.4.5.2): Require a non-expired matching
                // coordinator-originated Route Discovery entry and strictly lower cumulative
                // return path cost (`reply.path_cost` already includes the final hop cost).
                if !self.route_discovery.accept_reply(
                    reply.route_req_id,
                    reply.responder_addr,
                    u16::from(reply.path_cost),
                    now_us,
                ) {
                    return Ok(());
                }
                if direct_zero_hop {
                    self.source_routes
                        .insert_slice(reply.responder_addr, &[], now_us);
                } else {
                    self.source_routes
                        .insert_slice(reply.responder_addr, &relays[..count], now_us);
                }
            }
        }
        Ok(())
    }

    /// Reallocate a conflicting short address owned by a direct End-Device child per
    /// `05-3474-23` §3.6.1.10.5 (PDF p. 363), sending an encrypted unsolicited NWK
    /// `Rejoin Response` (`0x07`) with the newly allocated short address.
    #[cold]
    #[inline(never)]
    pub(in crate::host) fn resolve_direct_child_address_conflict(
        &mut self,
        target_addr: u16,
        now_us: u64,
    ) -> bool {
        if target_addr == COORDINATOR_SHORT_ADDR || target_addr >= 0xFFF8 {
            return false;
        }
        let Some(child_ieee) = self
            .short_to_ieee
            .get(&target_addr)
            .copied()
            .filter(|ieee| self.end_device_children.contains(ieee))
        else {
            return false;
        };
        const ADDR_CONFLICT_COOLDOWN_US: u64 = 30_000_000;
        const MAX_ADDR_CONFLICT_TRACKED: usize = 32;
        let has_active_poll_alias = self.rejoin_poll_aliases.values().any(|&e| e == child_ieee);
        let in_cooldown = self
            .addr_conflict_last_us
            .get(&child_ieee)
            .is_some_and(|&prev| now_us.saturating_sub(prev) < ADDR_CONFLICT_COOLDOWN_US);
        if has_active_poll_alias || in_cooldown {
            return false;
        }
        let Some(new_short) = self.alloc_router_short_addr() else {
            return false;
        };
        if self.addr_conflict_last_us.len() >= MAX_ADDR_CONFLICT_TRACKED {
            self.addr_conflict_last_us
                .retain(|_, &mut ts| now_us.saturating_sub(ts) < ADDR_CONFLICT_COOLDOWN_US);
            if self.addr_conflict_last_us.len() >= MAX_ADDR_CONFLICT_TRACKED {
                if let Some(oldest) = self
                    .addr_conflict_last_us
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(&k, _)| k)
                {
                    self.addr_conflict_last_us.remove(&oldest);
                }
            }
        }
        self.addr_conflict_last_us.insert(child_ieee, now_us);
        let was_sleepy = self.sleepy_neighbors.contains(&target_addr);
        let old_timeout = self.end_device_timeouts.get(&target_addr).copied();
        let old_nb = self.neighbors.get(target_addr).copied();
        if !self.bind_short_to_ieee(new_short, child_ieee) {
            return false;
        }
        self.neighbors.remove(target_addr);
        self.neighbor_link_costs.remove(&target_addr);
        self.sleepy_neighbors.remove(&target_addr);
        self.end_device_timeouts.remove(&target_addr);
        if was_sleepy {
            self.sleepy_neighbors.insert(new_short);
        }
        if let Some(t) = old_timeout {
            self.end_device_timeouts.insert(new_short, t);
        }
        if let Some(mut nb) = old_nb {
            nb.short_addr = new_short;
            nb.last_seen_us = now_us;
            self.upsert_neighbor(nb);
        }
        let rsp_bytes = build_rejoin_response_cmd(&RejoinResponseCmd {
            network_addr: new_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
        });
        if let Ok(frame) = self.build_encrypted_nwk_rejoin_response_spinel(
            target_addr,
            target_addr,
            child_ieee,
            &rsp_bytes,
        ) {
            // Clear any stale indirect frames queued for `child_ieee`
            // under the conflicting short address before enqueueing
            // the unsolicited Rejoin Response (0x07).
            if self.remove_indirect_tx_entry(child_ieee) {
                self.push_src_match_remove_short_immediate(target_addr);
                if !was_sleepy {
                    self.push_src_match_remove_ext_immediate(child_ieee);
                    self.push_remove_rejoin_poll_aliases_immediate(child_ieee);
                }
            }
            self.enqueue_reply_spinel(new_short, frame, now_us);
            if was_sleepy && self.indirect_tx_len(child_ieee) > 0 {
                self.register_rejoin_poll_alias(target_addr, child_ieee);
            }
        }
        true
    }

    /// Handle incoming NWK `Network Status` (`0x03`) per `05-3474-23` §3.4.3, §3.6.1.10.5 & §3.6.4.8.1.
    pub(in crate::host) fn handle_nwk_network_status_rx(
        &mut self,
        nwk_src: u16,
        mac_src: Addr,
        auth_src_ieee: u64,
        nwk_payload: &[u8],
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) -> Result<(), HostError> {
        if !rx_ctx.mac_src_ok || !rx_ctx.auth_known_or_bound {
            return Ok(());
        }
        let mac_hop = match mac_src {
            Addr::Short(s) => {
                if self.short_to_ieee.get(&s) != Some(&auth_src_ieee) {
                    return Ok(());
                }
                Some(s)
            }
            _ => None,
        };
        let status = parse_network_status_cmd(nwk_payload)?;
        match status.status_code {
            NWK_STATUS_NO_ROUTE_AVAILABLE
            | NWK_STATUS_LEGACY_LINK_FAILURE
            | NWK_STATUS_LINK_FAILURE
            | NWK_STATUS_TARGET_DEVICE_UNAVAILABLE
            | NWK_STATUS_TARGET_ADDRESS_UNALLOCATED
            | NWK_STATUS_PARENT_LINK_FAILURE
            | NWK_STATUS_SOURCE_ROUTE_FAILURE
            | NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE => {
                if let Some(target_addr) = status.target_addr {
                    // VENDOR-QUIRK(osram-ledvance): Ignore off-route NWK Network Status reports
                    // that do not touch the current primary source route and enforce a 2 s
                    // per-target failover cooldown against route-failure storms.
                    #[cfg(feature = "vendor-quirks")]
                    {
                        let affects_primary = match self.source_routes.get_relays(target_addr) {
                            Some(relays) => {
                                nwk_src == target_addr
                                    || relays.contains(&nwk_src)
                                    || mac_hop.is_some_and(|h| relays.contains(&h))
                            }
                            None => true,
                        };
                        if !affects_primary {
                            return Ok(());
                        }
                        if self
                            .route_status_failover_last_us
                            .get(&target_addr)
                            .is_some_and(|&prev| {
                                now_us.saturating_sub(prev)
                                    < crate::host::ROUTE_STATUS_FAILOVER_COOLDOWN_US
                            })
                        {
                            return Ok(());
                        }
                        if !self
                            .route_status_failover_last_us
                            .contains_key(&target_addr)
                            && self.route_status_failover_last_us.len()
                                >= crate::host::MAX_ROUTE_STATUS_FAILOVER_TRACKED
                        {
                            self.route_status_failover_last_us.retain(|_, &mut ts| {
                                now_us.saturating_sub(ts)
                                    < crate::host::ROUTE_STATUS_FAILOVER_COOLDOWN_US
                            });
                            if self.route_status_failover_last_us.len()
                                >= crate::host::MAX_ROUTE_STATUS_FAILOVER_TRACKED
                            {
                                if let Some(oldest) = self
                                    .route_status_failover_last_us
                                    .iter()
                                    .min_by_key(|(_, &ts)| ts)
                                    .map(|(&k, _)| k)
                                {
                                    self.route_status_failover_last_us.remove(&oldest);
                                }
                            }
                        }
                        self.route_status_failover_last_us
                            .insert(target_addr, now_us);
                    }
                    #[cfg(not(feature = "vendor-quirks"))]
                    let _ = (nwk_src, mac_hop);
                    self.prune_asymmetric_backups_for(target_addr);
                    let is_sym_neighbor = self
                        .neighbors
                        .get(target_addr)
                        .is_some_and(|n| n.outgoing_cost > 0);
                    let has_backup = if is_sym_neighbor {
                        self.source_routes.failover(target_addr)
                    } else {
                        self.source_routes.failover_non_empty(target_addr)
                    };
                    if status.status_code == NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE || !has_backup {
                        self.maybe_enqueue_failover_mtorr(now_us);
                    }
                }
            }
            NWK_STATUS_ADDRESS_CONFLICT => {
                if let Some(target_addr) = status.target_addr {
                    if target_addr != COORDINATOR_SHORT_ADDR && target_addr < 0xFFF8 {
                        // Invalidate stale source routes for the conflicting address and any
                        // routes relaying through it.
                        self.source_routes.invalidate_addr(target_addr);
                        self.resolve_direct_child_address_conflict(target_addr, now_us);
                    }
                }
            }
            _ => {}
        }

        Ok(())
    }

    /// Handle incoming NWK `Link Status` (`0x08`) per `05-3474-23` §3.4.8.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn handle_nwk_link_status_rx(
        &mut self,
        src_addr: u16,
        mac_src: Addr,
        auth_src_ieee: u64,
        nwk_payload: &[u8],
        rx_lqi: Option<u8>,
        incoming_cost: u8,
        lqi: u8,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) -> Result<(), HostError> {
        let coord_entry = find_link_status_entry_for_addr(nwk_payload, COORDINATOR_SHORT_ADDR)?;
        let first_frame = (nwk_payload[1] & (1 << 5)) != 0;
        if mac_src == Addr::Short(src_addr)
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
            && rx_ctx.mac_src_ok
            && self
                .ieee_to_short(auth_src_ieee)
                .is_none_or(|s| s == src_addr)
        {
            self.passively_seeded_neighbors.remove(&src_addr);
            let mut outgoing_cost_zero = false;
            if let Some(nb) = self.neighbors.get_mut(src_addr) {
                nb.age = 0;
                nb.last_seen_us = now_us;
                if let Some(l) = rx_lqi {
                    nb.incoming_cost = incoming_cost;
                    nb.lqi = l;
                }
                if let Some(entry) = coord_entry {
                    nb.outgoing_cost = entry.incoming_cost;
                    outgoing_cost_zero = nb.outgoing_cost == 0;
                } else if first_frame {
                    nb.outgoing_cost = 0;
                    outgoing_cost_zero = true;
                }
            } else {
                let outgoing_cost = coord_entry.map_or(0, |e| e.incoming_cost);
                self.upsert_neighbor(NeighborEntry {
                    short_addr: src_addr,
                    ext_addr: self.short_to_ieee.get(&src_addr).copied(),
                    device_type: DeviceType::Router,
                    incoming_cost,
                    outgoing_cost,
                    age: 0,
                    lqi,
                    last_seen_us: now_us,
                });
                outgoing_cost_zero = (coord_entry.is_some() || first_frame) && outgoing_cost == 0;
            }
            if let Some(entry) = coord_entry {
                // Per Zigbee PRO §3.4.8, the neighbor's reported
                // incoming_cost for the coordinator is our outgoing_cost
                // to that neighbor. Ignore entries for third-party routers.
                self.neighbor_link_costs
                    .insert(src_addr, (entry.incoming_cost, entry.outgoing_cost));
                if entry.outgoing_cost > 0 {
                    self.mark_sent_ext_nonce_short(src_addr);
                }
            } else if first_frame {
                if let Some(costs) = self.neighbor_link_costs.get_mut(&src_addr) {
                    costs.0 = 0;
                    costs.1 = 0;
                }
            }
            if outgoing_cost_zero {
                self.demote_routes_with_asymmetric_first_hop(src_addr, now_us);
            } else if let Some(nb) = self.neighbors.get(src_addr) {
                if (1..=3).contains(&nb.incoming_cost)
                    && (1..=3).contains(&nb.outgoing_cost)
                    && self.source_routes.get_relays(src_addr).is_some()
                {
                    self.source_routes.insert_slice(src_addr, &[], now_us);
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
    use alloc::vec;

    use super::*;
    use crate::host::{RxContext, ZigbeeHostConfig};
    use crate::nwk::LinkStatusEntry;
    #[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
    use crate::nwk::{build_network_status_cmd, NetworkStatusCmd};

    const TEST_COORD_IEEE: u64 = 0x0012_4B00_0000_0001;
    const TEST_NWK_KEY: [u8; 16] = [0x42; 16];

    fn make_host() -> ZigbeeHost {
        ZigbeeHost::new(ZigbeeHostConfig::new(
            0x1A62,
            TEST_COORD_IEEE,
            TEST_NWK_KEY,
            15,
        ))
    }

    fn add_router_neighbor(host: &mut ZigbeeHost, short_addr: u16, ieee: u64, outgoing_cost: u8) {
        host.import_backup_device(short_addr, ieee, None);
        host.upsert_neighbor(NeighborEntry {
            short_addr,
            ext_addr: Some(ieee),
            device_type: DeviceType::Router,
            incoming_cost: 2,
            outgoing_cost,
            age: 0,
            lqi: 200,
            last_seen_us: 1_000,
        });
    }

    #[test]
    #[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
    fn route_failover_prunes_asymmetric_backup_and_triggers_mtorr() {
        let mut host = make_host();
        let r1 = 0x1001u16;
        let r2_asym = 0x1002u16;
        let r3_healthy = 0x1003u16;
        add_router_neighbor(&mut host, r1, 0x0015_8D00_0000_1001, 2);
        add_router_neighbor(&mut host, r2_asym, 0x0015_8D00_0000_1002, 0);
        add_router_neighbor(&mut host, r3_healthy, 0x0015_8D00_0000_1003, 3);

        // Part A: dst_a has primary via R1 and ONLY an asymmetric backup via R2 (outgoing_cost == 0).
        let dst_a = 0x5001u16;
        host.source_routes
            .insert_slice(dst_a, &[0x2002, r2_asym], 1_000);
        host.source_routes.insert_slice(dst_a, &[0x2001, r1], 2_000);
        assert_eq!(host.source_routes.get_all(dst_a).len(), 2);

        assert!(host.enqueue_unicast(dst_a, 1, 1, 0x0006, 0x0104, vec![0x01, 0x01, 0x01]));
        let _ = host.tick(100_000);
        // Retry 1 -> HostScheduledTx::RouteFailover(dst_a) fires
        let _ = host.tick(2_000_000);

        assert_ne!(
            host.source_routes.get_relays(dst_a),
            Some(&[0x2002, r2_asym][..]),
            "RouteFailover must prune asymmetric backup and never promote it to primary"
        );
        assert_eq!(
            host.source_routes.get_all(dst_a).len(),
            1,
            "asymmetric backup must be removed from cache"
        );
        assert_eq!(
            host.last_failover_mtorr_us,
            Some(2_000_000),
            "RouteFailover with only asymmetric backup must trigger MTORR"
        );

        // Drain remaining in-flight retries for dst_a.
        let _ = host.tick(4_000_000);
        let _ = host.tick(6_000_000);
        let _ = host.tick(8_000_000);

        // Part B: dst_b has primary via R1, dead backup via R2, and healthy backup via R3.
        let dst_b = 0x5002u16;
        host.source_routes
            .insert_slice(dst_b, &[0x2003, r3_healthy], 1_000);
        host.source_routes
            .insert_slice(dst_b, &[0x2002, r2_asym], 2_000);
        host.source_routes.insert_slice(dst_b, &[0x2001, r1], 3_000);

        // Advance past 30 s MTORR cooldown so a spurious MTORR would be observable.
        assert!(host.enqueue_unicast(dst_b, 1, 1, 0x0006, 0x0104, vec![0x01, 0x02, 0x01]));
        let _ = host.tick(40_100_000);
        let _ = host.tick(42_000_000);

        assert_eq!(
            host.source_routes.get_relays(dst_b),
            Some(&[0x2003, r3_healthy][..]),
            "RouteFailover must skip asymmetric backup and promote healthy backup"
        );
        assert_eq!(
            host.last_failover_mtorr_us,
            Some(2_000_000),
            "RouteFailover promoting a healthy backup must not trigger MTORR"
        );
    }

    #[test]
    #[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
    fn network_status_prunes_asymmetric_backup_and_triggers_mtorr() {
        let mut host = make_host();
        let r1 = 0x1001u16;
        let r1_ieee = 0x0015_8D00_0000_1001u64;
        let r2_asym = 0x1002u16;
        let r3_healthy = 0x1003u16;
        add_router_neighbor(&mut host, r1, r1_ieee, 2);
        add_router_neighbor(&mut host, r2_asym, 0x0015_8D00_0000_1002, 0);
        add_router_neighbor(&mut host, r3_healthy, 0x0015_8D00_0000_1003, 3);

        let rx_ctx = RxContext {
            mac_src_ok: true,
            auth_known_or_bound: true,
        };

        // Part A: primary via R1 + only dead asymmetric backup via R2.
        let dst_a = 0x5101u16;
        host.source_routes
            .insert_slice(dst_a, &[0x2002, r2_asym], 1_000);
        host.source_routes.insert_slice(dst_a, &[0x2001, r1], 2_000);

        let payload_a = build_network_status_cmd(&NetworkStatusCmd {
            status_code: NWK_STATUS_SOURCE_ROUTE_FAILURE,
            target_addr: Some(dst_a),
        });
        host.handle_nwk_network_status_rx(
            r1,
            Addr::Short(r1),
            r1_ieee,
            &payload_a,
            rx_ctx,
            5_000_000,
        )
        .unwrap();

        assert!(
            host.source_routes.get(dst_a).is_none(),
            "Network Status failover must prune asymmetric backup instead of promoting it"
        );
        assert_eq!(
            host.last_failover_mtorr_us,
            Some(5_000_000),
            "Network Status failover with no healthy backup must trigger MTORR"
        );

        // Part B: primary via R1 + dead asymmetric backup via R2 + healthy backup via R3.
        let dst_b = 0x5102u16;
        host.source_routes
            .insert_slice(dst_b, &[0x2003, r3_healthy], 1_000);
        host.source_routes
            .insert_slice(dst_b, &[0x2002, r2_asym], 2_000);
        host.source_routes.insert_slice(dst_b, &[0x2001, r1], 3_000);

        let payload_b = build_network_status_cmd(&NetworkStatusCmd {
            status_code: NWK_STATUS_LINK_FAILURE,
            target_addr: Some(dst_b),
        });
        host.handle_nwk_network_status_rx(
            r1,
            Addr::Short(r1),
            r1_ieee,
            &payload_b,
            rx_ctx,
            50_000_000,
        )
        .unwrap();

        assert_eq!(
            host.source_routes.get_relays(dst_b),
            Some(&[0x2003, r3_healthy][..]),
            "Network Status failover must skip asymmetric backup and promote healthy backup"
        );
        assert_eq!(
            host.last_failover_mtorr_us,
            Some(5_000_000),
            "Network Status failover promoting a healthy backup must not trigger MTORR"
        );
    }

    #[test]
    #[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
    fn link_status_outgoing_cost_zero_demotes_primary_routes() {
        let mut host = make_host();
        let r1 = 0x1001u16;
        let r1_ieee = 0x0015_8D00_0000_1001u64;
        let r2_healthy = 0x1002u16;
        let r3_asym = 0x1003u16;
        add_router_neighbor(&mut host, r1, r1_ieee, 3);
        add_router_neighbor(&mut host, r2_healthy, 0x0015_8D00_0000_1002, 2);
        add_router_neighbor(&mut host, r3_asym, 0x0015_8D00_0000_1003, 0);

        let dst_with_backup = 0x6001u16;
        host.source_routes
            .insert_slice(dst_with_backup, &[0x2003, r2_healthy], 1_000);
        host.source_routes
            .insert_slice(dst_with_backup, &[0x2002, r3_asym], 2_000);
        host.source_routes
            .insert_slice(dst_with_backup, &[0x2001, r1], 3_000);

        let dst_no_backup = 0x6002u16;
        host.source_routes
            .insert_slice(dst_no_backup, &[0x2005, r3_asym], 1_000);
        host.source_routes
            .insert_slice(dst_no_backup, &[0x2004, r1], 2_000);

        let dst_unrelated = 0x6003u16;
        host.source_routes
            .insert_slice(dst_unrelated, &[0x2006, r2_healthy], 1_000);

        let rx_ctx = RxContext {
            mac_src_ok: true,
            auth_known_or_bound: true,
        };

        // Continuation frame (first_frame = false) omitting coordinator must NOT zero outgoing_cost or demote.
        let cont_payload = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: 0x3333,
                incoming_cost: 2,
                outgoing_cost: 2,
            }],
            false,
            true,
        );
        host.handle_nwk_link_status_rx(
            r1,
            Addr::Short(r1),
            r1_ieee,
            &cont_payload,
            Some(200),
            2,
            200,
            rx_ctx,
            1_000_000,
        )
        .unwrap();
        assert_eq!(host.neighbors.get(r1).unwrap().outgoing_cost, 3);
        assert_eq!(
            host.source_routes.get_relays(dst_with_backup),
            Some(&[0x2001, r1][..])
        );
        assert_eq!(
            host.source_routes.get_relays(dst_no_backup),
            Some(&[0x2004, r1][..])
        );

        // Link Status reporting coordinator incoming_cost == 0 -> R1 outgoing_cost drops to 0.
        let zero_payload = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: COORDINATOR_SHORT_ADDR,
                incoming_cost: 0,
                outgoing_cost: 2,
            }],
            true,
            true,
        );
        host.handle_nwk_link_status_rx(
            r1,
            Addr::Short(r1),
            r1_ieee,
            &zero_payload,
            Some(200),
            2,
            200,
            rx_ctx,
            2_000_000,
        )
        .unwrap();

        assert_eq!(host.neighbors.get(r1).unwrap().outgoing_cost, 0);
        assert_eq!(
            host.source_routes.get_relays(dst_with_backup),
            Some(&[0x2003, r2_healthy][..]),
            "primary via R1 must fail over past asymmetric R3 to healthy R2"
        );
        assert!(
            host.source_routes.get(dst_no_backup).is_none(),
            "primary via R1 with only asymmetric backup must be cleared"
        );
        assert_eq!(
            host.last_failover_mtorr_us,
            Some(2_000_000),
            "clearing a primary route with no healthy backup must trigger MTORR"
        );
        assert_eq!(
            host.source_routes.get_relays(dst_unrelated),
            Some(&[0x2006, r2_healthy][..]),
            "routes with other primary first hops must remain untouched"
        );
    }

    #[test]
    fn link_status_first_frame_omitting_coordinator_demotes_primary_routes() {
        let mut host = make_host();
        let r1 = 0x1010u16;
        let r1_ieee = 0x0015_8D00_0000_1010u64;
        add_router_neighbor(&mut host, r1, r1_ieee, 2);

        let dst = 0x6010u16;
        host.source_routes.insert_slice(dst, &[0x2010, r1], 1_000);

        let rx_ctx = RxContext {
            mac_src_ok: true,
            auth_known_or_bound: true,
        };
        let payload = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: 0x3333,
                incoming_cost: 1,
                outgoing_cost: 1,
            }],
            true,
            true,
        );
        host.handle_nwk_link_status_rx(
            r1,
            Addr::Short(r1),
            r1_ieee,
            &payload,
            Some(200),
            2,
            200,
            rx_ctx,
            3_000_000,
        )
        .unwrap();

        assert_eq!(host.neighbors.get(r1).unwrap().outgoing_cost, 0);
        assert!(
            host.source_routes.get(dst).is_none(),
            "first-frame Link Status omitting coordinator must demote sole primary via R1"
        );
        assert_eq!(
            host.last_failover_mtorr_us,
            Some(3_000_000),
            "demotion clearing sole primary must trigger MTORR"
        );
    }

    #[test]
    fn tick_mtorr_full_queue_backs_off_next_wakeup() {
        let mut host = make_host();
        host.set_periodic_mtorr_us(Some(60_000_000));
        host.set_next_mtorr_due_us(1_000_000);

        // Fill broadcast queue to capacity so enqueue_mtorr returns false.
        let cap = host.config().shaper.max_broadcast_queue;
        for i in 0..cap {
            assert!(host.enqueue_aps_broadcast(0xFFFC, 30, alloc::vec![0x01, i as u8]));
        }
        assert!(!host.tick_mtorr(1_000_000));
        assert_eq!(
            host.next_mtorr_due_us,
            Some(1_000_000 + crate::storm_shaper::GENERAL_BCAST_SPACING_US),
            "full broadcast queue must back off next_mtorr_due_us to prevent busy-spin"
        );
    }
}
