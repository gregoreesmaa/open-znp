// SPDX-License-Identifier: MIT OR Apache-2.0

//! Paced unicast TX queue, in-flight APS ACK/retry tracking, and actuator cancellation.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::aps_zcl::{
    CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_ZDO,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
};
use crate::host::SmallSortedMap;

use super::types::{
    record_canceled_tx_confirm, remove_in_flight_for_addr, CanceledTxConfirm, ColorSubKind,
    InlinePayload, QueuedUnicast, UnicastTx, DEFAULT_VERIFICATION_TIMEOUT_US, MAX_FAST_CCA_RETRIES,
};
use super::StormShaper;

impl StormShaper {
    fn unicast_barrier_start_in(
        unicast_queue: &VecDeque<QueuedUnicast>,
        dst_addr: u16,
        dst_ep: u8,
        cluster_id: u16,
    ) -> usize {
        unicast_queue
            .iter()
            .rposition(|u| {
                if u.dst_addr != dst_addr || u.dst_ep != dst_ep {
                    return false;
                }
                if u.cluster_id == cluster_id {
                    return !Self::is_coalesceable_actuator_zcl(u.cluster_id, &u.payload);
                }
                if ((cluster_id == CLUSTER_LEVEL_CONTROL && u.cluster_id == CLUSTER_ON_OFF)
                    || (cluster_id == CLUSTER_ON_OFF && u.cluster_id == CLUSTER_LEVEL_CONTROL))
                    && !Self::is_coalesceable_actuator_zcl(u.cluster_id, &u.payload)
                {
                    return true;
                }
                if ((cluster_id == CLUSTER_ON_OFF
                    && matches!(u.cluster_id, CLUSTER_LEVEL_CONTROL | CLUSTER_COLOR_CONTROL))
                    || (cluster_id == CLUSTER_LEVEL_CONTROL
                        && u.cluster_id == CLUSTER_COLOR_CONTROL)
                    || (cluster_id == CLUSTER_COLOR_CONTROL
                        && u.cluster_id == CLUSTER_LEVEL_CONTROL))
                    && u.payload.len() >= 3
                    && (u.payload[0] & 0x03) == 0x01
                {
                    return true;
                }
                u.payload.len() >= 3
                    && (u.payload[0] & 0x0F) == 0x01
                    && match u.cluster_id {
                        CLUSTER_ON_OFF => {
                            matches!(u.payload[2], 0x00 | 0x01 | 0x02 | 0x40 | 0x41 | 0x42)
                        }
                        CLUSTER_LEVEL_CONTROL => matches!(u.payload[2], 0x04..=0x06),
                        _ => false,
                    }
            })
            .map_or(0, |idx| idx + 1)
    }

    #[inline]
    pub(super) fn unicast_barrier_start(
        &self,
        dst_addr: u16,
        dst_ep: u8,
        cluster_id: u16,
    ) -> usize {
        Self::unicast_barrier_start_in(&self.unicast_queue, dst_addr, dst_ep, cluster_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn cancel_actuator_unicasts_in(
        unicast_queue: &mut VecDeque<QueuedUnicast>,
        in_flight: &mut SmallSortedMap<(u16, u8), UnicastTx>,
        next_in_flight_timeout_us: &mut u64,
        canceled_tx_confirms: &mut Vec<CanceledTxConfirm>,
        short_addr: u16,
        cluster_id: u16,
        pred: impl Fn(&UnicastTx) -> bool,
    ) {
        if unicast_queue.is_empty() && in_flight.is_empty() {
            return;
        }
        let barrier_start =
            Self::unicast_barrier_start_in(unicast_queue, short_addr, 1, cluster_id);
        if barrier_start == 0 {
            remove_in_flight_for_addr(
                in_flight,
                next_in_flight_timeout_us,
                canceled_tx_confirms,
                true,
                short_addr,
                |tx| {
                    tx.dst_ep == 1
                        && tx.cluster_id == cluster_id
                        && Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                        && pred(tx)
                },
            );
        }
        if barrier_start < unicast_queue.len() {
            let mut i = barrier_start;
            while i < unicast_queue.len() {
                let remove = {
                    let tx = &unicast_queue[i];
                    tx.dst_addr == short_addr
                        && tx.dst_ep == 1
                        && tx.cluster_id == cluster_id
                        && Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                        && pred(tx)
                };
                if remove {
                    if let Some(removed) = unicast_queue.remove(i) {
                        record_canceled_tx_confirm(
                            canceled_tx_confirms,
                            CanceledTxConfirm {
                                is_ack: removed.ack_request,
                                is_broadcast: false,
                                dst_addr: removed.dst_addr,
                                aps_counter: removed.aps_counter,
                                is_superseded: true,
                            },
                        );
                    }
                } else {
                    i += 1;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn cancel_actuator_unicasts_multi_in(
        unicast_queue: &mut VecDeque<QueuedUnicast>,
        in_flight: &mut SmallSortedMap<(u16, u8), UnicastTx>,
        next_in_flight_timeout_us: &mut u64,
        canceled_tx_confirms: &mut Vec<CanceledTxConfirm>,
        short_addr: u16,
        pred: impl Fn(&UnicastTx) -> bool,
    ) {
        if unicast_queue.is_empty() && in_flight.is_empty() {
            return;
        }
        let cluster_bit = |cluster_id: u16| -> u8 {
            match cluster_id {
                CLUSTER_ON_OFF => 1 << 0,
                CLUSTER_LEVEL_CONTROL => 1 << 1,
                CLUSTER_COLOR_CONTROL => 1 << 2,
                _ => 0,
            }
        };
        let mut all_blocked = false;
        let mut blocked_clusters: u8 = 0;
        let mut idx = unicast_queue.len();
        while idx > 0 {
            idx -= 1;
            let is_target = {
                let tx = &unicast_queue[idx];
                tx.dst_addr == short_addr && tx.dst_ep == 1
            };
            if !is_target {
                continue;
            }
            let (cbit, is_coalesceable, is_mutating_onoff_level, is_cluster_specific, matches_pred) = {
                let tx = &unicast_queue[idx];
                let coal = Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload);
                let mut_ol =
                    Self::is_state_mutating_on_off_or_level(tx.cluster_id, tx.dst_ep, &tx.payload);
                let cluster_specific = tx.payload.len() >= 3 && (tx.payload[0] & 0x03) == 0x01;
                (
                    cluster_bit(tx.cluster_id),
                    coal,
                    mut_ol,
                    cluster_specific,
                    coal && pred(tx),
                )
            };
            let blocked = (blocked_clusters & cbit) != 0
                || ((blocked_clusters & (1 << 0)) != 0 && is_mutating_onoff_level);
            if matches_pred && !blocked {
                if let Some(removed) = unicast_queue.remove(idx) {
                    record_canceled_tx_confirm(
                        canceled_tx_confirms,
                        CanceledTxConfirm {
                            is_ack: removed.ack_request,
                            is_broadcast: false,
                            dst_addr: removed.dst_addr,
                            aps_counter: removed.aps_counter,
                            is_superseded: true,
                        },
                    );
                }
            } else if is_mutating_onoff_level {
                all_blocked = true;
                break;
            } else {
                if !is_coalesceable && cbit != 0 {
                    if (cbit & ((1 << 0) | (1 << 1))) != 0 {
                        blocked_clusters |= (1 << 0) | (1 << 1);
                    } else {
                        blocked_clusters |= cbit;
                    }
                }
                if (cbit & ((1 << 1) | (1 << 2))) != 0 && is_cluster_specific {
                    blocked_clusters |= 1 << 0;
                    if cbit == (1 << 2) {
                        blocked_clusters |= 1 << 1;
                    } else if cbit == (1 << 1) {
                        blocked_clusters |= 1 << 2;
                    }
                }
            }
        }
        if !all_blocked {
            remove_in_flight_for_addr(
                in_flight,
                next_in_flight_timeout_us,
                canceled_tx_confirms,
                true,
                short_addr,
                |tx| {
                    tx.dst_ep == 1
                        && (blocked_clusters & cluster_bit(tx.cluster_id)) == 0
                        && !((blocked_clusters & (1 << 0)) != 0
                            && Self::is_state_mutating_on_off_or_level(
                                tx.cluster_id,
                                tx.dst_ep,
                                &tx.payload,
                            ))
                        && Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                        && pred(tx)
                },
            );
        }
    }

    #[inline]
    pub(super) fn cancel_actuator_unicasts_for_cluster(
        &mut self,
        short_addr: u16,
        cluster_id: u16,
        pred: impl Fn(&UnicastTx) -> bool,
    ) {
        Self::cancel_actuator_unicasts_in(
            &mut self.unicast_queue,
            &mut self.in_flight,
            &mut self.next_in_flight_timeout_us,
            &mut self.canceled_tx_confirms,
            short_addr,
            cluster_id,
            pred,
        );
    }

    pub(super) fn cancel_off_superseded_unicasts(&mut self, short_addr: u16) {
        Self::cancel_actuator_unicasts_multi_in(
            &mut self.unicast_queue,
            &mut self.in_flight,
            &mut self.next_in_flight_timeout_us,
            &mut self.canceled_tx_confirms,
            short_addr,
            |tx| {
                matches!(
                    tx.cluster_id,
                    CLUSTER_ON_OFF | CLUSTER_LEVEL_CONTROL | CLUSTER_COLOR_CONTROL
                )
            },
        );
    }

    pub(super) fn cancel_on_superseded_unicasts(&mut self, short_addr: u16) {
        Self::cancel_actuator_unicasts_multi_in(
            &mut self.unicast_queue,
            &mut self.in_flight,
            &mut self.next_in_flight_timeout_us,
            &mut self.canceled_tx_confirms,
            short_addr,
            |tx| {
                tx.cluster_id == CLUSTER_ON_OFF
                    || (tx.cluster_id == CLUSTER_LEVEL_CONTROL
                        && tx.payload[2] == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                        && tx.payload.get(3) == Some(&0))
            },
        );
    }

    pub(super) fn has_supersedeable_queued_unicast(
        &self,
        dst_addr: u16,
        dst_ep: u8,
        src_ep: u8,
        cluster_id: u16,
        profile_id: u16,
        incoming_cmd_id: u8,
    ) -> bool {
        if profile_id == PROFILE_ZDO
            || dst_ep != 1
            || !Self::is_coalesceable_actuator_cmd(cluster_id, incoming_cmd_id)
        {
            return false;
        }
        let barrier_start = self.unicast_barrier_start(dst_addr, dst_ep, cluster_id);
        self.unicast_queue.iter().skip(barrier_start).any(|u| {
            u.dst_addr == dst_addr
                && u.dst_ep == dst_ep
                && u.src_ep == src_ep
                && u.cluster_id == cluster_id
                && u.profile_id == profile_id
                && Self::is_coalesceable_actuator_zcl(u.cluster_id, &u.payload)
                && Self::zcl_cmd_supersedes(cluster_id, incoming_cmd_id, u.payload[2])
        })
    }

    /// Enqueue an APS unicast frame with deduplication restricted to cluster-specific actuator
    /// commands (`OnOff`, `LevelControl`, `ColorControl`) with `Disable Default Response == 1`
    /// matching `(dst_addr, dst_ep, src_ep, cluster_id, profile_id)` on the same command axis.
    ///
    /// ZDO requests, ZCL Global commands (`ReadAttributes`, `WriteAttributes`,
    /// `ConfigureReporting`, etc.), commands awaiting a ZCL Default Response
    /// (`Disable Default Response == 0`), orthogonal Color Control commands (`MoveToHue` vs
    /// `MoveToSaturation`), and non-actuator clusters (`Basic`, `Groups`, `OTA`, `GreenPower`,
    /// etc.) are never superseded or overwritten so distinct pipelined transactions are preserved.
    ///
    /// Returns `true` on dedup or push, and `false` (backpressure, without evicting older queued
    /// frames) when `unicast_queue.len() >= max_unicast_queue`.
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

    /// Enqueue an APS unicast frame with explicit `ack_request` and NWK `radius` options,
    /// returning the assigned `aps_counter` on success or `None` on queue-full backpressure.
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
        let payload: InlinePayload = payload.into();
        let effective_radius = if radius == 0 { 30 } else { radius };
        let is_zdo = profile_id == PROFILE_ZDO || dst_ep == 0;
        let can_supersede = !is_zdo
            && dst_ep == 1
            && payload.len() >= 3
            && (payload[0] & 0x0F) == 0x01
            && Self::is_coalesceable_actuator_cmd(cluster_id, payload[2]);
        if can_supersede {
            let incoming_cmd_id = payload[2];
            let barrier_start = self.unicast_barrier_start(dst_addr, dst_ep, cluster_id);
            let existing_idx = self
                .unicast_queue
                .iter()
                .skip(barrier_start)
                .position(|u| {
                    u.dst_addr == dst_addr
                        && u.dst_ep == dst_ep
                        && u.src_ep == src_ep
                        && u.cluster_id == cluster_id
                        && u.profile_id == profile_id
                        && Self::is_coalesceable_actuator_zcl(u.cluster_id, &u.payload)
                        && Self::zcl_cmd_supersedes(cluster_id, incoming_cmd_id, u.payload[2])
                })
                .map(|rel| barrier_start + rel);
            if existing_idx.is_none() && self.unicast_queue.len() >= self.config.max_unicast_queue {
                return None;
            }
            // Supersede any un-ACKed in-flight actuator command to the same tuple & axis so stale
            // retries cannot rubber-band sliders or reverse newer commands, unless a queued barrier
            // for this endpoint separates the in-flight command from this newer command (L4-3).
            if barrier_start == 0 {
                remove_in_flight_for_addr(
                    &mut self.in_flight,
                    &mut self.next_in_flight_timeout_us,
                    &mut self.canceled_tx_confirms,
                    true,
                    dst_addr,
                    |tx| {
                        tx.dst_ep == dst_ep
                            && tx.src_ep == src_ep
                            && tx.cluster_id == cluster_id
                            && tx.profile_id == profile_id
                            && Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                            && Self::zcl_cmd_supersedes(cluster_id, incoming_cmd_id, tx.payload[2])
                    },
                );
            }
            if !is_zdo
                && Self::is_state_mutating_on_off_or_level(cluster_id, dst_ep, &payload)
                && !self.pending_verifications.is_empty()
            {
                self.cancel_pending_verifications_for(dst_addr, |_| true);
            }

            if !is_zdo {
                self.prune_coalesced_for_unicast(dst_addr, dst_ep, cluster_id, &payload);
            }
            // Deduplicate against queued (untransmitted) actuator unicast to the same tuple & axis.
            if let Some(idx) = existing_idx {
                let old_counter = self.unicast_queue[idx].aps_counter;
                let old_ack = self.unicast_queue[idx].ack_request;
                record_canceled_tx_confirm(
                    &mut self.canceled_tx_confirms,
                    CanceledTxConfirm {
                        is_ack: old_ack,
                        is_broadcast: false,
                        dst_addr,
                        aps_counter: old_counter,
                        is_superseded: true,
                    },
                );
                self.unicast_queue[idx].aps_counter = self.alloc_aps_counter_for(dst_addr);
                self.unicast_queue[idx].payload = payload;
                self.unicast_queue[idx].ack_request = ack_request;
                self.unicast_queue[idx].skip_routing = skip_routing;
                self.unicast_queue[idx].radius = effective_radius;
                self.unicast_queue[idx].seq = self.next_bcast_seq();
                self.stats.deduped_commands += 1;
                // If a Full color command superseded both Hue and Saturation in queue, or
                // MoveToLevelWithOnOff superseded both WithOnOff and non-WithOnOff level
                // commands in queue, prune any additional superseded entries after `idx`.
                if (cluster_id == CLUSTER_COLOR_CONTROL
                    && ColorSubKind::from_cmd_id(incoming_cmd_id) == Some(ColorSubKind::Full))
                    || (cluster_id == CLUSTER_LEVEL_CONTROL
                        && incoming_cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF)
                {
                    let mut i = idx + 1;
                    while i < self.unicast_queue.len() {
                        let u = &self.unicast_queue[i];
                        if u.dst_addr == dst_addr
                            && u.dst_ep == dst_ep
                            && u.src_ep == src_ep
                            && u.cluster_id == cluster_id
                            && u.profile_id == profile_id
                            && Self::is_coalesceable_actuator_zcl(u.cluster_id, &u.payload)
                            && Self::zcl_cmd_supersedes(cluster_id, incoming_cmd_id, u.payload[2])
                        {
                            if let Some(removed) = self.unicast_queue.remove(i) {
                                record_canceled_tx_confirm(
                                    &mut self.canceled_tx_confirms,
                                    CanceledTxConfirm {
                                        is_ack: removed.ack_request,
                                        is_broadcast: false,
                                        dst_addr: removed.dst_addr,
                                        aps_counter: removed.aps_counter,
                                        is_superseded: true,
                                    },
                                );
                            }
                            self.stats.deduped_commands += 1;
                        } else {
                            i += 1;
                        }
                    }
                }
                let updated_counter = self.unicast_queue[idx].aps_counter;
                if idx + 1 < self.unicast_queue.len() {
                    if let Some(updated) = self.unicast_queue.remove(idx) {
                        self.unicast_queue.push_back(updated);
                    }
                }
                return Some(updated_counter);
            }
        }

        if self.unicast_queue.len() >= self.config.max_unicast_queue {
            return None;
        }
        if !is_zdo {
            self.prune_coalesced_for_unicast(dst_addr, dst_ep, cluster_id, &payload);
        }
        if !is_zdo
            && Self::is_state_mutating_on_off_or_level(cluster_id, dst_ep, &payload)
            && !self.pending_verifications.is_empty()
        {
            self.cancel_pending_verifications_for(dst_addr, |_| true);
        }
        let aps_counter = self.alloc_aps_counter_for(dst_addr);
        let seq = self.next_bcast_seq();
        self.unicast_queue.push_back(QueuedUnicast {
            tx: UnicastTx {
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
            },
            seq,
        });
        Some(aps_counter)
    }

    /// Notify the shaper that an APS Data ACK arrived from `src_addr`, verifying that
    /// `cluster_id`, `src_endpoint == tx.dst_ep`, and `dst_endpoint == tx.src_ep` match
    /// the in-flight transaction before clearing it.
    pub fn on_aps_data_ack_at(
        &mut self,
        src_addr: u16,
        aps_counter: u8,
        cluster_id: u16,
        src_endpoint: u8,
        dst_endpoint: u8,
        now_us: u64,
    ) -> bool {
        if self.in_flight.remove_if(&(src_addr, aps_counter), |tx| {
            tx.cluster_id == cluster_id && tx.dst_ep == src_endpoint && tx.src_ep == dst_endpoint
        }) {
            self.finish_aps_ack(src_addr, aps_counter, now_us);
            return true;
        }
        false
    }

    /// Notify the shaper that an APS ACK arrived from `src_addr` for `aps_counter` at `now_us`.
    pub fn on_aps_ack_at(&mut self, src_addr: u16, aps_counter: u8, now_us: u64) -> bool {
        if self.in_flight.remove(&(src_addr, aps_counter)).is_some() {
            self.finish_aps_ack(src_addr, aps_counter, now_us);
            true
        } else {
            false
        }
    }

    fn finish_aps_ack(&mut self, src_addr: u16, aps_counter: u8, now_us: u64) {
        let ts = now_us.max(self.last_tick_us);
        if !self.pending_verifications.is_empty() {
            let expiry = ts.saturating_add(DEFAULT_VERIFICATION_TIMEOUT_US);
            for v in &mut self.pending_verifications {
                if v.dst_addr == src_addr && v.probe_aps_counter == Some(aps_counter) {
                    v.probe_aps_counter = None;
                    v.probe_sent_at_us = ts;
                    self.next_verification_expiry_us = self.next_verification_expiry_us.min(expiry);
                }
            }
        }
        if self.in_flight.is_empty() {
            self.next_in_flight_timeout_us = u64::MAX;
        }
        self.stats.aps_acks_received += 1;
    }

    /// Notify the shaper that an APS ACK arrived from `src_addr` for `aps_counter`.
    pub fn on_aps_ack(&mut self, src_addr: u16, aps_counter: u8) -> bool {
        self.on_aps_ack_at(src_addr, aps_counter, self.last_tick_us)
    }

    /// Borrow an in-flight unicast transaction by `(dst_addr, aps_counter)` without cloning.
    #[inline]
    pub(crate) fn get_in_flight(&self, dst_addr: u16, aps_counter: u8) -> Option<&UnicastTx> {
        self.in_flight.get(&(dst_addr, aps_counter))
    }

    /// Abort an in-flight unicast transaction immediately (e.g. unbuildable oversized frame)
    /// without waiting for APS retry timeouts.
    /// Abort an in-flight OR queued unicast transaction by `(dst_addr, aps_counter)`.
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
            if !self.pending_verifications.is_empty() {
                let before = self.pending_verifications.len();
                self.pending_verifications.retain(|v| {
                    !(v.dst_addr == dst_addr && v.probe_aps_counter == Some(aps_counter))
                });
                if self.pending_verifications.len() != before {
                    self.refresh_verification_wakeup();
                }
            }
            self.recompute_next_in_flight_timeout(self.last_tick_us);
        }
        removed
    }

    pub(super) fn recompute_next_in_flight_timeout(&mut self, now_us: u64) {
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

    /// Accelerate the next retry of an in-flight APS unicast transaction.
    ///
    /// - When `count_as_cca_backoff == true` (e.g. `CCA_FAILURE`/`DROPPED`/`BUSY`): reschedules
    ///   `next_retry_us = now_us + delay_us` without incrementing APS `retries`, capped at
    ///   [`MAX_FAST_CCA_RETRIES`] (`2`) fast CCA retries per in-flight entry.
    /// - When `count_as_cca_backoff == false` (e.g. `NO_ACK`): reschedules
    ///   `next_retry_us = now_us + delay_us` with normal APS retry accounting.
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

    /// Defer an in-flight APS unicast retry that was suppressed because the frame is still
    /// buffered in a sleepy end device's indirect TX queue, restoring its retry count and
    /// resetting its timeout window from `now_us`.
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
}
