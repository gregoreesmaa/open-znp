// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zigbee PRO NWK Rejoin (`05-3474-23` §3.6.1.4.2):
//! - Unsecured (Trust Center) and secured NWK `Rejoin Request` / `Rejoin Response`.
//! - Per-IEEE and global rejoin rate limiting plus pending TC-rejoin / sleepy tracking.

use ieee802154_core::frame::{Addr, FrameType};

use crate::aps_zcl::{
    build_transport_key_aps, build_transport_key_aps_with_cipher, TransportKeyCommand,
};
use crate::host::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, COORDINATOR_SHORT_ADDR, DEV_FLAG_SENT_EXT_NONCE,
    MAC_ASSOC_STATUS_PAN_ACCESS_DENIED, MAC_ASSOC_STATUS_PAN_AT_CAPACITY, MAC_ASSOC_STATUS_SUCCESS,
    MAC_BROADCAST_ADDR, MAX_DENIED_ASSOC_INDIRECT_DEVICES, MAX_DENIED_INDIRECT_TX_PER_DEVICE,
    MAX_INDIRECT_TX_DEVICES, MAX_INDIRECT_TX_PER_DEVICE, MAX_PENDING_REJOIN_SLEEPY,
    MAX_PENDING_TC_REJOIN_FC_RESET, PENDING_REJOIN_SLEEPY_TTL_US,
    PENDING_TC_REJOIN_FC_RESET_TTL_US, UNSECURED_REJOIN_CLOSED_GLOBAL_MAX_PER_SEC,
    UNSECURED_REJOIN_CLOSED_PER_IEEE_COOLDOWN_US, UNSECURED_REJOIN_COOLDOWN_CAP,
    UNSECURED_REJOIN_GLOBAL_MAX_PER_SEC, UNSECURED_REJOIN_GLOBAL_WINDOW_US,
    UNSECURED_REJOIN_PER_IEEE_COOLDOWN_US,
};
use crate::nwk::{
    build_rejoin_response_cmd, parse_rejoin_request_cmd, DeviceType, NeighborEntry,
    NwkAuxSecHeader, NwkError, NwkHeader, RejoinResponseCmd, NWK_CMD_REJOIN_REQUEST,
};

impl ZigbeeHost {
    fn check_and_record_rejoin_rate_limit_in(
        last_us_map: &mut crate::host::SmallSortedMap<u64, u64>,
        window_start_us: &mut u64,
        window_count: &mut u8,
        permit_open: bool,
        device_ieee: u64,
        now_us: u64,
    ) -> bool {
        let per_ieee_cooldown_us = if permit_open {
            UNSECURED_REJOIN_PER_IEEE_COOLDOWN_US
        } else {
            UNSECURED_REJOIN_CLOSED_PER_IEEE_COOLDOWN_US
        };
        let global_max_per_sec = if permit_open {
            UNSECURED_REJOIN_GLOBAL_MAX_PER_SEC
        } else {
            UNSECURED_REJOIN_CLOSED_GLOBAL_MAX_PER_SEC
        };
        if let Some(&last_us) = last_us_map.get(&device_ieee) {
            if now_us.saturating_sub(last_us) < per_ieee_cooldown_us {
                return false;
            }
        }
        if *window_count > 0
            && now_us.saturating_sub(*window_start_us) < UNSECURED_REJOIN_GLOBAL_WINDOW_US
        {
            if *window_count >= global_max_per_sec {
                return false;
            }
        } else {
            *window_start_us = now_us;
            *window_count = 0;
        }
        if !last_us_map.contains_key(&device_ieee)
            && last_us_map.len() >= UNSECURED_REJOIN_COOLDOWN_CAP
        {
            last_us_map.retain(|_, &mut ts| now_us.saturating_sub(ts) < per_ieee_cooldown_us);
            if last_us_map.len() >= UNSECURED_REJOIN_COOLDOWN_CAP {
                if let Some(oldest_ieee) = last_us_map
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(&k, _)| k)
                {
                    last_us_map.remove(&oldest_ieee);
                }
            }
        }
        last_us_map.insert(device_ieee, now_us);
        *window_count = window_count.saturating_add(1);
        true
    }

    /// Enforce the per-IEEE cooldown (5 s open, 15 s closed) and global rate limit
    /// (4/s open, 2/s closed) on unsecured NWK Rejoin Requests and unauthenticated/closed-join
    /// `Update-Device(TrustCenterRejoin)` frames BEFORE allocating `aps_frame_counter` or
    /// transmitting responses. Returns `true` if allowed, `false` if throttled.
    pub(in crate::host) fn check_and_record_unsecured_rejoin_rate_limit(
        &mut self,
        device_ieee: u64,
        now_us: u64,
    ) -> bool {
        let permit_open = self.is_permit_join_open(now_us);
        Self::check_and_record_rejoin_rate_limit_in(
            &mut self.unsecured_rejoin_last_us,
            &mut self.unsecured_rejoin_window_start_us,
            &mut self.unsecured_rejoin_window_count,
            permit_open,
            device_ieee,
            now_us,
        )
    }

    /// Dedicated rate-limiter bucket for TCLK-authenticated router-mediated
    /// `Update-Device(TrustCenterRejoin)` frames so zero-key direct RF rejoins
    /// cannot starve TCLK-authenticated routers while still preventing unbounded floods.
    pub(in crate::host) fn check_and_record_router_tc_rejoin_rate_limit(
        &mut self,
        device_ieee: u64,
        now_us: u64,
    ) -> bool {
        let permit_open = self.is_permit_join_open(now_us);
        Self::check_and_record_rejoin_rate_limit_in(
            &mut self.router_tc_rejoin_last_us,
            &mut self.router_tc_rejoin_window_start_us,
            &mut self.router_tc_rejoin_window_count,
            permit_open,
            device_ieee,
            now_us,
        )
    }

    /// Handle an unsecured (Trust Center) NWK `Rejoin Request` (`0x06`) per `05-3474-23` §3.6.1.4.2.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_unsecured_nwk_rejoin_request_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        fallback_ieee: Option<u64>,
        nwk_payload: &[u8],
        incoming_cost: u8,
        lqi: u8,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let req = parse_rejoin_request_cmd(nwk_payload)?;
        let src_addr = nwk_header.src_addr;
        let device_ieee = nwk_header
            .src_ieee
            .or(fallback_ieee)
            .ok_or(HostError::Nwk(NwkError::MissingSourceIeee))?;
        if device_ieee == self.config.ext_addr || device_ieee == 0 || device_ieee == u64::MAX {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        let is_direct_hop = match mac_src {
            Addr::Short(s) => s == src_addr && s != COORDINATOR_SHORT_ADDR && s < 0xFFF8,
            Addr::Extended(e) => e == device_ieee,
            Addr::None => false,
        };
        if nwk_header.dst_addr != COORDINATOR_SHORT_ADDR
            || nwk_header.frame_ctrl.multicast
            || !is_direct_hop
        {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        // Per-IEEE cooldown (5 s open, 15 s closed) and global rate limit (4/s open, 2/s closed)
        // on unsecured NWK Rejoin Requests BEFORE allocating aps_frame_counter or transmitting
        // responses (throttles NVS FC wear when Permit-Join is closed).
        let permit_open = self.is_permit_join_open(now_us);
        let has_unique_key = self.device_custom_link_key_ref(device_ieee).is_some();
        let is_known = has_unique_key
            || (self.config.allow_rejoins_with_well_known_key
                && !self.join_uses_install_code_key
                && self.is_known_joined_device(device_ieee));
        let will_deny = !is_known && (!permit_open || self.join_uses_install_code_key);
        if will_deny {
            if self.denied_rejoin_window_count > 0
                && now_us.saturating_sub(self.denied_rejoin_window_start_us)
                    < UNSECURED_REJOIN_GLOBAL_WINDOW_US
            {
                if self.denied_rejoin_window_count >= UNSECURED_REJOIN_CLOSED_GLOBAL_MAX_PER_SEC {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
            } else {
                self.denied_rejoin_window_start_us = now_us;
                self.denied_rejoin_window_count = 0;
            }
            self.denied_rejoin_window_count = self.denied_rejoin_window_count.saturating_add(1);
        } else if !self.check_and_record_unsecured_rejoin_rate_limit(device_ieee, now_us) {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        let is_sleepy_req = !req.is_ffd() && (req.capability & (1 << 3)) == 0;
        let (has_indirect_slot, evict_denied_ieee) = if !is_known && permit_open && is_sleepy_req {
            self.precheck_pending_join_indirect_slot(device_ieee, true, now_us)
        } else {
            (true, None)
        };
        let (assigned_short, status) =
            if !is_known && (!permit_open || self.join_uses_install_code_key) {
                // Unknown device (or device without a unique link key) with
                // Permit-Join closed or install-code-only mode active: deny
                // without poisoning tables or leaking the Network Key under
                // public ZigBeeAlliance09.
                (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED)
            } else if !is_known
                && (!has_indirect_slot
                    || !self.has_pending_join_capacity_for_parent(
                        device_ieee,
                        COORDINATOR_SHORT_ADDR,
                        now_us,
                    ))
            {
                (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
            } else {
                let is_ffd = req.is_ffd();
                let already_end_device_child = self.end_device_children.contains(&device_ieee);
                if !is_ffd
                    && !already_end_device_child
                    && self.end_device_children.len()
                        >= usize::from(self.effective_max_end_device_children())
                {
                    (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                } else {
                    let candidate = self
                        .ieee_to_short(device_ieee)
                        .filter(|&s| s != COORDINATOR_SHORT_ADDR && s < 0xFFF8)
                        .or_else(|| {
                            (src_addr != COORDINATOR_SHORT_ADDR
                                && src_addr < 0xFFF8
                                && self
                                    .short_to_ieee
                                    .get(&src_addr)
                                    .is_none_or(|&i| i == device_ieee))
                            .then_some(src_addr)
                        })
                        .or_else(|| self.alloc_router_short_addr());
                    if let Some(short_addr) = candidate {
                        // Unauthenticated Rejoin Request: do NOT wipe incoming_frame_counters,
                        // source_routes, aps_dup_table, or overwrite neighbors! For already-known /
                        // install-code devices, also do NOT rebind short_to_ieee or clear
                        // DEV_FLAG_SENT_EXT_NONCE.
                        if is_known {
                            (short_addr, MAC_ASSOC_STATUS_SUCCESS)
                        } else if !self.bind_short_to_ieee_with_eviction(
                            short_addr,
                            device_ieee,
                            permit_open,
                        ) {
                            (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                        } else {
                            if let Some(evict_ieee) = evict_denied_ieee {
                                self.remove_indirect_tx_and_sync_src_match(evict_ieee);
                            }
                            if let Some(rec) = self.devices.get_mut(&device_ieee) {
                                rec.flags &= !DEV_FLAG_SENT_EXT_NONCE;
                            }
                            // Brand-new join while Permit-Join is open (`!is_known && permit_open`
                            // guaranteed by the early denial check above): record child/sleepy state.
                            let rx_on_when_idle = (req.capability & (1 << 3)) != 0;
                            let mut child_state_changed = false;
                            if is_ffd {
                                child_state_changed |= self.remove_end_device_child(device_ieee);
                                child_state_changed |= self.sleepy_neighbors.remove(&short_addr);
                                child_state_changed |=
                                    self.end_device_timeouts.remove(&short_addr).is_some();
                            } else {
                                child_state_changed |= self.add_end_device_child(device_ieee);
                                self.child_keepalive_received.insert(device_ieee);
                                child_state_changed |=
                                    self.set_neighbor_rx_on_when_idle(short_addr, rx_on_when_idle);
                                self.upsert_neighbor(NeighborEntry {
                                    short_addr,
                                    ext_addr: Some(device_ieee),
                                    device_type: DeviceType::EndDevice,
                                    incoming_cost,
                                    outgoing_cost: 1,
                                    age: 0,
                                    lqi,
                                    last_seen_us: now_us,
                                });
                            }
                            if child_state_changed {
                                self.addr_table_dirty = true;
                            }
                            (short_addr, MAC_ASSOC_STATUS_SUCCESS)
                        }
                    } else {
                        (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                    }
                }
            };
        let rsp_bytes = build_rejoin_response_cmd(&RejoinResponseCmd {
            network_addr: assigned_short,
            status,
        });
        let nwk_dst = if src_addr != COORDINATOR_SHORT_ADDR && src_addr < 0xFFF8 {
            src_addr
        } else {
            assigned_short
        };
        let mac_dst = match mac_src {
            Addr::Short(s) if s != COORDINATOR_SHORT_ADDR && s < 0xFFF8 => s,
            _ => nwk_dst,
        };
        let sleepy_rejoin = status == MAC_ASSOC_STATUS_SUCCESS && is_sleepy_req;
        let target_is_sleepy = is_sleepy_req
            || (status == MAC_ASSOC_STATUS_SUCCESS
                && self.is_sleepy_direct_neighbor(assigned_short));
        if sleepy_rejoin {
            if !(!permit_open && is_known)
                && self.source_routes.get_relays(assigned_short).is_none()
                && !self.end_device_children.contains(&device_ieee)
                && !self
                    .neighbors
                    .get(assigned_short)
                    .is_some_and(|n| n.device_type == DeviceType::Router)
            {
                self.record_pending_rejoin_sleepy(device_ieee, now_us);
            }
        } else if status == MAC_ASSOC_STATUS_SUCCESS && permit_open {
            self.pending_rejoin_sleepy.remove(&device_ieee);
        }
        let mut removed_indirect = false;
        if status == MAC_ASSOC_STATUS_SUCCESS && !is_known {
            self.record_pending_join_timeout(
                device_ieee,
                COORDINATOR_SHORT_ADDR,
                assigned_short,
                now_us,
            );
            removed_indirect = self.remove_indirect_tx_entry(device_ieee);
            if removed_indirect && !sleepy_rejoin && !self.is_sleepy_direct_neighbor(assigned_short)
            {
                self.push_src_match_remove_immediate(device_ieee);
            }
            self.push_remove_rejoin_poll_aliases_immediate(device_ieee);
        }
        let mut enqueued_indirect = false;
        if mac_dst != COORDINATOR_SHORT_ADDR && mac_dst < 0xFFF8 {
            if let Ok(frame) = self.build_unsecured_nwk_rejoin_response_spinel(
                nwk_dst,
                mac_dst,
                device_ieee,
                &rsp_bytes,
            ) {
                if target_is_sleepy {
                    // X2-2: Prune expired indirect TX entries for this device before checking
                    // `MAX_DENIED_INDIRECT_TX_PER_DEVICE`, and when accepting a closed-PJ TC
                    // rejoin, evict stale `is_denied` entries so the new Rejoin Response +
                    // Transport-Key(NWK) pair is never silently dropped.
                    let drop_denied =
                        status == MAC_ASSOC_STATUS_SUCCESS && (!permit_open || is_known);
                    let persistence_us = self.config.indirect_tx_persistence_us;
                    let pruned_empty = self.retain_indirect_tx_for_ieee(device_ieee, false, |e| {
                        !e.is_expired(now_us, persistence_us) && (!drop_denied || !e.is_denied)
                    });
                    if pruned_empty {
                        self.push_remove_rejoin_poll_aliases_immediate(device_ieee);
                    }
                    // 05-3474-23 R23.1 §3.6.1.6.1.2 (p. 347; R21/R22 §3.6.1.4.2):
                    // Both accepted and denied Rejoin Responses for SEDs MUST be queued in
                    // indirect_tx_queue so the polling SED receives them on Data Request.
                    // When `permit_join` is closed, tag unauthenticated TC-rejoin
                    // indirect responses with `is_denied = true` so they share the bounded
                    // evictable cap and cannot exhaust `MAX_INDIRECT_TX_DEVICES`.
                    let is_denied = status != MAC_ASSOC_STATUS_SUCCESS;
                    let use_denied_slot = is_denied || !permit_open || is_known;
                    if !is_denied && is_known && !self.indirect_tx_queue.contains_key(&device_ieee)
                    {
                        let denied_devices_count = self
                            .indirect_tx_queue
                            .values()
                            .filter(|q| q.iter().any(|e| e.is_denied))
                            .count();
                        if denied_devices_count >= MAX_DENIED_ASSOC_INDIRECT_DEVICES
                            || self.indirect_tx_queue.len() >= MAX_INDIRECT_TX_DEVICES
                        {
                            if let Some(evict_ieee) = self
                                .indirect_tx_queue
                                .iter()
                                .filter(|(&ieee, q)| {
                                    !q.is_empty()
                                        && q.iter().all(|e| e.is_denied)
                                        && self
                                            .devices
                                            .get(&ieee)
                                            .and_then(|r| r.link_key)
                                            .is_none()
                                        && !self.is_known_joined_device(ieee)
                                })
                                .min_by_key(|(&ieee, q)| {
                                    (q.front().map_or(0, |e| e.enqueued_at_us), ieee)
                                })
                                .map(|(&ieee, _)| ieee)
                            {
                                self.remove_indirect_tx_and_sync_src_match(evict_ieee);
                            }
                        }
                    }
                    let should_enqueue = if !use_denied_slot {
                        true
                    } else {
                        self.indirect_tx_queue.get(&device_ieee).is_some_and(|q| {
                            (!is_denied || q.iter().all(|e| e.is_denied))
                                && q.iter().filter(|e| e.is_denied).count()
                                    < MAX_DENIED_INDIRECT_TX_PER_DEVICE
                                && q.len() < MAX_INDIRECT_TX_PER_DEVICE
                        }) || (!self.indirect_tx_queue.contains_key(&device_ieee)
                            && self.indirect_tx_queue.len() < MAX_INDIRECT_TX_DEVICES
                            && self
                                .indirect_tx_queue
                                .values()
                                .filter(|q| q.iter().any(|e| e.is_denied))
                                .count()
                                < MAX_DENIED_ASSOC_INDIRECT_DEVICES)
                    };
                    let mut enqueued = false;
                    if should_enqueue {
                        let before = self.indirect_tx_len(device_ieee);
                        self.enqueue_indirect_spinel_for_ieee_with_denied(
                            device_ieee,
                            frame,
                            now_us,
                            use_denied_slot,
                        );
                        enqueued = self.indirect_tx_len(device_ieee) > before;
                        let allow_poll_alias = self
                            .rejoin_poll_aliases
                            .values()
                            .all(|&ieee| ieee != device_ieee)
                            && (permit_open || is_denied || mac_dst == assigned_short || is_known);
                        if allow_poll_alias
                            && self.indirect_tx_len(device_ieee) > 0
                            && (is_denied
                                || mac_dst != assigned_short
                                || self.short_to_ieee.get(&mac_dst).is_none())
                        {
                            self.register_rejoin_poll_alias(mac_dst, device_ieee);
                        }
                    }
                    if (pruned_empty || removed_indirect) && !enqueued {
                        self.push_src_match_remove_immediate(device_ieee);
                    }
                    enqueued_indirect = enqueued || pruned_empty;
                } else {
                    let reply_dst = if status == MAC_ASSOC_STATUS_SUCCESS {
                        assigned_short
                    } else {
                        mac_dst
                    };
                    self.enqueue_reply_spinel(reply_dst, frame, now_us);
                }
            }
        }
        if removed_indirect && target_is_sleepy && !enqueued_indirect {
            self.push_src_match_remove_immediate(device_ieee);
        }
        if status == MAC_ASSOC_STATUS_SUCCESS {
            // VENDOR-QUIRK(innr-orvibo-moes): Clear recently-left suppression on accepted rejoin.
            #[cfg(feature = "vendor-quirks")]
            self.recently_left_ieees.remove(&device_ieee);
            let aps_fc = self.alloc_aps_frame_counter()?;
            let cmd = TransportKeyCommand {
                network_key: self.config.network_key,
                key_seq_num: self.config.network_key_seq_num,
                dst_ieee: device_ieee,
                src_ieee: self.config.ext_addr,
            };
            let aps_cnt = self.shaper.alloc_aps_counter();
            let aps_res = if let Some(custom_key) = self.device_custom_link_key_ref(device_ieee) {
                build_transport_key_aps(&cmd, aps_cnt, aps_fc, custom_key)
            } else {
                let ktk_cipher = ieee802154_core::aes_ccm::Aes128::new(
                    &crate::aps_zcl::ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY,
                );
                build_transport_key_aps_with_cipher(&cmd, aps_cnt, aps_fc, &ktk_cipher)
            };
            if let Ok(aps_bytes) = aps_res {
                if let Ok(tk_frame) =
                    self.wrap_transport_key_spinel(assigned_short, device_ieee, &aps_bytes)
                {
                    let is_awake_direct_neighbor = self
                        .neighbors
                        .get(assigned_short)
                        .is_some_and(|_| !self.sleepy_neighbors.contains(&assigned_short));
                    let effective_sleepy_rejoin = sleepy_rejoin && !is_awake_direct_neighbor;
                    // Whenever `Transport-Key(NWK)` is legitimately issued to an already-known
                    // device (verified TCLK or HA 1.2 permitted by `allow_rejoins_with_well_known_key`),
                    // arm `allow_fc_reset = true` so its first post-TC-rejoin NWK-authenticated
                    // `Device_annce` or `End_Device_Timeout_Req` can re-anchor `incoming_nwk_fc` once.
                    if is_known {
                        self.record_pending_tc_rejoin_fc_reset_with_policy_and_sleepy(
                            device_ieee,
                            now_us,
                            true,
                            effective_sleepy_rejoin,
                        );
                    }
                    if target_is_sleepy {
                        if permit_open && !is_known {
                            self.enqueue_indirect_or_immediate_for_ieee(
                                device_ieee,
                                assigned_short,
                                tk_frame,
                                now_us,
                            );
                        } else if self.indirect_tx_queue.get(&device_ieee).is_some_and(|q| {
                            q.iter().filter(|e| e.is_denied).count()
                                < MAX_DENIED_INDIRECT_TX_PER_DEVICE
                                && q.len() < MAX_INDIRECT_TX_PER_DEVICE
                        }) || (!self.indirect_tx_queue.contains_key(&device_ieee)
                            && self.indirect_tx_queue.len() < MAX_INDIRECT_TX_DEVICES
                            && self
                                .indirect_tx_queue
                                .values()
                                .filter(|q| q.iter().any(|e| e.is_denied))
                                .count()
                                < MAX_DENIED_ASSOC_INDIRECT_DEVICES)
                        {
                            self.enqueue_indirect_spinel_for_ieee_with_denied(
                                device_ieee,
                                tk_frame,
                                now_us,
                                true,
                            );
                        }
                    } else {
                        self.enqueue_reply_spinel(assigned_short, tk_frame, now_us);
                    }
                }
            }
        }
        if removed_indirect && self.indirect_tx_len(device_ieee) == 0 {
            self.push_src_match_remove_immediate(device_ieee);
        }
        Ok((
            HostEvent::RejoinResponded {
                device_ieee,
                assigned_short,
                status,
                secured: false,
            },
            None,
        ))
    }

    /// Handle a NWK-secured `Rejoin Request` (`0x06`) per `05-3474-23` §3.6.1.4.2.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_secured_nwk_rejoin_request_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        aux: &NwkAuxSecHeader,
        auth_src_ieee: u64,
        device_was_known: bool,
        nwk_payload: &[u8],
        incoming_cost: u8,
        lqi: u8,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let cmd_id = NWK_CMD_REJOIN_REQUEST;
        let req = parse_rejoin_request_cmd(nwk_payload)?;
        let device_ieee = nwk_header
            .src_ieee
            .or(aux.source_ieee)
            .or_else(|| self.short_to_ieee.get(&src_addr).copied())
            .unwrap_or(auth_src_ieee);
        let is_direct_hop = match mac_src {
            Addr::Short(s) => s == src_addr && s != COORDINATOR_SHORT_ADDR && s < 0xFFF8,
            Addr::Extended(e) => e == device_ieee,
            Addr::None => false,
        };
        if nwk_header.dst_addr != COORDINATOR_SHORT_ADDR
            || nwk_header.frame_ctrl.multicast
            || !is_direct_hop
            || device_ieee != auth_src_ieee
        {
            return Ok((HostEvent::NwkCommand { src_addr, cmd_id }, None));
        }
        let is_ffd = req.is_ffd();
        let is_known_device = device_was_known || self.install_code_keys.contains_key(&device_ieee);
        let is_known_router = self
            .ieee_to_short(device_ieee)
            .into_iter()
            .chain(core::iter::once(src_addr))
            .any(|s| {
                self.short_to_ieee.get(&s).is_none_or(|&i| i == device_ieee)
                    && self.neighbors.get(s).is_some_and(|n| {
                        n.device_type == DeviceType::Router
                            && n.ext_addr.is_none_or(|e| e == device_ieee)
                    })
            });
        let already_end_device_child = self.end_device_children.contains(&device_ieee);
        // (`05-3474-23` §3.6.1.6.1.3 & `13-0402-13` §10.1): NWK-secured Rejoin Request
        // already proved possession of the active network key; do NOT deny on Permit-Join closed
        // or install-code mode (retain router-downgrade check, capacity check, and rate limit).
        let (assigned_short, status) = if !is_ffd && is_known_router {
            (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED)
        } else if !is_ffd
            && !already_end_device_child
            && self.end_device_children.len()
                >= usize::from(self.effective_max_end_device_children())
        {
            (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
        } else {
            let candidate = self
                .ieee_to_short(device_ieee)
                .filter(|&s| s != COORDINATOR_SHORT_ADDR && s < 0xFFF8)
                .or_else(|| {
                    (src_addr != COORDINATOR_SHORT_ADDR
                        && src_addr < 0xFFF8
                        && self
                            .short_to_ieee
                            .get(&src_addr)
                            .is_none_or(|&i| i == device_ieee))
                    .then_some(src_addr)
                })
                .or_else(|| self.alloc_router_short_addr());
            if let Some(short_addr) = candidate {
                if !self.bind_short_to_ieee(short_addr, device_ieee) {
                    (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                } else {
                    self.pending_rejoin_sleepy.remove(&device_ieee);
                    self.source_routes.remove(short_addr);
                    let rx_on_when_idle = (req.capability & (1 << 3)) != 0;
                    let mut child_state_changed = false;
                    let dev_type = if is_ffd {
                        child_state_changed |= self.remove_end_device_child(device_ieee);
                        child_state_changed |= self.sleepy_neighbors.remove(&short_addr);
                        child_state_changed |=
                            self.end_device_timeouts.remove(&short_addr).is_some();
                        DeviceType::Router
                    } else {
                        child_state_changed |= self.add_end_device_child(device_ieee);
                        self.child_keepalive_received.insert(device_ieee);
                        child_state_changed |=
                            self.set_neighbor_rx_on_when_idle(short_addr, rx_on_when_idle);
                        DeviceType::EndDevice
                    };
                    if child_state_changed {
                        self.addr_table_dirty = true;
                    }
                    self.upsert_neighbor(NeighborEntry {
                        short_addr,
                        ext_addr: Some(device_ieee),
                        device_type: dev_type,
                        incoming_cost,
                        outgoing_cost: 1,
                        age: 0,
                        lqi,
                        last_seen_us: now_us,
                    });
                    (short_addr, MAC_ASSOC_STATUS_SUCCESS)
                }
            } else {
                (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
            }
        };
        let rsp_bytes = build_rejoin_response_cmd(&RejoinResponseCmd {
            network_addr: assigned_short,
            status,
        });
        let nwk_dst = if src_addr != COORDINATOR_SHORT_ADDR && src_addr < 0xFFF8 {
            src_addr
        } else {
            assigned_short
        };
        let mac_dst = match mac_src {
            Addr::Short(s) if s != COORDINATOR_SHORT_ADDR && s < 0xFFF8 => s,
            _ => nwk_dst,
        };
        let mut removed_indirect = false;
        if status == MAC_ASSOC_STATUS_SUCCESS {
            // VENDOR-QUIRK(innr-orvibo-moes): Clear recently-left suppression on accepted rejoin.
            #[cfg(feature = "vendor-quirks")]
            self.recently_left_ieees.remove(&device_ieee);
            self.mark_sent_ext_nonce_ieee(device_ieee);
            removed_indirect = self.remove_indirect_tx_entry(device_ieee);
            self.push_remove_rejoin_poll_aliases_immediate(device_ieee);
        }
        if status != MAC_ASSOC_STATUS_SUCCESS && !is_known_device {
            return Ok((
                HostEvent::RejoinResponded {
                    device_ieee,
                    assigned_short,
                    status,
                    secured: true,
                },
                None,
            ));
        }
        if mac_dst != COORDINATOR_SHORT_ADDR && mac_dst < 0xFFF8 {
            let is_sleepy_req = !is_ffd && (req.capability & (1 << 3)) == 0;
            let is_denied = status != MAC_ASSOC_STATUS_SUCCESS;
            let should_enqueue_denied_sleepy = if is_sleepy_req && is_denied {
                is_known_device
                    && (self.indirect_tx_queue.get(&device_ieee).is_some_and(|q| {
                        q.iter().all(|e| e.is_denied)
                            && q.iter().filter(|e| e.is_denied).count()
                                < MAX_DENIED_INDIRECT_TX_PER_DEVICE
                            && q.len() < MAX_INDIRECT_TX_PER_DEVICE
                    }) || (!self.indirect_tx_queue.contains_key(&device_ieee)
                        && self.indirect_tx_queue.len() < MAX_INDIRECT_TX_DEVICES
                        && self
                            .indirect_tx_queue
                            .values()
                            .filter(|q| q.iter().any(|e| e.is_denied))
                            .count()
                            < MAX_DENIED_ASSOC_INDIRECT_DEVICES))
            } else {
                true
            };
            let needs_immediate_headroom = !is_sleepy_req
                || self.indirect_tx_len(device_ieee) == 0
                || is_denied
                || mac_dst != assigned_short;
            let allow_tx = if !should_enqueue_denied_sleepy
                || (needs_immediate_headroom
                    && self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8))
            {
                false
            } else if self.secured_rejoin_reply_window_count > 0
                && now_us.saturating_sub(self.secured_rejoin_reply_window_start_us) < 1_000_000
            {
                if self.secured_rejoin_reply_window_count
                    >= crate::host::SECURED_REJOIN_REPLY_MAX_PER_SEC
                {
                    false
                } else {
                    self.secured_rejoin_reply_window_count =
                        self.secured_rejoin_reply_window_count.saturating_add(1);
                    true
                }
            } else {
                self.secured_rejoin_reply_window_start_us = now_us;
                self.secured_rejoin_reply_window_count = 1;
                true
            };
            if allow_tx {
                if let Ok(frame) = self.build_encrypted_nwk_rejoin_response_spinel(
                    nwk_dst,
                    mac_dst,
                    device_ieee,
                    &rsp_bytes,
                ) {
                    if is_sleepy_req {
                        // 05-3474-23 R23.1 §3.6.1.6.1.2 (p. 347; R21/R22 §3.6.1.4.2):
                        // Both accepted and denied secured Rejoin Responses for SEDs MUST be queued
                        // in indirect_tx_queue (not pushed to immediate_tx).
                        // X11-6: Never queue non-denied indirect TX for denied secured rejoins.
                        if !is_denied {
                            self.enqueue_indirect_spinel_for_ieee(device_ieee, frame, now_us);
                            if self.indirect_tx_len(device_ieee) > 0 && mac_dst != assigned_short {
                                self.register_rejoin_poll_alias(mac_dst, device_ieee);
                            }
                        } else {
                            self.enqueue_indirect_spinel_for_ieee_with_denied(
                                device_ieee,
                                frame,
                                now_us,
                                true,
                            );
                            if self.indirect_tx_len(device_ieee) > 0 {
                                self.register_rejoin_poll_alias(mac_dst, device_ieee);
                            }
                        }
                    } else {
                        let reply_dst = if !is_denied { assigned_short } else { mac_dst };
                        self.enqueue_reply_spinel(reply_dst, frame, now_us);
                    }
                }
            }
        }
        if removed_indirect && self.indirect_tx_len(device_ieee) == 0 {
            self.push_src_match_remove_immediate(device_ieee);
        }
        Ok((
            HostEvent::RejoinResponded {
                device_ieee,
                assigned_short,
                status,
                secured: true,
            },
            None,
        ))
    }

    pub(in crate::host) fn record_pending_rejoin_sleepy(&mut self, device_ieee: u64, now_us: u64) {
        if !self.pending_rejoin_sleepy.contains_key(&device_ieee)
            && self.pending_rejoin_sleepy.len() >= MAX_PENDING_REJOIN_SLEEPY
        {
            self.pending_rejoin_sleepy
                .retain(|_, &mut ts| now_us.saturating_sub(ts) <= PENDING_REJOIN_SLEEPY_TTL_US);
            if self.pending_rejoin_sleepy.len() >= MAX_PENDING_REJOIN_SLEEPY {
                if let Some((&oldest_ieee, _)) = self
                    .pending_rejoin_sleepy
                    .iter()
                    .min_by_key(|&(&ieee, &ts)| (ts, ieee))
                {
                    self.pending_rejoin_sleepy.remove(&oldest_ieee);
                }
            }
        }
        self.pending_rejoin_sleepy.insert(device_ieee, now_us);
    }

    pub(in crate::host) fn record_pending_tc_rejoin_fc_reset(
        &mut self,
        device_ieee: u64,
        now_us: u64,
    ) {
        self.record_pending_tc_rejoin_fc_reset_full(device_ieee, now_us, true, None, true);
    }

    pub(in crate::host) fn record_pending_tc_rejoin_fc_reset_with_policy_and_sleepy(
        &mut self,
        device_ieee: u64,
        now_us: u64,
        allow_fc_reset: bool,
        is_sleepy_direct_rejoin: bool,
    ) {
        self.record_pending_tc_rejoin_fc_reset_full(
            device_ieee,
            now_us,
            allow_fc_reset,
            None,
            true,
        );
        if is_sleepy_direct_rejoin {
            if let Some(entry) = self.pending_tc_rejoin_fc_reset.get_mut(&device_ieee) {
                entry.is_sleepy_direct_rejoin = true;
            }
        }
    }

    pub(in crate::host) fn record_pending_tc_rejoin_fc_reset_full(
        &mut self,
        device_ieee: u64,
        now_us: u64,
        allow_fc_reset: bool,
        tc_rejoin_new_short: Option<(u16, u16)>,
        is_direct_rejoin: bool,
    ) {
        if !self.pending_tc_rejoin_fc_reset.contains_key(&device_ieee)
            && self.pending_tc_rejoin_fc_reset.len() >= MAX_PENDING_TC_REJOIN_FC_RESET
        {
            self.pending_tc_rejoin_fc_reset.retain(|_, entry| {
                now_us.saturating_sub(entry.ts_us) <= PENDING_TC_REJOIN_FC_RESET_TTL_US
            });
            if self.pending_tc_rejoin_fc_reset.len() >= MAX_PENDING_TC_REJOIN_FC_RESET {
                if let Some((&oldest_ieee, _)) = self
                    .pending_tc_rejoin_fc_reset
                    .iter()
                    .min_by_key(|&(&ieee, entry)| (entry.ts_us, ieee))
                {
                    self.pending_tc_rejoin_fc_reset.remove(&oldest_ieee);
                }
            }
        }
        let existing = self
            .pending_tc_rejoin_fc_reset
            .get(&device_ieee)
            .copied()
            .filter(|e| now_us.saturating_sub(e.ts_us) <= PENDING_TC_REJOIN_FC_RESET_TTL_US);
        self.pending_tc_rejoin_fc_reset.insert(
            device_ieee,
            crate::host::PendingTcRejoinEntry {
                ts_us: now_us,
                allow_fc_reset,
                last_read_only_nwk_fc: existing.and_then(|e| e.last_read_only_nwk_fc),
                tc_rejoin_new_short: tc_rejoin_new_short
                    .or_else(|| existing.and_then(|e| e.tc_rejoin_new_short)),
                is_direct_rejoin,
                is_sleepy_direct_rejoin: is_direct_rejoin
                    && existing.is_some_and(|e| e.is_sleepy_direct_rejoin),
                authenticated_router_tc_rejoin: false,
            },
        );
    }
}

#[cfg(all(test, feature = "radio-spinel"))]
mod tests {
    use super::*;
    use crate::aps_zcl::{
        ApsDeliveryMode, ApsHeader, DeviceAnnce, CLUSTER_ON_OFF, ZDO_DEVICE_ANNCE,
    };
    use crate::host::ZigbeeHostConfig;
    use crate::nwk::{
        build_end_device_timeout_req_cmd, build_rejoin_request_cmd, encrypt_nwk_frame,
        EndDeviceTimeoutReqCmd, NwkDiscoverRoute, NwkFrameControl, NwkFrameType, RejoinRequestCmd,
        NWK_BROADCAST_RX_ON_IDLE,
    };
    use alloc::vec;
    use alloc::vec::Vec;
    use ieee802154_core::frame::{
        build_frame, AddrMode, FrameBuilder, FrameControl, FrameVersion, MAX_PSDU_LEN,
    };
    use ieee802154_core::spinel::{
        encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
    };

    const TEST_PAN_ID: u16 = 0x1A62;
    const TEST_COORD_IEEE: u64 = 0x0012_4B00_0000_0001;
    const TEST_NWK_KEY: [u8; 16] = [0x42; 16];
    const TEST_CHANNEL: u8 = 15;

    fn wrap_psdu_spinel(psdu: &[u8]) -> Vec<u8> {
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        };
        let mut out = vec![0u8; psdu.len() + 16];
        let len = encode_spinel_frame(&sp, &mut out).unwrap();
        out.truncate(len);
        out
    }

    fn build_unsecured_rejoin_spinel(
        src_short: u16,
        src_ieee: u64,
        capability: u8,
        mac_seq: u8,
    ) -> Vec<u8> {
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl {
                frame_type: NwkFrameType::Command,
                protocol_version: 2,
                discover_route: NwkDiscoverRoute::Suppress,
                multicast: false,
                security: false,
                source_route: false,
                dst_ieee: false,
                src_ieee: true,
                end_device_initiator: false,
            },
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: src_short,
            radius: 1,
            seq_num: mac_seq,
            dst_ieee: None,
            src_ieee: Some(src_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let mut nwk_bytes = nwk_hdr.encode();
        nwk_bytes.extend_from_slice(&build_rejoin_request_cmd(&RejoinRequestCmd { capability }));
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(
            &FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::Data,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(mac_seq),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: None,
                src_addr: Addr::Short(src_short),
                aux_security: None,
                header_ies: &[],
                payload: &nwk_bytes,
            },
            &mut psdu,
        )
        .unwrap();
        wrap_psdu_spinel(&psdu[..psdu_len])
    }

    #[allow(clippy::too_many_arguments)]
    fn build_secured_nwk_spinel(
        mac_dst: u16,
        src_short: u16,
        nwk_dst: u16,
        src_ieee: u64,
        frame_type: NwkFrameType,
        nwk_fc: u32,
        seq: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl {
                frame_type,
                protocol_version: 2,
                discover_route: NwkDiscoverRoute::Suppress,
                multicast: false,
                security: true,
                source_route: false,
                dst_ieee: false,
                src_ieee: true,
                end_device_initiator: false,
            },
            dst_addr: nwk_dst,
            src_addr: src_short,
            radius: 30,
            seq_num: seq,
            dst_ieee: None,
            src_ieee: Some(src_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
        let nwk_bytes = encrypt_nwk_frame(&nwk_hdr, &aux, payload, &TEST_NWK_KEY).unwrap();
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(
            &FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::Data,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: mac_dst != MAC_BROADCAST_ADDR,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(seq),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(mac_dst),
                src_pan_id: None,
                src_addr: Addr::Short(src_short),
                aux_security: None,
                header_ies: &[],
                payload: &nwk_bytes,
            },
            &mut psdu,
        )
        .unwrap();
        wrap_psdu_spinel(&psdu[..psdu_len])
    }

    fn build_zcl_report_aps(aps_counter: u8, zcl_seq: u8) -> Vec<u8> {
        let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, false).encode();
        aps.extend_from_slice(&[0x18, zcl_seq, 0x0A, 0x00, 0x00, 0x10, 0x01]);
        aps
    }

    fn build_device_annce_aps(annce: &DeviceAnnce, aps_counter: u8) -> Vec<u8> {
        let mut aps = ApsHeader::zdo(
            ApsDeliveryMode::Broadcast,
            ZDO_DEVICE_ANNCE,
            aps_counter,
            false,
        )
        .encode();
        aps.extend_from_slice(&annce.encode());
        aps
    }

    #[test]
    fn zh1_direct_tc_rejoin_ha12_reanchors_on_device_annce_then_enforces_monotonic_fc() {
        let mut cfg =
            ZigbeeHostConfig::new(TEST_PAN_ID, TEST_COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
        cfg.allow_rejoins_with_well_known_key = true;
        let mut host = ZigbeeHost::new(cfg);

        let dev_short = 0x3A01u16;
        let dev_ieee = 0x0015_8D00_3A01_0001u64;
        // Already-joined HA 1.2 device (no unique TCLK).
        host.import_backup_device(dev_short, dev_ieee, None);

        // Seed incoming_nwk_fc = 500.
        let seed_rx = build_secured_nwk_spinel(
            COORDINATOR_SHORT_ADDR,
            dev_short,
            COORDINATOR_SHORT_ADDR,
            dev_ieee,
            NwkFrameType::Data,
            500,
            1,
            &build_zcl_report_aps(1, 1),
        );
        host.handle_spinel_rx(&seed_rx, 1_000_000).unwrap();

        // Permit-Join is CLOSED. HA 1.2 device sends direct unsecured NWK Rejoin Request (0x06).
        let rejoin_rx = build_unsecured_rejoin_spinel(dev_short, dev_ieee, 0x8E, 2);
        assert_eq!(
            host.handle_spinel_rx(&rejoin_rx, 2_000_000).unwrap(),
            HostEvent::RejoinResponded {
                device_ieee: dev_ieee,
                assigned_short: dev_short,
                status: MAC_ASSOC_STATUS_SUCCESS,
                secured: false,
            }
        );
        let _ = host.tick(2_000_000);

        // Arbitrary ZCL Data at fc = 0 BEFORE Device_annce is still rejected as ReplayDetected.
        let premature_zcl = build_secured_nwk_spinel(
            COORDINATOR_SHORT_ADDR,
            dev_short,
            COORDINATOR_SHORT_ADDR,
            dev_ieee,
            NwkFrameType::Data,
            0,
            3,
            &build_zcl_report_aps(2, 2),
        );
        assert_eq!(
            host.handle_spinel_rx(&premature_zcl, 2_100_000),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );

        // Device_annce at fc = 0 re-anchors incoming_nwk_fc = 0 and succeeds.
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: dev_short,
            ieee_addr: dev_ieee,
            capability: 0x8E,
        };
        let annce_rx = build_secured_nwk_spinel(
            MAC_BROADCAST_ADDR,
            dev_short,
            NWK_BROADCAST_RX_ON_IDLE,
            dev_ieee,
            NwkFrameType::Data,
            0,
            4,
            &build_device_annce_aps(&annce, 1),
        );
        assert_eq!(
            host.handle_spinel_rx(&annce_rx, 2_200_000).unwrap(),
            HostEvent::DeviceAnnounced(annce)
        );

        // Subsequent ZCL Data at fc = 1 succeeds!
        let zcl_fc1 = build_secured_nwk_spinel(
            COORDINATOR_SHORT_ADDR,
            dev_short,
            COORDINATOR_SHORT_ADDR,
            dev_ieee,
            NwkFrameType::Data,
            1,
            5,
            &build_zcl_report_aps(2, 2),
        );
        let ev = host.handle_spinel_rx(&zcl_fc1, 2_300_000).unwrap();
        #[cfg(feature = "zcl-attr-parse")]
        assert!(matches!(ev, HostEvent::AttributeReports { .. }));
        #[cfg(not(feature = "zcl-attr-parse"))]
        assert!(matches!(ev, HostEvent::ZclFrame { .. }));

        // Strict monotonic replay protection resumes immediately: fc = 0 and fc = 1 are rejected.
        assert_eq!(
            host.handle_spinel_rx(&annce_rx, 2_400_000),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );
        assert_eq!(
            host.handle_spinel_rx(&zcl_fc1, 2_500_000),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );
    }

    #[test]
    fn zh1_direct_tc_rejoin_ha12_reanchors_and_z30_tclk_rejects_unauth_rewind() {
        // Case (a): HA 1.2 (no TCLK, allow_rejoins_with_well_known_key=true) -> Device_annce
        // (fc = 0 <= 16) -> ZCL Data (fc = 1).
        {
            let mut cfg =
                ZigbeeHostConfig::new(TEST_PAN_ID, TEST_COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
            cfg.allow_rejoins_with_well_known_key = true;
            let mut host = ZigbeeHost::new(cfg);
            let dev_short = 0x3B01u16;
            let dev_ieee = 0x0015_8D00_3B01_0001u64;
            host.import_backup_device(dev_short, dev_ieee, None);

            let seed_rx = build_secured_nwk_spinel(
                COORDINATOR_SHORT_ADDR,
                dev_short,
                COORDINATOR_SHORT_ADDR,
                dev_ieee,
                NwkFrameType::Data,
                800,
                1,
                &build_zcl_report_aps(1, 1),
            );
            host.handle_spinel_rx(&seed_rx, 1_000_000).unwrap();

            // Permit-Join is CLOSED. HA 1.2 device sends direct unsecured NWK Rejoin Request (0x06).
            let rejoin_rx = build_unsecured_rejoin_spinel(dev_short, dev_ieee, 0x8E, 2);
            assert_eq!(
                host.handle_spinel_rx(&rejoin_rx, 2_000_000).unwrap(),
                HostEvent::RejoinResponded {
                    device_ieee: dev_ieee,
                    assigned_short: dev_short,
                    status: MAC_ASSOC_STATUS_SUCCESS,
                    secured: false,
                }
            );
            let _ = host.tick(2_000_000);

            // Arbitrary ZCL Data at fc = 0 BEFORE Device_annce is still rejected.
            let premature_zcl = build_secured_nwk_spinel(
                COORDINATOR_SHORT_ADDR,
                dev_short,
                COORDINATOR_SHORT_ADDR,
                dev_ieee,
                NwkFrameType::Data,
                0,
                3,
                &build_zcl_report_aps(2, 2),
            );
            assert_eq!(
                host.handle_spinel_rx(&premature_zcl, 2_100_000),
                Err(HostError::Nwk(NwkError::ReplayDetected))
            );

            // Device_annce at fc = 0 (<= 16) re-anchors incoming_nwk_fc = 0 for HA 1.2.
            let annce = DeviceAnnce {
                tsn: 1,
                nwk_addr: dev_short,
                ieee_addr: dev_ieee,
                capability: 0x8E,
            };
            let annce_rx = build_secured_nwk_spinel(
                MAC_BROADCAST_ADDR,
                dev_short,
                NWK_BROADCAST_RX_ON_IDLE,
                dev_ieee,
                NwkFrameType::Data,
                0,
                4,
                &build_device_annce_aps(&annce, 1),
            );
            assert_eq!(
                host.handle_spinel_rx(&annce_rx, 2_200_000).unwrap(),
                HostEvent::DeviceAnnounced(annce)
            );

            // ZCL Data at fc = 1 succeeds.
            let zcl_fc1 = build_secured_nwk_spinel(
                COORDINATOR_SHORT_ADDR,
                dev_short,
                COORDINATOR_SHORT_ADDR,
                dev_ieee,
                NwkFrameType::Data,
                1,
                5,
                &build_zcl_report_aps(2, 2),
            );
            let ev = host.handle_spinel_rx(&zcl_fc1, 2_300_000).unwrap();
            #[cfg(feature = "zcl-attr-parse")]
            assert!(matches!(ev, HostEvent::AttributeReports { .. }));
            #[cfg(not(feature = "zcl-attr-parse"))]
            assert!(matches!(ev, HostEvent::ZclFrame { .. }));

            // Replays at fc = 0 or fc = 1 are rejected.
            assert_eq!(
                host.handle_spinel_rx(&annce_rx, 2_400_000),
                Err(HostError::Nwk(NwkError::ReplayDetected))
            );
            assert_eq!(
                host.handle_spinel_rx(&zcl_fc1, 2_500_000),
                Err(HostError::Nwk(NwkError::ReplayDetected))
            );
        }

        // Case (b): HA 1.2 SED -> End_Device_Timeout_Req (fc = 0 <= 16) -> Device_annce
        // (fc = 1) -> ZCL Data (fc = 2).
        {
            let mut cfg =
                ZigbeeHostConfig::new(TEST_PAN_ID, TEST_COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
            cfg.max_end_device_children = 8;
            cfg.allow_rejoins_with_well_known_key = true;
            let mut host = ZigbeeHost::new(cfg);
            let sed_short = 0x3B02u16;
            let sed_ieee = 0x0015_8D00_3B02_0002u64;
            host.import_backup_device(sed_short, sed_ieee, None);

            let seed_rx = build_secured_nwk_spinel(
                COORDINATOR_SHORT_ADDR,
                sed_short,
                COORDINATOR_SHORT_ADDR,
                sed_ieee,
                NwkFrameType::Data,
                600,
                1,
                &build_zcl_report_aps(1, 1),
            );
            host.handle_spinel_rx(&seed_rx, 1_000_000).unwrap();

            let rejoin_rx = build_unsecured_rejoin_spinel(sed_short, sed_ieee, 0x80, 2);
            assert_eq!(
                host.handle_spinel_rx(&rejoin_rx, 2_000_000).unwrap(),
                HostEvent::RejoinResponded {
                    device_ieee: sed_ieee,
                    assigned_short: sed_short,
                    status: MAC_ASSOC_STATUS_SUCCESS,
                    secured: false,
                }
            );
            let _ = host.tick(2_000_000);

            let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
                requested_timeout: 3,
                end_device_config: 0,
            });
            let ed_rx = build_secured_nwk_spinel(
                COORDINATOR_SHORT_ADDR,
                sed_short,
                COORDINATOR_SHORT_ADDR,
                sed_ieee,
                NwkFrameType::Command,
                0,
                3,
                &ed_req,
            );
            assert!(host.handle_spinel_rx(&ed_rx, 2_100_000).is_ok());
            assert!(host.neighbors().get(sed_short).is_some());

            // One-shot FC reset is now closed: replaying End_Device_Timeout_Req at fc = 0 fails.
            assert_eq!(
                host.handle_spinel_rx(&ed_rx, 2_150_000),
                Err(HostError::Nwk(NwkError::ReplayDetected))
            );

            // Device_annce at fc = 1 and ZCL Data at fc = 2 both succeed.
            let annce = DeviceAnnce {
                tsn: 1,
                nwk_addr: sed_short,
                ieee_addr: sed_ieee,
                capability: 0x80,
            };
            let annce_rx = build_secured_nwk_spinel(
                MAC_BROADCAST_ADDR,
                sed_short,
                NWK_BROADCAST_RX_ON_IDLE,
                sed_ieee,
                NwkFrameType::Data,
                1,
                4,
                &build_device_annce_aps(&annce, 1),
            );
            assert_eq!(
                host.handle_spinel_rx(&annce_rx, 2_200_000).unwrap(),
                HostEvent::DeviceAnnounced(annce)
            );
            let zcl_fc2 = build_secured_nwk_spinel(
                COORDINATOR_SHORT_ADDR,
                sed_short,
                COORDINATOR_SHORT_ADDR,
                sed_ieee,
                NwkFrameType::Data,
                2,
                5,
                &build_zcl_report_aps(2, 2),
            );
            let ev2 = host.handle_spinel_rx(&zcl_fc2, 2_300_000).unwrap();
            #[cfg(feature = "zcl-attr-parse")]
            assert!(matches!(ev2, HostEvent::AttributeReports { .. }));
            #[cfg(not(feature = "zcl-attr-parse"))]
            assert!(matches!(ev2, HostEvent::ZclFrame { .. }));

            // Replay at fc = 1 is rejected.
            assert_eq!(
                host.handle_spinel_rx(&annce_rx, 2_400_000),
                Err(HostError::Nwk(NwkError::ReplayDetected))
            );
        }

        // Case (c): Z3.0 verified-TCLK device MUST reject unauthenticated direct Device_annce
        // and End_Device_Timeout_Req low-FC rewinds (V1-TR-1 #1).
        {
            let mut cfg =
                ZigbeeHostConfig::new(TEST_PAN_ID, TEST_COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
            cfg.max_end_device_children = 8;
            let mut host = ZigbeeHost::new(cfg);
            let dev_short = 0x3B03u16;
            let dev_ieee = 0x0015_8D00_3B03_0003u64;
            host.import_backup_device(dev_short, dev_ieee, Some([0x7Cu8; 16]));

            let seed_rx = build_secured_nwk_spinel(
                COORDINATOR_SHORT_ADDR,
                dev_short,
                COORDINATOR_SHORT_ADDR,
                dev_ieee,
                NwkFrameType::Data,
                800,
                1,
                &build_zcl_report_aps(1, 1),
            );
            host.handle_spinel_rx(&seed_rx, 1_000_000).unwrap();

            let rejoin_rx = build_unsecured_rejoin_spinel(dev_short, dev_ieee, 0x8E, 2);
            assert_eq!(
                host.handle_spinel_rx(&rejoin_rx, 2_000_000).unwrap(),
                HostEvent::RejoinResponded {
                    device_ieee: dev_ieee,
                    assigned_short: dev_short,
                    status: MAC_ASSOC_STATUS_SUCCESS,
                    secured: false,
                }
            );
            let _ = host.tick(2_000_000);

            let annce = DeviceAnnce {
                tsn: 1,
                nwk_addr: dev_short,
                ieee_addr: dev_ieee,
                capability: 0x8E,
            };
            let annce_rx = build_secured_nwk_spinel(
                MAC_BROADCAST_ADDR,
                dev_short,
                NWK_BROADCAST_RX_ON_IDLE,
                dev_ieee,
                NwkFrameType::Data,
                0,
                4,
                &build_device_annce_aps(&annce, 1),
            );
            assert_eq!(
                host.handle_spinel_rx(&annce_rx, 2_100_000),
                Err(HostError::Nwk(NwkError::ReplayDetected))
            );
            let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
                requested_timeout: 3,
                end_device_config: 0,
            });
            let ed_rx = build_secured_nwk_spinel(
                COORDINATOR_SHORT_ADDR,
                dev_short,
                COORDINATOR_SHORT_ADDR,
                dev_ieee,
                NwkFrameType::Command,
                0,
                5,
                &ed_req,
            );
            assert_eq!(
                host.handle_spinel_rx(&ed_rx, 2_200_000),
                Err(HostError::Nwk(NwkError::ReplayDetected))
            );
        }
    }
}
