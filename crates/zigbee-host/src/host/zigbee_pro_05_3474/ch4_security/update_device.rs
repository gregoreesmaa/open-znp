// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zigbee PRO Trust Center `Update-Device` (`0x06`) handling (`05-3474-23` §4.4.11.2, §4.6.3.2)
//! and deferred multi-hop TC-rejoin short-address promotion.

use ieee802154_core::aes_ccm::Aes128;
use ieee802154_core::frame::{FrameType, MAX_PSDU_LEN};
use zeroize::{Zeroize, Zeroizing};

use crate::aps_zcl::{
    build_transport_key_aps_into, build_transport_key_aps_with_cipher_into, TransportKeyCommand,
    UpdateDeviceCommand, UpdateDeviceStatus,
};
use crate::host::bdb_13_0402::sec10_tclk::{DIAG_ASSOC_JOIN, DIAG_DEV_LEAVE};
#[cfg(feature = "vendor-quirks")]
use crate::host::DEV_FLAG_HAS_APS_FC;
use crate::host::{
    HostError, HostEvent, ZigbeeHost, COORDINATOR_SHORT_ADDR, DEV_FLAG_HAS_NWK_FC,
    DEV_FLAG_SENT_EXT_NONCE, SHORT_ADDR_UNKNOWN,
};

impl ZigbeeHost {
    pub fn handle_update_device(
        &mut self,
        parent_short: u16,
        upd: UpdateDeviceCommand,
        now_us: u64,
    ) -> Result<HostEvent, HostError> {
        self.handle_update_device_inner(parent_short, upd, true, false, now_us)
    }

    #[cold]
    #[inline(never)]
    pub(super) fn handle_update_device_inner(
        &mut self,
        parent_short: u16,
        upd: UpdateDeviceCommand,
        originator_has_unique_key: bool,
        was_relayed: bool,
        now_us: u64,
    ) -> Result<HostEvent, HostError> {
        if upd.device_ieee == self.config.ext_addr
            || upd.device_ieee == 0
            || upd.device_ieee == u64::MAX
            || upd.device_short == COORDINATOR_SHORT_ADDR
            || upd.device_short >= 0xFFF8
        {
            return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
        }
        match upd.status {
            UpdateDeviceStatus::DeviceLeft => {
                if self.end_device_children.contains(&upd.device_ieee) {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                let known_short = self.ieee_to_short(upd.device_ieee);
                if known_short
                    .into_iter()
                    .chain(core::iter::once(upd.device_short))
                    .any(|s| {
                        self.neighbors.get(s).is_some_and(|n| {
                            n.device_type == crate::nwk::DeviceType::Router
                                && n.ext_addr.is_none_or(|e| e == upd.device_ieee)
                        })
                    })
                {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                let child_has_verified_tclk = self
                    .devices
                    .get(&upd.device_ieee)
                    .is_some_and(|r| r.link_key.is_some());
                // Validate `wrong_short || wrong_parent` for both verified-TCLK and
                // non-TCLK (HA 1.2) devices so a stale `Update-Device(DeviceLeft)` from an
                // old parent after roaming cannot evict an actively working sensor.
                let wrong_short = known_short.is_some_and(|ks| ks != upd.device_short);
                let owns_short = self
                    .short_to_ieee
                    .get(&upd.device_short)
                    .is_none_or(|&e| e == upd.device_ieee);
                let route_short = known_short.or_else(|| owns_short.then_some(upd.device_short));
                let wrong_parent = route_short.is_some_and(|s| {
                    self.source_routes
                        .get_relays(s)
                        .is_some_and(|r| r.first() != Some(&parent_short))
                });
                if wrong_short || wrong_parent {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                if child_has_verified_tclk {
                    // Z11-3: Preserve verified TCLK on third-party Update-Device(DeviceLeft),
                    // clearing only transient routing/neighbor/indirect state (matching NWK Leave),
                    // without clobbering a reassigned short address owned by another IEEE.
                    let mut child_state_changed = self.remove_end_device_child(upd.device_ieee);
                    self.clear_aged_out_child(upd.device_ieee);
                    self.pending_rejoin_sleepy.remove(&upd.device_ieee);
                    self.clear_indirect_tx_and_aliases(upd.device_ieee);
                    if owns_short {
                        self.source_routes.invalidate_addr(upd.device_short);
                        self.neighbors.remove(upd.device_short);
                        self.neighbor_link_costs.remove(&upd.device_short);
                        child_state_changed |= self.sleepy_neighbors.remove(&upd.device_short);
                        child_state_changed |=
                            self.end_device_timeouts.remove(&upd.device_short).is_some();
                        self.shaper.purge_device(upd.device_short);
                        self.clear_aps_frag_slots_for(upd.device_short, Some(upd.device_ieee));
                        self.pending_tclk_cmd_retries
                            .retain(|r| r.src_short != upd.device_short);
                        self.pending_aps_enc_acks
                            .retain(|r| r.dst_short != upd.device_short);
                        self.last_confirm_keys
                            .retain(|&(s, _, _)| s != upd.device_short);
                    } else {
                        self.clear_aps_frag_slots_for(SHORT_ADDR_UNKNOWN, Some(upd.device_ieee));
                    }
                    self.clear_pending_tunnel_retry(upd.device_ieee);
                    self.clear_pending_direct_followup(upd.device_ieee);
                    self.pending_join_timeouts.remove(&upd.device_ieee);
                    if child_state_changed {
                        self.addr_table_dirty = true;
                    }
                } else {
                    self.purge_device_state(upd.device_short, upd.device_ieee);
                }
                self.last_device_left_flags = (false, false);
                self.record_tclk_diag(
                    DIAG_DEV_LEAVE,
                    0x02,
                    upd.device_short,
                    (upd.device_ieee & 0xFFFF) as u16,
                    now_us,
                );
                Ok(HostEvent::DeviceLeft {
                    short_addr: upd.device_short,
                    ieee: upd.device_ieee,
                    rejoin: false,
                })
            }
            UpdateDeviceStatus::StandardUnsecuredJoin => {
                self.record_tclk_diag(
                    DIAG_ASSOC_JOIN,
                    0x02,
                    upd.device_short,
                    (upd.device_ieee & 0xFFFF) as u16,
                    now_us,
                );
                if !(self.is_permit_join_open(now_us)
                    && (!self.join_uses_install_code_key
                        || self.install_code_keys.contains_key(&upd.device_ieee)))
                {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                if !self.has_pending_join_capacity_for_parent(upd.device_ieee, parent_short, now_us)
                {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                if let Some(&existing_ieee) = self.short_to_ieee.get(&upd.device_short) {
                    if existing_ieee != upd.device_ieee
                        && self
                            .devices
                            .get(&existing_ieee)
                            .is_some_and(|r| r.link_key.is_some())
                    {
                        self.maybe_enqueue_address_conflict_status(upd.device_short, now_us);
                        if self.end_device_children.contains(&existing_ieee) {
                            self.resolve_direct_child_address_conflict(upd.device_short, now_us);
                        }
                        return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                    }
                }
                // VENDOR-QUIRK(innr-orvibo-moes): Clear recently-left suppression on join.
                #[cfg(feature = "vendor-quirks")]
                self.recently_left_ieees.remove(&upd.device_ieee);
                const UPDATE_DEVICE_JOIN_PER_IEEE_COOLDOWN_US: u64 = 1_000_000;
                const MAX_UPDATE_DEVICE_JOIN_TRACKED: usize = 32;
                if parent_short != COORDINATOR_SHORT_ADDR
                    && self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
                {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                if self
                    .update_device_join_last_us
                    .get(&upd.device_ieee)
                    .is_some_and(|&prev| {
                        now_us.saturating_sub(prev) < UPDATE_DEVICE_JOIN_PER_IEEE_COOLDOWN_US
                    })
                {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                if self.update_device_join_window_count > 0
                    && now_us.saturating_sub(self.update_device_join_window_start_us) < 1_000_000
                {
                    if self.update_device_join_window_count
                        >= crate::host::UPDATE_DEVICE_JOIN_MAX_PER_SEC
                    {
                        return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                    }
                    self.update_device_join_window_count =
                        self.update_device_join_window_count.saturating_add(1);
                } else {
                    self.update_device_join_window_start_us = now_us;
                    self.update_device_join_window_count = 1;
                }
                if self.update_device_join_last_us.len() >= MAX_UPDATE_DEVICE_JOIN_TRACKED {
                    self.update_device_join_last_us.retain(|_, &mut ts| {
                        now_us.saturating_sub(ts) < UPDATE_DEVICE_JOIN_PER_IEEE_COOLDOWN_US
                    });
                    if self.update_device_join_last_us.len() >= MAX_UPDATE_DEVICE_JOIN_TRACKED {
                        if let Some(oldest) = self
                            .update_device_join_last_us
                            .iter()
                            .min_by_key(|(_, &ts)| ts)
                            .map(|(&k, _)| k)
                        {
                            self.update_device_join_last_us.remove(&oldest);
                        }
                    }
                }
                self.update_device_join_last_us
                    .insert(upd.device_ieee, now_us);
                let child_has_verified_tclk = self
                    .devices
                    .get(&upd.device_ieee)
                    .is_some_and(|r| r.link_key.is_some());
                if child_has_verified_tclk {
                    // X11-1/X11-2: Never allow a third-party router's `Update-Device`
                    // (even one with a unique link key) to wipe an existing verified TCLK
                    // or reset its frame counters before `Verify-Key` succeeds; arm pending
                    // FC reset so a legitimate factory-reset device can re-pair via S12-1.
                    self.record_pending_tc_rejoin_fc_reset_full(
                        upd.device_ieee,
                        now_us,
                        true,
                        None,
                        parent_short == COORDINATOR_SHORT_ADDR,
                    );
                    if !self.short_to_ieee.contains_key(&upd.device_short) {
                        self.seed_fallback_source_route_from_parent(
                            parent_short,
                            upd.device_short,
                            now_us,
                        );
                    }
                } else {
                    self.handle_direct_child_roamed(
                        parent_short,
                        upd.device_short,
                        upd.device_ieee,
                    );
                    if !self.bind_short_to_ieee_with_eviction(
                        upd.device_short,
                        upd.device_ieee,
                        true,
                    ) {
                        return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                    }
                    self.seed_fallback_source_route_from_parent(
                        parent_short,
                        upd.device_short,
                        now_us,
                    );
                    let mut remove_rec = false;
                    if let Some(rec) = self.devices.get_mut(&upd.device_ieee) {
                        if let Some(ref mut k) = rec.link_key {
                            k.zeroize();
                            self.addr_table_dirty = true;
                        }
                        rec.link_key = None;
                        rec.incoming_nwk_fc = 0;
                        rec.incoming_aps_fc = 0;
                        rec.flags = 0;
                        self.rx_fc_dirty = true;
                        remove_rec = rec.is_empty();
                    }
                    if remove_rec {
                        self.devices.remove(&upd.device_ieee);
                        self.addr_table_dirty = true;
                    }
                    self.invalidate_export_order();
                    self.prev_nwk_incoming_fc.remove(&upd.device_ieee);
                    self.invalidate_tclk_cipher_cache(upd.device_ieee);
                    self.pending_tclk_keys.remove(&upd.device_ieee);
                    self.aps_dup_table.remove_src(upd.device_short);
                    self.shaper.purge_device(upd.device_short);
                    self.pending_aps_enc_acks
                        .retain(|r| r.dst_short != upd.device_short);
                    self.pending_tclk_cmd_retries
                        .retain(|r| r.src_short != upd.device_short);
                    self.clear_pending_direct_followup(upd.device_ieee);
                }
                self.record_pending_join_timeout(
                    upd.device_ieee,
                    parent_short,
                    upd.device_short,
                    now_us,
                );
                let aps_fc = self.alloc_aps_frame_counter()?;
                let cmd = TransportKeyCommand {
                    network_key: self.config.network_key,
                    key_seq_num: self.config.network_key_seq_num,
                    dst_ieee: upd.device_ieee,
                    src_ieee: self.config.ext_addr,
                };
                let aps_cnt = self.shaper.alloc_aps_counter();
                let mut aps_buf = Zeroizing::new([0u8; 64]);
                let aps_res = if let Some(ic_key) = self.install_code_keys.get(&upd.device_ieee) {
                    build_transport_key_aps_into(
                        &cmd,
                        aps_cnt,
                        aps_fc,
                        ic_key,
                        aps_buf.as_mut_slice(),
                    )
                } else {
                    let ktk_cipher =
                        Aes128::new(&crate::aps_zcl::ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY);
                    build_transport_key_aps_with_cipher_into(
                        &cmd,
                        aps_cnt,
                        aps_fc,
                        &ktk_cipher,
                        aps_buf.as_mut_slice(),
                    )
                };
                let aps_len = aps_res.map_err(HostError::from)?;
                if parent_short == COORDINATOR_SHORT_ADDR {
                    let frame = self.wrap_transport_key_spinel(
                        upd.device_short,
                        upd.device_ieee,
                        &aps_buf[..aps_len],
                    )?;
                    self.enqueue_indirect_or_immediate_for_ieee(
                        upd.device_ieee,
                        upd.device_short,
                        frame,
                        now_us,
                    );
                } else {
                    let outer_aps_bytes =
                        self.build_tunnel_data_outer_aps(upd.device_ieee, &aps_buf[..aps_len])?;
                    let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
                    let frame_len = self.build_encrypted_nwk_data_spinel_into(
                        parent_short,
                        true,
                        &outer_aps_bytes,
                        &mut spinel_buf,
                    )?;
                    self.push_immediate_tx_slice(&spinel_buf[..frame_len]);
                    self.enqueue_pending_tunnel_retry(
                        upd.device_ieee,
                        parent_short,
                        outer_aps_bytes,
                        true,
                        now_us,
                    );
                    if was_relayed {
                        self.maybe_enqueue_failover_mtorr(now_us);
                    }
                }
                Ok(HostEvent::UpdateDevice {
                    parent_short,
                    cmd: upd,
                })
            }
            UpdateDeviceStatus::StandardSecuredRejoin => {
                // Zigbee PRO r22 §4.6.3.2.2: the device already possesses the active network key
                // and completed a NWK-secured rejoin. Update topology/parent state only without
                // queuing a Transport-Key (Network Key) frame.
                if !self.is_known_joined_device(upd.device_ieee)
                    && !self.install_code_keys.contains_key(&upd.device_ieee)
                    && (!self.is_permit_join_open(now_us) || self.join_uses_install_code_key)
                {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                // (`05-3474-23` §4.7.3.2 & `SWRA198` §3.12.2.30): Allow
                // StandardSecuredRejoin (including for routers still in `self.neighbors`) to
                // update `short_to_ieee` and seed fallback source routes while preserving
                // verified `link_key`/FCs and never displacing another verified-TCLK device.
                if let Some(&existing_ieee) = self.short_to_ieee.get(&upd.device_short) {
                    if existing_ieee != upd.device_ieee
                        && self
                            .devices
                            .get(&existing_ieee)
                            .is_some_and(|r| r.link_key.is_some())
                    {
                        self.maybe_enqueue_address_conflict_status(upd.device_short, now_us);
                        if self.end_device_children.contains(&existing_ieee) {
                            self.resolve_direct_child_address_conflict(upd.device_short, now_us);
                        }
                        return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                    }
                }
                self.handle_direct_child_roamed(parent_short, upd.device_short, upd.device_ieee);
                if !self.bind_short_to_ieee_with_eviction(upd.device_short, upd.device_ieee, true) {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                // VENDOR-QUIRK(innr-orvibo-moes): Clear recently-left suppression on secured rejoin.
                #[cfg(feature = "vendor-quirks")]
                self.recently_left_ieees.remove(&upd.device_ieee);
                self.seed_fallback_source_route_from_parent(parent_short, upd.device_short, now_us);
                Ok(HostEvent::UpdateDevice {
                    parent_short,
                    cmd: upd,
                })
            }
            UpdateDeviceStatus::TrustCenterRejoin => {
                // Zigbee PRO `05-3474-23` §4.7.3 Table 4-42 (pp. 511–512) & §4.7.3.2 (p. 516):
                // Allow TC Rejoin for devices with a unique/install-code key, or for already-joined
                // HA 1.2 / non-TCLK devices in `self.devices` when `allow_rejoins_with_well_known_key`
                // is enabled (default `true`, matching EmberZNet/Z-Stack and Nerivec's `zigbee-on-host` reference stack).
                let has_unique_key = self.device_custom_link_key_ref(upd.device_ieee).is_some();
                let is_known_well_known = self.config.allow_rejoins_with_well_known_key
                    && !self.join_uses_install_code_key
                    && self.is_known_joined_device(upd.device_ieee);
                if !(has_unique_key
                    || is_known_well_known
                    || (self.is_permit_join_open(now_us) && !self.join_uses_install_code_key))
                {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                if !has_unique_key
                    && !is_known_well_known
                    && !self.has_pending_join_capacity_for_parent(
                        upd.device_ieee,
                        parent_short,
                        now_us,
                    )
                {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                let rate_ok = if originator_has_unique_key {
                    self.check_and_record_router_tc_rejoin_rate_limit(upd.device_ieee, now_us)
                } else {
                    self.check_and_record_unsecured_rejoin_rate_limit(upd.device_ieee, now_us)
                };
                if !rate_ok {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                let child_has_verified_tclk = self
                    .devices
                    .get(&upd.device_ieee)
                    .is_some_and(|r| r.link_key.is_some());
                if child_has_verified_tclk {
                    // X11-1/X11-2: Never allow any router's `Update-Device(TrustCenterRejoin)`
                    // to immediately reset a verified-TCLK device's incoming NWK FC, rebind
                    // `short_to_ieee`, or evict a direct child; always defer via
                    // `pending_tc_rejoin_fc_reset` until the device proves possession of its TCLK.
                    let tc_rejoin_new_short = if (parent_short != COORDINATOR_SHORT_ADDR
                        || self
                            .ieee_to_short(upd.device_ieee)
                            .is_some_and(|old_short| old_short != upd.device_short))
                        && self
                            .short_to_ieee
                            .get(&upd.device_short)
                            .is_none_or(|&existing_ieee| {
                                existing_ieee == upd.device_ieee
                                    || self
                                        .devices
                                        .get(&existing_ieee)
                                        .is_none_or(|r| r.link_key.is_none())
                            }) {
                        Some((upd.device_short, parent_short))
                    } else {
                        None
                    };
                    self.record_pending_tc_rejoin_fc_reset_full(
                        upd.device_ieee,
                        now_us,
                        true,
                        tc_rejoin_new_short,
                        parent_short == COORDINATOR_SHORT_ADDR,
                    );
                    if originator_has_unique_key && parent_short != COORDINATOR_SHORT_ADDR {
                        if let Some(entry) =
                            self.pending_tc_rejoin_fc_reset.get_mut(&upd.device_ieee)
                        {
                            entry.authenticated_router_tc_rejoin = true;
                        }
                    }
                    if originator_has_unique_key {
                        if let Some((new_short, route_parent)) = tc_rejoin_new_short {
                            if !self.short_to_ieee.contains_key(&new_short) {
                                self.seed_fallback_source_route_from_parent(
                                    route_parent,
                                    new_short,
                                    now_us,
                                );
                            }
                        }
                    }
                } else {
                    if let Some(&existing_ieee) = self.short_to_ieee.get(&upd.device_short) {
                        if existing_ieee != upd.device_ieee {
                            let existing_has_verified_tclk = self
                                .devices
                                .get(&existing_ieee)
                                .is_some_and(|r| r.link_key.is_some());
                            if existing_has_verified_tclk || !self.is_permit_join_open(now_us) {
                                self.maybe_enqueue_address_conflict_status(
                                    upd.device_short,
                                    now_us,
                                );
                                if self.end_device_children.contains(&existing_ieee) {
                                    self.resolve_direct_child_address_conflict(
                                        upd.device_short,
                                        now_us,
                                    );
                                }
                                return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                            }
                        }
                    }
                    self.handle_direct_child_roamed(
                        parent_short,
                        upd.device_short,
                        upd.device_ieee,
                    );
                    if !self.bind_short_to_ieee_with_eviction(
                        upd.device_short,
                        upd.device_ieee,
                        true,
                    ) {
                        return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                    }
                    self.seed_fallback_source_route_from_parent(
                        parent_short,
                        upd.device_short,
                        now_us,
                    );
                    if let Some(rec) = self.devices.get_mut(&upd.device_ieee) {
                        // Authenticated router-mediated Trust Center Rejoin: reset incoming
                        // NWK and APS frame counters for non-TCLK devices so the rejoined device
                        // is not locked out by replay checks.
                        rec.incoming_nwk_fc = 0;
                        rec.flags &= !(DEV_FLAG_HAS_NWK_FC | DEV_FLAG_SENT_EXT_NONCE);
                        // VENDOR-QUIRK(ha12-konke-centralite-smartthings-heiman): Reset
                        // incoming APS FC for non-TCLK devices on router-mediated TC Rejoin
                        // so HA 1.2 devices that zero their APS FC on reboot are not locked out.
                        #[cfg(feature = "vendor-quirks")]
                        if rec.link_key.is_none() {
                            rec.incoming_aps_fc = 0;
                            rec.flags &= !DEV_FLAG_HAS_APS_FC;
                        }
                        self.rx_fc_dirty = true;
                    }
                    self.prev_nwk_incoming_fc.remove(&upd.device_ieee);
                    self.aps_dup_table.remove_src(upd.device_short);
                    self.shaper
                        .purge_device_queues_keep_groups(upd.device_short);
                }
                // VENDOR-QUIRK(innr-orvibo-moes): Clear recently-left suppression on TC rejoin.
                #[cfg(feature = "vendor-quirks")]
                self.recently_left_ieees.remove(&upd.device_ieee);
                if !has_unique_key && !is_known_well_known {
                    self.record_pending_join_timeout(
                        upd.device_ieee,
                        parent_short,
                        upd.device_short,
                        now_us,
                    );
                }
                let aps_fc = self.alloc_aps_frame_counter()?;
                let cmd = TransportKeyCommand {
                    network_key: self.config.network_key,
                    key_seq_num: self.config.network_key_seq_num,
                    dst_ieee: upd.device_ieee,
                    src_ieee: self.config.ext_addr,
                };
                let aps_cnt = self.shaper.alloc_aps_counter();
                let mut aps_buf = Zeroizing::new([0u8; 64]);
                let aps_res =
                    if let Some(custom_key) = self.device_custom_link_key_ref(upd.device_ieee) {
                        build_transport_key_aps_into(
                            &cmd,
                            aps_cnt,
                            aps_fc,
                            custom_key,
                            aps_buf.as_mut_slice(),
                        )
                    } else {
                        let ktk_cipher =
                            Aes128::new(&crate::aps_zcl::ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY);
                        build_transport_key_aps_with_cipher_into(
                            &cmd,
                            aps_cnt,
                            aps_fc,
                            &ktk_cipher,
                            aps_buf.as_mut_slice(),
                        )
                    };
                let aps_len = aps_res.map_err(HostError::from)?;
                if parent_short == COORDINATOR_SHORT_ADDR {
                    let frame = self.wrap_transport_key_spinel(
                        upd.device_short,
                        upd.device_ieee,
                        &aps_buf[..aps_len],
                    )?;
                    self.enqueue_indirect_or_immediate_for_ieee(
                        upd.device_ieee,
                        upd.device_short,
                        frame,
                        now_us,
                    );
                } else {
                    let outer_aps_bytes =
                        self.build_tunnel_data_outer_aps(upd.device_ieee, &aps_buf[..aps_len])?;
                    let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
                    let frame_len = self.build_encrypted_nwk_data_spinel_into(
                        parent_short,
                        true,
                        &outer_aps_bytes,
                        &mut spinel_buf,
                    )?;
                    self.push_immediate_tx_slice(&spinel_buf[..frame_len]);
                    self.enqueue_pending_tunnel_retry(
                        upd.device_ieee,
                        parent_short,
                        outer_aps_bytes,
                        false,
                        now_us,
                    );
                    if was_relayed {
                        self.maybe_enqueue_failover_mtorr(now_us);
                    }
                }
                Ok(HostEvent::UpdateDevice {
                    parent_short,
                    cmd: upd,
                })
            }
        }
    }

    /// Promote a deferred multi-hop TC-rejoin short address (`tc_rejoin_new_short`)
    /// once the device proves TCLK possession from `src_addr` (after CCM* or Verify-Key succeeds).
    #[cold]
    #[inline(never)]
    pub(in crate::host) fn promote_pending_tc_rejoin_new_short(
        &mut self,
        ieee: u64,
        src_addr: u16,
        now_us: u64,
    ) {
        if src_addr == COORDINATOR_SHORT_ADDR || src_addr >= 0xFFF8 {
            return;
        }
        let parent_short = match self.pending_tc_rejoin_fc_reset.get(&ieee) {
            Some(entry)
                if now_us.saturating_sub(entry.ts_us)
                    <= crate::host::PENDING_TC_REJOIN_FC_RESET_TTL_US =>
            {
                match entry.tc_rejoin_new_short {
                    Some((new_short, parent)) if new_short == src_addr => parent,
                    _ => return,
                }
            }
            _ => return,
        };
        let blocked_by_tclk_collision =
            self.short_to_ieee
                .get(&src_addr)
                .copied()
                .is_some_and(|existing_ieee| {
                    existing_ieee != ieee
                        && self
                            .devices
                            .get(&existing_ieee)
                            .is_some_and(|r| r.link_key.is_some())
                });
        if blocked_by_tclk_collision {
            return;
        }
        self.handle_direct_child_roamed(parent_short, src_addr, ieee);
        if self.bind_short_to_ieee_with_eviction(src_addr, ieee, true) {
            self.seed_fallback_source_route_from_parent(parent_short, src_addr, now_us);
            if let Some(entry) = self.pending_tc_rejoin_fc_reset.get_mut(&ieee) {
                entry.tc_rejoin_new_short = None;
                if !entry.allow_fc_reset && !entry.is_direct_rejoin {
                    self.pending_tc_rejoin_fc_reset.remove(&ieee);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::ZigbeeHostConfig;

    #[test]
    fn zh6_stale_device_left_from_old_parent_ignored_for_non_tclk_ha12_sensor() {
        let cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_0000_0001, [0x11; 16], 15);
        let mut host = ZigbeeHost::new(cfg);

        let router_a_short = 0x1001u16;
        let router_a_ieee = 0x0015_8D00_AA01_0001u64;
        let router_b_short = 0x1002u16;
        let router_b_ieee = 0x0015_8D00_BB02_0002u64;
        let sensor_short = 0x2345u16;
        let sensor_ieee = 0x0015_8D00_5E50_0001u64;

        // Register both routers and an HA 1.2 (non-TCLK, `link_key == None`) sleepy sensor.
        host.import_backup_device(router_a_short, router_a_ieee, None);
        host.import_backup_device(router_b_short, router_b_ieee, None);
        host.import_backup_device(sensor_short, sensor_ieee, None);
        assert!(host
            .devices
            .get(&sensor_ieee)
            .is_none_or(|r| r.link_key.is_none()));

        // Sensor initially attached to Router A, then roams to Router B via StandardSecuredRejoin.
        let t0 = 1_000_000u64;
        host.seed_fallback_source_route_from_parent(router_a_short, sensor_short, t0);
        assert_eq!(
            host.source_routes.get_relays(sensor_short),
            Some(&[router_a_short][..])
        );

        let rejoin_ev = host
            .handle_update_device(
                router_b_short,
                UpdateDeviceCommand {
                    device_ieee: sensor_ieee,
                    device_short: sensor_short,
                    status: UpdateDeviceStatus::StandardSecuredRejoin,
                },
                t0 + 10_000_000,
            )
            .unwrap();
        assert!(matches!(
            rejoin_ev,
            HostEvent::UpdateDevice {
                parent_short,
                cmd: UpdateDeviceCommand {
                    device_ieee,
                    device_short,
                    status: UpdateDeviceStatus::StandardSecuredRejoin,
                },
            } if parent_short == router_b_short
                && device_ieee == sensor_ieee
                && device_short == sensor_short
        ));
        assert_eq!(
            host.source_routes.get_relays(sensor_short),
            Some(&[router_b_short][..])
        );

        // Minutes later, Router A ages out the stale child and sends Update-Device(DeviceLeft).
        // Must be ignored (`wrong_parent`), leaving sensor state intact.
        let stale_parent_ev = host
            .handle_update_device(
                router_a_short,
                UpdateDeviceCommand {
                    device_ieee: sensor_ieee,
                    device_short: sensor_short,
                    status: UpdateDeviceStatus::DeviceLeft,
                },
                t0 + 300_000_000,
            )
            .unwrap();
        assert_eq!(stale_parent_ev, HostEvent::IgnoredMacFrame(FrameType::Data));
        assert_eq!(host.ieee_to_short(sensor_ieee), Some(sensor_short));
        assert_eq!(host.short_to_ieee.get(&sensor_short), Some(&sensor_ieee));
        assert_eq!(
            host.source_routes.get_relays(sensor_short),
            Some(&[router_b_short][..])
        );

        // A stale/wrong short address (even from Router B) must also be ignored (`wrong_short`).
        let wrong_short_ev = host
            .handle_update_device(
                router_b_short,
                UpdateDeviceCommand {
                    device_ieee: sensor_ieee,
                    device_short: 0x9999,
                    status: UpdateDeviceStatus::DeviceLeft,
                },
                t0 + 310_000_000,
            )
            .unwrap();
        assert_eq!(wrong_short_ev, HostEvent::IgnoredMacFrame(FrameType::Data));
        assert_eq!(host.ieee_to_short(sensor_ieee), Some(sensor_short));
        assert_eq!(
            host.source_routes.get_relays(sensor_short),
            Some(&[router_b_short][..])
        );

        // A genuine Update-Device(DeviceLeft) from the actual current parent (Router B)
        // with the matching short address still purges cleanly and emits DeviceLeft.
        let real_leave_ev = host
            .handle_update_device(
                router_b_short,
                UpdateDeviceCommand {
                    device_ieee: sensor_ieee,
                    device_short: sensor_short,
                    status: UpdateDeviceStatus::DeviceLeft,
                },
                t0 + 320_000_000,
            )
            .unwrap();
        assert_eq!(
            real_leave_ev,
            HostEvent::DeviceLeft {
                short_addr: sensor_short,
                ieee: sensor_ieee,
                rejoin: false,
            }
        );
        assert_eq!(host.ieee_to_short(sensor_ieee), None);
        assert_eq!(host.short_to_ieee.get(&sensor_short), None);
        assert_eq!(host.source_routes.get_relays(sensor_short), None);
    }
}
