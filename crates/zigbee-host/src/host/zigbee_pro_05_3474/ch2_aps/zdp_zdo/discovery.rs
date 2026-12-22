// SPDX-License-Identifier: MIT OR Apache-2.0

//! ZDO Device & Service Discovery (`05-3474-23` §2.4.3.1):
//! `Device_annce`, `NWK_addr`, `IEEE_addr`, `Parent_annce`, and `System_Server_Discovery`.

use ieee802154_core::frame::{Addr, FrameType};

use super::zdo_reply_result;
use crate::aps_zcl::{
    parse_parent_annce_header, AddrRsp, ApsZclError, DeviceAnnce, IeeeAddrReq, NwkAddrReq,
    ParentAnnceRsp, ZDO_IEEE_ADDR_REQ, ZDO_IEEE_ADDR_RSP, ZDO_NWK_ADDR_REQ, ZDO_NWK_ADDR_RSP,
    ZDO_PARENT_ANNCE, ZDO_PARENT_ANNCE_RSP, ZDO_STATUS_DEVICE_NOT_FOUND,
    ZDO_STATUS_INV_REQUESTTYPE, ZDO_STATUS_SUCCESS,
};
use crate::host::{HostError, HostEvent, RxApsMeta, RxContext, ZigbeeHost, COORDINATOR_SHORT_ADDR};
use crate::nwk::{
    build_network_status_cmd, DeviceType, NeighborEntry, NetworkStatusCmd, NwkHeader,
    NWK_BROADCAST_RX_ON_IDLE, NWK_STATUS_ADDRESS_CONFLICT,
};
use crate::storm_shaper::BroadcastTx;

/// Input snapshot for validating an incoming ZDO `Device_annce` (`05-3474-23` §2.4.3.1.11.2).
#[derive(Debug, Clone, Copy)]
pub(crate) struct DeviceAnnceValidationInput {
    pub annce_nwk_addr: u16,
    pub annce_ieee_addr: u64,
    pub annce_is_ffd: bool,
    pub coordinator_ext_addr: u64,
    pub nwk_src_addr: u16,
    pub nwk_src_ieee: Option<u64>,
    pub auth_src_ieee: u64,
    pub is_direct_hop: bool,
    pub existing_short_owner: Option<u64>,
    pub existing_short_owner_has_tclk: bool,
    pub is_permit_join_open: bool,
    pub has_tc_rejoin_parent: bool,
    pub is_direct_end_device_child: bool,
}

/// Pure validation decision for an incoming ZDO `Device_annce` (`05-3474-23` §2.4.3.1.11.2,
///).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeviceAnnceDecision {
    Accept,
    IgnoreInvalidAddress,
    IgnoreOriginMismatch,
    IgnoreDisplacesVerifiedTclk,
    IgnoreDisplacesBoundWhileClosed,
    IgnoreRelayedFfdForDirectChild,
}

/// Pure decision function validating whether an incoming ZDO `Device_annce` may update
/// coordinator address/neighbor state (`05-3474-23` §2.4.3.1.11.2).
#[inline]
pub(crate) const fn validate_device_annce_update(
    input: DeviceAnnceValidationInput,
) -> DeviceAnnceDecision {
    if input.annce_nwk_addr == COORDINATOR_SHORT_ADDR
        || input.annce_nwk_addr >= 0xFFF8
        || input.annce_ieee_addr == input.coordinator_ext_addr
        || input.annce_ieee_addr == 0
        || input.annce_ieee_addr == u64::MAX
    {
        return DeviceAnnceDecision::IgnoreInvalidAddress;
    }
    if input.annce_nwk_addr != input.nwk_src_addr
        || (input.is_direct_hop && input.annce_ieee_addr != input.auth_src_ieee)
    {
        return DeviceAnnceDecision::IgnoreOriginMismatch;
    }
    if let Some(hdr_ieee) = input.nwk_src_ieee {
        if hdr_ieee != input.annce_ieee_addr {
            return DeviceAnnceDecision::IgnoreOriginMismatch;
        }
    }
    if let Some(existing_ieee) = input.existing_short_owner {
        if existing_ieee != input.annce_ieee_addr {
            if input.existing_short_owner_has_tclk {
                return DeviceAnnceDecision::IgnoreDisplacesVerifiedTclk;
            }
            if !input.is_permit_join_open && !input.has_tc_rejoin_parent {
                return DeviceAnnceDecision::IgnoreDisplacesBoundWhileClosed;
            }
        }
    }
    if !input.is_direct_hop && input.annce_is_ffd && input.is_direct_end_device_child {
        return DeviceAnnceDecision::IgnoreRelayedFfdForDirectChild;
    }
    DeviceAnnceDecision::Accept
}

impl ZigbeeHost {
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_zdo_device_annce(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        auth_src_ieee: u64,
        aps_payload: &[u8],
        had_pending_tc_rejoin: bool,
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
        _src_addr: u16,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        let annce = DeviceAnnce::parse(aps_payload)?;
        let is_direct_hop =
            mac_src == Addr::Short(annce.nwk_addr) || mac_src == Addr::Extended(annce.ieee_addr);
        let tc_rejoin_parent = self
            .pending_tc_rejoin_fc_reset
            .get(&annce.ieee_addr)
            .filter(|e| {
                now_us.saturating_sub(e.ts_us) <= crate::host::PENDING_TC_REJOIN_FC_RESET_TTL_US
            })
            .and_then(|e| e.tc_rejoin_new_short)
            .filter(|&(new_short, _)| new_short == annce.nwk_addr)
            .map(|(_, parent_short)| parent_short);
        let existing_short_owner = self.short_to_ieee.get(&annce.nwk_addr).copied();
        let existing_short_owner_has_tclk = existing_short_owner
            .is_some_and(|e| self.devices.get(&e).is_some_and(|r| r.link_key.is_some()));
        let decision = validate_device_annce_update(DeviceAnnceValidationInput {
            annce_nwk_addr: annce.nwk_addr,
            annce_ieee_addr: annce.ieee_addr,
            annce_is_ffd: annce.is_ffd(),
            coordinator_ext_addr: self.config.ext_addr,
            nwk_src_addr: nwk_header.src_addr,
            nwk_src_ieee: nwk_header.src_ieee,
            auth_src_ieee,
            is_direct_hop,
            existing_short_owner,
            existing_short_owner_has_tclk,
            is_permit_join_open: self.is_permit_join_open(now_us),
            has_tc_rejoin_parent: tc_rejoin_parent.is_some(),
            is_direct_end_device_child: self.end_device_children.contains(&annce.ieee_addr),
        });
        // Zigbee PRO 05-3474-23 §3.6.1.11: When a genuine short-address collision is detected
        // (valid origin and unicast short address already bound to a different IEEE), broadcast
        // a rate-limited NWK Network Status (0x0D Address Conflict) to 0xFFFD so colliding
        // devices resolve their short addresses -- while preserving any protected binding.
        if !matches!(
            decision,
            DeviceAnnceDecision::IgnoreInvalidAddress | DeviceAnnceDecision::IgnoreOriginMismatch
        ) && existing_short_owner.is_some_and(|existing_ieee| existing_ieee != annce.ieee_addr)
            && annce.nwk_addr != COORDINATOR_SHORT_ADDR
            && annce.nwk_addr < 0xFFF8
        {
            self.maybe_enqueue_address_conflict_status(annce.nwk_addr, now_us);
            if existing_short_owner
                .is_some_and(|existing_ieee| self.end_device_children.contains(&existing_ieee))
            {
                self.resolve_direct_child_address_conflict(annce.nwk_addr, now_us);
            }
        }
        if decision != DeviceAnnceDecision::Accept {
            return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
        }
        let was_known_device = self.is_known_joined_device(annce.ieee_addr);
        let mut child_state_changed = false;
        let mut cleared_sleepy = false;
        let already_bound = if let Some(parent_short) = tc_rejoin_parent {
            self.handle_direct_child_roamed(parent_short, annce.nwk_addr, annce.ieee_addr);
            if !self.bind_short_to_ieee_with_eviction(annce.nwk_addr, annce.ieee_addr, true) {
                return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
            }
            self.seed_fallback_source_route_from_parent(parent_short, annce.nwk_addr, now_us);
            let mut consume_entry = is_direct_hop;
            if let Some(entry) = self.pending_tc_rejoin_fc_reset.get_mut(&annce.ieee_addr) {
                entry.tc_rejoin_new_short = None;
                // Multi-hop TC Rejoin of a verified-TCLK device via an authenticated router
                // `Update-Device(TrustCenterRejoin)` followed by a valid relayed `Device_annce`:
                // the device's own NWK FC was not seen at the 1-hop NWK layer (which authenticated
                // the relaying router), so perform a one-shot reset of `incoming_nwk_fc` /
                // `DEV_FLAG_HAS_NWK_FC` and consume the entry to prevent permanent 1-hop
                // `ReplayDetected` blackholing.
                if !is_direct_hop && entry.allow_fc_reset && entry.authenticated_router_tc_rejoin {
                    if let Some(rec) = self.devices.get_mut(&annce.ieee_addr) {
                        if rec.link_key.is_some() {
                            rec.incoming_nwk_fc = 0;
                            rec.flags &= !(crate::host::DEV_FLAG_HAS_NWK_FC
                                | crate::host::DEV_FLAG_SENT_EXT_NONCE);
                            self.prev_nwk_incoming_fc.remove(&annce.ieee_addr);
                            self.rx_fc_dirty = true;
                        }
                    }
                    consume_entry = true;
                }
            }
            if consume_entry {
                self.pending_tc_rejoin_fc_reset.remove(&annce.ieee_addr);
            }
            true
        } else {
            if !is_direct_hop {
                let should_reset_fc = self
                    .pending_tc_rejoin_fc_reset
                    .get(&annce.ieee_addr)
                    .is_some_and(|e| {
                        e.allow_fc_reset
                            && e.authenticated_router_tc_rejoin
                            && now_us.saturating_sub(e.ts_us)
                                <= crate::host::PENDING_TC_REJOIN_FC_RESET_TTL_US
                    });
                if should_reset_fc {
                    if let Some(rec) = self.devices.get_mut(&annce.ieee_addr) {
                        if rec.link_key.is_some() {
                            rec.incoming_nwk_fc = 0;
                            rec.flags &= !(crate::host::DEV_FLAG_HAS_NWK_FC
                                | crate::host::DEV_FLAG_SENT_EXT_NONCE);
                            self.prev_nwk_incoming_fc.remove(&annce.ieee_addr);
                            self.rx_fc_dirty = true;
                        }
                    }
                    self.pending_tc_rejoin_fc_reset.remove(&annce.ieee_addr);
                }
            }
            if let Some(old_short) = self
                .ieee_to_short(annce.ieee_addr)
                .filter(|&s| s != annce.nwk_addr)
            {
                // (`05-3474-23` §2.4.3.1.11.2, §3.6.1.10.5): Allow NWK-authenticated
                // `Device_annce` to update `nwkAddressMap` and clean up `old_short` regardless
                // of `annce_has_tclk` or `permit_join_open` (while preserving `link_key`/FCs);
                // verified-TCLK non-displacement was already enforced by `validate_device_annce_update`.
                self.neighbors.remove(old_short);
                self.neighbor_link_costs.remove(&old_short);
                let old_sleepy = self.sleepy_neighbors.remove(&old_short);
                let old_timeout = self.end_device_timeouts.remove(&old_short).is_some();
                if old_sleepy {
                    cleared_sleepy = true;
                    child_state_changed = true;
                }
                if old_timeout {
                    child_state_changed = true;
                }
                if !is_direct_hop {
                    child_state_changed |= self.remove_end_device_child(annce.ieee_addr);
                    self.clear_aged_out_child(annce.ieee_addr);
                    self.pending_rejoin_sleepy.remove(&annce.ieee_addr);
                }
                if !self.remove_indirect_tx_and_sync_src_match(annce.ieee_addr) {
                    self.push_remove_rejoin_poll_aliases_immediate(annce.ieee_addr);
                }
                self.source_routes.invalidate_addr(old_short);
            }
            false
        };
        self.clear_pending_tunnel_retry(annce.ieee_addr);
        self.clear_pending_direct_followup(annce.ieee_addr);
        if !already_bound
            && !self.bind_short_to_ieee_with_eviction(annce.nwk_addr, annce.ieee_addr, true)
            && !(self.short_to_ieee.get(&annce.nwk_addr) == Some(&annce.ieee_addr)
                && self.ieee_to_short(annce.ieee_addr) == Some(annce.nwk_addr))
        {
            if child_state_changed {
                self.addr_table_dirty = true;
            }
            return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
        }
        {
            let dev_type = if annce.is_ffd() {
                self.pending_rejoin_sleepy.remove(&annce.ieee_addr);
                child_state_changed |= self.remove_end_device_child(annce.ieee_addr);
                if self.sleepy_neighbors.remove(&annce.nwk_addr) {
                    child_state_changed = true;
                    cleared_sleepy = true;
                }
                child_state_changed |= self.end_device_timeouts.remove(&annce.nwk_addr).is_some();
                DeviceType::Router
            } else {
                DeviceType::EndDevice
            };
            // Only populate 1-hop neighbor table when the Device_annce arrived
            // directly from the announcing device (not relayed by a router).
            if is_direct_hop {
                let effective_max = self.effective_max_end_device_children();
                // VENDOR-QUIRK(sengled): Re-admit known direct awake EndDevices (e.g.
                // mains-powered non-routing Sengled bulbs) on direct-hop Device_annce.
                #[cfg(feature = "vendor-quirks")]
                let can_admit_awake_direct_ed = {
                    let is_confirmed_router =
                        !self.passively_seeded_neighbors.contains(&annce.nwk_addr)
                            && self
                                .neighbors
                                .get(annce.nwk_addr)
                                .is_some_and(|n| n.device_type == DeviceType::Router);
                    let has_active_source_route = self
                        .source_routes
                        .get_relays(annce.nwk_addr)
                        .is_some_and(|r| !r.is_empty());
                    was_known_device
                        && annce.rx_on_when_idle()
                        && tc_rejoin_parent.is_none()
                        && effective_max > 0
                        && self.end_device_children.len() < usize::from(effective_max)
                        && !is_confirmed_router
                        && !has_active_source_route
                };
                #[cfg(not(feature = "vendor-quirks"))]
                let can_admit_awake_direct_ed = {
                    let _ = was_known_device;
                    false
                };
                if dev_type == DeviceType::EndDevice
                    && !self.end_device_children.contains(&annce.ieee_addr)
                    && (self.restore_pending_rejoin_sleepy_on_device_annce(annce.ieee_addr, now_us)
                        || (had_pending_tc_rejoin
                            && tc_rejoin_parent.is_none()
                            && effective_max > 0
                            && self.end_device_children.len() < usize::from(effective_max)
                            && self
                                .neighbors
                                .get(annce.nwk_addr)
                                .is_none_or(|n| n.device_type != DeviceType::Router)
                            && self.add_end_device_child(annce.ieee_addr))
                        || (can_admit_awake_direct_ed
                            && self.add_end_device_child(annce.ieee_addr)))
                {
                    self.child_keepalive_received.insert(annce.ieee_addr);
                    self.passively_seeded_neighbors.remove(&annce.nwk_addr);
                    child_state_changed = true;
                }
                let allow_neighbor = if dev_type == DeviceType::EndDevice {
                    self.end_device_children.contains(&annce.ieee_addr)
                } else {
                    true
                };
                if allow_neighbor {
                    let has_seeded_source_route = annce.is_ffd()
                        && self
                            .source_routes
                            .get_relays(annce.nwk_addr)
                            .is_some_and(|r| !r.is_empty());
                    if !has_seeded_source_route {
                        self.source_routes.remove(annce.nwk_addr);
                    }
                    let rx_on_when_idle = dev_type == DeviceType::Router || annce.rx_on_when_idle();
                    if self.set_neighbor_rx_on_when_idle(annce.nwk_addr, rx_on_when_idle) {
                        child_state_changed = true;
                        if rx_on_when_idle {
                            cleared_sleepy = true;
                        }
                    }
                    let outgoing_cost = if has_seeded_source_route { 0 } else { 1 };
                    self.upsert_neighbor(NeighborEntry {
                        short_addr: annce.nwk_addr,
                        ext_addr: Some(annce.ieee_addr),
                        device_type: dev_type,
                        incoming_cost,
                        outgoing_cost,
                        age: 0,
                        lqi,
                        last_seen_us: now_us,
                    });
                }
            } else if !annce.is_ffd()
                && tc_rejoin_parent.is_none()
                && (self.end_device_children.contains(&annce.ieee_addr)
                    || self
                        .neighbors
                        .get(annce.nwk_addr)
                        .is_some_and(|n| n.device_type == DeviceType::EndDevice))
            {
                if let Addr::Short(mac_hop) = mac_src {
                    if mac_hop != COORDINATOR_SHORT_ADDR
                        && mac_hop < 0xFFF8
                        && mac_hop != annce.nwk_addr
                        && self.short_to_ieee.get(&mac_hop) == Some(&auth_src_ieee)
                    {
                        self.handle_direct_child_roamed(mac_hop, annce.nwk_addr, annce.ieee_addr);
                        if self
                            .neighbors
                            .get(mac_hop)
                            .is_some_and(|n| n.outgoing_cost > 0)
                        {
                            self.seed_fallback_source_route_from_parent(
                                mac_hop,
                                annce.nwk_addr,
                                now_us,
                            );
                        }
                        child_state_changed = true;
                    }
                }
            }
            if cleared_sleepy {
                self.remove_indirect_tx_and_sync_src_match(annce.ieee_addr);
            }
        }
        if child_state_changed {
            self.addr_table_dirty = true;
        }
        Ok(Some((HostEvent::DeviceAnnounced(annce), None)))
    }

    /// Queue a rate-limited NWK `Network Status (0x0D Address Conflict)` broadcast to
    /// `NWK_BROADCAST_RX_ON_IDLE` (`0xFFFD`) per Zigbee PRO `05-3474-23` §3.6.1.11.
    #[cold]
    #[inline(never)]
    pub(in crate::host) fn maybe_enqueue_address_conflict_status(
        &mut self,
        conflicting_short: u16,
        now_us: u64,
    ) -> bool {
        if conflicting_short == COORDINATOR_SHORT_ADDR || conflicting_short >= 0xFFF8 {
            return false;
        }
        if now_us.saturating_sub(self.nwk_status_tx_window_start_us) >= 1_000_000 {
            self.nwk_status_tx_window_start_us = now_us;
            self.nwk_status_tx_window_count = 0;
        }
        if self.nwk_status_tx_window_count >= crate::host::NWK_STATUS_MAX_PER_SEC {
            return false;
        }
        let payload = build_network_status_cmd(&NetworkStatusCmd {
            status_code: NWK_STATUS_ADDRESS_CONFLICT,
            target_addr: Some(conflicting_short),
        });
        let enqueued = self.shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: NWK_BROADCAST_RX_ON_IDLE,
            is_nwk_command: true,
            radius: 30,
            payload,
        });
        if enqueued {
            self.nwk_status_tx_window_count += 1;
        }
        enqueued
    }

    #[cold]
    #[inline(never)]
    pub(super) fn handle_zdo_nwk_addr_req(
        &mut self,
        aps_payload: &[u8],
        rx_ctx: RxContext,
        now_us: u64,
        src_addr: u16,
        is_broadcast: bool,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        let req = NwkAddrReq::parse(aps_payload)?;
        let resolved = if req.ieee_addr == self.config.ext_addr {
            Some(COORDINATOR_SHORT_ADDR)
        } else {
            self.ieee_to_short(req.ieee_addr)
                .filter(|&s| {
                    self.neighbors
                        .get(s)
                        .is_some_and(|n| n.device_type == DeviceType::EndDevice)
                })
                .or_else(|| {
                    self.neighbors
                        .iter()
                        .find(|n| {
                            n.device_type == DeviceType::EndDevice
                                && n.ext_addr == Some(req.ieee_addr)
                        })
                        .map(|n| n.short_addr)
                })
        };
        if let Some(nwk_addr) = resolved {
            if req.request_type > 0x01 {
                if is_broadcast {
                    return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                }
                let replied = self.build_zdo_reply_spinel(
                    rx_ctx,
                    src_addr,
                    ZDO_NWK_ADDR_RSP,
                    now_us,
                    |_, buf| {
                        AddrRsp::encode_basic_into(
                            req.tsn,
                            ZDO_STATUS_INV_REQUESTTYPE,
                            req.ieee_addr,
                            nwk_addr,
                            buf,
                        )
                    },
                );
                return zdo_reply_result(replied, src_addr, ZDO_NWK_ADDR_REQ, req.tsn);
            }
            let replied = self.build_zdo_reply_spinel(
                rx_ctx,
                src_addr,
                ZDO_NWK_ADDR_RSP,
                now_us,
                |host, buf| {
                    if req.request_type == 0x01 {
                        let (num_assoc, page_buf, page_len) =
                            host.collect_assoc_dev_page(nwk_addr, req.start_index);
                        AddrRsp::encode_extended_into(
                            req.tsn,
                            ZDO_STATUS_SUCCESS,
                            req.ieee_addr,
                            nwk_addr,
                            num_assoc,
                            req.start_index,
                            &page_buf[..page_len],
                            buf,
                        )
                    } else {
                        AddrRsp::encode_basic_into(
                            req.tsn,
                            ZDO_STATUS_SUCCESS,
                            req.ieee_addr,
                            nwk_addr,
                            buf,
                        )
                    }
                },
            );
            return zdo_reply_result(replied, src_addr, ZDO_NWK_ADDR_REQ, req.tsn);
        } else if !is_broadcast {
            let replied = self.build_zdo_reply_spinel(
                rx_ctx,
                src_addr,
                ZDO_NWK_ADDR_RSP,
                now_us,
                |_, buf| {
                    AddrRsp::encode_basic_into(
                        req.tsn,
                        ZDO_STATUS_DEVICE_NOT_FOUND,
                        req.ieee_addr,
                        0xFFFF,
                        buf,
                    )
                },
            );
            return zdo_reply_result(replied, src_addr, ZDO_NWK_ADDR_REQ, req.tsn);
        }
        Ok(None)
    }

    #[cold]
    #[inline(never)]
    pub(super) fn handle_zdo_ieee_addr_req(
        &mut self,
        aps_payload: &[u8],
        rx_ctx: RxContext,
        now_us: u64,
        src_addr: u16,
        is_broadcast: bool,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        let req = IeeeAddrReq::parse(aps_payload)?;
        let resolved = if req.nwk_addr_of_interest == COORDINATOR_SHORT_ADDR {
            Some(self.config.ext_addr)
        } else {
            self.neighbors
                .get(req.nwk_addr_of_interest)
                .filter(|n| n.device_type == DeviceType::EndDevice)
                .and_then(|n| {
                    n.ext_addr
                        .or_else(|| self.short_to_ieee.get(&req.nwk_addr_of_interest).copied())
                })
        };
        if let Some(ieee_addr) = resolved {
            if req.request_type > 0x01 {
                if is_broadcast {
                    return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                }
                let replied = self.build_zdo_reply_spinel(
                    rx_ctx,
                    src_addr,
                    ZDO_IEEE_ADDR_RSP,
                    now_us,
                    |_host, buf| {
                        AddrRsp::encode_basic_into(
                            req.tsn,
                            ZDO_STATUS_INV_REQUESTTYPE,
                            ieee_addr,
                            req.nwk_addr_of_interest,
                            buf,
                        )
                    },
                );
                return zdo_reply_result(replied, src_addr, ZDO_IEEE_ADDR_REQ, req.tsn);
            }
            let replied = self.build_zdo_reply_spinel(
                rx_ctx,
                src_addr,
                ZDO_IEEE_ADDR_RSP,
                now_us,
                |host, buf| {
                    if req.request_type == 0x01 {
                        let (num_assoc, page_buf, page_len) =
                            host.collect_assoc_dev_page(req.nwk_addr_of_interest, req.start_index);
                        AddrRsp::encode_extended_into(
                            req.tsn,
                            ZDO_STATUS_SUCCESS,
                            ieee_addr,
                            req.nwk_addr_of_interest,
                            num_assoc,
                            req.start_index,
                            &page_buf[..page_len],
                            buf,
                        )
                    } else {
                        AddrRsp::encode_basic_into(
                            req.tsn,
                            ZDO_STATUS_SUCCESS,
                            ieee_addr,
                            req.nwk_addr_of_interest,
                            buf,
                        )
                    }
                },
            );
            return zdo_reply_result(replied, src_addr, ZDO_IEEE_ADDR_REQ, req.tsn);
        } else if !is_broadcast {
            let replied = self.build_zdo_reply_spinel(
                rx_ctx,
                src_addr,
                ZDO_IEEE_ADDR_RSP,
                now_us,
                |_, buf| {
                    AddrRsp::encode_basic_into(
                        req.tsn,
                        ZDO_STATUS_DEVICE_NOT_FOUND,
                        u64::MAX,
                        req.nwk_addr_of_interest,
                        buf,
                    )
                },
            );
            return zdo_reply_result(replied, src_addr, ZDO_IEEE_ADDR_REQ, req.tsn);
        }
        Ok(None)
    }

    #[cold]
    #[inline(never)]
    pub(super) fn handle_zdo_parent_annce(
        &mut self,
        aps_payload: &[u8],
        rx_ctx: RxContext,
        now_us: u64,
        src_addr: u16,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        if !rx_ctx.mac_src_ok || src_addr == COORDINATOR_SHORT_ADDR || src_addr >= 0xFFF8 {
            return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
        }
        let (tsn, _count, child_bytes) = parse_parent_annce_header(aps_payload)?;
        let mut chunk_buf = [0u64; 7];
        let max_chunk = (self.max_unicast_payload_len(src_addr).saturating_sub(3) / 8)
            .clamp(1, chunk_buf.len());
        let mut chunk_len = 0usize;
        let mut any_replied = false;
        let mut child_state_changed = false;
        let mut seen_ieees = [0u64; (crate::host::APS_FRAG_MAX_PAYLOAD - 2) / 8];
        let mut seen_len = 0usize;
        for chunk in child_bytes.as_chunks::<8>().0 {
            let child_ieee = u64::from_le_bytes(*chunk);
            if seen_ieees[..seen_len].contains(&child_ieee) {
                continue;
            }
            if seen_len < seen_ieees.len() {
                seen_ieees[seen_len] = child_ieee;
                seen_len += 1;
            }
            if !self.end_device_children.contains(&child_ieee) {
                continue;
            }
            let active_in_neighbors = self
                .ieee_to_short(child_ieee)
                .and_then(|s| self.neighbors.get(s))
                .is_some_and(|n| n.device_type == DeviceType::EndDevice)
                || self.neighbors.iter().any(|n| {
                    n.device_type == DeviceType::EndDevice && n.ext_addr == Some(child_ieee)
                });
            if active_in_neighbors && self.child_keepalive_received.contains(&child_ieee) {
                // Active child of coordinator: keep coordinator state intact and notify
                // announcing router via Parent_annce_rsp (chunked <= 7 IEEEs per frame).
                chunk_buf[chunk_len] = child_ieee;
                chunk_len += 1;
                if chunk_len == max_chunk {
                    if self.build_zdo_reply_spinel(
                        rx_ctx,
                        src_addr,
                        ZDO_PARENT_ANNCE_RSP,
                        now_us,
                        |_, buf| {
                            ParentAnnceRsp::encode_slice_into(
                                tsn,
                                ZDO_STATUS_SUCCESS,
                                &chunk_buf[..chunk_len],
                                buf,
                            )
                        },
                    ) {
                        any_replied = true;
                    }
                    chunk_len = 0;
                }
            } else {
                // Stale child (no keepalive or absent from neighbor table): evict full
                // direct-child state (including neighbors/link_costs/source_routes) and
                // omit from response.
                let short = self
                    .ieee_to_short(child_ieee)
                    .or_else(|| {
                        self.neighbors
                            .iter()
                            .find(|n| {
                                n.device_type == DeviceType::EndDevice
                                    && n.ext_addr == Some(child_ieee)
                            })
                            .map(|n| n.short_addr)
                    })
                    .unwrap_or(0xFFFF);
                self.handle_direct_child_roamed(src_addr, short, child_ieee);
                child_state_changed = true;
            }
        }
        if child_state_changed {
            self.addr_table_dirty = true;
        }
        if chunk_len > 0
            && self.build_zdo_reply_spinel(
                rx_ctx,
                src_addr,
                ZDO_PARENT_ANNCE_RSP,
                now_us,
                |_, buf| {
                    ParentAnnceRsp::encode_slice_into(
                        tsn,
                        ZDO_STATUS_SUCCESS,
                        &chunk_buf[..chunk_len],
                        buf,
                    )
                },
            )
        {
            any_replied = true;
        }
        zdo_reply_result(any_replied, src_addr, ZDO_PARENT_ANNCE, tsn)
    }

    #[cold]
    #[inline(never)]
    pub(super) fn handle_zdo_system_server_discovery_req(
        &mut self,
        aps_payload: &[u8],
        rx_ctx: RxContext,
        now_us: u64,
        src_addr: u16,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        if aps_payload.len() < 3 {
            return Err(HostError::ApsZcl(ApsZclError::TooShort));
        }
        let tsn = aps_payload[0];
        let req_mask = u16::from_le_bytes([aps_payload[1], aps_payload[2]]);
        // Primary Trust Center (bit 0 = 0x0001) | Network Manager (bit 6 = 0x0040).
        let matched = req_mask & 0x0041;
        if matched == 0 {
            return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
        }
        let matched_bytes = matched.to_le_bytes();
        let replied = self.build_zdo_reply_spinel(rx_ctx, src_addr, 0x8015, now_us, |_, buf| {
            if buf.len() < 4 {
                return Err(ApsZclError::BufferTooSmall);
            }
            buf[0] = tsn;
            buf[1] = ZDO_STATUS_SUCCESS;
            buf[2] = matched_bytes[0];
            buf[3] = matched_bytes[1];
            Ok(4)
        });
        zdo_reply_result(replied, src_addr, 0x0015, tsn)
    }
}

#[cfg(all(test, feature = "radio-spinel"))]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn valid_input() -> DeviceAnnceValidationInput {
        DeviceAnnceValidationInput {
            annce_nwk_addr: 0x1234,
            annce_ieee_addr: 0x0015_8D00_0102_0304,
            annce_is_ffd: false,
            coordinator_ext_addr: 0x0012_4B00_0000_0001,
            nwk_src_addr: 0x1234,
            nwk_src_ieee: Some(0x0015_8D00_0102_0304),
            auth_src_ieee: 0x0015_8D00_0102_0304,
            is_direct_hop: true,
            existing_short_owner: None,
            existing_short_owner_has_tclk: false,
            is_permit_join_open: false,
            has_tc_rejoin_parent: false,
            is_direct_end_device_child: false,
        }
    }

    #[test]
    fn validate_device_annce_update_pure_cases() {
        assert_eq!(
            validate_device_annce_update(valid_input()),
            DeviceAnnceDecision::Accept
        );

        let mut bad_addr = valid_input();
        bad_addr.annce_nwk_addr = COORDINATOR_SHORT_ADDR;
        assert_eq!(
            validate_device_annce_update(bad_addr),
            DeviceAnnceDecision::IgnoreInvalidAddress
        );

        let mut bad_origin = valid_input();
        bad_origin.nwk_src_addr = 0x5678;
        assert_eq!(
            validate_device_annce_update(bad_origin),
            DeviceAnnceDecision::IgnoreOriginMismatch
        );

        let mut bad_direct_ieee = valid_input();
        bad_direct_ieee.auth_src_ieee = 0x0015_8D00_9999_9999;
        assert_eq!(
            validate_device_annce_update(bad_direct_ieee),
            DeviceAnnceDecision::IgnoreOriginMismatch
        );

        // Verified-TCLK non-displacement even when permit_join is open.
        let mut displaces_tclk = valid_input();
        displaces_tclk.existing_short_owner = Some(0x0015_8D00_AAAA_BBBB);
        displaces_tclk.existing_short_owner_has_tclk = true;
        displaces_tclk.is_permit_join_open = true;
        assert_eq!(
            validate_device_annce_update(displaces_tclk),
            DeviceAnnceDecision::IgnoreDisplacesVerifiedTclk
        );

        // Unverified owner cannot be displaced while permit_join is closed without TC rejoin.
        let mut displaces_closed = valid_input();
        displaces_closed.existing_short_owner = Some(0x0015_8D00_AAAA_BBBB);
        displaces_closed.existing_short_owner_has_tclk = false;
        displaces_closed.is_permit_join_open = false;
        displaces_closed.has_tc_rejoin_parent = false;
        assert_eq!(
            validate_device_annce_update(displaces_closed),
            DeviceAnnceDecision::IgnoreDisplacesBoundWhileClosed
        );

        // Allowed when TC rejoin parent authorized the short reassignment.
        displaces_closed.has_tc_rejoin_parent = true;
        assert_eq!(
            validate_device_annce_update(displaces_closed),
            DeviceAnnceDecision::Accept
        );

        // Relayed FFD Device_annce cannot overwrite a direct end-device child.
        let mut relayed_ffd = valid_input();
        relayed_ffd.is_direct_hop = false;
        relayed_ffd.annce_is_ffd = true;
        relayed_ffd.is_direct_end_device_child = true;
        assert_eq!(
            validate_device_annce_update(relayed_ffd),
            DeviceAnnceDecision::IgnoreRelayedFfdForDirectChild
        );
    }

    const TEST_PAN_ID: u16 = 0x1A62;
    const TEST_COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
    const TEST_NWK_KEY: [u8; 16] = [
        0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C,
        0x0D,
    ];

    fn build_device_annce_spinel_rx(
        nwk_src: u16,
        auth_src_ieee: u64,
        annce: DeviceAnnce,
        nwk_seq: u8,
        frame_counter: u32,
    ) -> Vec<u8> {
        use crate::aps_zcl::{ApsDeliveryMode, ApsHeader, ZDO_DEVICE_ANNCE};
        use crate::nwk::{
            encrypt_nwk_frame, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
            NWK_BROADCAST_RX_ON_IDLE,
        };
        use ieee802154_core::frame::{
            build_frame, AddrMode, FrameBuilder, FrameControl, FrameVersion, MAX_PSDU_LEN,
        };
        use ieee802154_core::spinel::{
            encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
        };

        let mut aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, nwk_seq, false).encode();
        aps.extend_from_slice(&annce.encode());

        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: NWK_BROADCAST_RX_ON_IDLE,
            src_addr: nwk_src,
            radius: 10,
            seq_num: nwk_seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(frame_counter, auth_src_ieee, 0);
        let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &aps, &TEST_NWK_KEY).unwrap();

        let mac_builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(nwk_seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(crate::host::MAC_BROADCAST_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(nwk_src),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();

        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let mut raw = vec![0u8; psdu_len + 16];
        let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
        raw.truncate(sp_len);
        raw
    }

    fn extract_address_conflict_targets(frames: &[Vec<u8>]) -> Vec<u16> {
        use crate::nwk::{decrypt_nwk_frame, parse_network_status_cmd, NwkFrameType};
        use ieee802154_core::frame::parse_frame;
        use ieee802154_core::spinel::{decode_spinel_frame, SpinelProp};

        let mut targets = Vec::new();
        for raw in frames {
            let Ok(sp) = decode_spinel_frame(raw) else {
                continue;
            };
            if sp.prop != Some(SpinelProp::StreamRaw) {
                continue;
            }
            let Ok(mac) = parse_frame(sp.payload) else {
                continue;
            };
            let Ok(nwk) = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(TEST_COORD_IEEE))
            else {
                continue;
            };
            if nwk.header.frame_ctrl.frame_type != NwkFrameType::Command
                || nwk.header.dst_addr != NWK_BROADCAST_RX_ON_IDLE
                || nwk.header.src_addr != COORDINATOR_SHORT_ADDR
            {
                continue;
            }
            if let Ok(status) = parse_network_status_cmd(&nwk.payload) {
                if status.status_code == NWK_STATUS_ADDRESS_CONFLICT {
                    if let Some(target) = status.target_addr {
                        targets.push(target);
                    }
                }
            }
        }
        targets
    }

    #[test]
    fn device_annce_collision_emits_nwk_address_conflict_and_preserves_verified_tclk() {
        use crate::host::ZigbeeHostConfig;

        let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, TEST_COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let shared_short = 0x4444u16;
        let owner_a_ieee = 0x0015_8D00_AAAA_0001u64;
        let collider_b_ieee = 0x0015_8D00_BBBB_0002u64;
        let verified_tclk = [0x42u8; 16];

        // Owner A holds `shared_short` with a verified TCLK.
        host.import_backup_device(shared_short, owner_a_ieee, Some(verified_tclk));
        // Even with Permit-Join open, A's verified TCLK binding must remain protected.
        host.permit_join(60, 1_000_000);

        let rx = build_device_annce_spinel_rx(
            shared_short,
            collider_b_ieee,
            DeviceAnnce {
                tsn: 1,
                nwk_addr: shared_short,
                ieee_addr: collider_b_ieee,
                capability: 0b0000_1110,
            },
            1,
            1,
        );
        let ev = host.handle_spinel_rx(&rx, 1_000_000).unwrap();
        assert_eq!(
            ev,
            HostEvent::IgnoredMacFrame(FrameType::Data),
            "colliding Device_annce must not displace verified-TCLK owner"
        );
        assert_eq!(
            host.short_to_ieee(shared_short),
            Some(owner_a_ieee),
            "verified-TCLK short->IEEE binding must remain intact"
        );
        assert_eq!(
            host.ieee_to_short(owner_a_ieee),
            Some(shared_short),
            "verified-TCLK IEEE->short binding must remain intact"
        );

        let tx = host.tick(1_000_000);
        assert_eq!(
            extract_address_conflict_targets(&tx),
            vec![shared_short],
            "genuine short-address collision must broadcast NWK Network Status (0x0D) to 0xFFFD"
        );
    }

    #[test]
    fn device_annce_collision_emits_conflict_while_closed_and_when_open_without_tclk() {
        use crate::host::ZigbeeHostConfig;

        let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, TEST_COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // Case 1: Permit-Join closed, unverified owner -> preserved AND conflict broadcast emitted.
        let closed_short = 0x5555u16;
        let owner_a = 0x0015_8D00_AAAA_0010u64;
        let collider_b = 0x0015_8D00_BBBB_0020u64;
        host.import_backup_device(closed_short, owner_a, None);

        let rx_closed = build_device_annce_spinel_rx(
            closed_short,
            collider_b,
            DeviceAnnce {
                tsn: 2,
                nwk_addr: closed_short,
                ieee_addr: collider_b,
                capability: 0b0000_1110,
            },
            2,
            1,
        );
        let ev_closed = host.handle_spinel_rx(&rx_closed, 2_000_000).unwrap();
        assert_eq!(ev_closed, HostEvent::IgnoredMacFrame(FrameType::Data));
        assert_eq!(host.short_to_ieee(closed_short), Some(owner_a));
        let tx_closed = host.tick(2_000_000);
        assert_eq!(
            extract_address_conflict_targets(&tx_closed),
            vec![closed_short]
        );

        // Case 2: Permit-Join open, unverified owner -> Device_annce accepted AND conflict broadcast emitted.
        let open_short = 0x6666u16;
        let owner_c = 0x0015_8D00_CCCC_0030u64;
        let collider_d = 0x0015_8D00_DDDD_0040u64;
        host.import_backup_device(open_short, owner_c, None);
        host.permit_join(60, 4_000_000);

        let annce_d = DeviceAnnce {
            tsn: 3,
            nwk_addr: open_short,
            ieee_addr: collider_d,
            capability: 0b0000_1110,
        };
        let rx_open = build_device_annce_spinel_rx(open_short, collider_d, annce_d, 3, 1);
        let ev_open = host.handle_spinel_rx(&rx_open, 4_000_000).unwrap();
        assert_eq!(ev_open, HostEvent::DeviceAnnounced(annce_d));
        let tx_open = host.tick(4_000_000);
        assert_eq!(extract_address_conflict_targets(&tx_open), vec![open_short]);

        // Case 3: Spoofed origin (nwk_src != annce.nwk_addr) must NOT emit conflict.
        let rx_spoof = build_device_annce_spinel_rx(
            0x7777,
            collider_b,
            DeviceAnnce {
                tsn: 4,
                nwk_addr: closed_short,
                ieee_addr: collider_b,
                capability: 0b0000_1110,
            },
            4,
            2,
        );
        let ev_spoof = host.handle_spinel_rx(&rx_spoof, 6_000_000).unwrap();
        assert_eq!(ev_spoof, HostEvent::IgnoredMacFrame(FrameType::Data));
        let tx_spoof = host.tick(6_000_000);
        assert!(extract_address_conflict_targets(&tx_spoof).is_empty());

        // Case 4: Same IEEE re-announcing its own short address must NOT emit conflict.
        let rx_same = build_device_annce_spinel_rx(
            closed_short,
            owner_a,
            DeviceAnnce {
                tsn: 5,
                nwk_addr: closed_short,
                ieee_addr: owner_a,
                capability: 0b0000_1110,
            },
            5,
            1,
        );
        let _ = host.handle_spinel_rx(&rx_same, 8_000_000).unwrap();
        let tx_same = host.tick(8_000_000);
        assert!(extract_address_conflict_targets(&tx_same).is_empty());
    }

    #[test]
    fn device_annce_address_conflict_broadcast_is_rate_limited() {
        use crate::host::ZigbeeHostConfig;

        let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, TEST_COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let shared_short = 0x4321u16;
        let owner_a = 0x0015_8D00_AAAA_1111u64;
        let collider_b = 0x0015_8D00_BBBB_2222u64;
        host.import_backup_device(shared_short, owner_a, Some([0x77u8; 16]));

        let base_us = 10_000_000u64;
        let max_per_sec = usize::from(crate::host::NWK_STATUS_MAX_PER_SEC);
        let mut emitted_within_window = 0usize;
        for i in 0..(max_per_sec + 3) {
            let seq = (i as u8).wrapping_add(10);
            let fc = (i as u32) + 1;
            let now_us = base_us + (i as u64) * 50_000; // all within 1 s window
            let rx = build_device_annce_spinel_rx(
                shared_short,
                collider_b,
                DeviceAnnce {
                    tsn: seq,
                    nwk_addr: shared_short,
                    ieee_addr: collider_b,
                    capability: 0b0000_1110,
                },
                seq,
                fc,
            );
            let _ = host.handle_spinel_rx(&rx, now_us).unwrap();
            let tx = host.tick(now_us);
            emitted_within_window += extract_address_conflict_targets(&tx).len();
        }
        assert!(
            emitted_within_window > 0 && emitted_within_window <= max_per_sec,
            "address-conflict broadcasts must be rate-limited to <= {max_per_sec}/sec, got {emitted_within_window}"
        );
        assert_eq!(host.short_to_ieee(shared_short), Some(owner_a));
    }

    fn build_relayed_device_annce_spinel_rx(
        mac_src: u16,
        nwk_src: u16,
        nwk_src_ieee: Option<u64>,
        auth_src_ieee: u64,
        annce: DeviceAnnce,
        nwk_seq: u8,
        frame_counter: u32,
    ) -> Vec<u8> {
        use crate::aps_zcl::{ApsDeliveryMode, ApsHeader, ZDO_DEVICE_ANNCE};
        use crate::nwk::{
            encrypt_nwk_frame, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
            NWK_BROADCAST_RX_ON_IDLE,
        };
        use ieee802154_core::frame::{
            build_frame, AddrMode, FrameBuilder, FrameControl, FrameVersion, MAX_PSDU_LEN,
        };
        use ieee802154_core::spinel::{
            encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
        };

        let mut aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, nwk_seq, false).encode();
        aps.extend_from_slice(&annce.encode());

        let mut fc = NwkFrameControl::data_secured();
        fc.src_ieee = nwk_src_ieee.is_some();
        let nwk_hdr = NwkHeader {
            frame_ctrl: fc,
            dst_addr: NWK_BROADCAST_RX_ON_IDLE,
            src_addr: nwk_src,
            radius: 10,
            seq_num: nwk_seq,
            dst_ieee: None,
            src_ieee: nwk_src_ieee,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(frame_counter, auth_src_ieee, 0);
        let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &aps, &TEST_NWK_KEY).unwrap();

        let mac_builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(nwk_seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(crate::host::MAC_BROADCAST_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();

        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let mut raw = vec![0u8; psdu_len + 16];
        let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
        raw.truncate(sp_len);
        raw
    }

    #[test]
    fn flooded_device_annce_does_not_overwrite_existing_one_hop_source_route() {
        use crate::host::ZigbeeHostConfig;

        let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, TEST_COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let router_a = 0x1001u16;
        let router_a_ieee = 0x0015_8D00_0001_1001u64;
        let router_b = 0x1002u16;
        let router_b_ieee = 0x0015_8D00_0001_1002u64;
        let leaf = 0x2001u16;
        let leaf_ieee = 0x0015_8D00_0002_2001u64;

        host.import_backup_device(router_a, router_a_ieee, None);
        host.import_backup_device(router_b, router_b_ieee, None);
        host.import_backup_device(leaf, leaf_ieee, None);
        host.upsert_neighbor(NeighborEntry {
            short_addr: router_b,
            ext_addr: Some(router_b_ieee),
            device_type: DeviceType::Router,
            incoming_cost: 1,
            outgoing_cost: 1,
            age: 0,
            lqi: 200,
            last_seen_us: 1_000,
        });
        host.source_routes.insert_slice(leaf, &[router_a], 1_000);

        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: leaf,
            ieee_addr: leaf_ieee,
            capability: 0b0000_1110,
        };
        let rx = build_relayed_device_annce_spinel_rx(
            router_b,
            leaf,
            Some(leaf_ieee),
            router_b_ieee,
            annce,
            1,
            1,
        );
        let ev = host.handle_spinel_rx(&rx, 2_000_000).unwrap();
        assert_eq!(ev, HostEvent::DeviceAnnounced(annce));
        assert_eq!(
            host.source_routes.get_relays(leaf),
            Some(&[router_a][..]),
            "flooded Device_annce rebroadcast by Router B must not overwrite valid 1-hop source route [Router A]"
        );
    }

    #[test]
    fn relayed_device_annce_roamed_child_fallback_route_requires_outgoing_cost() {
        use crate::host::ZigbeeHostConfig;

        let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, TEST_COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // Case 1: relaying router has outgoing_cost == 0 (not proven 1-hop reachable) ->
        // roamed child state is still evicted, but no fallback source route is seeded.
        let rtr_unproven = 0x3001u16;
        let rtr_unproven_ieee = 0x0015_8D00_0003_3001u64;
        let sed_a = 0x3010u16;
        let sed_a_ieee = 0x0015_8D00_0003_3010u64;
        host.import_backup_device(rtr_unproven, rtr_unproven_ieee, None);
        host.import_backup_device(sed_a, sed_a_ieee, None);
        assert!(host.mark_backup_end_device(sed_a, false));

        let annce_a = DeviceAnnce {
            tsn: 1,
            nwk_addr: sed_a,
            ieee_addr: sed_a_ieee,
            capability: 0x80,
        };
        let rx_a = build_relayed_device_annce_spinel_rx(
            rtr_unproven,
            sed_a,
            Some(sed_a_ieee),
            rtr_unproven_ieee,
            annce_a,
            1,
            1,
        );
        let ev_a = host.handle_spinel_rx(&rx_a, 1_000_000).unwrap();
        assert_eq!(ev_a, HostEvent::DeviceAnnounced(annce_a));
        assert!(
            host.neighbors.get(sed_a).is_none(),
            "roamed direct end-device child must still be evicted from neighbors"
        );
        assert_eq!(
            host.source_routes.get_relays(sed_a),
            None,
            "fallback source route must not be seeded when mac_hop lacks outgoing_cost > 0"
        );

        // Case 2: relaying router has outgoing_cost > 0 -> roamed child evicted AND
        // fallback source route via mac_hop is seeded.
        let rtr_proven = 0x3002u16;
        let rtr_proven_ieee = 0x0015_8D00_0003_3002u64;
        let sed_b = 0x3020u16;
        let sed_b_ieee = 0x0015_8D00_0003_3020u64;
        host.import_backup_device(rtr_proven, rtr_proven_ieee, None);
        host.import_backup_device(sed_b, sed_b_ieee, None);
        assert!(host.mark_backup_end_device(sed_b, false));
        host.upsert_neighbor(NeighborEntry {
            short_addr: rtr_proven,
            ext_addr: Some(rtr_proven_ieee),
            device_type: DeviceType::Router,
            incoming_cost: 1,
            outgoing_cost: 1,
            age: 0,
            lqi: 210,
            last_seen_us: 1_000_000,
        });

        let annce_b = DeviceAnnce {
            tsn: 2,
            nwk_addr: sed_b,
            ieee_addr: sed_b_ieee,
            capability: 0x80,
        };
        let rx_b = build_relayed_device_annce_spinel_rx(
            rtr_proven,
            sed_b,
            Some(sed_b_ieee),
            rtr_proven_ieee,
            annce_b,
            2,
            1,
        );
        let ev_b = host.handle_spinel_rx(&rx_b, 2_000_000).unwrap();
        assert_eq!(ev_b, HostEvent::DeviceAnnounced(annce_b));
        assert!(host.neighbors.get(sed_b).is_none());
        assert_eq!(
            host.source_routes.get_relays(sed_b),
            Some(&[rtr_proven][..]),
            "fallback source route should be seeded when mac_hop has outgoing_cost > 0"
        );
    }
}
