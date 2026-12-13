//! ZDO Device & Service Discovery (`05-3474-23` §2.4.3.1):
//! `Device_annce`, `NWK_addr`, `IEEE_addr`, `Parent_annce`, and `System_Server_Discovery`.

use ieee802154_core::frame::{Addr, FrameType};

use crate::aps_zcl::{
    parse_parent_annce_header, AddrRsp, ApsZclError, DeviceAnnce, IeeeAddrReq, NwkAddrReq,
    ParentAnnceRsp, ZDO_IEEE_ADDR_REQ, ZDO_IEEE_ADDR_RSP, ZDO_NWK_ADDR_REQ, ZDO_NWK_ADDR_RSP,
    ZDO_PARENT_ANNCE, ZDO_PARENT_ANNCE_RSP, ZDO_STATUS_DEVICE_NOT_FOUND,
    ZDO_STATUS_INV_REQUESTTYPE, ZDO_STATUS_SUCCESS,
};
use crate::host::{
    HostError, HostEvent, RxApsMeta, RxContext, ZigbeeHost, COORDINATOR_SHORT_ADDR,
};
use crate::nwk::{DeviceType, NeighborEntry, NwkHeader};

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
/// `S11-2`, `NN10-1`).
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
/// coordinator address/neighbor state (`05-3474-23` §2.4.3.1.11.2, `S11-2`, `NN10-1`).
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
        let is_direct_hop = mac_src == Addr::Short(annce.nwk_addr)
            || mac_src == Addr::Extended(annce.ieee_addr);
        let tc_rejoin_parent = self
            .pending_tc_rejoin_fc_reset
            .get(&annce.ieee_addr)
            .filter(|e| {
                now_us.saturating_sub(e.ts_us)
                    <= crate::host::PENDING_TC_REJOIN_FC_RESET_TTL_US
            })
            .and_then(|e| e.tc_rejoin_new_short)
            .filter(|&(new_short, _)| new_short == annce.nwk_addr)
            .map(|(_, parent_short)| parent_short);
        let existing_short_owner = self.short_to_ieee.get(&annce.nwk_addr).copied();
        let existing_short_owner_has_tclk = existing_short_owner.is_some_and(|e| {
            self.devices
                .get(&e)
                .and_then(|r| r.link_key.as_ref())
                .is_some()
        });
        if validate_device_annce_update(DeviceAnnceValidationInput {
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
            is_direct_end_device_child: self
                .end_device_children
                .contains(&annce.ieee_addr),
        }) != DeviceAnnceDecision::Accept
        {
            return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
        }
        let mut child_state_changed = false;
        let mut cleared_sleepy = false;
        if let Some(parent_short) = tc_rejoin_parent {
            self.handle_direct_child_roamed(parent_short, annce.nwk_addr, annce.ieee_addr);
            if !self.bind_short_to_ieee_with_eviction(
                annce.nwk_addr,
                annce.ieee_addr,
                true,
            ) {
                return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
            }
            self.seed_fallback_source_route_from_parent(
                parent_short,
                annce.nwk_addr,
                now_us,
            );
            if let Some(entry) = self.pending_tc_rejoin_fc_reset.get_mut(&annce.ieee_addr) {
                entry.tc_rejoin_new_short = None;
            }
            if is_direct_hop {
                self.pending_tc_rejoin_fc_reset.remove(&annce.ieee_addr);
            }
        } else if let Some(old_short) = self
            .ieee_to_short(annce.ieee_addr)
            .filter(|&s| s != annce.nwk_addr)
        {
            // NN10-1 (`05-3474-23` §2.4.3.1.11.2, §3.6.1.10.5): Allow NWK-authenticated
            // `Device_annce` to update `nwkAddressMap` and clean up `old_short` regardless
            // of `annce_has_tclk` or `permit_join_open` (while preserving `link_key`/FCs),
            // provided it does not displace another verified-TCLK device holding `nwk_addr`.
            let displaces_verified_tclk = self
                .short_to_ieee
                .get(&annce.nwk_addr)
                .copied()
                .is_some_and(|existing_ieee| {
                    existing_ieee != annce.ieee_addr
                        && self
                            .devices
                            .get(&existing_ieee)
                            .and_then(|r| r.link_key)
                            .is_some()
                });
            if displaces_verified_tclk {
                return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
            }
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
        self.clear_pending_tunnel_retry(annce.ieee_addr);
        let displaces_verified_tclk = self
            .short_to_ieee
            .get(&annce.nwk_addr)
            .copied()
            .is_some_and(|existing_ieee| {
                existing_ieee != annce.ieee_addr
                    && self
                        .devices
                        .get(&existing_ieee)
                        .and_then(|r| r.link_key)
                        .is_some()
            });
        let bound = (!displaces_verified_tclk
            && self.bind_short_to_ieee_with_eviction(
                annce.nwk_addr,
                annce.ieee_addr,
                true,
            ))
            || (self.short_to_ieee.get(&annce.nwk_addr) == Some(&annce.ieee_addr)
                && self.ieee_to_short(annce.ieee_addr) == Some(annce.nwk_addr));
        if !bound {
            if child_state_changed {
                self.addr_table_dirty = true;
            }
            return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
        }
        if bound {
            let dev_type = if annce.is_ffd() {
                self.pending_rejoin_sleepy.remove(&annce.ieee_addr);
                child_state_changed |= self.remove_end_device_child(annce.ieee_addr);
                if self.sleepy_neighbors.remove(&annce.nwk_addr) {
                    child_state_changed = true;
                    cleared_sleepy = true;
                }
                child_state_changed |=
                    self.end_device_timeouts.remove(&annce.nwk_addr).is_some();
                DeviceType::Router
            } else {
                DeviceType::EndDevice
            };
            // Only populate 1-hop neighbor table when the Device_annce arrived
            // directly from the announcing device (not relayed by a router).
            if is_direct_hop {
                if dev_type == DeviceType::EndDevice
                    && !self.end_device_children.contains(&annce.ieee_addr)
                    && (self.restore_pending_rejoin_sleepy_on_device_annce(
                        annce.ieee_addr,
                        now_us,
                    ) || (had_pending_tc_rejoin
                        && tc_rejoin_parent.is_none()
                        && self.config.max_end_device_children > 0
                        && self.end_device_children.len()
                            < usize::from(self.config.max_end_device_children)
                        && self
                            .neighbors
                            .get(annce.nwk_addr)
                            .is_none_or(|n| n.device_type != DeviceType::Router)
                        && self.add_end_device_child(annce.ieee_addr)))
                {
                    self.child_keepalive_received.insert(annce.ieee_addr);
                    child_state_changed = true;
                }
                let allow_neighbor = if dev_type == DeviceType::EndDevice {
                    self.end_device_children.contains(&annce.ieee_addr)
                } else {
                    true
                };
                if allow_neighbor {
                    let has_seeded_source_route = annce.is_ffd()
                        && self.source_routes.get_relays(annce.nwk_addr).is_some();
                    if !has_seeded_source_route {
                        self.source_routes.remove(annce.nwk_addr);
                    }
                    let rx_on_when_idle =
                        dev_type == DeviceType::Router || annce.rx_on_when_idle();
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
                        self.handle_direct_child_roamed(
                            mac_hop,
                            annce.nwk_addr,
                            annce.ieee_addr,
                        );
                        self.seed_fallback_source_route_from_parent(
                            mac_hop,
                            annce.nwk_addr,
                            now_us,
                        );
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
        return Ok(Some((HostEvent::DeviceAnnounced(annce), None)));
    }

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
                let replied = self.build_zdo_reply_spinel(rx_ctx, 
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
                return Ok(Some((
                    if replied {
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: ZDO_NWK_ADDR_REQ,
                            tsn: req.tsn,
                        }
                    } else {
                        HostEvent::IgnoredMacFrame(FrameType::Data)
                    },
                    None,
                )));
            }
            let replied = self.build_zdo_reply_spinel(rx_ctx, 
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
            return Ok(Some((
                if replied {
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_NWK_ADDR_REQ,
                        tsn: req.tsn,
                    }
                } else {
                    HostEvent::IgnoredMacFrame(FrameType::Data)
                },
                None,
            )));
        } else if !is_broadcast {
            let replied = self.build_zdo_reply_spinel(rx_ctx, 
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
            return Ok(Some((
                if replied {
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_NWK_ADDR_REQ,
                        tsn: req.tsn,
                    }
                } else {
                    HostEvent::IgnoredMacFrame(FrameType::Data)
                },
                None,
            )));
        }
        Ok(None)
    }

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
                    n.ext_addr.or_else(|| {
                        self.short_to_ieee.get(&req.nwk_addr_of_interest).copied()
                    })
                })
        };
        if let Some(ieee_addr) = resolved {
            if req.request_type > 0x01 {
                if is_broadcast {
                    return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                }
                let replied = self.build_zdo_reply_spinel(rx_ctx, 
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
                return Ok(Some((
                    if replied {
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: ZDO_IEEE_ADDR_REQ,
                            tsn: req.tsn,
                        }
                    } else {
                        HostEvent::IgnoredMacFrame(FrameType::Data)
                    },
                    None,
                )));
            }
            let replied = self.build_zdo_reply_spinel(rx_ctx, 
                src_addr,
                ZDO_IEEE_ADDR_RSP,
                now_us,
                |host, buf| {
                    if req.request_type == 0x01 {
                        let (num_assoc, page_buf, page_len) = host.collect_assoc_dev_page(
                            req.nwk_addr_of_interest,
                            req.start_index,
                        );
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
            return Ok(Some((
                if replied {
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_IEEE_ADDR_REQ,
                        tsn: req.tsn,
                    }
                } else {
                    HostEvent::IgnoredMacFrame(FrameType::Data)
                },
                None,
            )));
        } else if !is_broadcast {
            let replied = self.build_zdo_reply_spinel(rx_ctx, 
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
            return Ok(Some((
                if replied {
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_IEEE_ADDR_REQ,
                        tsn: req.tsn,
                    }
                } else {
                    HostEvent::IgnoredMacFrame(FrameType::Data)
                },
                None,
            )));
        }
        Ok(None)
    }

    pub(super) fn handle_zdo_parent_annce(
        &mut self,
        aps_payload: &[u8],
        rx_ctx: RxContext,
        now_us: u64,
        src_addr: u16,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        if !rx_ctx.mac_src_ok
            || src_addr == COORDINATOR_SHORT_ADDR
            || src_addr >= 0xFFF8
        {
            return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
        }
        let (tsn, _count, child_bytes) = parse_parent_annce_header(aps_payload)?;
        let mut chunk_buf = [0u64; 7];
        let max_chunk = (self.max_unicast_payload_len(src_addr).saturating_sub(3) / 8)
            .clamp(1, chunk_buf.len());
        let mut chunk_len = 0usize;
        let mut any_replied = false;
        let mut child_state_changed = false;
        let mut seen_ieees = [0u64; 32];
        let mut seen_len = 0usize;
        let mut seen_overflow: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
        for chunk in child_bytes.as_chunks::<8>().0 {
            let child_ieee = u64::from_le_bytes(*chunk);
            if seen_ieees[..seen_len].contains(&child_ieee)
                || seen_overflow.contains(&child_ieee)
            {
                continue;
            }
            if seen_len < seen_ieees.len() {
                seen_ieees[seen_len] = child_ieee;
                seen_len += 1;
            } else {
                seen_overflow.push(child_ieee);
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
                    if self.build_zdo_reply_spinel(rx_ctx, 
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
            && self.build_zdo_reply_spinel(rx_ctx, 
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
        return Ok(Some((
            if any_replied {
                HostEvent::ZdoRequestReplied {
                    src_addr,
                    cluster_id: ZDO_PARENT_ANNCE,
                    tsn,
                }
            } else {
                HostEvent::IgnoredMacFrame(FrameType::Data)
            },
            None,
        )));
    }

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
        let replied =
            self.build_zdo_reply_spinel(rx_ctx, src_addr, 0x8015, now_us, |_, buf| {
                if buf.len() < 4 {
                    return Err(ApsZclError::BufferTooSmall);
                }
                buf[0] = tsn;
                buf[1] = ZDO_STATUS_SUCCESS;
                buf[2] = matched_bytes[0];
                buf[3] = matched_bytes[1];
                Ok(4)
            });
        return Ok(Some((
            if replied {
                HostEvent::ZdoRequestReplied {
                    src_addr,
                    cluster_id: 0x0015,
                    tsn,
                }
            } else {
                HostEvent::IgnoredMacFrame(FrameType::Data)
            },
            None,
        )));
    }
}

#[cfg(test)]
mod tests {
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
}
