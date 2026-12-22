// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zigbee PRO Application Support Sub-layer (APS) (`05-3474-23` §2.2, `docs/SPEC_INDEX.md` #1):
//! - APS Data / Command / ACK RX dispatch, `ApsDupTable` duplicate filtering, and APS ACK generation.
//! - Outbound APS unicast and groupcast Spinel frame builders.
//! - Submodule: `zdp_zdo` (`05-3474-23` §2.4–2.5).

mod zdp_zdo;

use alloc::vec::Vec;

use ieee802154_core::aes_ccm::CcmError;
use ieee802154_core::frame::{Addr, FrameError, MAX_PSDU_LEN};
use zeroize::Zeroizing;

use crate::aps_zcl::{
    build_aps_ack_into, build_aps_frag_ack_into, ApsDeliveryMode, ApsExtendedHeader, ApsFrameType,
    ApsHeader, ApsZclError, OnOffCmd, ZclHeader, APS_CMD_VERIFY_KEY, CLUSTER_ON_OFF, PROFILE_HA,
    PROFILE_ZDO, ZDO_DEVICE_ANNCE,
};
#[cfg(feature = "zcl-attr-parse")]
use crate::aps_zcl::{parse_zcl_read_attributes_response_body, parse_zcl_report_attributes_body};
#[cfg(feature = "multipan-shaper")]
use crate::aps_zcl::{scan_zcl_read_attr_rsp_on_off_body, scan_zcl_report_on_off_body};
#[cfg(any(feature = "multipan-shaper", feature = "zcl-attr-parse"))]
use crate::aps_zcl::{ZclFrameType, ZCL_CMD_READ_ATTRIBUTES_RESPONSE, ZCL_CMD_REPORT_ATTRIBUTES};
#[cfg(all(feature = "zcl-attr-parse", feature = "multipan-shaper"))]
use crate::aps_zcl::{ZclValue, ZCL_ATTR_ON_OFF};
use crate::host::bdb_13_0402::sec10_tclk::{DIAG_APS_CMD_ERR, DIAG_CONFIRM_KEY_ACK};
use crate::host::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, APS_FRAG_MAX_BLOCKS, APS_FRAG_MAX_PAYLOAD,
    APS_FRAG_MAX_SLOTS, APS_FRAG_TTL_US, COORDINATOR_SHORT_ADDR, DEV_FLAG_HAS_APS_FC,
};
use crate::nwk::{
    encrypt_nwk_frame_with_relays_parts_into, NwkAuxSecHeader, NwkDiscoverRoute, NwkError,
    NwkFrameControl, NwkHeader, ZigbeeKeyType, NWK_BROADCAST_RX_ON_IDLE,
};
use crate::storm_shaper::CoalescedZclCmd;

/// Sentinel `originator_ieee` tagging an outbound APS TX fragmentation session stored inside
/// `ZigbeeHost::aps_frag_slots` (`0xFFFF_FFFF_FFFF_FFFF` is an invalid IEEE 802.15.4 extended
/// address and can never collide with any RX reassembly slot).
pub(in crate::host) const APS_FRAG_TX_MARKER: u64 = u64::MAX;

/// Maximum concurrent outbound APS TX fragmentation sessions (reserving at least half of
/// `APS_FRAG_MAX_SLOTS` for RX reassembly).
const APS_FRAG_TX_MAX_SLOTS: usize = if APS_FRAG_MAX_SLOTS >= 4 {
    2
} else {
    APS_FRAG_MAX_SLOTS / 2
};

/// Maximum concurrent inbound APS RX reassembly sessions (reserving `APS_FRAG_TX_MAX_SLOTS`
/// slots so inbound RX floods can never starve outbound APS TX fragmentation).
const APS_FRAG_RX_MAX_SLOTS: usize = APS_FRAG_MAX_SLOTS - APS_FRAG_TX_MAX_SLOTS;

impl ZigbeeHost {
    /// Process a decrypted NWK Data payload as an APS frame (`05-3474-23` §2.2.8).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn handle_aps_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        aux: &NwkAuxSecHeader,
        auth_src_ieee: u64,
        auth_src_was_known: bool,
        auth_src_was_bound: bool,
        nwk_src_was_known: bool,
        nwk_payload: &[u8],
        deferred_nwk_fc: Option<(u64, u32)>,
        had_pending_tc_rejoin: bool,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let (aps, aps_len) = ApsHeader::parse(nwk_payload)?;

        if aps.frame_type == ApsFrameType::Ack {
            let mut matched_tclk = false;
            if !self.last_confirm_keys.is_empty() {
                let before = self.last_confirm_keys.len();
                self.last_confirm_keys
                    .retain(|&(s, cnt, _)| !(s == src_addr && cnt == Some(aps.aps_counter)));
                matched_tclk |= self.last_confirm_keys.len() != before;
            }
            if !self.pending_tclk_cmd_retries.is_empty() {
                let before = self.pending_tclk_cmd_retries.len();
                self.pending_tclk_cmd_retries
                    .retain(|r| !(r.src_short == src_addr && r.aps_counter == aps.aps_counter));
                matched_tclk |= self.pending_tclk_cmd_retries.len() != before;
            }
            if matched_tclk {
                self.record_tclk_diag(
                    DIAG_CONFIRM_KEY_ACK,
                    u8::from(aps.ack_format),
                    src_addr,
                    u16::from(aps.aps_counter),
                    now_us,
                );
            }
            let matched = if !aps.ack_format {
                match (aps.cluster_id, aps.src_endpoint, aps.dst_endpoint) {
                    (Some(cluster_id), Some(src_ep), Some(dst_ep)) => {
                        if let Some(frag_matched) = self.handle_aps_frag_tx_ack(
                            src_addr, &aps, cluster_id, src_ep, dst_ep, now_us,
                        ) {
                            frag_matched
                        } else if aps.extended_header {
                            // Orphaned fragmented APS ACK with no active TX fragmentation session
                            // must never fall through and falsely complete an unfragmented TX.
                            false
                        } else {
                            self.on_aps_enc_ack_matched(
                                src_addr,
                                aps.aps_counter,
                                cluster_id,
                                src_ep,
                                dst_ep,
                            ) || self.shaper.on_aps_data_ack_at(
                                src_addr,
                                aps.aps_counter,
                                cluster_id,
                                src_ep,
                                dst_ep,
                                now_us,
                            )
                        }
                    }
                    _ => false,
                }
            } else {
                false
            };
            return Ok((
                HostEvent::ApsAck {
                    src_addr,
                    aps_counter: aps.aps_counter,
                    matched_in_flight: matched,
                },
                None,
            ));
        }

        if aps.frame_type != ApsFrameType::Command && aps.frame_type != ApsFrameType::Data {
            return Err(HostError::ApsZcl(ApsZclError::InvalidFrameType(
                aps.frame_type as u8,
            )));
        }

        // In multi-hop Zigbee frames, `aux.source_ieee` is the 1-hop relaying router's
        // IEEE, NOT the APS originator's IEEE. Resolve the APS originator from the NWK
        // header `src_ieee`, `short_to_ieee[nwk.src_addr]`, or APS aux `source_ieee`
        // before falling back to the 1-hop relay `aux.source_ieee`.
        let aps_aux = if aps.security {
            let (parsed_aux, parsed_aux_len) = match NwkAuxSecHeader::parse(&nwk_payload[aps_len..])
            {
                Ok(parsed) => parsed,
                Err(err) => {
                    if aps.frame_type == ApsFrameType::Command {
                        self.record_tclk_diag(
                            DIAG_APS_CMD_ERR,
                            0x80 | 1,
                            src_addr,
                            u16::from(aps.aps_counter),
                            now_us,
                        );
                    }
                    return Err(err.into());
                }
            };
            if parsed_aux.key_type != ZigbeeKeyType::DataKey {
                if aps.frame_type == ApsFrameType::Command {
                    self.record_tclk_diag(
                        DIAG_APS_CMD_ERR,
                        0x80 | 2,
                        src_addr,
                        (u16::from(parsed_aux.key_type as u8) << 8) | u16::from(aps.aps_counter),
                        now_us,
                    );
                }
                return Err(HostError::ApsZcl(ApsZclError::Nwk(
                    NwkError::InvalidKeyType(parsed_aux.key_type as u8),
                )));
            }
            Some((parsed_aux, parsed_aux_len))
        } else {
            None
        };
        let aps_aux_source_ieee = aps_aux.and_then(|(a, _)| a.source_ieee);
        let is_invalid_peer_ieee =
            |ieee: u64| ieee == 0 || ieee == u64::MAX || ieee == self.config.ext_addr;
        if nwk_header.src_ieee.is_some_and(is_invalid_peer_ieee)
            || aps_aux_source_ieee.is_some_and(is_invalid_peer_ieee)
        {
            return Ok((
                HostEvent::IgnoredMacFrame(ieee802154_core::frame::FrameType::Data),
                None,
            ));
        }
        let verify_key_cmd_ieee = if aps.frame_type == ApsFrameType::Command
            && !aps.security
            && nwk_header.src_ieee.is_none()
        {
            let cmd = nwk_payload.get(aps_len..).unwrap_or(&[]);
            if cmd.len() >= 10 && cmd[0] == APS_CMD_VERIFY_KEY {
                cmd[2..10].try_into().ok().map(u64::from_le_bytes)
            } else {
                None
            }
        } else {
            None
        };
        let bound_short_ieee = self.short_to_ieee.get(&src_addr).copied();
        let pending_cmd_joiner_ieee =
            if aps.frame_type == ApsFrameType::Command && !self.pending_join_timeouts.is_empty() {
                let holder_has_no_tclk = bound_short_ieee.is_none_or(|holder| {
                    self.devices
                        .get(&holder)
                        .is_none_or(|r| r.link_key.is_none())
                });
                if holder_has_no_tclk {
                    let is_direct_hop = mac_src == Addr::Short(src_addr)
                        || (mac_src == Addr::Extended(auth_src_ieee)
                            && self
                                .ieee_to_short(auth_src_ieee)
                                .is_none_or(|s| s == src_addr));
                    let explicit_ieee = nwk_header
                        .src_ieee
                        .or(aps_aux_source_ieee)
                        .or(verify_key_cmd_ieee)
                        .or_else(|| is_direct_hop.then_some(auth_src_ieee));
                    if let Some(ieee) = explicit_ieee {
                        self.pending_join_timeouts
                            .get(&ieee)
                            .is_some_and(|p| p.device_short == src_addr && now_us < p.deadline_us)
                            .then_some(ieee)
                    } else {
                        self.pending_join_timeouts
                            .iter()
                            .find(|(_, p)| p.device_short == src_addr && now_us < p.deadline_us)
                            .map(|(&ieee, _)| ieee)
                    }
                } else {
                    None
                }
            } else {
                None
            };
        let pending_tc_rejoin_ieee = if !self.pending_tc_rejoin_fc_reset.is_empty() {
            let short_has_verified_tclk = bound_short_ieee.is_some_and(|ieee| {
                self.devices
                    .get(&ieee)
                    .is_some_and(|r| r.link_key.is_some())
            });
            if !short_has_verified_tclk {
                let explicit_ieee = nwk_header
                    .src_ieee
                    .or(aps_aux_source_ieee)
                    .or(verify_key_cmd_ieee);
                if let Some(ieee) = explicit_ieee {
                    self.pending_tc_rejoin_fc_reset
                        .get(&ieee)
                        .is_some_and(|entry| {
                            entry
                                .tc_rejoin_new_short
                                .is_some_and(|(new_short, _)| new_short == src_addr)
                                && now_us.saturating_sub(entry.ts_us)
                                    <= crate::host::PENDING_TC_REJOIN_FC_RESET_TTL_US
                        })
                        .then_some(ieee)
                } else {
                    self.pending_tc_rejoin_fc_reset
                        .iter()
                        .find(|(_, entry)| {
                            entry
                                .tc_rejoin_new_short
                                .is_some_and(|(new_short, _)| new_short == src_addr)
                                && now_us.saturating_sub(entry.ts_us)
                                    <= crate::host::PENDING_TC_REJOIN_FC_RESET_TTL_US
                        })
                        .map(|(&ieee, _)| ieee)
                }
            } else {
                None
            }
        } else {
            None
        };
        if let (Some(bound_ieee), Some(hdr_ieee)) = (bound_short_ieee, nwk_header.src_ieee) {
            if hdr_ieee != bound_ieee
                && pending_cmd_joiner_ieee.is_none()
                && pending_tc_rejoin_ieee != Some(hdr_ieee)
            {
                let is_unencrypted_device_annce = aps.frame_type == ApsFrameType::Data
                    && !aps.security
                    && aps.profile_id == Some(PROFILE_ZDO)
                    && aps.dst_endpoint == Some(0)
                    && aps.cluster_id == Some(ZDO_DEVICE_ANNCE);
                if !is_unencrypted_device_annce {
                    return Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)));
                }
            }
        }
        if aps.frame_type == ApsFrameType::Command || aps.security || aps.extended_header {
            let aps_originator_ieee = pending_cmd_joiner_ieee
                .or(nwk_header.src_ieee)
                .or(pending_tc_rejoin_ieee)
                .or(bound_short_ieee)
                .or(aps_aux_source_ieee)
                .or_else(|| {
                    if mac_src == Addr::Short(src_addr) {
                        return None;
                    }
                    verify_key_cmd_ieee.filter(|&ieee| {
                        self.has_active_pending_tclk(ieee, now_us)
                            || self.last_confirm_keys.iter().any(|&(s, _, ts)| {
                                s == src_addr
                                    && now_us.saturating_sub(ts)
                                        <= crate::host::VERIFY_KEY_RETRY_GRACE_US
                            })
                    })
                })
                .or(aux.source_ieee)
                .unwrap_or(auth_src_ieee);
            if is_invalid_peer_ieee(aps_originator_ieee) {
                return Ok((
                    HostEvent::IgnoredMacFrame(ieee802154_core::frame::FrameType::Data),
                    None,
                ));
            }

            if aps.frame_type == ApsFrameType::Command {
                let was_relayed = match mac_src {
                    Addr::Short(s) => {
                        s != nwk_header.src_addr || auth_src_ieee != aps_originator_ieee
                    }
                    Addr::Extended(e) => {
                        e != aps_originator_ieee || auth_src_ieee != aps_originator_ieee
                    }
                    Addr::None => true,
                };
                return self.handle_aps_command_rx(
                    nwk_header,
                    was_relayed,
                    &aps,
                    aps_len,
                    aps_aux,
                    nwk_payload,
                    auth_src_ieee,
                    auth_src_was_known,
                    auth_src_was_bound,
                    nwk_src_was_known,
                    aps_originator_ieee,
                    deferred_nwk_fc,
                    rx_ctx,
                    now_us,
                );
            }

            if let Some((aps_aux, aps_aux_len)) = aps_aux {
                return self.handle_aps_encrypted_data_rx(
                    nwk_header,
                    mac_src,
                    auth_src_ieee,
                    &aps,
                    aps_len,
                    &aps_aux,
                    aps_aux_len,
                    nwk_payload,
                    aps_originator_ieee,
                    rx_ctx,
                    now_us,
                    incoming_cost,
                    lqi,
                    capture_meta,
                    raw_zcl_only,
                );
            }
            if aps.extended_header {
                if let Some(eh) = aps.ext_hdr {
                    if eh.fragmentation == 0x01 || eh.fragmentation == 0x02 {
                        return self.handle_aps_fragmented_data_rx(
                            nwk_header,
                            mac_src,
                            auth_src_ieee,
                            &aps,
                            aps_originator_ieee,
                            &nwk_payload[aps_len..],
                            rx_ctx,
                            now_us,
                            incoming_cost,
                            lqi,
                            capture_meta,
                            raw_zcl_only,
                        );
                    }
                }
            }
        }
        // O(1) APS duplicate rejection BEFORE dispatching ZCL/ZDO.
        // Per Zigbee PRO `05-3474-23` §2.2.8.4.2 (PDF pp. 101-102), ALL incoming APS frames
        // (including unicast with `ack_request == false`) are subject to duplicate rejection.
        // When a duplicate APS Data frame requests an APS ACK (`ack_request == true`), we MUST
        // still send the APS ACK so the sender stops retrying, while suppressing duplicate
        // ZCL/ZDO application dispatch. When `ack_request == false`, `maybe_enqueue_aps_ack`
        // emits no ACK per §2.2.8.4.3.1 (PDF p. 102).
        let is_node_desc_req_coord = aps.profile_id == Some(PROFILE_ZDO)
            && aps.dst_endpoint == Some(0)
            && aps.cluster_id == Some(crate::aps_zcl::ZDO_NODE_DESC_REQ)
            && crate::aps_zcl::parse_node_desc_req(&nwk_payload[aps_len..])
                .is_ok_and(|(_, target)| target == COORDINATOR_SHORT_ADDR);
        let direct_pjt_ack = if is_node_desc_req_coord {
            self.direct_pending_join_reply_target(src_addr, mac_src, auth_src_ieee, now_us)
                .map(|pjt| (auth_src_ieee, pjt))
        } else {
            None
        };
        let allow_dup_insert = rx_ctx.mac_src_ok
            && (bound_short_ieee.is_some()
                || self.is_permit_join_open(now_us)
                || (mac_src == Addr::Short(src_addr)
                    && self
                        .ieee_to_short(auth_src_ieee)
                        .is_none_or(|s| s == src_addr)));
        let is_dup = if allow_dup_insert {
            self.aps_dup_table.check_and_insert_with_security(
                src_addr,
                aps.aps_counter,
                false,
                now_us,
            )
        } else {
            self.aps_dup_table
                .contains_with_security(src_addr, aps.aps_counter, false, now_us)
        };
        if nwk_header.dst_addr < 0xFFF8 {
            self.maybe_enqueue_aps_ack_with_direct_pjt(
                src_addr,
                &aps,
                direct_pjt_ack,
                false,
                rx_ctx,
                now_us,
            );
        }
        if is_dup {
            return Ok((
                HostEvent::DuplicateApsFrame {
                    src_addr,
                    aps_counter: aps.aps_counter,
                },
                None,
            ));
        }

        self.dispatch_aps_data_payload(
            nwk_header,
            mac_src,
            auth_src_ieee,
            &aps,
            &nwk_payload[aps_len..],
            had_pending_tc_rejoin,
            rx_ctx,
            now_us,
            incoming_cost,
            lqi,
            capture_meta,
            raw_zcl_only,
        )
    }

    /// Enqueue an arbitrary APS unicast frame through the paced unicast queue (with ZDO
    /// dedup exemption and backpressure returning `false` when full).
    pub fn enqueue_unicast(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        src_ep: u8,
        cluster_id: u16,
        profile_id: u16,
        payload: impl Into<crate::storm_shaper::InlinePayload>,
    ) -> bool {
        self.shaper
            .enqueue_unicast(dst_addr, dst_ep, src_ep, cluster_id, profile_id, payload)
    }

    /// Enqueue an APS unicast frame with explicit `ack_request` and NWK `radius` options,
    /// returning `Some(aps_counter)` on success or `None` when the unicast queue is full.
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
        payload: impl Into<crate::storm_shaper::InlinePayload>,
    ) -> Option<u8> {
        self.shaper.enqueue_unicast_with_options(
            dst_addr,
            dst_ep,
            src_ep,
            cluster_id,
            profile_id,
            ack_request,
            radius,
            payload,
        )
    }

    /// Enqueue an APS unicast frame with explicit `ack_request`, `skip_routing`
    /// (`AF_SKIP_ROUTING = 0x80`), and NWK `radius` options.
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
        payload: impl Into<crate::storm_shaper::InlinePayload>,
    ) -> Option<u8> {
        self.shaper.enqueue_unicast_with_skip_routing(
            dst_addr,
            dst_ep,
            src_ep,
            cluster_id,
            profile_id,
            ack_request,
            skip_routing,
            radius,
            payload,
        )
    }

    /// Enqueue an arbitrary ZCL unicast command through the paced unicast queue.
    pub fn command_unicast_zcl(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        cluster_id: u16,
        zcl_payload: Vec<u8>,
    ) {
        let _ = self.enqueue_unicast(dst_addr, dst_ep, 1, cluster_id, PROFILE_HA, zcl_payload);
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn handle_aps_encrypted_data_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        auth_src_ieee: u64,
        aps: &ApsHeader,
        aps_len: usize,
        aps_aux: &NwkAuxSecHeader,
        aps_aux_len: usize,
        nwk_payload: &[u8],
        aps_originator_ieee: u64,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let mut aps_dec_buf = Zeroizing::new([0u8; MAX_PSDU_LEN]);
        let (aps_fc, dec_len, has_custom_link_key) = self.decrypt_aps_with_device_key(
            nwk_payload,
            aps_len,
            aps_aux,
            aps_aux_len,
            aps_originator_ieee,
            aps_dec_buf.as_mut_slice(),
        )?;
        let was_in_devices = self.devices.contains_key(&aps_originator_ieee);
        let permit_join_open = self
            .permit_join_until_us
            .is_some_and(|until| now_us < until);
        if !was_in_devices && !permit_join_open {
            return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
        }
        let prev_rx_fc_dirty_before_entry = self.rx_fc_dirty;
        let Some(rec) =
            self.ensure_device_entry_mut_with_policy(aps_originator_ieee, permit_join_open)
        else {
            return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
        };
        if rec.has_aps_fc() && aps_fc <= rec.incoming_aps_fc {
            if aps_fc == rec.incoming_aps_fc && aps.ack_request {
                if aps.extended_header {
                    if let Some(eh) = aps.ext_hdr {
                        if eh.fragmentation == 0x01 || eh.fragmentation == 0x02 {
                            if nwk_header.dst_addr >= 0xFFF8
                                || (eh.fragmentation == 0x02 && eh.block_number == Some(0))
                            {
                                return Err(HostError::ApsZcl(
                                    ApsZclError::UnsupportedExtendedHeader,
                                ));
                            }
                            let ack_blk = if eh.fragmentation == 0x01 {
                                0
                            } else {
                                eh.block_number.unwrap_or(0)
                            };
                            if self.aps_dup_table.contains_with_security(
                                src_addr,
                                aps.aps_counter,
                                true,
                                now_us,
                            ) {
                                self.enqueue_aps_frag_ack(
                                    src_addr, aps, ack_blk, 0x01, rx_ctx, now_us,
                                );
                                return Ok((
                                    HostEvent::DuplicateApsFrame {
                                        src_addr,
                                        aps_counter: aps.aps_counter,
                                    },
                                    None,
                                ));
                            }
                            let frag_ttl_us =
                                self.config.indirect_tx_persistence_us.max(APS_FRAG_TTL_US);
                            let mut active_frag_ack_bitfield = None;
                            if let Some(slots) = self.aps_frag_slots.as_deref_mut() {
                                for slot in slots.iter_mut() {
                                    if slot.in_use
                                        && slot.originator_ieee != APS_FRAG_TX_MARKER
                                        && now_us.saturating_sub(slot.last_rx_us) < frag_ttl_us
                                        && slot.src_addr == src_addr
                                        && slot.aps_counter == aps.aps_counter
                                        && slot.security
                                        && slot.originator_ieee == aps_originator_ieee
                                        && slot.dst_endpoint == aps.dst_endpoint
                                        && slot.src_endpoint == aps.src_endpoint
                                        && slot.cluster_id == aps.cluster_id
                                        && slot.profile_id == aps.profile_id
                                        && ack_blk < slot.next_expected_block
                                    {
                                        slot.last_rx_us = now_us;
                                        active_frag_ack_bitfield = Some(
                                            ((1u16 << (slot.next_expected_block - ack_blk).min(8))
                                                - 1)
                                                as u8,
                                        );
                                        break;
                                    }
                                }
                            }
                            if let Some(ack_bitfield) = active_frag_ack_bitfield {
                                self.enqueue_aps_frag_ack(
                                    src_addr,
                                    aps,
                                    ack_blk,
                                    ack_bitfield,
                                    rx_ctx,
                                    now_us,
                                );
                                return Ok((
                                    HostEvent::DuplicateApsFrame {
                                        src_addr,
                                        aps_counter: aps.aps_counter,
                                    },
                                    None,
                                ));
                            }
                            return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
                        }
                    }
                }
                if self.aps_dup_table.contains_with_security(
                    src_addr,
                    aps.aps_counter,
                    true,
                    now_us,
                ) {
                    if nwk_header.dst_addr < 0xFFF8 {
                        self.maybe_enqueue_aps_ack(src_addr, aps, rx_ctx, now_us);
                    }
                    return Ok((
                        HostEvent::DuplicateApsFrame {
                            src_addr,
                            aps_counter: aps.aps_counter,
                        },
                        None,
                    ));
                }
            }
            return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
        }
        let strictly_increased_aps_fc = rec.has_aps_fc() && aps_fc > rec.incoming_aps_fc;
        let aps_fc_rollback = Some((
            rec.incoming_aps_fc,
            rec.has_aps_fc(),
            prev_rx_fc_dirty_before_entry,
        ));
        rec.incoming_aps_fc = aps_fc;
        rec.flags |= DEV_FLAG_HAS_APS_FC;
        self.rx_fc_dirty = true;
        if has_custom_link_key {
            self.promote_pending_tc_rejoin_new_short(aps_originator_ieee, src_addr, now_us);
        }
        if aps.extended_header
            && matches!(aps.ext_hdr, Some(eh) if eh.fragmentation == 0x01 || eh.fragmentation == 0x02)
        {
            let res = self.handle_aps_fragmented_data_rx(
                nwk_header,
                mac_src,
                auth_src_ieee,
                aps,
                aps_originator_ieee,
                &aps_dec_buf[..dec_len],
                rx_ctx,
                now_us,
                incoming_cost,
                lqi,
                capture_meta,
                raw_zcl_only,
            );
            if !has_custom_link_key
                && matches!(res, Err(_) | Ok((HostEvent::IgnoredMacFrame(_), _)))
            {
                self.rollback_aps_fc(
                    aps_originator_ieee,
                    was_in_devices,
                    prev_rx_fc_dirty_before_entry,
                    aps_fc_rollback,
                );
            }
            return res;
        }
        let is_aps_dup = self.aps_dup_table.check_and_insert_with_security(
            src_addr,
            aps.aps_counter,
            true,
            now_us,
        );
        // For APS-secured frames authenticated under a unique link key with strictly
        // increasing `aps_fc > prev_incoming_aps_fc`, do NOT suppress via `aps_dup_table`
        // (APS retries preserve identical `aps_fc` per 05-3474-23 §2.2.8.4.2).
        if !strictly_increased_aps_fc && is_aps_dup {
            if nwk_header.dst_addr < 0xFFF8 {
                self.maybe_enqueue_aps_ack(src_addr, aps, rx_ctx, now_us);
            }
            return Ok((
                HostEvent::DuplicateApsFrame {
                    src_addr,
                    aps_counter: aps.aps_counter,
                },
                None,
            ));
        }
        if nwk_header.dst_addr < 0xFFF8 {
            self.maybe_enqueue_aps_ack(src_addr, aps, rx_ctx, now_us);
        }
        let res = self.dispatch_aps_data_payload(
            nwk_header,
            mac_src,
            auth_src_ieee,
            aps,
            &aps_dec_buf[..dec_len],
            false,
            rx_ctx,
            now_us,
            incoming_cost,
            lqi,
            capture_meta,
            raw_zcl_only,
        );
        if !has_custom_link_key && matches!(res, Err(_) | Ok((HostEvent::IgnoredMacFrame(_), _))) {
            self.rollback_aps_fc(
                aps_originator_ieee,
                was_in_devices,
                prev_rx_fc_dirty_before_entry,
                aps_fc_rollback,
            );
        }
        res
    }

    #[inline]
    pub(in crate::host) fn build_rx_aps_meta(
        &self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        aps: &ApsHeader,
        raw_zcl: Vec<u8>,
    ) -> RxApsMeta {
        let mac_src_addr = match mac_src {
            Addr::Short(s) => s,
            Addr::Extended(e) => self.ieee_to_short(e).unwrap_or(nwk_header.src_addr),
            Addr::None => nwk_header.src_addr,
        };
        let was_groupcast = aps.delivery_mode == ApsDeliveryMode::Group;
        RxApsMeta {
            dst_endpoint: aps.dst_endpoint.unwrap_or(1),
            group_id: aps.group_id.unwrap_or(0x0000),
            profile_id: aps.profile_id.unwrap_or(PROFILE_HA),
            was_groupcast,
            was_broadcast: !was_groupcast
                && (nwk_header.dst_addr >= 0xFFF8
                    || aps.delivery_mode == ApsDeliveryMode::Broadcast),
            aps_counter: aps.aps_counter,
            radius: nwk_header.radius,
            security_use: aps.security,
            mac_src_addr,
            raw_zcl,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn dispatch_aps_data_payload(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        auth_src_ieee: u64,
        aps: &ApsHeader,
        aps_payload: &[u8],
        had_pending_tc_rejoin: bool,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;

        if aps.profile_id == Some(PROFILE_ZDO) && aps.dst_endpoint == Some(0) {
            if let Some((ev, meta)) = self.dispatch_zdo_data_payload(
                nwk_header,
                mac_src,
                auth_src_ieee,
                aps,
                aps_payload,
                had_pending_tc_rejoin,
                rx_ctx,
                now_us,
                incoming_cost,
                lqi,
            )? {
                let meta = if meta.is_none()
                    && capture_meta
                    && matches!(ev, HostEvent::ZdoRequestReplied { .. })
                {
                    Some(self.build_rx_aps_meta(nwk_header, mac_src, aps, aps_payload.to_vec()))
                } else {
                    meta
                };
                return Ok((ev, meta));
            }
        }

        let src_ep = aps.src_endpoint.unwrap_or(0);
        let cluster_id = aps.cluster_id.unwrap_or(0);

        if aps.profile_id == Some(PROFILE_HA) {
            #[cfg(feature = "zcl-attr-parse")]
            let run_raw_scan = raw_zcl_only;
            #[cfg(not(feature = "zcl-attr-parse"))]
            let run_raw_scan = {
                let _ = raw_zcl_only;
                true
            };
            if run_raw_scan {
                #[cfg(feature = "multipan-shaper")]
                if cluster_id == CLUSTER_ON_OFF && src_ep == 1 {
                    if let Ok((zcl_hdr, zcl_hdr_len)) = ZclHeader::parse(aps_payload) {
                        if zcl_hdr.frame_type == ZclFrameType::Global
                            && zcl_hdr.manufacturer_code.is_none()
                        {
                            let body = &aps_payload[zcl_hdr_len..];
                            if zcl_hdr.cmd_id == ZCL_CMD_REPORT_ATTRIBUTES {
                                scan_zcl_report_on_off_body(body, |on| {
                                    self.shaper.confirm_light_state(src_addr, on, now_us);
                                });
                            } else if zcl_hdr.cmd_id == ZCL_CMD_READ_ATTRIBUTES_RESPONSE {
                                scan_zcl_read_attr_rsp_on_off_body(body, |is_on| {
                                    self.shaper.confirm_light_state(src_addr, is_on, now_us);
                                });
                            }
                        }
                    }
                }
            } else {
                #[cfg(feature = "zcl-attr-parse")]
                if let Ok((zcl_hdr, zcl_hdr_len)) = ZclHeader::parse(aps_payload) {
                    if zcl_hdr.frame_type == ZclFrameType::Global {
                        if zcl_hdr.cmd_id == ZCL_CMD_REPORT_ATTRIBUTES {
                            match parse_zcl_report_attributes_body(&aps_payload[zcl_hdr_len..]) {
                                Ok(reports) => {
                                    #[cfg(feature = "multipan-shaper")]
                                    if zcl_hdr.manufacturer_code.is_none()
                                        && cluster_id == CLUSTER_ON_OFF
                                        && src_ep == 1
                                    {
                                        for r in &reports {
                                            if r.attr_id == ZCL_ATTR_ON_OFF {
                                                if let ZclValue::Bool(on) = r.value {
                                                    self.shaper
                                                        .confirm_light_state(src_addr, on, now_us);
                                                }
                                            }
                                        }
                                    }
                                    let meta = capture_meta.then(|| {
                                        self.build_rx_aps_meta(
                                            nwk_header,
                                            mac_src,
                                            aps,
                                            aps_payload.to_vec(),
                                        )
                                    });
                                    return Ok((
                                        HostEvent::AttributeReports {
                                            src_addr,
                                            src_ep,
                                            cluster_id,
                                            reports,
                                        },
                                        meta,
                                    ));
                                }
                                Err(_err) => {
                                    // VENDOR-QUIRK(xiaomi-aqara-tuya): Fall through to raw
                                    // HostEvent::ZclFrame on malformed/proprietary ReportAttributes
                                    // bodies (e.g. Aqara 0xFF01/0xFF02, Tuya 0xEF00) instead of
                                    // returning HostError::ApsZcl.
                                    #[cfg(not(feature = "vendor-quirks"))]
                                    return Err(HostError::ApsZcl(_err));
                                    #[cfg(all(
                                        feature = "vendor-quirks",
                                        feature = "multipan-shaper"
                                    ))]
                                    if zcl_hdr.manufacturer_code.is_none()
                                        && cluster_id == CLUSTER_ON_OFF
                                        && src_ep == 1
                                    {
                                        scan_zcl_report_on_off_body(
                                            &aps_payload[zcl_hdr_len..],
                                            |on| {
                                                self.shaper
                                                    .confirm_light_state(src_addr, on, now_us);
                                            },
                                        );
                                    }
                                }
                            }
                        } else if zcl_hdr.cmd_id == ZCL_CMD_READ_ATTRIBUTES_RESPONSE {
                            match parse_zcl_read_attributes_response_body(
                                &aps_payload[zcl_hdr_len..],
                            ) {
                                Ok(records) => {
                                    #[cfg(feature = "multipan-shaper")]
                                    if zcl_hdr.manufacturer_code.is_none()
                                        && cluster_id == CLUSTER_ON_OFF
                                        && src_ep == 1
                                    {
                                        for rec in &records {
                                            if rec.attr_id == ZCL_ATTR_ON_OFF {
                                                if let Some(ZclValue::Bool(is_on)) = rec.value {
                                                    self.shaper.confirm_light_state(
                                                        src_addr, is_on, now_us,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    let meta = capture_meta.then(|| {
                                        self.build_rx_aps_meta(
                                            nwk_header,
                                            mac_src,
                                            aps,
                                            aps_payload.to_vec(),
                                        )
                                    });
                                    return Ok((
                                        HostEvent::ReadAttributesResponse {
                                            src_addr,
                                            src_ep,
                                            cluster_id,
                                            records,
                                        },
                                        meta,
                                    ));
                                }
                                Err(_err) => {
                                    // VENDOR-QUIRK(xiaomi-aqara-tuya): Fall through to raw
                                    // HostEvent::ZclFrame on malformed/proprietary
                                    // ReadAttributesResponse bodies instead of failing with
                                    // HostError::ApsZcl.
                                    #[cfg(not(feature = "vendor-quirks"))]
                                    return Err(HostError::ApsZcl(_err));
                                    #[cfg(all(
                                        feature = "vendor-quirks",
                                        feature = "multipan-shaper"
                                    ))]
                                    if zcl_hdr.manufacturer_code.is_none()
                                        && cluster_id == CLUSTER_ON_OFF
                                        && src_ep == 1
                                    {
                                        scan_zcl_read_attr_rsp_on_off_body(
                                            &aps_payload[zcl_hdr_len..],
                                            |is_on| {
                                                self.shaper
                                                    .confirm_light_state(src_addr, is_on, now_us);
                                            },
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let meta =
            capture_meta.then(|| self.build_rx_aps_meta(nwk_header, mac_src, aps, Vec::new()));
        let payload = if self.use_rx_zcl_scratch && aps_payload.len() <= self.rx_zcl_scratch.len() {
            self.rx_zcl_scratch[..aps_payload.len()].copy_from_slice(aps_payload);
            self.rx_zcl_scratch_len = aps_payload.len();
            Vec::new()
        } else {
            self.rx_zcl_scratch_len = 0;
            aps_payload.to_vec()
        };
        Ok((
            HostEvent::ZclFrame {
                src_addr,
                src_ep,
                cluster_id,
                payload,
            },
            meta,
        ))
    }

    pub(in crate::host) fn direct_pending_join_reply_target(
        &self,
        src_addr: u16,
        mac_src: Addr,
        auth_src_ieee: u64,
        now_us: u64,
    ) -> Option<crate::host::PendingJoinTimeout> {
        let is_direct_hop =
            mac_src == Addr::Short(src_addr) || mac_src == Addr::Extended(auth_src_ieee);
        if !is_direct_hop {
            return None;
        }
        self.pending_join_timeouts
            .get(&auth_src_ieee)
            .copied()
            .filter(|p| {
                p.parent_short == COORDINATOR_SHORT_ADDR
                    && p.device_short == src_addr
                    && now_us < p.deadline_us
            })
    }

    pub(in crate::host) fn maybe_enqueue_aps_ack(
        &mut self,
        src_addr: u16,
        aps: &ApsHeader,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) {
        self.maybe_enqueue_aps_ack_with_direct_pjt(src_addr, aps, None, false, rx_ctx, now_us);
    }

    pub(in crate::host) fn maybe_enqueue_aps_ack_critical(
        &mut self,
        src_addr: u16,
        aps: &ApsHeader,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) {
        self.maybe_enqueue_aps_ack_with_direct_pjt(src_addr, aps, None, true, rx_ctx, now_us);
    }

    pub(in crate::host) fn maybe_enqueue_aps_ack_with_relays(
        &mut self,
        src_addr: u16,
        aps: &ApsHeader,
        relay_override: &[u16],
        exempt_headroom: bool,
        rx_ctx: crate::host::RxContext,
    ) {
        if !rx_ctx.mac_src_ok {
            return;
        }
        if aps.ack_request
            && aps.delivery_mode == ApsDeliveryMode::Unicast
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
        {
            if !exempt_headroom
                && self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
            {
                return;
            }
            let mut ack_buf = [0u8; 9];
            let ack_len = build_aps_ack_into(aps, &mut ack_buf);
            let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
            if let Ok(len) = self.build_encrypted_nwk_data_spinel_with_relays_into(
                src_addr,
                true,
                Some(relay_override),
                &ack_buf[..ack_len],
                &mut spinel_buf,
            ) {
                self.push_immediate_tx_slice(&spinel_buf[..len]);
            }
        }
    }

    fn maybe_enqueue_aps_ack_with_direct_pjt(
        &mut self,
        src_addr: u16,
        aps: &ApsHeader,
        direct_pjt: Option<(u64, crate::host::PendingJoinTimeout)>,
        exempt_headroom: bool,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) {
        if !rx_ctx.mac_src_ok {
            return;
        }
        if aps.ack_request
            && aps.delivery_mode == ApsDeliveryMode::Unicast
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
        {
            let is_sleepy_direct_pjt =
                direct_pjt.is_some_and(|(_, p)| p.is_direct_end_device && !p.rx_on_when_idle);
            if !exempt_headroom
                && !is_sleepy_direct_pjt
                && self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
                && !self.is_sleepy_reply_target(src_addr, now_us)
            {
                return;
            }
            let mut ack_buf = [0u8; 9];
            let ack_len = build_aps_ack_into(aps, &mut ack_buf);
            if let Some((ieee, pjt)) = direct_pjt {
                let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
                if let Ok(len) = self.build_encrypted_nwk_data_spinel_direct_into(
                    src_addr,
                    true,
                    &ack_buf[..ack_len],
                    &mut spinel_buf,
                ) {
                    if pjt.is_direct_end_device && !pjt.rx_on_when_idle {
                        let is_denied = !self.end_device_children.contains(&ieee);
                        let _ = self.enqueue_direct_pjt_indirect_spinel(
                            ieee,
                            spinel_buf[..len].to_vec(),
                            now_us,
                            is_denied,
                        );
                    } else {
                        self.enqueue_reply_spinel_slice(src_addr, &spinel_buf[..len], now_us);
                    }
                }
            } else {
                self.enqueue_aps_ack_raw(src_addr, &ack_buf[..ack_len], now_us);
            }
        }
    }

    fn enqueue_aps_frag_ack(
        &mut self,
        src_addr: u16,
        aps: &ApsHeader,
        block_number: u8,
        ack_bitfield: u8,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) {
        if !rx_ctx.mac_src_ok {
            return;
        }
        if aps.delivery_mode == ApsDeliveryMode::Unicast
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
        {
            if self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
                && !self.is_sleepy_reply_target(src_addr, now_us)
            {
                return;
            }
            let mut ack_buf = [0u8; 11];
            let ack_len = build_aps_frag_ack_into(aps, block_number, ack_bitfield, &mut ack_buf);
            self.enqueue_aps_ack_raw(src_addr, &ack_buf[..ack_len], now_us);
        }
    }

    fn enqueue_aps_ack_raw(&mut self, src_addr: u16, ack_bytes: &[u8], now_us: u64) {
        let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
        if let Ok(len) =
            self.build_encrypted_nwk_data_spinel_into(src_addr, true, ack_bytes, &mut spinel_buf)
        {
            self.enqueue_reply_spinel_slice(src_addr, &spinel_buf[..len], now_us);
        }
    }

    /// Handle an incoming fragmented APS Data frame (`05-3474-23` §2.2.8.4.5.4, p. 105,
    /// `apscWindowSize = 1`).
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn handle_aps_fragmented_data_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        auth_src_ieee: u64,
        aps: &ApsHeader,
        aps_originator_ieee: u64,
        frag_payload: &[u8],
        rx_ctx: crate::host::RxContext,
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        if nwk_header.dst_addr >= 0xFFF8
            || aps.delivery_mode != ApsDeliveryMode::Unicast
            || !aps.ack_request
        {
            return Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader));
        }
        let src_addr = nwk_header.src_addr;
        let eh = aps
            .ext_hdr
            .ok_or(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))?;
        let blk_field = eh
            .block_number
            .ok_or(HostError::ApsZcl(ApsZclError::TooShort))?;

        // Expire stale RX reassembly slots (zeroizing any buffered plaintext).
        // Never touch outbound TX fragmentation sessions (`APS_FRAG_TX_MARKER`), which are
        // pruned against `StormShaper::in_flight` via `prune_stale_tx_frag_slots`.
        let frag_ttl_us = self.config.indirect_tx_persistence_us.max(APS_FRAG_TTL_US);
        if let Some(slots) = self.aps_frag_slots.as_deref_mut() {
            for slot in slots.iter_mut() {
                if slot.in_use
                    && slot.originator_ieee != APS_FRAG_TX_MARKER
                    && now_us.saturating_sub(slot.last_rx_us) >= frag_ttl_us
                {
                    slot.clear();
                }
            }
        }

        if (eh.fragmentation == 0x02 && blk_field == 0)
            || (eh.fragmentation == 0x01 && (blk_field == 0 || blk_field > APS_FRAG_MAX_BLOCKS))
        {
            return Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader));
        }

        // Reject duplicates of already-completed fragmented transactions (§2.2.8.4.5.4 p. 105).
        if self.aps_dup_table.contains_with_security(
            src_addr,
            aps.aps_counter,
            aps.security,
            now_us,
        ) {
            let ack_blk = if eh.fragmentation == 0x01 {
                0
            } else {
                blk_field
            };
            self.enqueue_aps_frag_ack(src_addr, aps, ack_blk, 0x01, rx_ctx, now_us);
            return Ok((
                HostEvent::DuplicateApsFrame {
                    src_addr,
                    aps_counter: aps.aps_counter,
                },
                None,
            ));
        }

        let allow_dup_insert = rx_ctx.mac_src_ok
            && (self.is_permit_join_open(now_us)
                || self.short_to_ieee.contains_key(&src_addr)
                || (mac_src == Addr::Short(src_addr)
                    && self
                        .ieee_to_short(auth_src_ieee)
                        .is_none_or(|s| s == src_addr)));

        if eh.fragmentation == 0x01 {
            // First fragment: block_number carries total_blocks (1..=APS_FRAG_MAX_BLOCKS).
            let total_blocks = blk_field;
            if frag_payload.len() > APS_FRAG_MAX_PAYLOAD {
                return Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader));
            }
            if total_blocks == 1 {
                // Fast path: single-block fragmented payload needs no reassembly slot or copy.
                self.enqueue_aps_frag_ack(src_addr, aps, 0, 0x01, rx_ctx, now_us);
                if aps.security || allow_dup_insert {
                    self.aps_dup_table.check_and_insert_with_security(
                        src_addr,
                        aps.aps_counter,
                        aps.security,
                        now_us,
                    );
                }
                return self.dispatch_aps_data_payload(
                    nwk_header,
                    mac_src,
                    auth_src_ieee,
                    aps,
                    frag_payload,
                    false,
                    rx_ctx,
                    now_us,
                    incoming_cost,
                    lqi,
                    capture_meta,
                    raw_zcl_only,
                );
            }
            // Prune stale TX fragmentation slots before allocating an RX reassembly slot.
            self.prune_stale_tx_frag_slots();
            // Lazily allocate reassembly slots on first multi-block fragmented APS frame.
            let slots = self
                .aps_frag_slots
                .get_or_insert_with(Self::new_boxed_aps_frag_slots);
            // Check for an existing in-use slot matching (src_addr, aps_counter, security, originator_ieee)
            // before allocating or overwriting.
            if let Some(existing_idx) = slots.iter().position(|s| {
                s.in_use
                    && s.originator_ieee != APS_FRAG_TX_MARKER
                    && s.src_addr == src_addr
                    && s.aps_counter == aps.aps_counter
                    && s.security == aps.security
                    && s.originator_ieee == aps_originator_ieee
                    && s.dst_endpoint == aps.dst_endpoint
                    && s.src_endpoint == aps.src_endpoint
                    && s.cluster_id == aps.cluster_id
                    && s.profile_id == aps.profile_id
            }) {
                let expected = slots[existing_idx].next_expected_block;
                if expected >= 1 {
                    slots[existing_idx].last_rx_us = now_us;
                    let ack_bitfield = ((1u16 << expected.min(8)) - 1) as u8;
                    self.enqueue_aps_frag_ack(src_addr, aps, 0, ack_bitfield, rx_ctx, now_us);
                }
                return Ok((
                    HostEvent::DuplicateApsFrame {
                        src_addr,
                        aps_counter: aps.aps_counter,
                    },
                    None,
                ));
            }
            // Enforce per-`src_addr` RX cap = 1 and global `APS_FRAG_RX_MAX_SLOTS` cap so
            // inbound RX floods can never starve outbound TX fragmentation slots. Never let
            // an unauthenticated (`!aps.security`) fragment evict an APS-secured
            // (`s.security == true`) reassembly slot.
            let existing_src_idx = slots.iter().position(|s| {
                s.in_use && s.originator_ieee != APS_FRAG_TX_MARKER && s.src_addr == src_addr
            });
            let slot_idx = if let Some(idx) = existing_src_idx {
                if aps.security || !slots[idx].security {
                    idx
                } else {
                    return Ok((
                        HostEvent::IgnoredMacFrame(ieee802154_core::frame::FrameType::Data),
                        None,
                    ));
                }
            } else {
                let active_rx_count = slots
                    .iter()
                    .filter(|s| s.in_use && s.originator_ieee != APS_FRAG_TX_MARKER)
                    .count();
                let free_idx = if active_rx_count < APS_FRAG_RX_MAX_SLOTS {
                    slots.iter().position(|s| !s.in_use)
                } else {
                    None
                };
                match free_idx {
                    Some(idx) => idx,
                    None => {
                        let candidate = slots
                            .iter()
                            .enumerate()
                            .filter(|(_, s)| {
                                s.in_use
                                    && s.originator_ieee != APS_FRAG_TX_MARKER
                                    && (aps.security || !s.security)
                            })
                            .min_by_key(|(_, s)| s.last_rx_us)
                            .map(|(i, _)| i);
                        match candidate {
                            Some(idx) => idx,
                            None => {
                                return Ok((
                                    HostEvent::IgnoredMacFrame(
                                        ieee802154_core::frame::FrameType::Data,
                                    ),
                                    None,
                                ))
                            }
                        }
                    }
                }
            };
            let slot = &mut slots[slot_idx];
            if slot.in_use {
                slot.clear();
            }
            slot.in_use = true;
            slot.src_addr = src_addr;
            slot.aps_counter = aps.aps_counter;
            slot.security = aps.security;
            slot.originator_ieee = aps_originator_ieee;
            slot.dst_endpoint = aps.dst_endpoint;
            slot.src_endpoint = aps.src_endpoint;
            slot.cluster_id = aps.cluster_id;
            slot.profile_id = aps.profile_id;
            slot.total_blocks = total_blocks;
            slot.next_expected_block = 1;
            slot.buf[..frag_payload.len()].copy_from_slice(frag_payload);
            slot.len = frag_payload.len();
            slot.last_rx_us = now_us;

            // Window size 1: ACK block 0 with ack_bitfield = 0x01 (§2.2.8.4.5.4 p. 105).
            self.enqueue_aps_frag_ack(src_addr, aps, 0, 0x01, rx_ctx, now_us);

            return Ok((
                HostEvent::ApsFragmentReceived {
                    src_addr,
                    aps_counter: aps.aps_counter,
                    block_number: 0,
                    total_blocks,
                },
                None,
            ));
        }

        // Subsequent fragment (`fragmentation == 0x02`): blk_field is 0-based block index (>= 1).
        let block_idx = blk_field;
        let Some(slots) = self.aps_frag_slots.as_deref_mut() else {
            // No active reassembly slot -> drop without ACK (§2.2.8.4.5.4 p. 105).
            return Ok((
                HostEvent::IgnoredMacFrame(ieee802154_core::frame::FrameType::Data),
                None,
            ));
        };
        let Some(slot_idx) = slots.iter().position(|s| {
            s.in_use
                && s.originator_ieee != APS_FRAG_TX_MARKER
                && s.src_addr == src_addr
                && s.aps_counter == aps.aps_counter
                && s.security == aps.security
                && s.originator_ieee == aps_originator_ieee
                && s.dst_endpoint == aps.dst_endpoint
                && s.src_endpoint == aps.src_endpoint
                && s.cluster_id == aps.cluster_id
                && s.profile_id == aps.profile_id
        }) else {
            // No active reassembly slot -> drop without ACK (§2.2.8.4.5.4 p. 105).
            return Ok((
                HostEvent::IgnoredMacFrame(ieee802154_core::frame::FrameType::Data),
                None,
            ));
        };

        let total_blocks = slots[slot_idx].total_blocks;
        let expected = slots[slot_idx].next_expected_block;
        if block_idx < expected {
            // Duplicate retransmit of a previously received block: refresh TTL and re-ACK
            // with cumulative bitfield so multi-block window senders advance.
            slots[slot_idx].last_rx_us = now_us;
            let ack_bitfield = ((1u16 << (expected - block_idx).min(8)) - 1) as u8;
            self.enqueue_aps_frag_ack(src_addr, aps, block_idx, ack_bitfield, rx_ctx, now_us);
            return Ok((
                HostEvent::DuplicateApsFrame {
                    src_addr,
                    aps_counter: aps.aps_counter,
                },
                None,
            ));
        }
        if block_idx != expected || block_idx >= total_blocks {
            // Out-of-window for apscWindowSize=1 -> drop WITHOUT ACK (§2.2.8.4.5.4 p. 105).
            return Ok((
                HostEvent::IgnoredMacFrame(ieee802154_core::frame::FrameType::Data),
                None,
            ));
        }

        let is_complete = {
            let slot = &mut slots[slot_idx];
            let cur_len = slot.len;
            if cur_len + frag_payload.len() > APS_FRAG_MAX_PAYLOAD {
                slot.clear();
                return Err(HostError::ApsZcl(ApsZclError::BufferTooSmall));
            }
            slot.buf[cur_len..cur_len + frag_payload.len()].copy_from_slice(frag_payload);
            slot.len = cur_len + frag_payload.len();
            slot.next_expected_block = expected + 1;
            slot.last_rx_us = now_us;
            slot.next_expected_block == total_blocks
        };

        self.enqueue_aps_frag_ack(src_addr, aps, block_idx, 0x01, rx_ctx, now_us);

        if is_complete {
            let mut reassembled = Zeroizing::new([0u8; APS_FRAG_MAX_PAYLOAD]);
            let total_len = if let Some(slots) = self.aps_frag_slots.as_deref_mut() {
                let slot = &mut slots[slot_idx];
                let total_len = slot.len;
                reassembled[..total_len].copy_from_slice(&slot.buf[..total_len]);
                slot.clear();
                total_len
            } else {
                0
            };
            if aps.security || allow_dup_insert {
                self.aps_dup_table.check_and_insert_with_security(
                    src_addr,
                    aps.aps_counter,
                    aps.security,
                    now_us,
                );
            }
            return self.dispatch_aps_data_payload(
                nwk_header,
                mac_src,
                auth_src_ieee,
                aps,
                &reassembled[..total_len],
                false,
                rx_ctx,
                now_us,
                incoming_cost,
                lqi,
                capture_meta,
                raw_zcl_only,
            );
        }

        Ok((
            HostEvent::ApsFragmentReceived {
                src_addr,
                aps_counter: aps.aps_counter,
                block_number: block_idx,
                total_blocks,
            },
            None,
        ))
    }

    #[inline(never)]
    pub(in crate::host) fn build_groupcast_on_off_spinel_into(
        &mut self,
        group_id: u16,
        on: bool,
        now_us: u64,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let tsn = self.shaper.alloc_zcl_tsn();
        let cmd = if on { OnOffCmd::On } else { OnOffCmd::Off };
        let aps_cnt = self.shaper.alloc_aps_counter();

        let mut aps_buf = [0u8; 16];
        let aps_hdr = ApsHeader::groupcast_ha(group_id, 1, CLUSTER_ON_OFF, aps_cnt);
        let aps_len = aps_hdr.try_encode_into(&mut aps_buf)?;
        let zcl_len =
            ZclHeader::cluster_cmd(tsn, cmd as u8).try_encode_into(&mut aps_buf[aps_len..])?;

        // Zigbee PRO APS Groupcast uses NWK broadcast to 0xFFFD (all RxOnWhenIdle devices)
        // and MAC broadcast 0xFFFF (no MAC ACK), with §3.6.6 passive-ACK retry protection.
        self.build_broadcast_parts_spinel_into(
            NWK_BROADCAST_RX_ON_IDLE,
            30,
            false,
            &aps_buf[..aps_len + zcl_len],
            now_us,
            true,
            out,
        )
    }

    #[inline(never)]
    pub(in crate::host) fn build_groupcast_zcl_spinel_into(
        &mut self,
        group_id: u16,
        src_ep: u8,
        cmd: &CoalescedZclCmd,
        now_us: u64,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let tsn = self.shaper.alloc_zcl_tsn();
        let aps_cnt = self.shaper.alloc_aps_counter();

        let mut aps_buf = [0u8; 24];
        let aps_hdr = ApsHeader::groupcast_ha(group_id, src_ep, cmd.cluster_id, aps_cnt);
        let aps_len = aps_hdr.try_encode_into(&mut aps_buf)?;
        // ZCL §2.5.12.2: Groupcast commands MUST set disable_default_response = true.
        let zcl_len =
            ZclHeader::cluster_cmd(tsn, cmd.cmd_id).try_encode_into(&mut aps_buf[aps_len..])?;
        let body = cmd.payload_slice();
        let total = aps_len + zcl_len + body.len();
        if total > aps_buf.len() {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        aps_buf[aps_len + zcl_len..total].copy_from_slice(body);

        self.build_broadcast_parts_spinel_into(
            NWK_BROADCAST_RX_ON_IDLE,
            30,
            false,
            &aps_buf[..total],
            now_us,
            true,
            out,
        )
    }

    /// Maximum APS unicast payload length (in bytes) that fits within [`MAX_PSDU_LEN`] (127 B)
    /// for `dst_addr`, accounting for MAC+FCS (11 B), NWK header (8 B), current source-route
    /// relay subframe (`2 + 2 * relays.len()` if routed), NWK AuxSec (6 B or 14 B), NWK MIC-32
    /// (4 B), and APS unicast header (8 B).
    pub fn max_unicast_payload_len(&self, dst_addr: u16) -> usize {
        self.max_unicast_payload_len_with_options(dst_addr, false)
    }

    /// Variant of [`Self::max_unicast_payload_len`] that accounts for `skip_routing`
    /// (`AF_SKIP_ROUTING = 0x80`), which suppresses any cached source-route relay subframe.
    pub fn max_unicast_payload_len_with_options(&self, dst_addr: u16, skip_routing: bool) -> usize {
        let sr_relays = if skip_routing || self.should_skip_source_route(dst_addr) {
            None
        } else {
            self.source_routes.get_relays(dst_addr)
        };
        self.max_unicast_payload_len_for_relays(dst_addr, sr_relays)
    }

    /// Compute the maximum APS unicast payload length for `dst_addr` using an explicit
    /// candidate source-route relay slice (without mutating [`crate::nwk::SourceRouteCache`]).
    pub fn max_unicast_payload_len_for_relays(
        &self,
        dst_addr: u16,
        sr_relays: Option<&[u16]>,
    ) -> usize {
        const MAC_AND_FCS_LEN: usize = 11;
        const NWK_BASE_LEN: usize = 8;
        const NWK_MIC_LEN: usize = 4;
        const APS_UNICAST_HDR_LEN: usize = 8;

        let effective_relays = sr_relays.filter(|r| !r.is_empty());
        let sr_len = effective_relays.map_or(0, |r| 2 + r.len() * 2);
        let mac_dst = effective_relays
            .and_then(|r| r.last().copied())
            .unwrap_or(dst_addr);
        let use_compact =
            self.config.compact_unicast_nonce && self.is_established_next_hop(mac_dst);
        let aux_len = if use_compact { 6 } else { 14 };
        let overhead =
            MAC_AND_FCS_LEN + NWK_BASE_LEN + sr_len + aux_len + NWK_MIC_LEN + APS_UNICAST_HDR_LEN;
        MAX_PSDU_LEN.saturating_sub(overhead)
    }

    /// Maximum APS unicast payload length (in bytes) supported with outbound APS fragmentation
    /// (`05-3474-23` §2.2.8.4.5, `apscWindowSize = 1`) for `dst_addr` using an explicit
    /// candidate source-route relay slice (without mutating [`crate::nwk::SourceRouteCache`]).
    ///
    /// Each fragment reserves 2 bytes for the APS Extended Header (`ext_fcf + block_field`),
    /// and the total payload is bounded by both `APS_FRAG_MAX_PAYLOAD` (230 B) and
    /// `APS_FRAG_MAX_BLOCKS * (max_single - 2)`.
    pub fn max_fragmented_unicast_payload_len_for_relays(
        &self,
        dst_addr: u16,
        sr_relays: Option<&[u16]>,
    ) -> usize {
        let max_single = self.max_unicast_payload_len_for_relays(dst_addr, sr_relays);
        let block_size = max_single.saturating_sub(2);
        if block_size == 0 {
            return 0;
        }
        APS_FRAG_MAX_PAYLOAD.min(block_size.saturating_mul(usize::from(APS_FRAG_MAX_BLOCKS)))
    }

    /// Variant of [`Self::max_fragmented_unicast_payload_len_for_relays`] using the currently
    /// cached source route (or direct hop when `skip_routing` is `true`).
    pub fn max_fragmented_unicast_payload_len_with_options(
        &self,
        dst_addr: u16,
        skip_routing: bool,
    ) -> usize {
        let sr_relays = if skip_routing || self.should_skip_source_route(dst_addr) {
            None
        } else {
            self.source_routes.get_relays(dst_addr)
        };
        self.max_fragmented_unicast_payload_len_for_relays(dst_addr, sr_relays)
    }

    /// Clear any outbound TX fragmentation slot matching `(dst_addr, aps_counter)`.
    pub(in crate::host) fn clear_tx_frag_slot(&mut self, dst_addr: u16, aps_counter: u8) {
        let Some(slots) = self.aps_frag_slots.as_deref_mut() else {
            return;
        };
        for slot in slots.iter_mut() {
            if slot.in_use
                && slot.originator_ieee == APS_FRAG_TX_MARKER
                && slot.src_addr == dst_addr
                && slot.aps_counter == aps_counter
            {
                slot.clear();
            }
        }
    }

    /// Prune any outbound TX fragmentation slots whose underlying `StormShaper` in-flight
    /// transaction has already completed, failed, or been superseded.
    pub(in crate::host) fn prune_stale_tx_frag_slots(&mut self) {
        let Some(slots) = self.aps_frag_slots.as_deref_mut() else {
            return;
        };
        for slot in slots.iter_mut() {
            if slot.in_use
                && slot.originator_ieee == APS_FRAG_TX_MARKER
                && self
                    .shaper
                    .get_in_flight(slot.src_addr, slot.aps_counter)
                    .is_none()
            {
                slot.clear();
            }
        }
    }

    /// Handle an incoming APS ACK against any active outbound APS TX fragmentation session
    /// (`05-3474-23` §2.2.8.4.5.3, stop-and-wait `apscWindowSize = 1`).
    ///
    /// Returns:
    /// - `None` if no active TX fragmentation session matches `(src_addr, aps.aps_counter, ...)`.
    /// - `Some(false)` if a TX fragmentation session matched and either the ACK did not
    ///   acknowledge the current block, or an intermediate block was acknowledged and the next
    ///   block was enqueued for immediate transmission.
    /// - `Some(true)` if the final block was acknowledged and the in-flight transaction completed.
    #[cold]
    #[inline(never)]
    fn handle_aps_frag_tx_ack(
        &mut self,
        src_addr: u16,
        aps: &ApsHeader,
        cluster_id: u16,
        src_ep: u8,
        dst_ep: u8,
        now_us: u64,
    ) -> Option<bool> {
        let slot_idx = {
            let slots = self.aps_frag_slots.as_deref()?;
            slots.iter().position(|s| {
                s.in_use
                    && s.originator_ieee == APS_FRAG_TX_MARKER
                    && s.src_addr == src_addr
                    && s.aps_counter == aps.aps_counter
                    && s.cluster_id == Some(cluster_id)
                    && s.dst_endpoint == Some(src_ep)
                    && s.src_endpoint == Some(dst_ep)
            })?
        };
        if self
            .shaper
            .get_in_flight(src_addr, aps.aps_counter)
            .is_none()
        {
            if let Some(slots) = self.aps_frag_slots.as_deref_mut() {
                slots[slot_idx].clear();
            }
            return None;
        }
        // Fragmented APS Data MUST be acknowledged with an extended-header fragmented APS ACK.
        if !aps.extended_header {
            return Some(false);
        }
        let Some(eh) = aps.ext_hdr else {
            return Some(false);
        };
        if eh.fragmentation != 0x01 && eh.fragmentation != 0x02 {
            return Some(false);
        }
        let (Some(ack_blk), Some(ack_bf)) = (eh.block_number, eh.ack_bitfield) else {
            return Some(false);
        };
        let (cur_block, total_blocks) = {
            let slots = self.aps_frag_slots.as_deref()?;
            let s = &slots[slot_idx];
            (s.next_expected_block, s.total_blocks)
        };
        // Accept either exact single-block ACK (`ack_blk == cur_block && (ack_bf & 1) != 0`)
        // or a window ACK whose bitfield covers `cur_block`.
        let acked_current = ack_blk <= cur_block
            && (cur_block - ack_blk) < 8
            && (ack_bf & (1u8 << (cur_block - ack_blk))) != 0;
        if !acked_current {
            return Some(false);
        }

        let next_block = cur_block.saturating_add(1);
        if next_block >= total_blocks {
            if let Some(slots) = self.aps_frag_slots.as_deref_mut() {
                slots[slot_idx].clear();
            }
            let completed = self.shaper.on_aps_data_ack_at(
                src_addr,
                aps.aps_counter,
                cluster_id,
                src_ep,
                dst_ep,
                now_us,
            );
            return Some(completed);
        }

        // Intermediate block ACKed: advance window, reset retry budget/timer, and transmit next block.
        if let Some(slots) = self.aps_frag_slots.as_deref_mut() {
            let s = &mut slots[slot_idx];
            s.next_expected_block = next_block;
            s.last_rx_us = now_us;
        }
        self.shaper
            .reset_in_flight_block_timer(src_addr, aps.aps_counter, now_us);
        let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
        match self.build_in_flight_unicast_spinel_into(src_addr, aps.aps_counter, &mut spinel_buf) {
            Ok(len) => {
                if self.is_sleepy_reply_target(src_addr, now_us) && len > 3 {
                    if let Some(dst_ieee) = self.short_to_ieee.get(&src_addr).copied() {
                        let was_empty = self.indirect_tx_len(dst_ieee) == 0;
                        if self.enqueue_indirect_tx_inner(
                            dst_ieee,
                            spinel_buf[3..len].to_vec(),
                            now_us,
                            Some(aps.aps_counter),
                        ) && was_empty
                        {
                            self.push_src_match_insert_immediate(dst_ieee);
                        }
                        return Some(false);
                    }
                }
                self.push_immediate_tx_slice(&spinel_buf[..len]);
            }
            Err(_) => {
                if let Some(slots) = self.aps_frag_slots.as_deref_mut() {
                    slots[slot_idx].clear();
                }
                self.shaper.abort_in_flight(src_addr, aps.aps_counter);
                self.record_aps_tx_failure(src_addr, aps.aps_counter);
            }
        }
        Some(false)
    }

    #[inline(never)]
    pub(in crate::host) fn build_in_flight_unicast_spinel_into(
        &mut self,
        dst_addr: u16,
        aps_counter: u8,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let mut payload_buf = [0u8; MAX_PSDU_LEN];
        let (
            dst_ep,
            src_ep,
            cluster_id,
            profile_id,
            ack_request,
            skip_routing,
            radius,
            payload_len,
        ) = {
            let Some(tx) = self.shaper.get_in_flight(dst_addr, aps_counter) else {
                return Err(HostError::Frame(FrameError::TooShort));
            };
            (
                tx.dst_ep,
                tx.src_ep,
                tx.cluster_id,
                tx.profile_id,
                tx.ack_request,
                tx.skip_routing,
                tx.radius,
                tx.payload.len(),
            )
        };

        let max_single = self.max_unicast_payload_len_with_options(dst_addr, skip_routing);
        let now_us = self.last_tick_us;
        let existing_session = self.aps_frag_slots.as_deref_mut().and_then(|slots| {
            slots
                .iter_mut()
                .find(|s| {
                    s.in_use
                        && s.originator_ieee == APS_FRAG_TX_MARKER
                        && s.src_addr == dst_addr
                        && s.aps_counter == aps_counter
                        && s.cluster_id == Some(cluster_id)
                        && s.dst_endpoint == Some(dst_ep)
                        && s.src_endpoint == Some(src_ep)
                })
                .map(|s| {
                    s.last_rx_us = now_us;
                    (s.next_expected_block, s.total_blocks, s.len)
                })
        });

        if payload_len <= max_single
            && existing_session.is_none_or(|(_, _, block_size)| payload_len <= block_size)
        {
            self.clear_tx_frag_slot(dst_addr, aps_counter);
            if payload_len > MAX_PSDU_LEN {
                return Err(HostError::Frame(FrameError::BufferTooSmall));
            }
            {
                let Some(tx) = self.shaper.get_in_flight(dst_addr, aps_counter) else {
                    return Err(HostError::Frame(FrameError::TooShort));
                };
                payload_buf[..payload_len].copy_from_slice(&tx.payload);
            }
            return self.build_unicast_parts_spinel_into(
                dst_addr,
                dst_ep,
                src_ep,
                cluster_id,
                profile_id,
                aps_counter,
                ack_request,
                skip_routing,
                radius,
                None,
                &payload_buf[..payload_len],
                out,
            );
        }

        // Outbound APS fragmentation (`05-3474-23` §2.2.8.4.5, stop-and-wait `apscWindowSize = 1`).
        if !ack_request
            || dst_addr == COORDINATOR_SHORT_ADDR
            || dst_addr >= 0xFFF8
            || payload_len > APS_FRAG_MAX_PAYLOAD
        {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        self.prune_stale_tx_frag_slots();

        let (current_block, total_blocks, block_size) = match existing_session {
            Some(sess) => sess,
            None => {
                let block_size = max_single.saturating_sub(2);
                if block_size == 0 {
                    return Err(HostError::Frame(FrameError::BufferTooSmall));
                }
                let total_blocks_usize = payload_len.div_ceil(block_size);
                if total_blocks_usize < 2 || total_blocks_usize > usize::from(APS_FRAG_MAX_BLOCKS) {
                    return Err(HostError::Frame(FrameError::BufferTooSmall));
                }
                let total_blocks = total_blocks_usize as u8;
                let slots = self
                    .aps_frag_slots
                    .get_or_insert_with(Self::new_boxed_aps_frag_slots);
                let active_tx_count = slots
                    .iter()
                    .filter(|s| s.in_use && s.originator_ieee == APS_FRAG_TX_MARKER)
                    .count();
                if active_tx_count >= APS_FRAG_TX_MAX_SLOTS {
                    // Transient slot-busy condition: return a non-fatal error distinct from
                    // `HostError::Frame(FrameError::BufferTooSmall)` so the caller retains the
                    // unicast in `StormShaper::in_flight` for retry once a TX slot frees up.
                    return Err(HostError::ApsZcl(ApsZclError::BufferTooSmall));
                }
                let Some(slot) = slots.iter_mut().find(|s| !s.in_use) else {
                    return Err(HostError::ApsZcl(ApsZclError::BufferTooSmall));
                };
                slot.in_use = true;
                slot.src_addr = dst_addr;
                slot.aps_counter = aps_counter;
                slot.security = false;
                slot.originator_ieee = APS_FRAG_TX_MARKER;
                slot.dst_endpoint = Some(dst_ep);
                slot.src_endpoint = Some(src_ep);
                slot.cluster_id = Some(cluster_id);
                slot.profile_id = Some(profile_id);
                slot.total_blocks = total_blocks;
                slot.next_expected_block = 0;
                slot.len = block_size;
                slot.last_rx_us = now_us;
                (0u8, total_blocks, block_size)
            }
        };

        let start = usize::from(current_block).saturating_mul(block_size);
        let end = start.saturating_add(block_size).min(payload_len);
        let chunk_len = end.saturating_sub(start);
        if chunk_len == 0 || chunk_len > MAX_PSDU_LEN {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        {
            let Some(tx) = self.shaper.get_in_flight(dst_addr, aps_counter) else {
                return Err(HostError::Frame(FrameError::TooShort));
            };
            payload_buf[..chunk_len].copy_from_slice(&tx.payload[start..end]);
        }

        let ext_hdr = if current_block == 0 {
            ApsExtendedHeader {
                fragmentation: 0x01,
                block_number: Some(total_blocks),
                ack_bitfield: None,
            }
        } else {
            ApsExtendedHeader {
                fragmentation: 0x02,
                block_number: Some(current_block),
                ack_bitfield: None,
            }
        };

        self.build_unicast_parts_spinel_into(
            dst_addr,
            dst_ep,
            src_ep,
            cluster_id,
            profile_id,
            aps_counter,
            true,
            skip_routing,
            radius,
            Some(ext_hdr),
            &payload_buf[..chunk_len],
            out,
        )
    }

    #[inline(never)]
    pub(in crate::host) fn build_unicast_tx_spinel_into(
        &mut self,
        tx: &crate::storm_shaper::UnicastTx,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        self.build_unicast_parts_spinel_into(
            tx.dst_addr,
            tx.dst_ep,
            tx.src_ep,
            tx.cluster_id,
            tx.profile_id,
            tx.aps_counter,
            tx.ack_request,
            tx.skip_routing,
            tx.radius,
            None,
            tx.payload.as_slice(),
            out,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn build_unicast_parts_spinel_into(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        src_ep: u8,
        cluster_id: u16,
        profile_id: u16,
        aps_counter: u8,
        ack_request: bool,
        skip_routing: bool,
        radius: u8,
        ext_hdr: Option<ApsExtendedHeader>,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let mut aps_hdr =
            ApsHeader::unicast_ha(dst_ep, src_ep, cluster_id, aps_counter, ack_request);
        aps_hdr.profile_id = Some(profile_id);
        if let Some(eh) = ext_hdr {
            aps_hdr.extended_header = true;
            aps_hdr.ext_hdr = Some(eh);
        }
        let mut aps_hdr_buf = [0u8; 12];
        let aps_len = aps_hdr.try_encode_into(&mut aps_hdr_buf)?;

        let nwk_seq = self.nwk_seq;
        self.nwk_seq = self.nwk_seq.wrapping_add(1);
        let nwk_fc = self.nwk_frame_counter;
        self.nwk_frame_counter = self
            .nwk_frame_counter
            .checked_add(1)
            .ok_or(NwkError::FrameCounterExhausted)?;

        let sr_relays = if skip_routing || self.should_skip_source_route(dst_addr) {
            None
        } else {
            self.source_routes.get_relays(dst_addr)
        };
        let mut nwk_fcf = NwkFrameControl::data_secured();
        if sr_relays.is_some() {
            nwk_fcf.source_route = true;
            nwk_fcf.discover_route = NwkDiscoverRoute::Suppress;
        } else if skip_routing {
            nwk_fcf.discover_route = NwkDiscoverRoute::Suppress;
        }

        let mac_dst = if let Some(relays) = sr_relays {
            *relays.last().unwrap_or(&dst_addr)
        } else {
            dst_addr
        };

        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: if radius == 0 { 30 } else { radius },
            seq_num: nwk_seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        // EDGE-CASE: Only omit extended_nonce on unicast to an established next-hop
        // (has_nwk_fc && sent_ext_nonce); initial/unestablished peers always receive the full
        // 8-byte source_ieee.
        let use_compact =
            self.config.compact_unicast_nonce && self.is_established_next_hop(mac_dst);
        let aux = if use_compact {
            NwkAuxSecHeader::network_key_compact(
                nwk_fc,
                self.config.ext_addr,
                self.config.network_key_seq_num,
            )
        } else {
            NwkAuxSecHeader::network_key(
                nwk_fc,
                self.config.ext_addr,
                self.config.network_key_seq_num,
            )
        };
        let sr_arg = sr_relays.and_then(|r| Some((u8::try_from(r.len().checked_sub(1)?).ok()?, r)));

        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let nwk_len = encrypt_nwk_frame_with_relays_parts_into(
            &nwk_hdr,
            sr_arg,
            &aux,
            &aps_hdr_buf[..aps_len],
            payload,
            &self.nwk_cipher,
            &mut nwk_buf,
        )?;
        let total_len = self.wrap_mac_data_spinel_into(mac_dst, true, &nwk_buf[..nwk_len], out)?;
        if !use_compact {
            self.mark_sent_ext_nonce_short(mac_dst);
        }
        Ok(total_len)
    }
}
