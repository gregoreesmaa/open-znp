// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zigbee PRO Network Layer (NWK) (`05-3474-23` §3.2–3.4, `docs/SPEC_INDEX.md` #1):
//! - NWK RX decryption, replay checking, multi-hop forwarding, and NWK command dispatch.
//! - Submodules: `rejoin` (§3.6.1.4.2), `leave_tx` (§3.4.4 / TX builders), `routing` (§3.6.3),
//!   `broadcast` (§3.6.5), `child_aging` (§3.6.11).

pub(in crate::host) mod broadcast;
pub(in crate::host) mod child_aging;
mod leave_tx;
mod rejoin;
pub(in crate::host) mod routing;

use ieee802154_core::frame::{Addr, FrameType, ParsedFrame, MAX_PSDU_LEN};
use zeroize::Zeroizing;

use self::routing::lqi_to_link_cost;
use crate::aps_zcl::{
    ApsFrameType, ApsHeader, DeviceAnnce, PROFILE_ZDO, ZDO_DEVICE_ANNCE, ZDO_NODE_DESC_REQ,
};
use crate::host::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, COORDINATOR_SHORT_ADDR, DEV_FLAG_HAS_NWK_FC,
    DEV_FLAG_SENT_EXT_NONCE, MAC_BROADCAST_ADDR, MAX_DEVICES, PENDING_REJOIN_SLEEPY_TTL_US,
    PENDING_TC_REJOIN_FC_RESET_TTL_US,
};
#[cfg(feature = "vendor-quirks")]
use crate::host::{
    BATTERY_SWAP_FC_THRESHOLD, BATTERY_SWAP_FC_WINDOW_US, BATTERY_SWAP_LEAVE_COOLDOWN_US,
    BATTERY_SWAP_LOW_FC_MAX, BATTERY_SWAP_SILENCE_US, MAX_BATTERY_SWAP_FC_STREAK,
};
#[cfg(feature = "vendor-quirks")]
use crate::nwk::{build_leave_cmd, LeaveCmd};
use crate::nwk::{
    decrypt_nwk_frame_into, encrypt_nwk_frame_with_relays_into, parse_network_report_cmd,
    DeviceType, NwkAuxSecHeader, NwkDiscoverRoute, NwkError, NwkFrameType, NwkHeader,
    ZigbeeKeyType, MAX_SOURCE_ROUTE_HOPS, NWK_CMD_END_DEVICE_TIMEOUT_REQ,
    NWK_CMD_END_DEVICE_TIMEOUT_RSP, NWK_CMD_LEAVE, NWK_CMD_LINK_STATUS, NWK_CMD_NETWORK_REPORT,
    NWK_CMD_NETWORK_STATUS, NWK_CMD_NETWORK_UPDATE, NWK_CMD_REJOIN_REQUEST,
    NWK_CMD_REJOIN_RESPONSE, NWK_CMD_ROUTE_RECORD, NWK_CMD_ROUTE_REPLY, NWK_CMD_ROUTE_REQUEST,
    NWK_REPORT_TYPE_PAN_ID_CONFLICT, NWK_STATUS_LINK_FAILURE, NWK_STATUS_SOURCE_ROUTE_FAILURE,
    NWK_STATUS_UNKNOWN_COMMAND,
};

impl ZigbeeHost {
    /// Process an incoming IEEE 802.15.4 Data frame carrying a Zigbee PRO NWK frame
    /// (`05-3474-23` §3.2–3.4), dispatching NWK commands or handing off to APS (`ch2_aps`).
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub(in crate::host) fn handle_nwk_data_frame_rx(
        &mut self,
        mac: &ParsedFrame<'_>,
        rx_lqi: Option<u8>,
        incoming_cost: u8,
        lqi: u8,
        now_us: u64,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        if mac.prefix.dst_pan_id != Some(self.config.pan_id) {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        // VENDOR-QUIRK(ikea-rodret-styrbar): Accept MAC-broadcast (`0xFFFF`) frames addressed
        // to the coordinator (`NWK 0x0000`) emitted by IKEA RODRET / STYRBAR remotes.
        if !matches!(
            mac.prefix.dst_addr,
            Addr::Short(COORDINATOR_SHORT_ADDR) | Addr::Short(MAC_BROADCAST_ADDR)
        ) && mac.prefix.dst_addr != Addr::Extended(self.config.ext_addr)
        {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        let mut fallback_ieee = match mac.prefix.src_addr {
            Addr::Extended(e) => Some(e),
            Addr::Short(s) => self.short_to_ieee.get(&s).copied(),
            Addr::None => None,
        };
        let mut plaintext = Zeroizing::new([0u8; MAX_PSDU_LEN]);
        // Fast pre-decrypt drop of echoed coordinator NWK broadcasts/frames:
        // NWK FCF bit 9 = security enabled, bytes 2..4 = nwk_dst, bytes 4..6 = nwk_src, byte 7 = nwk_seq.
        // Intercept neighbor router rebroadcasts of coordinator-originated broadcasts BEFORE dropping
        // so §3.6.6 passive-ACK cancels retries, reusing `plaintext` (non-coordinator broadcasts are
        // handled after main decrypt + replay-FC verification to avoid double AES-CCM* decrypt).
        if mac.payload.len() >= 8 {
            let nwk_fcf = u16::from_le_bytes([mac.payload[0], mac.payload[1]]);
            let nwk_dst = u16::from_le_bytes([mac.payload[2], mac.payload[3]]);
            let nwk_src = u16::from_le_bytes([mac.payload[4], mac.payload[5]]);
            let nwk_seq = mac.payload[7];
            if (nwk_fcf & (1 << 9)) != 0 && nwk_src == COORDINATOR_SHORT_ADDR {
                if nwk_dst >= 0xFFF8
                    && !self.pending_passive_acks.is_empty()
                    && mac.prefix.src_addr != Addr::Short(COORDINATOR_SHORT_ADDR)
                    && mac.prefix.src_addr != Addr::Extended(self.config.ext_addr)
                {
                    self.handle_echoed_coord_broadcast_passive_ack(
                        mac,
                        nwk_src,
                        nwk_seq,
                        fallback_ieee,
                        &mut plaintext,
                    );
                }
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
        }
        let mut used_prev_nwk_key = false;
        let (nwk_header, aux_sec, payload_len) = match decrypt_nwk_frame_into(
            mac.payload,
            &self.nwk_cipher,
            fallback_ieee,
            &mut plaintext,
        ) {
            Ok(ok) => ok,
            Err(err) => {
                // Zigbee PRO `05-3474-23` §4.7.3.12.6 (p. 523): during network key rotation,
                // accept incoming frames encrypted with the previous network key without
                // ever using the old key for outbound transmissions.
                if let Some((prev_seq, _, ref prev_cipher)) = self.prev_network_key.as_deref() {
                    match decrypt_nwk_frame_into(
                        mac.payload,
                        prev_cipher,
                        fallback_ieee,
                        &mut plaintext,
                    ) {
                        Ok((hdr, Some(aux), len))
                            if hdr.frame_ctrl.security
                                && aux.key_type == ZigbeeKeyType::NetworkKey
                                && aux.key_seq_num == Some(*prev_seq) =>
                        {
                            used_prev_nwk_key = true;
                            (hdr, Some(aux), len)
                        }
                        _ => return Err(err.into()),
                    }
                } else {
                    return Err(err.into());
                }
            }
        };
        let nwk_payload = &plaintext[..payload_len];

        if !nwk_header.frame_ctrl.security {
            // EDGE-CASE: COTS Trust Center Rejoin sends unsecured NWK Rejoin Request
            // (0x06) without NWK-layer security so a device that lost or rotated its
            // NWK key can recover it via APS-encrypted Transport-Key. Reject every other
            // unsecured NWK frame immediately with SecurityNotEnabled.
            if nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
                && nwk_payload.first() == Some(&NWK_CMD_REJOIN_REQUEST)
            {
                return self.handle_unsecured_nwk_rejoin_request_rx(
                    &nwk_header,
                    mac.prefix.src_addr,
                    fallback_ieee,
                    nwk_payload,
                    incoming_cost,
                    lqi,
                    now_us,
                );
            }
            return Err(HostError::Nwk(NwkError::SecurityNotEnabled));
        }
        let aux = aux_sec.ok_or(HostError::Nwk(NwkError::SecurityNotEnabled))?;
        if aux.key_type != ZigbeeKeyType::NetworkKey {
            return Err(HostError::Nwk(NwkError::InvalidKeyType(aux.key_type as u8)));
        }
        if !used_prev_nwk_key && aux.key_seq_num != Some(self.config.network_key_seq_num) {
            return Err(HostError::Nwk(NwkError::InvalidKeySeqNum(
                aux.key_seq_num.unwrap_or(0),
            )));
        }
        let auth_src_ieee = aux
            .source_ieee
            .or(fallback_ieee)
            .or(nwk_header.src_ieee)
            .ok_or(HostError::Nwk(NwkError::MissingSourceIeee))?;
        if auth_src_ieee == 0 || auth_src_ieee == u64::MAX || auth_src_ieee == self.config.ext_addr
        {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        let permit_join_open = self.is_permit_join_open(now_us);
        let mut bound_nwk_src_ieee = if mac.prefix.src_addr == Addr::Short(nwk_header.src_addr) {
            fallback_ieee
        } else {
            self.short_to_ieee.get(&nwk_header.src_addr).copied()
        };
        let auth_src_was_bound = bound_nwk_src_ieee == Some(auth_src_ieee);
        let nwk_src_other_known = nwk_header.src_ieee.is_some_and(|ieee| {
            bound_nwk_src_ieee != Some(ieee)
                && ieee != auth_src_ieee
                && self
                    .devices
                    .get(&ieee)
                    .is_some_and(|rec| rec.short_opt().is_some() || rec.link_key.is_some())
        });
        let is_pending_join_short = !self.pending_join_timeouts.is_empty()
            && self
                .pending_join_timeouts
                .get(&auth_src_ieee)
                .is_some_and(|p| now_us < p.deadline_us && p.device_short == nwk_header.src_addr);
        let auth_src_short: Option<u16>;
        let auth_src_was_known: bool;
        let is_direct_from_auth_src: bool;
        let mut deferred_nwk_fc: Option<(u64, u32)> = None;
        let mut is_read_only_node_desc_req = false;
        let mut is_read_only_ed_timeout_req = false;
        let mut had_pending_tc_rejoin = false;
        if used_prev_nwk_key {
            let auth_dev_info = self
                .devices
                .get(&auth_src_ieee)
                .map(|rec| (rec.short_opt(), rec.link_key.is_some()));
            auth_src_short = auth_dev_info.and_then(|(s, _)| s);
            auth_src_was_known = auth_dev_info.is_some_and(|(s, has_lk)| s.is_some() || has_lk);
            is_direct_from_auth_src = ((mac.prefix.src_addr == Addr::Short(nwk_header.src_addr)
                && nwk_header.src_addr != COORDINATOR_SHORT_ADDR
                && nwk_header.src_addr < 0xFFF8)
                || mac.prefix.src_addr == Addr::Extended(auth_src_ieee))
                && bound_nwk_src_ieee.is_none_or(|e| e == auth_src_ieee)
                && (is_pending_join_short
                    || auth_src_short.is_none_or(|s| s == nwk_header.src_addr))
                && nwk_header.src_ieee.is_none_or(|e| e == auth_src_ieee);
            if let Some(&prev_fc) = self.prev_nwk_incoming_fc.get(&auth_src_ieee) {
                if aux.frame_counter <= prev_fc {
                    // Enforce strict monotonicity under the previous network key sequence number
                    // during rotation transition so captured old-key frames cannot be replayed.
                    return Err(HostError::Nwk(NwkError::ReplayDetected));
                }
            } else if self.prev_nwk_incoming_fc.len() >= MAX_DEVICES {
                return Err(HostError::Nwk(NwkError::ReplayDetected));
            }
            self.prev_nwk_incoming_fc
                .insert(auth_src_ieee, aux.frame_counter);
            #[cfg(feature = "vendor-quirks")]
            if self.end_device_children.contains(&auth_src_ieee) {
                self.record_ed_valid_nwk_rx(auth_src_ieee, now_us);
            }
        } else {
            let pending_reset_entry = if self.pending_tc_rejoin_fc_reset.is_empty() {
                None
            } else {
                self.pending_tc_rejoin_fc_reset
                    .get(&auth_src_ieee)
                    .copied()
                    .filter(|e| now_us.saturating_sub(e.ts_us) <= PENDING_TC_REJOIN_FC_RESET_TTL_US)
            };
            // Fast single-lookup path for already-known devices (99.99% of steady-state RX):
            // reads `short_opt`/`link_key`, updates `last_seen_seq`, and checks/updates
            // `incoming_nwk_fc` in one `BTreeMap<u64, DeviceRecord>` lookup.
            let replay_needed = if let Some(rec) = self.devices.get_mut(&auth_src_ieee) {
                let s = rec.short_opt();
                auth_src_short = s;
                auth_src_was_known = s.is_some() || rec.link_key.is_some();
                self.device_access_seq = self.device_access_seq.wrapping_add(1);
                rec.last_seen_seq = self.device_access_seq;
                let had_fc = rec.has_nwk_fc();
                let prev_fc = rec.incoming_nwk_fc;
                if had_fc && aux.frame_counter <= prev_fc {
                    true
                } else {
                    rec.incoming_nwk_fc = aux.frame_counter;
                    rec.flags |= DEV_FLAG_HAS_NWK_FC;
                    if !had_fc || (aux.frame_counter >> 6) != (prev_fc >> 6) {
                        self.rx_fc_dirty = true;
                    }
                    false
                }
            } else {
                auth_src_short = None;
                auth_src_was_known = false;
                let Some(rec) =
                    self.ensure_device_entry_mut_with_policy(auth_src_ieee, permit_join_open)
                else {
                    return Err(HostError::Nwk(NwkError::ReplayDetected));
                };
                rec.incoming_nwk_fc = aux.frame_counter;
                rec.flags |= DEV_FLAG_HAS_NWK_FC;
                self.rx_fc_dirty = true;
                false
            };
            is_direct_from_auth_src = ((mac.prefix.src_addr == Addr::Short(nwk_header.src_addr)
                && nwk_header.src_addr != COORDINATOR_SHORT_ADDR
                && nwk_header.src_addr < 0xFFF8)
                || mac.prefix.src_addr == Addr::Extended(auth_src_ieee))
                && bound_nwk_src_ieee.is_none_or(|e| e == auth_src_ieee)
                && (is_pending_join_short
                    || auth_src_short.is_none_or(|s| s == nwk_header.src_addr))
                && nwk_header.src_ieee.is_none_or(|e| e == auth_src_ieee);
            if replay_needed {
                let (def_fc, ro_nd, ro_ed, reanchored_tc_rejoin) = self
                    .handle_nwk_fc_replay_or_rejoin_reset(
                        &nwk_header,
                        nwk_payload,
                        &aux,
                        auth_src_ieee,
                        permit_join_open,
                        is_pending_join_short,
                        is_direct_from_auth_src,
                        pending_reset_entry,
                        now_us,
                    )?;
                deferred_nwk_fc = def_fc;
                is_read_only_node_desc_req = ro_nd;
                is_read_only_ed_timeout_req = ro_ed;
                had_pending_tc_rejoin = reanchored_tc_rejoin;
            } else {
                #[cfg(feature = "vendor-quirks")]
                {
                    if !self.battery_swap_fc_streak.is_empty() {
                        self.battery_swap_fc_streak.remove(&auth_src_ieee);
                    }
                    if self.end_device_children.contains(&auth_src_ieee) {
                        self.record_ed_valid_nwk_rx(auth_src_ieee, now_us);
                    }
                }
                if let Some(entry) = pending_reset_entry {
                    had_pending_tc_rejoin = self.handle_pending_tc_rejoin_cleanup(
                        &nwk_header,
                        nwk_payload,
                        auth_src_ieee,
                        is_direct_from_auth_src,
                        entry,
                        now_us,
                    );
                }
            }
        }
        let nwk_src_was_known = nwk_header.src_ieee.is_some_and(|ieee| {
            bound_nwk_src_ieee == Some(ieee)
                || if ieee == auth_src_ieee {
                    auth_src_was_known
                } else {
                    nwk_src_other_known
                }
        });

        let allow_nwk_side_effects = deferred_nwk_fc.is_none()
            && !is_read_only_node_desc_req
            && !is_read_only_ed_timeout_req;
        // VENDOR-QUIRK(innr-orvibo-moes): Suppress passive re-binding and app traffic from
        // recently-left devices (rejoin=0) while Permit-Join is closed and re-send Leave(rejoin=0).
        #[cfg(feature = "vendor-quirks")]
        let originator_ieee = if is_direct_from_auth_src {
            Some(auth_src_ieee)
        } else {
            nwk_header.src_ieee.or(bound_nwk_src_ieee)
        };
        #[cfg(feature = "vendor-quirks")]
        let is_recently_left_closed = !permit_join_open
            && originator_ieee.is_some_and(|ieee| self.is_recently_left(ieee, now_us));
        #[cfg(not(feature = "vendor-quirks"))]
        let is_recently_left_closed = false;
        #[cfg(feature = "vendor-quirks")]
        let relay_is_recently_left_closed = !permit_join_open
            && !is_direct_from_auth_src
            && self.is_recently_left(auth_src_ieee, now_us);
        #[cfg(not(feature = "vendor-quirks"))]
        let relay_is_recently_left_closed = false;

        #[cfg(feature = "vendor-quirks")]
        if allow_nwk_side_effects
            && relay_is_recently_left_closed
            && nwk_header.frame_ctrl.frame_type == NwkFrameType::Data
        {
            if let Addr::Short(mac_dst) = mac.prefix.src_addr {
                if mac_dst != COORDINATOR_SHORT_ADDR
                    && mac_dst < 0xFFF8
                    && self.can_send_orphan_leave(auth_src_ieee, now_us)
                {
                    if let Ok(frame) = self.build_encrypted_nwk_leave_request_spinel(
                        mac_dst,
                        auth_src_ieee,
                        false,
                        false,
                    ) {
                        self.record_orphan_leave_sent(auth_src_ieee, now_us);
                        self.push_immediate_tx(frame);
                    }
                }
            }
        }

        #[cfg(feature = "vendor-quirks")]
        if allow_nwk_side_effects
            && is_recently_left_closed
            && nwk_header.frame_ctrl.frame_type == NwkFrameType::Data
        {
            if let Some(orig_ieee) = originator_ieee {
                let src_addr = nwk_header.src_addr;
                if src_addr != COORDINATOR_SHORT_ADDR
                    && src_addr < 0xFFF8
                    && self.can_send_orphan_leave(orig_ieee, now_us)
                {
                    let frame_res = if is_direct_from_auth_src {
                        self.build_encrypted_nwk_leave_request_spinel(
                            src_addr, orig_ieee, false, false,
                        )
                    } else {
                        let mac_dst = match mac.prefix.src_addr {
                            Addr::Short(s) if s != COORDINATOR_SHORT_ADDR && s < 0xFFF8 => s,
                            _ => src_addr,
                        };
                        let leave_bytes = build_leave_cmd(&LeaveCmd {
                            remove_children: false,
                            request: true,
                            rejoin: false,
                        });
                        self.build_encrypted_nwk_command_spinel_with_options(
                            src_addr,
                            mac_dst,
                            Some(orig_ieee),
                            Some(self.config.ext_addr),
                            30,
                            &leave_bytes,
                        )
                    };
                    if let Ok(frame) = frame_res {
                        self.record_orphan_leave_sent(orig_ieee, now_us);
                        self.push_immediate_tx(frame);
                    }
                }
            }
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }

        if allow_nwk_side_effects && !self.pending_tunnel_retries.is_empty() {
            self.clear_pending_tunnel_retry(auth_src_ieee);
            if let Some(nwk_ieee) = nwk_header.src_ieee {
                self.clear_pending_tunnel_retry(nwk_ieee);
            }
            if let Some(bound_ieee) = bound_nwk_src_ieee {
                self.clear_pending_tunnel_retry(bound_ieee);
            }
        }

        if !used_prev_nwk_key
            && deferred_nwk_fc.is_none()
            && nwk_header.dst_addr >= 0xFFF8
            && (!self.pending_passive_acks.is_empty() || !self.delayed_broadcast_relays.is_empty())
            && mac.prefix.src_addr != Addr::Short(COORDINATOR_SHORT_ADDR)
            && mac.prefix.src_addr != Addr::Extended(self.config.ext_addr)
        {
            let relayer_short = match mac.prefix.src_addr {
                Addr::Short(s)
                    if !self
                        .short_to_ieee
                        .get(&s)
                        .is_some_and(|&e| e != auth_src_ieee) =>
                {
                    Some(s)
                }
                Addr::Extended(e) if e == auth_src_ieee => self.ieee_to_short(e),
                _ => None,
            }
            .or_else(|| self.ieee_to_short(auth_src_ieee));
            if let Some(relayer_short) = relayer_short {
                self.cancel_broadcast_passive_ack(
                    nwk_header.src_addr,
                    nwk_header.seq_num,
                    relayer_short,
                );
            }
        }

        // Once a directly associated FFD emits its first authenticated NWK frame, cancel
        // any pending `Transport-Key(NWK)` direct-followup retries for it.
        self.clear_pending_direct_followup(auth_src_ieee);

        let src_addr = nwk_header.src_addr;
        // Refresh cached `bound_nwk_src_ieee` / `fallback_ieee` if `ensure_device_entry_mut_with_policy`
        // could have triggered a Tier-2 LRU eviction that purged `src_addr` or `mac_src` from `short_to_ieee`.
        if !used_prev_nwk_key && permit_join_open && !auth_src_was_known {
            bound_nwk_src_ieee = self.short_to_ieee.get(&src_addr).copied();
            if let Addr::Short(s) = mac.prefix.src_addr {
                fallback_ieee = if s == src_addr {
                    bound_nwk_src_ieee
                } else {
                    self.short_to_ieee.get(&s).copied()
                };
            }
        }

        // If an authenticated multi-hop NWK-secured frame (strict FC check passed) arrives
        // addressed to the coordinator, clear any stale `pending_rejoin_sleepy` marker so an
        // active multi-hop device self-heals immediately.
        if deferred_nwk_fc.is_none()
            && !self.pending_rejoin_sleepy.is_empty()
            && nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
            && !is_direct_from_auth_src
        {
            if let Some(orig_ieee) = nwk_header.src_ieee.or(bound_nwk_src_ieee) {
                if bound_nwk_src_ieee.is_none_or(|bound| bound == orig_ieee) {
                    self.pending_rejoin_sleepy.remove(&orig_ieee);
                }
            }
        }

        // Zigbee PRO `05-3474-23` §3.3.1.1.8 (p. 291) & §3.6.2.2 (p. 373):
        // A 1-hop NWK frame with `end_device_initiator == true` (FCF bit 13) from a short address
        // NOT in `end_device_children` SHALL be dropped and trigger a direct-TX
        // `NWK Leave (request=1, rejoin=1, remove_children=0, radius=1)` so the orphaned End
        // Device immediately rejoins a valid parent.
        // VENDOR-QUIRK(ikea-rodret-styrbar): Exclude MAC-broadcast (`0xFFFF`) frames from
        // orphan end_device_initiator rejection so MAC-0xFFFF/NWK-0x0000 remote frames pass.
        if allow_nwk_side_effects
            && nwk_header.frame_ctrl.end_device_initiator
            && mac.prefix.dst_addr != Addr::Short(MAC_BROADCAST_ADDR)
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
            && is_direct_from_auth_src
            && self.check_orphan_end_device_initiator(
                &nwk_header,
                nwk_payload,
                src_addr,
                auth_src_ieee,
                bound_nwk_src_ieee,
                had_pending_tc_rejoin,
                now_us,
            )
        {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }

        let rx_ctx = crate::host::RxContext {
            mac_src_ok: !matches!(
                mac.prefix.src_addr,
                Addr::Short(s) if if s == src_addr {
                    bound_nwk_src_ieee.is_some_and(|e| e != auth_src_ieee)
                } else {
                    fallback_ieee.is_some_and(|e| e != auth_src_ieee)
                }
            ),
            auth_known_or_bound: auth_src_was_known || auth_src_was_bound,
        };

        if allow_nwk_side_effects && src_addr != COORDINATOR_SHORT_ADDR && src_addr < 0xFFF8 {
            self.no_ack_streak.remove(&src_addr);
        }

        if allow_nwk_side_effects
            && rx_ctx.mac_src_ok
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
            && mac.prefix.src_addr == Addr::Short(src_addr)
        {
            let is_app_data_or_ack = nwk_header.frame_ctrl.frame_type == NwkFrameType::Data
                && nwk_payload.first().is_some_and(|&fcf| match fcf & 0x03 {
                    // APS Data with non-ZDO destination endpoint (dst_ep != 0) or Groupcast.
                    0x00 => {
                        let delivery = (fcf >> 2) & 0x03;
                        delivery == 0x03 || nwk_payload.get(1).is_some_and(|&ep| ep != 0)
                    }
                    // APS ACK frame.
                    0x02 => true,
                    _ => false,
                });
            let can_seed_direct_router = is_app_data_or_ack
                && bound_nwk_src_ieee.is_some()
                && !is_recently_left_closed
                && !relay_is_recently_left_closed
                && !self.end_device_children.contains(&auth_src_ieee)
                // VENDOR-QUIRK(sengled): Do not passively promote an aged-out direct child
                // (e.g. non-routing mains-powered Sengled bulb) into a router neighbor.
                && !self.is_aged_out_child(auth_src_ieee)
                && !self.sleepy_neighbors.contains(&src_addr)
                && !self.pending_join_timeouts.contains_key(&auth_src_ieee)
                && !self.pending_rejoin_sleepy.contains_key(&auth_src_ieee)
                && !nwk_header.frame_ctrl.end_device_initiator;
            if let Some(nb) = self.neighbors.get_mut(src_addr) {
                let is_end_device = nb.device_type == DeviceType::EndDevice;
                // Per 05-3474-23 §3.6.4.4.2, neighbor `age` resets ONLY on Link Status (0x08),
                // not arbitrary data/command frames.
                nb.last_seen_us = now_us;
                if let Some(l) = rx_lqi {
                    nb.incoming_cost = lqi_to_link_cost(l);
                    nb.lqi = l;
                }
                if is_end_device && self.end_device_children.contains(&auth_src_ieee) {
                    self.child_keepalive_received.insert(auth_src_ieee);
                }
            } else if can_seed_direct_router {
                let lqi = rx_lqi.unwrap_or(255);
                let incoming_cost = lqi_to_link_cost(lqi);
                self.upsert_neighbor(crate::nwk::NeighborEntry {
                    short_addr: src_addr,
                    ext_addr: bound_nwk_src_ieee,
                    device_type: DeviceType::Router,
                    incoming_cost,
                    outgoing_cost: incoming_cost.max(1),
                    age: 0,
                    lqi,
                    last_seen_us: now_us,
                });
                self.passively_seeded_neighbors.insert(src_addr);
            }
            if can_seed_direct_router && self.source_routes.get(src_addr).is_none() {
                self.source_routes.insert_slice(src_addr, &[], now_us);
            }
        }

        if !nwk_header.frame_ctrl.multicast
            && nwk_header.dst_addr != COORDINATOR_SHORT_ADDR
            && nwk_header.dst_addr < 0xFFF8
        {
            if !rx_ctx.mac_src_ok {
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
            if nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
                && nwk_payload.first() == Some(&NWK_CMD_ROUTE_REPLY)
            {
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
            return self.forward_unicast_nwk_frame(
                &nwk_header,
                mac.prefix.src_addr,
                auth_src_ieee,
                nwk_payload,
                now_us,
            );
        } else if nwk_header.frame_ctrl.multicast {
            let auth_src_trusted = auth_src_was_known || auth_src_was_bound;
            if !self.incoming_btt.record(
                nwk_header.src_addr,
                auth_src_ieee,
                nwk_header.seq_num,
                auth_src_trusted,
                now_us,
            ) {
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
        } else if nwk_header.dst_addr >= 0xFFF8 {
            // Zigbee PRO `05-3474-23` §3.6.6 (pp. 392–395), Table 3-80 (p. 392):
            // Discard broadcast addresses that do not match a Coordinator (e.g. 0xFFFB, reserved).
            if !broadcast::is_coordinator_broadcast_dst(nwk_header.dst_addr) {
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
            // Per §3.6.6 p. 392, Link Status and Route Request have dedicated handling in §3.6.4.
            let is_dedicated_nwk_cmd = nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
                && matches!(
                    nwk_payload.first(),
                    Some(&NWK_CMD_LINK_STATUS | &NWK_CMD_ROUTE_REQUEST)
                );
            if !is_dedicated_nwk_cmd {
                let auth_src_trusted = auth_src_was_known || auth_src_was_bound;
                if !self.handle_incoming_broadcast(
                    &nwk_header,
                    mac.prefix.src_addr,
                    auth_src_ieee,
                    nwk_payload,
                    auth_src_trusted,
                    now_us,
                )? {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
            }
        }
        if allow_nwk_side_effects && !is_recently_left_closed {
            // (`05-3474-23` §3.6.4.4.2 / §4.3.1.2): Allow passive `short_to_ieee` binding
            // from NWK-authenticated 1-hop `aux.source_ieee` or `nwk_header.src_ieee` when the
            // short address is unbound (never overwriting an existing binding or verified-TCLK
            // entry), even while Permit-Join is closed.
            if let (Addr::Short(mac_src), Some(aux_ieee)) = (mac.prefix.src_addr, aux.source_ieee) {
                if mac_src == src_addr
                    && mac_src != COORDINATOR_SHORT_ADDR
                    && mac_src < 0xFFF8
                    && aux_ieee != 0
                    && aux_ieee != u64::MAX
                    && aux_ieee != self.config.ext_addr
                    && fallback_ieee != Some(aux_ieee)
                    && bound_nwk_src_ieee.is_none()
                    && self.ieee_to_short(aux_ieee).is_none()
                    && self.bind_short_to_ieee_with_eviction(mac_src, aux_ieee, false)
                {
                    bound_nwk_src_ieee = Some(aux_ieee);
                }
            }
            if src_addr != COORDINATOR_SHORT_ADDR && src_addr < 0xFFF8 {
                if let Some(nwk_ieee) = nwk_header.src_ieee {
                    let is_one_hop = mac.prefix.src_addr == Addr::Short(src_addr);
                    let valid_ieee =
                        nwk_ieee != 0 && nwk_ieee != u64::MAX && nwk_ieee != self.config.ext_addr;
                    if valid_ieee
                        && is_one_hop
                        && nwk_ieee == auth_src_ieee
                        && bound_nwk_src_ieee.is_none()
                        && self.ieee_to_short(nwk_ieee).is_none()
                    {
                        self.bind_short_to_ieee_with_eviction(src_addr, nwk_ieee, false);
                    }
                }
                if let Addr::Short(mac_src) = mac.prefix.src_addr {
                    if mac_src != src_addr
                        && mac_src != COORDINATOR_SHORT_ADDR
                        && mac_src < 0xFFF8
                        && nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
                        && fallback_ieee == Some(auth_src_ieee)
                    {
                        let bound_short_ieee = bound_nwk_src_ieee;
                        let bound_child_ieee = bound_short_ieee
                            .or_else(|| self.neighbors.get(src_addr).and_then(|n| n.ext_addr));
                        let nwk_src_ieee_mismatch = bound_child_ieee
                            .is_some_and(|ci| nwk_header.src_ieee.is_some_and(|e| e != ci));
                        if !nwk_src_ieee_mismatch {
                            // Zigbee PRO `05-3474-23` §3.6.2.3: if a valid NWK frame arrives from a former
                            // direct `EndDevice` child via a different MAC router (`mac_src != src_addr`),
                            // evict the stale direct child so fallback source routing seeds `&[mac_src]`.
                            if !nwk_header.frame_ctrl.multicast
                                && self
                                    .neighbors
                                    .get(src_addr)
                                    .is_some_and(|n| n.device_type == DeviceType::EndDevice)
                            {
                                if let Some(child_ieee) = bound_child_ieee {
                                    self.handle_direct_child_roamed(mac_src, src_addr, child_ieee);
                                } else {
                                    self.neighbors.remove(src_addr);
                                    self.neighbor_link_costs.remove(&src_addr);
                                    self.sleepy_neighbors.remove(&src_addr);
                                    self.end_device_timeouts.remove(&src_addr);
                                }
                            }
                            // EDGE-CASE: Fallback source-route seeding from mac.src_short on routed
                            // incoming frames when no explicit Route Record has been received yet.
                            // Skip for NWK_CMD_ROUTE_RECORD and NWK_CMD_ROUTE_REPLY so we don't pollute
                            // the backup route cache with a 1-hop stub before explicit route validation.
                            let is_route_cmd = nwk_header.frame_ctrl.frame_type
                                == NwkFrameType::Command
                                && matches!(
                                    nwk_payload.first(),
                                    Some(&NWK_CMD_ROUTE_RECORD | &NWK_CMD_ROUTE_REPLY)
                                );
                            if !is_route_cmd
                                && (permit_join_open || bound_short_ieee.is_some())
                                && self
                                    .neighbors
                                    .get(src_addr)
                                    .is_none_or(|n| n.outgoing_cost == 0)
                                && self
                                    .source_routes
                                    .get_relays(src_addr)
                                    .is_none_or(|r| r.is_empty())
                            {
                                self.source_routes
                                    .insert_slice(src_addr, &[mac_src], now_us);
                            }
                        }
                    }
                }
            }
        }

        if nwk_header.frame_ctrl.frame_type == NwkFrameType::Command {
            let cmd_id = *nwk_payload.first().ok_or(NwkError::TooShort)?;
            match cmd_id {
                NWK_CMD_ROUTE_RECORD => {
                    self.handle_nwk_route_record_rx(
                        src_addr,
                        mac.prefix.src_addr,
                        auth_src_ieee,
                        nwk_header.src_ieee,
                        nwk_payload,
                        rx_ctx,
                        now_us,
                    )?;
                }
                NWK_CMD_ROUTE_REQUEST => {
                    self.handle_nwk_route_request_rx(
                        &nwk_header,
                        mac.prefix.src_addr,
                        nwk_payload,
                        incoming_cost,
                        rx_ctx,
                        now_us,
                    )?;
                }
                NWK_CMD_ROUTE_REPLY => {
                    self.handle_nwk_route_reply_rx(
                        &nwk_header,
                        mac.prefix.src_addr,
                        auth_src_ieee,
                        nwk_payload,
                        incoming_cost,
                        rx_ctx,
                        now_us,
                    )?;
                }
                NWK_CMD_NETWORK_STATUS => {
                    self.handle_nwk_network_status_rx(
                        src_addr,
                        mac.prefix.src_addr,
                        auth_src_ieee,
                        nwk_payload,
                        rx_ctx,
                        now_us,
                    )?;
                }
                NWK_CMD_LINK_STATUS => {
                    self.handle_nwk_link_status_rx(
                        src_addr,
                        mac.prefix.src_addr,
                        auth_src_ieee,
                        nwk_payload,
                        rx_lqi,
                        incoming_cost,
                        lqi,
                        rx_ctx,
                        now_us,
                    )?;
                }
                NWK_CMD_NETWORK_REPORT => {
                    let rpt = parse_network_report_cmd(nwk_payload)?;
                    if rpt.report_type == NWK_REPORT_TYPE_PAN_ID_CONFLICT
                        && rpt.epid == self.config.extended_pan_id
                    {
                        return Ok((
                            HostEvent::PanIdConflictReported {
                                src_addr,
                                epid: rpt.epid,
                                conflicting_pan_ids: rpt.pan_ids,
                            },
                            None,
                        ));
                    }
                }
                NWK_CMD_END_DEVICE_TIMEOUT_REQ => {
                    if is_read_only_ed_timeout_req {
                        self.handle_nwk_end_device_timeout_req_read_only_rx(
                            &nwk_header,
                            mac.prefix.src_addr,
                            auth_src_ieee,
                            nwk_payload,
                            now_us,
                        )?;
                    } else {
                        self.handle_nwk_end_device_timeout_req_rx(
                            &nwk_header,
                            mac.prefix.src_addr,
                            &aux,
                            auth_src_ieee,
                            nwk_payload,
                            had_pending_tc_rejoin,
                            rx_lqi,
                            incoming_cost,
                            lqi,
                            now_us,
                        )?;
                    }
                }
                NWK_CMD_REJOIN_REQUEST => {
                    return self.handle_secured_nwk_rejoin_request_rx(
                        &nwk_header,
                        mac.prefix.src_addr,
                        &aux,
                        auth_src_ieee,
                        auth_src_was_known || auth_src_was_bound,
                        nwk_payload,
                        incoming_cost,
                        lqi,
                        now_us,
                    );
                }
                NWK_CMD_LEAVE => {
                    return self.handle_nwk_leave_rx(
                        &nwk_header,
                        mac.prefix.src_addr,
                        &aux,
                        auth_src_ieee,
                        nwk_payload,
                        now_us,
                    );
                }
                NWK_CMD_REJOIN_RESPONSE
                | NWK_CMD_NETWORK_UPDATE
                | NWK_CMD_END_DEVICE_TIMEOUT_RSP => {}
                _ => {
                    // 05-3474-23 R23.1 §3.6.13 (p. 411, Figure 3-61): when an unknown/unsupported
                    // unicast NWK command arrives addressed to the local device, reply with NWK
                    // Network Status (0x13, Unknown Command) carrying target_addr = src_addr and a
                    // trailing 1-byte Command Identifier. Never reply to broadcast/multicast.
                    if !nwk_header.frame_ctrl.multicast
                        && nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
                        && rx_ctx.mac_src_ok
                        && src_addr != COORDINATOR_SHORT_ADDR
                        && src_addr < 0xFFF8
                    {
                        self.send_unknown_nwk_command_status(
                            src_addr,
                            mac.prefix.src_addr,
                            cmd_id,
                            now_us,
                        );
                    }
                }
            }
            return Ok((HostEvent::NwkCommand { src_addr, cmd_id }, None));
        }

        self.handle_aps_rx(
            &nwk_header,
            mac.prefix.src_addr,
            &aux,
            auth_src_ieee,
            auth_src_was_known,
            auth_src_was_bound,
            nwk_src_was_known,
            nwk_payload,
            deferred_nwk_fc,
            had_pending_tc_rejoin,
            rx_ctx,
            now_us,
            incoming_cost,
            lqi,
            capture_meta,
            raw_zcl_only,
        )
    }

    #[cold]
    #[inline(never)]
    fn handle_echoed_coord_broadcast_passive_ack(
        &mut self,
        mac: &ParsedFrame<'_>,
        nwk_src: u16,
        nwk_seq: u8,
        fallback_ieee: Option<u64>,
        plaintext: &mut [u8; MAX_PSDU_LEN],
    ) {
        if !self
            .pending_passive_acks
            .iter()
            .any(|p| p.nwk_hdr.src_addr == nwk_src && p.nwk_hdr.seq_num == nwk_seq)
        {
            return;
        }
        if let Ok((_, Some(aux), _)) =
            decrypt_nwk_frame_into(mac.payload, &self.nwk_cipher, fallback_ieee, plaintext)
        {
            if let Some(relayer_ieee) = aux.source_ieee.or(fallback_ieee) {
                let fc_ok = self
                    .devices
                    .get(&relayer_ieee)
                    .is_none_or(|rec| !rec.has_nwk_fc() || aux.frame_counter > rec.incoming_nwk_fc);
                if relayer_ieee != self.config.ext_addr
                    && aux.key_seq_num == Some(self.config.network_key_seq_num)
                    && fc_ok
                {
                    let relayer_short = match mac.prefix.src_addr {
                        Addr::Short(s)
                            if !self
                                .short_to_ieee
                                .get(&s)
                                .is_some_and(|&e| e != relayer_ieee) =>
                        {
                            Some(s)
                        }
                        Addr::Extended(e) if e == relayer_ieee => self.ieee_to_short(e),
                        _ => None,
                    }
                    .or_else(|| self.ieee_to_short(relayer_ieee));
                    if let Some(relayer_short) = relayer_short {
                        self.cancel_broadcast_passive_ack(nwk_src, nwk_seq, relayer_short);
                    }
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn handle_nwk_fc_replay_or_rejoin_reset(
        &mut self,
        nwk_header: &NwkHeader,
        nwk_payload: &[u8],
        aux: &NwkAuxSecHeader,
        auth_src_ieee: u64,
        permit_join_open: bool,
        is_pending_join_short: bool,
        is_direct_from_auth_src: bool,
        pending_reset_entry: Option<crate::host::PendingTcRejoinEntry>,
        now_us: u64,
    ) -> Result<(Option<(u64, u32)>, bool, bool, bool), HostError> {
        let pending_reset_allows_fc = pending_reset_entry.is_some_and(|e| e.allow_fc_reset);
        let is_direct_tc_rejoin = pending_reset_entry
            .is_some_and(|e| e.allow_fc_reset && e.is_direct_rejoin)
            && is_direct_from_auth_src;
        // Never re-anchor `incoming_nwk_fc` on arbitrary NWK-only Data/ZCL
        // frames or multi-hop frames. Only defer re-anchoring for 1-hop APS Command frames
        // originated by `auth_src_ieee` and addressed to the coordinator so key possession
        // can be proven via APS security (with strictly increasing APS FC) or a verified
        // `Verify-Key` handshake, OR re-anchor once on a direct post-TC-rejoin `Device_annce`
        // / `End_Device_Timeout_Req` after `Transport-Key(NWK)` was legitimately issued.
        let parsed_aps = if pending_reset_allows_fc
            && is_direct_from_auth_src
            && !nwk_header.frame_ctrl.multicast
            && nwk_header.frame_ctrl.frame_type == NwkFrameType::Data
            && (nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
                || broadcast::is_coordinator_broadcast_dst(nwk_header.dst_addr))
        {
            ApsHeader::parse(nwk_payload).ok()
        } else {
            None
        };
        let parsed_aps_to_coord = if nwk_header.dst_addr == COORDINATOR_SHORT_ADDR {
            parsed_aps.as_ref().map(|(aps, _)| aps)
        } else {
            None
        };
        let is_candidate_aps_cmd = parsed_aps_to_coord.is_some_and(|aps| {
            aps.frame_type == ApsFrameType::Command
                && (aps.security || self.has_active_pending_tclk(auth_src_ieee, now_us))
        });
        // VENDOR-QUIRK(ha12-konke-centralite-smartthings-heiman): Allow read-only ZDO
        // Node_Desc_req during active join / TC Rejoin windows before TCLK re-anchors NWK FC.
        #[cfg(feature = "vendor-quirks")]
        let is_read_only_node_desc_req =
            (permit_join_open || is_pending_join_short || is_direct_tc_rejoin)
                && parsed_aps_to_coord.is_some_and(|aps| {
                    aps.frame_type == ApsFrameType::Data
                        && aps.dst_endpoint == Some(0)
                        && aps.profile_id == Some(PROFILE_ZDO)
                        && aps.cluster_id == Some(ZDO_NODE_DESC_REQ)
                });
        #[cfg(not(feature = "vendor-quirks"))]
        let is_read_only_node_desc_req = false;
        let is_ed_timeout_req_to_coord = pending_reset_allows_fc
            && is_direct_from_auth_src
            && nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
            && nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
            && nwk_payload.first() == Some(&NWK_CMD_END_DEVICE_TIMEOUT_REQ);
        let is_read_only_ed_timeout_req = is_ed_timeout_req_to_coord
            && !self.pending_join_timeouts.is_empty()
            && self
                .pending_join_timeouts
                .get(&auth_src_ieee)
                .is_some_and(|p| {
                    now_us < p.deadline_us
                        && p.device_short == nwk_header.src_addr
                        && p.parent_short == COORDINATOR_SHORT_ADDR
                        && p.is_direct_end_device
                });
        let is_direct_tc_rejoin_device_annce = is_direct_tc_rejoin
            && !is_pending_join_short
            && parsed_aps.as_ref().is_some_and(|&(ref aps, aps_len)| {
                aps.frame_type == ApsFrameType::Data
                    && !aps.security
                    && aps.dst_endpoint == Some(0)
                    && aps.profile_id == Some(PROFILE_ZDO)
                    && aps.cluster_id == Some(ZDO_DEVICE_ANNCE)
                    && nwk_payload
                        .get(aps_len..)
                        .and_then(|p| DeviceAnnce::parse(p).ok())
                        .is_some_and(|annce| {
                            annce.ieee_addr == auth_src_ieee
                                && annce.nwk_addr == nwk_header.src_addr
                        })
            });
        let is_direct_tc_rejoin_ed_timeout_req = is_direct_tc_rejoin
            && !is_pending_join_short
            && !is_read_only_ed_timeout_req
            && is_ed_timeout_req_to_coord;
        let has_verified_tclk = self
            .devices
            .get(&auth_src_ieee)
            .is_some_and(|rec| rec.link_key.is_some());
        // VENDOR-QUIRK(ha12-konke-centralite-smartthings-heiman): Allow non-TCLK HA 1.2 devices
        // to re-anchor `incoming_nwk_fc` once on their first post-reboot `Device_annce` or
        // `End_Device_Timeout_Req` (FC <= 16) after legitimate `Transport-Key(NWK)` issuance.
        let allow_ha12_direct_reanchor = !has_verified_tclk
            && aux.frame_counter <= 16
            && (self.config.allow_rejoins_with_well_known_key || permit_join_open);
        if is_candidate_aps_cmd {
            Ok((
                Some((auth_src_ieee, aux.frame_counter)),
                is_read_only_node_desc_req,
                is_read_only_ed_timeout_req,
                false,
            ))
        } else if (is_direct_tc_rejoin_device_annce || is_direct_tc_rejoin_ed_timeout_req)
            && allow_ha12_direct_reanchor
        {
            // For HA 1.2 (non-TCLK) devices only, once `Transport-Key(NWK)` was legitimately
            // issued under `allow_rejoins_with_well_known_key` or open Permit-Join, allow its
            // first post-reboot NWK-authenticated `Device_annce` or `End_Device_Timeout_Req`
            // (with small post-reboot FC <= 16) to re-anchor `incoming_nwk_fc` once, then
            // immediately close `allow_fc_reset`. Verified-TCLK devices NEVER re-anchor here
            // (they require cryptographic TCLK proof via `deferred_nwk_fc`), and unauthenticated
            // direct triggers NEVER reset `incoming_aps_fc`.
            if let Some(rec) = self.devices.get_mut(&auth_src_ieee) {
                rec.incoming_nwk_fc = aux.frame_counter;
                rec.flags |= DEV_FLAG_HAS_NWK_FC;
                rec.flags &= !DEV_FLAG_SENT_EXT_NONCE;
                self.rx_fc_dirty = true;
            }
            self.prev_nwk_incoming_fc.remove(&auth_src_ieee);
            self.aps_dup_table.remove_src(nwk_header.src_addr);
            if is_direct_tc_rejoin_device_annce {
                if let Some(entry) = self.pending_tc_rejoin_fc_reset.get_mut(&auth_src_ieee) {
                    if entry.tc_rejoin_new_short.is_some() {
                        entry.allow_fc_reset = false;
                    } else {
                        self.pending_tc_rejoin_fc_reset.remove(&auth_src_ieee);
                    }
                }
            } else if let Some(entry) = self.pending_tc_rejoin_fc_reset.get_mut(&auth_src_ieee) {
                entry.allow_fc_reset = false;
            }
            let is_awake_direct_neighbor = self
                .neighbors
                .get(nwk_header.src_addr)
                .is_some_and(|_| !self.sleepy_neighbors.contains(&nwk_header.src_addr));
            if pending_reset_entry.is_some_and(|e| e.is_sleepy_direct_rejoin)
                && !is_awake_direct_neighbor
            {
                self.record_pending_rejoin_sleepy(auth_src_ieee, now_us);
            }
            Ok((None, false, false, true))
        } else if is_read_only_node_desc_req || is_read_only_ed_timeout_req {
            if let Some(entry) = self.pending_tc_rejoin_fc_reset.get_mut(&auth_src_ieee) {
                if entry
                    .last_read_only_nwk_fc
                    .is_some_and(|last| aux.frame_counter <= last)
                {
                    return Err(HostError::Nwk(NwkError::ReplayDetected));
                }
                entry.last_read_only_nwk_fc = Some(aux.frame_counter);
            } else {
                return Err(HostError::Nwk(NwkError::ReplayDetected));
            }
            // Allow read-only ZDO Node_Desc_req or NWK End_Device_Timeout_Req during an
            // active factory-reset re-pairing window without re-anchoring `incoming_nwk_fc`
            // (leaves `pending_tc_rejoin_fc_reset` armed for the subsequent TCLK exchange).
            let is_awake_direct_neighbor = self
                .neighbors
                .get(nwk_header.src_addr)
                .is_some_and(|_| !self.sleepy_neighbors.contains(&nwk_header.src_addr));
            if is_direct_from_auth_src
                && pending_reset_entry
                    .is_some_and(|e| e.is_direct_rejoin && e.is_sleepy_direct_rejoin)
                && !is_awake_direct_neighbor
            {
                self.record_pending_rejoin_sleepy(auth_src_ieee, now_us);
            }
            Ok((
                None,
                is_read_only_node_desc_req,
                is_read_only_ed_timeout_req,
                false,
            ))
        } else {
            // VENDOR-QUIRK(xiaomi-aqara-ha12): Track consecutive low-FC frames after >=60 s
            // silence on non-TCLK direct end devices and issue rate-limited Leave(rejoin=1).
            #[cfg(feature = "vendor-quirks")]
            if is_direct_from_auth_src && self.end_device_children.contains(&auth_src_ieee) {
                self.record_battery_swap_low_fc(
                    auth_src_ieee,
                    nwk_header.src_addr,
                    aux.frame_counter,
                    now_us,
                );
            }
            // Zigbee PRO §4.3.1.2 & AES-CCM* nonce uniqueness: enforce strict
            // monotonicity under the same key sequence number (reject u32::MAX -> 0 wrap).
            Err(HostError::Nwk(NwkError::ReplayDetected))
        }
    }

    // VENDOR-QUIRK(xiaomi-aqara-ha12): Helpers for post-battery-swap low-FC streak recovery.
    #[cfg(feature = "vendor-quirks")]
    fn record_ed_valid_nwk_rx(&mut self, device_ieee: u64, now_us: u64) {
        if !self.ed_last_valid_nwk_rx_us.contains_key(&device_ieee)
            && self.ed_last_valid_nwk_rx_us.len() >= MAX_DEVICES
        {
            if let Some(oldest) = self
                .ed_last_valid_nwk_rx_us
                .iter()
                .min_by_key(|(_, &ts)| ts)
                .map(|(&k, _)| k)
            {
                self.ed_last_valid_nwk_rx_us.remove(&oldest);
            }
        }
        self.ed_last_valid_nwk_rx_us.insert(device_ieee, now_us);
    }

    #[cfg(feature = "vendor-quirks")]
    fn can_send_battery_swap_leave(&mut self, device_ieee: u64, now_us: u64) -> bool {
        if self
            .battery_swap_leave_last_us
            .get(&device_ieee)
            .is_some_and(|&ts| now_us.saturating_sub(ts) < BATTERY_SWAP_LEAVE_COOLDOWN_US)
        {
            return false;
        }
        if now_us.saturating_sub(self.aged_out_leave_window_start_us) >= 1_000_000 {
            self.aged_out_leave_window_start_us = now_us;
            self.aged_out_leave_window_count = 0;
        }
        self.aged_out_leave_window_count < crate::host::AGED_OUT_LEAVE_MAX_PER_SEC
    }

    #[cfg(feature = "vendor-quirks")]
    fn record_battery_swap_leave_sent(&mut self, device_ieee: u64, now_us: u64) {
        if !self.battery_swap_leave_last_us.contains_key(&device_ieee)
            && self.battery_swap_leave_last_us.len() >= MAX_BATTERY_SWAP_FC_STREAK
        {
            self.battery_swap_leave_last_us
                .retain(|_, &mut ts| now_us.saturating_sub(ts) < BATTERY_SWAP_LEAVE_COOLDOWN_US);
            if self.battery_swap_leave_last_us.len() >= MAX_BATTERY_SWAP_FC_STREAK {
                if let Some(oldest) = self
                    .battery_swap_leave_last_us
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(&k, _)| k)
                {
                    self.battery_swap_leave_last_us.remove(&oldest);
                }
            }
        }
        self.battery_swap_leave_last_us.insert(device_ieee, now_us);
        self.aged_out_leave_window_count = self.aged_out_leave_window_count.saturating_add(1);
    }

    #[cfg(feature = "vendor-quirks")]
    #[cold]
    #[inline(never)]
    fn record_battery_swap_low_fc(
        &mut self,
        device_ieee: u64,
        src_addr: u16,
        frame_counter: u32,
        now_us: u64,
    ) {
        if !(self.config.allow_rejoins_with_well_known_key || self.is_permit_join_open(now_us))
            || src_addr == COORDINATOR_SHORT_ADDR
            || src_addr >= 0xFFF8
            || frame_counter >= BATTERY_SWAP_LOW_FC_MAX
            || self
                .devices
                .get(&device_ieee)
                .is_some_and(|r| r.link_key.is_some())
        {
            return;
        }
        let silence_anchor_us = self
            .ed_last_valid_nwk_rx_us
            .get(&device_ieee)
            .copied()
            .unwrap_or(self.host_start_or_restore_us);
        if now_us.saturating_sub(silence_anchor_us) < BATTERY_SWAP_SILENCE_US {
            return;
        }
        let streak = if let Some(entry) = self.battery_swap_fc_streak.get_mut(&device_ieee) {
            if now_us.saturating_sub(entry.2) < BATTERY_SWAP_FC_WINDOW_US {
                if frame_counter > entry.0 {
                    entry.0 = frame_counter;
                    entry.1 = entry.1.saturating_add(1);
                }
                entry.1
            } else {
                *entry = (frame_counter, 1, now_us);
                1
            }
        } else {
            if self.battery_swap_fc_streak.len() >= MAX_BATTERY_SWAP_FC_STREAK {
                self.battery_swap_fc_streak
                    .retain(|_, v| now_us.saturating_sub(v.2) < BATTERY_SWAP_FC_WINDOW_US);
                if self.battery_swap_fc_streak.len() >= MAX_BATTERY_SWAP_FC_STREAK {
                    if let Some(oldest) = self
                        .battery_swap_fc_streak
                        .iter()
                        .min_by_key(|(_, v)| v.2)
                        .map(|(&k, _)| k)
                    {
                        self.battery_swap_fc_streak.remove(&oldest);
                    }
                }
            }
            self.battery_swap_fc_streak
                .insert(device_ieee, (frame_counter, 1, now_us));
            1
        };
        if streak >= BATTERY_SWAP_FC_THRESHOLD
            && self.can_send_battery_swap_leave(device_ieee, now_us)
        {
            if let Ok(frame) =
                self.build_encrypted_nwk_leave_request_spinel(src_addr, device_ieee, false, true)
            {
                self.record_battery_swap_leave_sent(device_ieee, now_us);
                self.enqueue_reply_spinel(src_addr, frame, now_us);
                self.battery_swap_fc_streak.remove(&device_ieee);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn handle_pending_tc_rejoin_cleanup(
        &mut self,
        nwk_header: &NwkHeader,
        nwk_payload: &[u8],
        auth_src_ieee: u64,
        is_direct_from_auth_src: bool,
        pending_reset_entry: crate::host::PendingTcRejoinEntry,
        now_us: u64,
    ) -> bool {
        let had_pending_tc_rejoin = is_direct_from_auth_src && pending_reset_entry.is_direct_rejoin;
        let is_awake_direct_neighbor = self
            .neighbors
            .get(nwk_header.src_addr)
            .is_some_and(|_| !self.sleepy_neighbors.contains(&nwk_header.src_addr));
        if had_pending_tc_rejoin
            && pending_reset_entry.is_sleepy_direct_rejoin
            && !is_awake_direct_neighbor
        {
            self.record_pending_rejoin_sleepy(auth_src_ieee, now_us);
        }
        let parsed_aps = if nwk_header.frame_ctrl.frame_type == NwkFrameType::Data {
            ApsHeader::parse(nwk_payload).ok().map(|(aps, _)| aps)
        } else {
            None
        };
        let is_aps_cmd_to_coord = nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
            && parsed_aps
                .as_ref()
                .is_some_and(|aps| aps.frame_type == ApsFrameType::Command);
        let is_ed_timeout_req = nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
            && nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
            && nwk_payload.first() == Some(&NWK_CMD_END_DEVICE_TIMEOUT_REQ);
        let is_node_desc_req = nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
            && parsed_aps.as_ref().is_some_and(|aps| {
                aps.frame_type == ApsFrameType::Data
                    && aps.dst_endpoint == Some(0)
                    && aps.profile_id == Some(PROFILE_ZDO)
                    && aps.cluster_id == Some(ZDO_NODE_DESC_REQ)
            });
        let is_device_annce_with_tc_rejoin_rebind =
            pending_reset_entry.tc_rejoin_new_short.is_some()
                && parsed_aps.as_ref().is_some_and(|aps| {
                    aps.frame_type == ApsFrameType::Data
                        && aps.dst_endpoint == Some(0)
                        && aps.profile_id == Some(PROFILE_ZDO)
                        && aps.cluster_id == Some(ZDO_DEVICE_ANNCE)
                });
        if !is_aps_cmd_to_coord
            && !is_device_annce_with_tc_rejoin_rebind
            && !is_ed_timeout_req
            && !is_node_desc_req
        {
            self.pending_tc_rejoin_fc_reset.remove(&auth_src_ieee);
        }
        had_pending_tc_rejoin
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn check_orphan_end_device_initiator(
        &mut self,
        nwk_header: &NwkHeader,
        nwk_payload: &[u8],
        src_addr: u16,
        auth_src_ieee: u64,
        bound_nwk_src_ieee: Option<u64>,
        had_pending_tc_rejoin: bool,
        now_us: u64,
    ) -> bool {
        let is_exempt_cmd = nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
            && matches!(
                nwk_payload.first(),
                Some(&NWK_CMD_REJOIN_REQUEST | &NWK_CMD_LEAVE | &NWK_CMD_END_DEVICE_TIMEOUT_REQ)
            );
        let is_rejoin_device_annce = had_pending_tc_rejoin
            && nwk_header.frame_ctrl.frame_type == NwkFrameType::Data
            && ApsHeader::parse(nwk_payload).is_ok_and(|(aps, _)| {
                aps.frame_type == ApsFrameType::Data
                    && aps.dst_endpoint == Some(0)
                    && aps.profile_id == Some(PROFILE_ZDO)
                    && aps.cluster_id == Some(ZDO_DEVICE_ANNCE)
            });
        let has_pending_rejoin = self
            .pending_rejoin_sleepy
            .get(&auth_src_ieee)
            .is_some_and(|&ts| now_us.saturating_sub(ts) <= PENDING_REJOIN_SLEEPY_TTL_US)
            || self
                .pending_join_timeouts
                .get(&auth_src_ieee)
                .is_some_and(|p| {
                    p.parent_short == COORDINATOR_SHORT_ADDR
                        && p.is_direct_end_device
                        && p.device_short == src_addr
                        && now_us < p.deadline_us
                });
        if !is_exempt_cmd && !has_pending_rejoin && !is_rejoin_device_annce {
            let is_known_child = self.end_device_children.contains(&auth_src_ieee)
                || bound_nwk_src_ieee.is_some_and(|ieee| self.end_device_children.contains(&ieee));
            if !is_known_child {
                let is_known_router = self
                    .neighbors
                    .get(src_addr)
                    .is_some_and(|n| n.device_type == DeviceType::Router);
                if !is_known_router && self.can_send_orphan_leave(auth_src_ieee, now_us) {
                    if let Ok(frame) = self.build_encrypted_nwk_leave_request_spinel(
                        src_addr,
                        auth_src_ieee,
                        false,
                        true,
                    ) {
                        self.record_orphan_leave_sent(auth_src_ieee, now_us);
                        // Direct TX (`IndirectTx = FALSE`) per `05-3474-23` §3.6.2.2 p. 373.
                        self.push_immediate_tx(frame);
                    }
                }
                return true;
            }
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn send_unknown_nwk_command_status(
        &mut self,
        src_addr: u16,
        mac_src: Addr,
        cmd_id: u8,
        now_us: u64,
    ) {
        let mac_dst = match mac_src {
            Addr::Short(s) => s,
            _ => src_addr,
        };
        let has_headroom = self.is_sleepy_reply_target(mac_dst, now_us)
            || self.immediate_tx.len() < crate::host::MAX_IMMEDIATE_TX.saturating_sub(8);
        if mac_dst != COORDINATOR_SHORT_ADDR && mac_dst < 0xFFF8 && has_headroom {
            if now_us.saturating_sub(self.nwk_status_tx_window_start_us) >= 1_000_000 {
                self.nwk_status_tx_window_start_us = now_us;
                self.nwk_status_tx_window_count = 0;
            }
            if self.nwk_status_tx_window_count < crate::host::NWK_STATUS_MAX_PER_SEC {
                self.nwk_status_tx_window_count += 1;
                let addr_le = src_addr.to_le_bytes();
                let status_bytes = [
                    NWK_CMD_NETWORK_STATUS,
                    NWK_STATUS_UNKNOWN_COMMAND,
                    addr_le[0],
                    addr_le[1],
                    cmd_id,
                ];
                let dst_ieee = self.short_to_ieee.get(&src_addr).copied();
                if let Ok(frame) = self.build_encrypted_nwk_command_spinel_with_options(
                    src_addr,
                    mac_dst,
                    dst_ieee,
                    Some(self.config.ext_addr),
                    30,
                    &status_bytes,
                ) {
                    self.enqueue_reply_spinel(mac_dst, frame, now_us);
                }
            }
        }
    }

    /// Forward a unicast NWK frame whose destination is not `COORDINATOR_SHORT_ADDR`
    /// (`05-3474-23` §3.6.3), using zero-allocation relay encoding.
    #[inline(never)]
    fn forward_unicast_nwk_frame(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        auth_src_ieee: u64,
        nwk_payload: &[u8],
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let is_route_record = nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
            && nwk_payload.first() == Some(&NWK_CMD_ROUTE_RECORD);
        if nwk_header.radius > 1 {
            let mut relay_buf = [0u16; MAX_SOURCE_ROUTE_HOPS];
            let fwd_target: Option<(u16, Option<(u8, usize)>)> = if self
                .neighbors
                .get(nwk_header.dst_addr)
                .is_some_and(|n| n.device_type == DeviceType::EndDevice)
            {
                Some((nwk_header.dst_addr, None))
            } else if let Some(sr) = nwk_header.source_route.as_ref() {
                if sr.relays.is_empty() || usize::from(sr.relay_index) >= sr.relays.len() {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
                if sr.relays.get(usize::from(sr.relay_index)) != Some(&COORDINATOR_SHORT_ADDR) {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
                if sr.relay_index == 0 {
                    Some((nwk_header.dst_addr, None))
                } else if sr.relays.len() <= MAX_SOURCE_ROUTE_HOPS {
                    let count = sr.relays.len();
                    relay_buf[..count].copy_from_slice(&sr.relays);
                    let next_idx = sr.relay_index - 1;
                    let mac_dst = relay_buf[usize::from(next_idx)];
                    Some((mac_dst, Some((next_idx, count))))
                } else {
                    None
                }
            } else if self
                .neighbors
                .get(nwk_header.dst_addr)
                .is_some_and(|n| n.outgoing_cost > 0)
            {
                Some((nwk_header.dst_addr, None))
            } else if let Some(relays) = self
                .source_routes
                .get_relays(nwk_header.dst_addr)
                .filter(|r| !r.is_empty() && r.len() <= MAX_SOURCE_ROUTE_HOPS)
            {
                let count = relays.len();
                relay_buf[..count].copy_from_slice(relays);
                let next_idx = (count - 1) as u8;
                let mac_dst = relay_buf[count - 1];
                Some((mac_dst, Some((next_idx, count))))
            } else {
                None
            };
            let mac_src_short = match mac_src {
                Addr::Short(s) => Some(s),
                Addr::Extended(e) => self.ieee_to_short(e),
                Addr::None => None,
            };
            let fwd_target = fwd_target.filter(|&(mac_dst, _)| {
                mac_dst != COORDINATOR_SHORT_ADDR
                    && mac_dst < 0xFFF8
                    && mac_src_short != Some(mac_dst)
                    && !self
                        .neighbors
                        .get(mac_dst)
                        .is_some_and(|n| n.outgoing_cost == 0)
            });
            if let Some((mac_dst, fwd_sr)) = fwd_target {
                let mut rr_buf = [0u8; MAX_PSDU_LEN];
                let fwd_payload: &[u8] = if is_route_record {
                    // 05-3474-23 §3.6.4.5.5: when forwarding a third-party Route Record,
                    // increment relay_count and append our own 16-bit address (0x0000);
                    // discard silently if malformed, already at MAX_SOURCE_ROUTE_HOPS, or overflowing.
                    if nwk_payload.len() < 2 {
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                    }
                    let relay_count = usize::from(nwk_payload[1]);
                    let expected_len =
                        match relay_count.checked_mul(2).and_then(|n| n.checked_add(2)) {
                            Some(l) => l,
                            None => return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None)),
                        };
                    if relay_count >= MAX_SOURCE_ROUTE_HOPS
                        || nwk_payload.len() != expected_len
                        || expected_len + 2 > MAX_PSDU_LEN
                    {
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                    }
                    rr_buf[..expected_len].copy_from_slice(nwk_payload);
                    rr_buf[1] = (relay_count + 1) as u8;
                    rr_buf[expected_len..expected_len + 2]
                        .copy_from_slice(&COORDINATOR_SHORT_ADDR.to_le_bytes());
                    &rr_buf[..expected_len + 2]
                } else {
                    nwk_payload
                };
                if !self.is_sleepy_reply_target(mac_dst, now_us)
                    && self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
                {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
                let nwk_fc = self.alloc_nwk_frame_counter()?;
                let mut fwd_fcf = nwk_header.frame_ctrl;
                fwd_fcf.end_device_initiator = false;
                fwd_fcf.source_route = fwd_sr.is_some();
                if fwd_fcf.source_route {
                    fwd_fcf.discover_route = NwkDiscoverRoute::Suppress;
                }
                let fwd_hdr = NwkHeader {
                    frame_ctrl: fwd_fcf,
                    dst_addr: nwk_header.dst_addr,
                    src_addr: nwk_header.src_addr,
                    radius: nwk_header.radius - 1,
                    seq_num: nwk_header.seq_num,
                    dst_ieee: nwk_header.dst_ieee,
                    src_ieee: nwk_header.src_ieee,
                    multicast_ctrl: nwk_header.multicast_ctrl,
                    source_route: None,
                };
                let fwd_aux = NwkAuxSecHeader::network_key(
                    nwk_fc,
                    self.config.ext_addr,
                    self.config.network_key_seq_num,
                );
                let sr_arg = fwd_sr.map(|(idx, count)| (idx, &relay_buf[..count]));
                let mut nwk_buf = [0u8; MAX_PSDU_LEN];
                if let Ok(nwk_len) = encrypt_nwk_frame_with_relays_into(
                    &fwd_hdr,
                    sr_arg,
                    &fwd_aux,
                    fwd_payload,
                    &self.nwk_cipher,
                    &mut nwk_buf,
                ) {
                    let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
                    if let Ok(len) = self.wrap_mac_data_spinel_into(
                        mac_dst,
                        true,
                        &nwk_buf[..nwk_len],
                        &mut spinel_buf,
                    ) {
                        self.mark_sent_ext_nonce_short(mac_dst);
                        self.enqueue_forwarded_spinel_slice(mac_dst, &spinel_buf[..len], now_us);
                    }
                }
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
        }
        let is_net_status = nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
            && nwk_payload.first() == Some(&NWK_CMD_NETWORK_STATUS);
        if !is_net_status
            && !is_route_record
            && nwk_header.radius > 1
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
        {
            let status_code = if nwk_header.frame_ctrl.source_route {
                NWK_STATUS_SOURCE_ROUTE_FAILURE
            } else {
                NWK_STATUS_LINK_FAILURE
            };
            let dst_le = nwk_header.dst_addr.to_le_bytes();
            let status_bytes = [NWK_CMD_NETWORK_STATUS, status_code, dst_le[0], dst_le[1]];
            let mac_dst = match mac_src {
                Addr::Short(s) => {
                    if self
                        .short_to_ieee
                        .get(&s)
                        .is_some_and(|&e| e != auth_src_ieee)
                    {
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                    }
                    s
                }
                _ => src_addr,
            };
            let has_headroom = self.is_sleepy_reply_target(mac_dst, now_us)
                || self.immediate_tx.len() < crate::host::MAX_IMMEDIATE_TX.saturating_sub(8);
            if mac_dst != COORDINATOR_SHORT_ADDR && mac_dst < 0xFFF8 && has_headroom {
                if now_us.saturating_sub(self.nwk_status_tx_window_start_us) >= 1_000_000 {
                    self.nwk_status_tx_window_start_us = now_us;
                    self.nwk_status_tx_window_count = 0;
                }
                if self.nwk_status_tx_window_count < crate::host::NWK_STATUS_MAX_PER_SEC {
                    self.nwk_status_tx_window_count += 1;
                    let dst_ieee = self.short_to_ieee.get(&src_addr).copied();
                    if let Ok(frame) = self.build_encrypted_nwk_command_spinel_with_options(
                        src_addr,
                        mac_dst,
                        dst_ieee,
                        Some(self.config.ext_addr),
                        30,
                        &status_bytes,
                    ) {
                        self.enqueue_reply_spinel(mac_dst, frame, now_us);
                    }
                }
            }
        }
        Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None))
    }
}
