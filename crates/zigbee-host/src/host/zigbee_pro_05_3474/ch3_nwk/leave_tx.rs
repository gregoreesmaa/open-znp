//! Zigbee PRO NWK Leave RX (`05-3474-23` §3.4.4) and encrypted NWK TX Spinel builders
//! (`05-3474-23` §3.2–3.4, §3.4.10).

use alloc::vec::Vec;

use ieee802154_core::frame::{Addr, FrameError, MAX_PSDU_LEN};

use crate::host::bdb_13_0402::sec10_tclk::DIAG_DEV_LEAVE;
use crate::host::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, COORDINATOR_SHORT_ADDR, MAC_BROADCAST_ADDR,
    PENDING_REJOIN_SLEEPY_TTL_US,
};
use crate::nwk::{
    build_leave_cmd, build_network_update_cmd, encrypt_nwk_frame_into,
    encrypt_nwk_frame_with_relays_parts_into, parse_leave_cmd, LeaveCmd, NetworkUpdateCmd,
    NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl, NwkHeader, NWK_BROADCAST_ALL,
    NWK_CMD_LEAVE, NWK_UPDATE_TYPE_PAN_ID_UPDATE,
};

impl ZigbeeHost {
    /// Handle an incoming NWK `Leave` (`0x04`) indication per `05-3474-23` §3.4.4.
    pub(super) fn handle_nwk_leave_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        aux: &NwkAuxSecHeader,
        auth_src_ieee: u64,
        nwk_payload: &[u8],
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let cmd_id = NWK_CMD_LEAVE;
        let leave = parse_leave_cmd(nwk_payload)?;
        if leave.request {
            return Ok((HostEvent::NwkCommand { src_addr, cmd_id }, None));
        }
        let device_ieee = nwk_header
            .src_ieee
            .or_else(|| self.short_to_ieee.get(&src_addr).copied())
            .or(aux.source_ieee)
            .unwrap_or(auth_src_ieee);
        let is_direct_hop = match mac_src {
            Addr::Short(s) => s == src_addr && s != COORDINATOR_SHORT_ADDR && s < 0xFFF8,
            Addr::Extended(e) => e == device_ieee,
            Addr::None => false,
        };
        if !is_direct_hop
            || device_ieee != auth_src_ieee
            || self
                .short_to_ieee
                .get(&src_addr)
                .is_some_and(|&bound| bound != device_ieee)
            || self
                .ieee_to_short(device_ieee)
                .is_some_and(|bound_short| bound_short != src_addr)
        {
            return Ok((HostEvent::NwkCommand { src_addr, cmd_id }, None));
        }
        let has_verified_link_key = self
            .devices
            .get(&device_ieee)
            .is_some_and(|rec| rec.link_key.is_some());
        if !leave.rejoin && !has_verified_link_key {
            self.purge_device_state(src_addr, device_ieee);
        } else {
            self.source_routes.invalidate_addr(src_addr);
            let mut child_state_changed = self.remove_end_device_child(device_ieee);
            self.clear_aged_out_child(device_ieee);
            self.pending_rejoin_sleepy.remove(&device_ieee);
            self.clear_indirect_tx_and_aliases(device_ieee);
            self.neighbors.remove(src_addr);
            self.neighbor_link_costs.remove(&src_addr);
            child_state_changed |= self.sleepy_neighbors.remove(&src_addr);
            child_state_changed |= self.end_device_timeouts.remove(&src_addr).is_some();
            self.clear_aps_frag_slots_for(src_addr, Some(device_ieee));
            self.pending_tclk_cmd_retries
                .retain(|r| r.src_short != src_addr);
            self.last_confirm_keys.retain(|&(s, _, _)| s != src_addr);
            self.clear_pending_tunnel_retry(device_ieee);
            self.pending_join_timeouts.remove(&device_ieee);
            if !leave.rejoin {
                self.shaper.purge_device(src_addr);
            } else {
                self.shaper.purge_device_queues_keep_groups(src_addr);
            }
            if child_state_changed {
                self.addr_table_dirty = true;
            }
        }
        self.last_device_left_flags = (leave.request, leave.remove_children);
        self.record_tclk_diag(
            DIAG_DEV_LEAVE,
            u8::from(leave.rejoin),
            src_addr,
            (device_ieee & 0xFFFF) as u16,
            now_us,
        );
        return Ok((
            HostEvent::DeviceLeft {
                short_addr: src_addr,
                ieee: device_ieee,
                rejoin: leave.rejoin,
            },
            None,
        ));
    }

    pub(in crate::host) fn build_encrypted_nwk_data_spinel_into(
        &mut self,
        nwk_dst: u16,
        is_unicast: bool,
        aps_payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        self.build_encrypted_nwk_data_spinel_with_ieee_inner(
            nwk_dst,
            None,
            None,
            is_unicast,
            false,
            None,
            aps_payload,
            out,
        )
    }

    pub(in crate::host) fn build_encrypted_nwk_data_spinel_direct_into(
        &mut self,
        nwk_dst: u16,
        is_unicast: bool,
        aps_payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        self.build_encrypted_nwk_data_spinel_with_ieee_inner(
            nwk_dst,
            None,
            None,
            is_unicast,
            true,
            None,
            aps_payload,
            out,
        )
    }

    pub(in crate::host) fn build_encrypted_nwk_data_spinel_with_relays_into(
        &mut self,
        nwk_dst: u16,
        is_unicast: bool,
        relay_override: Option<&[u16]>,
        aps_payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        self.build_encrypted_nwk_data_spinel_with_ieee_inner(
            nwk_dst,
            None,
            None,
            is_unicast,
            false,
            relay_override,
            aps_payload,
            out,
        )
    }

    pub(in crate::host) fn build_encrypted_nwk_data_spinel_with_relays(
        &mut self,
        nwk_dst: u16,
        is_unicast: bool,
        relay_override: Option<&[u16]>,
        aps_payload: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let mut buf = [0u8; 3 + MAX_PSDU_LEN];
        let len = self.build_encrypted_nwk_data_spinel_with_relays_into(
            nwk_dst,
            is_unicast,
            relay_override,
            aps_payload,
            &mut buf,
        )?;
        Ok(buf[..len].to_vec())
    }

    /// Return `true` when outbound unicast frames to `nwk_dst` should skip any cached multi-hop
    /// source route because the device has an active direct-hop `pending_join_timeouts` or
    /// `pending_rejoin_sleepy` entry (S12-1).
    pub(in crate::host) fn should_skip_source_route(&self, nwk_dst: u16) -> bool {
        if self.pending_join_timeouts.is_empty() && self.pending_rejoin_sleepy.is_empty() {
            return false;
        }
        self.short_to_ieee.get(&nwk_dst).is_some_and(|ieee| {
            let has_verified_tclk = self.devices.get(ieee).and_then(|r| r.link_key).is_some();
            (!has_verified_tclk
                && self.pending_join_timeouts.get(ieee).is_some_and(|pjt| {
                    pjt.parent_short == COORDINATOR_SHORT_ADDR
                        && pjt.device_short == nwk_dst
                        && self.last_tick_us < pjt.deadline_us
                }))
                || self.pending_rejoin_sleepy.get(ieee).is_some_and(|&ts| {
                    self.last_tick_us.saturating_sub(ts) <= PENDING_REJOIN_SLEEPY_TTL_US
                })
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_encrypted_nwk_data_spinel_with_ieee_inner(
        &mut self,
        nwk_dst: u16,
        dst_ieee: Option<u64>,
        src_ieee: Option<u64>,
        is_unicast: bool,
        force_direct: bool,
        relay_override: Option<&[u16]>,
        aps_payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let nwk_seq = self.alloc_nwk_seq();
        let nwk_fc = self.alloc_nwk_frame_counter()?;

        let sr_relays = if !is_unicast || force_direct {
            None
        } else if let Some(relays) = relay_override.filter(|r| !r.is_empty()) {
            Some(relays)
        } else if !self.should_skip_source_route(nwk_dst) {
            self.source_routes.get_relays(nwk_dst)
        } else {
            None
        };
        let mut nwk_fcf = NwkFrameControl::data_secured();
        nwk_fcf.source_route = sr_relays.is_some();
        nwk_fcf.dst_ieee = dst_ieee.is_some();
        nwk_fcf.src_ieee = src_ieee.is_some();
        if !is_unicast || sr_relays.is_some() {
            nwk_fcf.discover_route = NwkDiscoverRoute::Suppress;
        }

        let mac_dst = if !is_unicast {
            MAC_BROADCAST_ADDR
        } else if let Some(relays) = sr_relays {
            *relays.last().unwrap_or(&nwk_dst)
        } else {
            nwk_dst
        };

        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: nwk_dst,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 30,
            seq_num: nwk_seq,
            dst_ieee,
            src_ieee,
            multicast_ctrl: None,
            source_route: None,
        };
        // EDGE-CASE: Only omit extended_nonce on unicast to an established next-hop
        // (has_nwk_fc && sent_ext_nonce); initial/unestablished peers always receive the full
        // 8-byte source_ieee.
        let use_compact = self.config.compact_unicast_nonce
            && is_unicast
            && self.is_established_next_hop(mac_dst);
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
            aps_payload,
            &[],
            &self.nwk_cipher,
            &mut nwk_buf,
        )?;
        let total_len =
            self.wrap_mac_data_spinel_into(mac_dst, is_unicast, &nwk_buf[..nwk_len], out)?;
        if is_unicast && !use_compact {
            self.mark_sent_ext_nonce_short(mac_dst);
        }
        Ok(total_len)
    }

    pub(in crate::host) fn build_encrypted_nwk_data_spinel(
        &mut self,
        nwk_dst: u16,
        is_unicast: bool,
        aps_payload: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let mut buf = [0u8; 3 + MAX_PSDU_LEN];
        let len =
            self.build_encrypted_nwk_data_spinel_into(nwk_dst, is_unicast, aps_payload, &mut buf)?;
        Ok(buf[..len].to_vec())
    }

    #[inline(never)]
    pub(in crate::host) fn build_unsecured_nwk_rejoin_response_spinel(
        &mut self,
        nwk_dst: u16,
        mac_dst: u16,
        dst_ieee: u64,
        nwk_cmd_payload: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let nwk_seq = self.alloc_nwk_seq();
        let mut nwk_fcf = NwkFrameControl::command_secured();
        nwk_fcf.security = false;
        nwk_fcf.dst_ieee = true;
        nwk_fcf.src_ieee = true;
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: nwk_dst,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 30,
            seq_num: nwk_seq,
            dst_ieee: Some(dst_ieee),
            src_ieee: Some(self.config.ext_addr),
            multicast_ctrl: None,
            source_route: None,
        };
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let hdr_len = nwk_hdr.encoded_len();
        let total = hdr_len + nwk_cmd_payload.len();
        if total > MAX_PSDU_LEN {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        nwk_hdr.try_encode_into(&mut nwk_buf[..hdr_len])?;
        nwk_buf[hdr_len..total].copy_from_slice(nwk_cmd_payload);
        self.wrap_mac_data_spinel(mac_dst, true, &nwk_buf[..total])
    }

    #[inline(never)]
    pub(in crate::host) fn build_encrypted_nwk_rejoin_response_spinel(
        &mut self,
        nwk_dst: u16,
        mac_dst: u16,
        dst_ieee: u64,
        nwk_cmd_payload: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let src_ieee = self.config.ext_addr;
        self.build_encrypted_nwk_command_spinel_with_options(
            nwk_dst,
            mac_dst,
            Some(dst_ieee),
            Some(src_ieee),
            30,
            nwk_cmd_payload,
        )
    }

    /// Build a secured 1-hop NWK `Leave` request Spinel frame per `05-3474-23` §3.4.4.2 (p. 303):
    /// `radius = 1`, `src_ieee` present (coordinator IEEE), `dst_ieee` present (target IEEE).
    #[inline(never)]
    pub fn build_encrypted_nwk_leave_request_spinel(
        &mut self,
        dst_short: u16,
        dst_ieee: u64,
        remove_children: bool,
        rejoin: bool,
    ) -> Result<Vec<u8>, HostError> {
        let leave_bytes = build_leave_cmd(&LeaveCmd {
            remove_children,
            request: true,
            rejoin,
        });
        let src_ieee = self.config.ext_addr;
        self.build_encrypted_nwk_command_spinel_with_options(
            dst_short,
            dst_short,
            Some(dst_ieee),
            Some(src_ieee),
            1,
            &leave_bytes,
        )
    }

    #[inline(never)]
    pub(in crate::host) fn build_encrypted_nwk_command_spinel_with_options(
        &mut self,
        nwk_dst: u16,
        mac_dst: u16,
        dst_ieee: Option<u64>,
        src_ieee: Option<u64>,
        radius: u8,
        nwk_cmd_payload: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let nwk_seq = self.alloc_nwk_seq();
        let nwk_fc = self.alloc_nwk_frame_counter()?;
        let mut nwk_fcf = NwkFrameControl::command_secured();
        nwk_fcf.dst_ieee = dst_ieee.is_some();
        nwk_fcf.src_ieee = src_ieee.is_some();
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: nwk_dst,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius,
            seq_num: nwk_seq,
            dst_ieee,
            src_ieee,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(
            nwk_fc,
            self.config.ext_addr,
            self.config.network_key_seq_num,
        );
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let nwk_len = encrypt_nwk_frame_into(
            &nwk_hdr,
            &aux,
            nwk_cmd_payload,
            &self.nwk_cipher,
            &mut nwk_buf,
        )?;
        self.wrap_mac_data_spinel(mac_dst, true, &nwk_buf[..nwk_len])
    }

    /// Increment `nwkUpdateId` and build an NWK-encrypted broadcast (`0xFFFF`) `Network Update`
    /// (`0x0A`, PAN ID update) Spinel frame sent under the **old** PAN ID (`05-3474-23` §3.4.10, pp. 311–312).
    pub fn build_network_update_pan_id_spinel(
        &mut self,
        new_pan_id: u16,
        now_us: u64,
    ) -> Result<Vec<u8>, HostError> {
        self.config.nwk_update_id = self.config.nwk_update_id.wrapping_add(1);
        let payload = build_network_update_cmd(&NetworkUpdateCmd {
            update_type: NWK_UPDATE_TYPE_PAN_ID_UPDATE,
            epid: self.config.extended_pan_id,
            update_id: self.config.nwk_update_id,
            new_pan_id,
        });
        let bcast = crate::storm_shaper::BroadcastTx {
            dst_addr: NWK_BROADCAST_ALL,
            is_nwk_command: true,
            radius: 30,
            payload,
        };
        let mut out = [0u8; MAX_PSDU_LEN + 8];
        let len = self.build_broadcast_spinel_into(&bcast, now_us, false, &mut out)?;
        Ok(out[..len].to_vec())
    }
}
