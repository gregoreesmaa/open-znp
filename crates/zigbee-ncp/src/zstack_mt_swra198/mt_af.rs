// SPDX-License-Identifier: MIT OR Apache-2.0

//! TI Z-Stack `MT_AF` Subsystem (`SWRA198` §3.2, `docs/SPEC_INDEX.md` #4):
//! - `AF_DATA_REQUEST`, `AF_DATA_REQUEST_EXT`, `AF_DATA_REQUEST_SRC_RTG` outbound translation
//!   (including transparent outbound APS fragmentation per Zigbee PRO `05-3474-23` §2.2.8.4.5
//!   for acknowledged non-APS-encrypted unicast payloads up to `APS_FRAG_MAX_PAYLOAD = 230` B).
//! - `AF_INCOMING_MSG` & `AF_INCOMING_MSG_EXT` (Inter-PAN) AREQ emission.
//! - `AF_DATA_CONFIRM` AREQ emission.
//! - `AF_INTER_PAN_CTL` channel switching.
//! - Note on `AF_DATA_STORE` (`0x11`) / `AF_DATA_RETRIEVE` (`0x12`): intentionally omitted
//!   because neither ZHA (`zigpy-znp`) nor Zigbee2MQTT (`zigbee-herdsman`) ever invokes them;
//!   single-frame MT `AF_DATA_REQUEST*` and `AF_INCOMING_MSG` already carry up to 230 B directly.

#[cfg(feature = "green-power")]
use alloc::boxed::Box;
use alloc::vec::Vec;
#[cfg(feature = "green-power")]
use core::num::NonZeroU64;

use ieee802154_core::frame::MAX_PSDU_LEN;
#[cfg(feature = "multipan-shaper")]
use zigbee_host::CLUSTER_ON_OFF;
use zigbee_host::{
    ApsDeliveryMode, ApsFrameType, ApsHeader, RxApsMeta, ZigbeeHost, CLUSTER_GROUPS, PROFILE_HA,
    PROFILE_ZDO,
};
#[cfg(feature = "green-power")]
use zigbee_host::{GpReplayTable, CLUSTER_GREEN_POWER, ENDPOINT_GREEN_POWER, PROFILE_GP};
#[cfg(feature = "touchlink")]
use zigbee_host::{CLUSTER_TOUCHLINK, PROFILE_ZLL};
use zigbee_znp::{
    af_cmd, AfIncomingMsgExtRef, AfIncomingMsgRef, AfSendRequestRef, MtCmdType, MtFrameRef,
    MtSubsys, NvStore, ZnpServer, ZnpStatus, MAX_PAYLOAD_LEN,
};

use crate::ncp::{
    flush_host_spinel_into, is_zcl_remove_all_groups, parse_zcl_add_group_id,
    parse_zcl_remove_group_id, push_pending_non_ack_af_confirm, push_znp_frame_with_into,
    register_group_member_ep_in, remove_from_all_groups_ep_in, remove_from_group_ep_in, FrameQueue,
    PendingNonAckAfConfirm, PendingSpinelTxConfirm, SmallMap, ZigbeeNcp, COORD_SHORT_ADDR,
    NWK_BROADCAST_RX_ON_IDLE,
};
#[cfg(feature = "touchlink")]
use crate::ncp::{
    occupied_tid_mask, push_spinel_tx_with_channel_into, record_pending_spinel_tx_into,
    MAC_BROADCAST_ADDR,
};
#[cfg(feature = "multipan-shaper")]
use crate::ncp::{parse_coalesced_light_zcl, parse_zcl_on_off_state};
#[cfg(feature = "green-power")]
use crate::zstack_mt_swra198::mt_gp::{
    sniff_zcl_gp_commissioning_mode, sniff_zcl_gp_pairing, GpKeyEntry,
};

impl<N: NvStore> ZigbeeNcp<N> {
    /// Emit an `AF_INCOMING_MSG` (`SWRA198` §3.2.2.8) AREQ frame.
    #[cfg(feature = "green-power")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit_af_incoming(
        &mut self,
        src_addr: u16,
        src_ep: u8,
        cluster_id: u16,
        data: &[u8],
        link_quality: u8,
        now_us: u64,
        aps_meta: Option<&RxApsMeta>,
    ) {
        emit_af_incoming_into(
            &self.server,
            &mut self.znp_tx,
            src_addr,
            src_ep,
            cluster_id,
            data,
            link_quality,
            now_us,
            aps_meta,
        );
    }

    /// Emit an `AF_INCOMING_MSG_EXT` (`SWRA198` §3.2.2.9) AREQ frame for an incoming
    /// Inter-PAN / Touchlink frame (`13-0402-13` §8.7–8.8).
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit_af_interpan_incoming(
        &mut self,
        src_pan_id: u16,
        src_ieee: Option<u64>,
        src_short: Option<u16>,
        cluster_id: u16,
        group_id: Option<u16>,
        was_broadcast: bool,
        payload: &[u8],
        link_quality: u8,
        now_us: u64,
    ) {
        let (src_addr_mode, src_addr) = if let Some(ieee) = src_ieee {
            (0x03, ieee.to_le_bytes())
        } else if let Some(short) = src_short {
            let mut buf = [0u8; 8];
            buf[..2].copy_from_slice(&short.to_le_bytes());
            (0x02, buf)
        } else {
            (0x00, [0u8; 8])
        };
        let tsn = zcl_tsn(payload);
        let msg = AfIncomingMsgExtRef {
            group_id: group_id.unwrap_or(0),
            cluster_id,
            src_addr_mode,
            src_addr,
            src_endpoint: 0xFE,
            src_pan_id,
            dst_endpoint: self.server.interpan_endpoint().unwrap_or(12),
            was_broadcast: u8::from(was_broadcast),
            link_quality,
            security_use: 0,
            timestamp: (now_us / 1_000) as u32,
            trans_seq_num: tsn,
            data: payload,
            mac_src_addr: Some(src_short.unwrap_or(0xFFFE)),
            msg_result_radius: Some(0),
        };
        let payload_len = msg.payload_len();
        if payload_len > MAX_PAYLOAD_LEN {
            return;
        }
        self.push_znp_frame_with(
            MtCmdType::Areq,
            MtSubsys::Af,
            af_cmd::INCOMING_MSG_EXT,
            payload_len,
            |buf| msg.encode_payload_into(buf).ok(),
        );
    }

    /// Emit an `AF_DATA_CONFIRM` (`SWRA198` §3.2.2.1) AREQ frame.
    pub(crate) fn push_af_data_confirm(&mut self, status: u8, endpoint: u8, trans_id: u8) {
        let payload = [status, endpoint, trans_id];
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Af,
            af_cmd::DATA_CONFIRM,
            &payload,
        ));
    }

    /// Execute a deferred `AF_INTER_PAN_CTL` (`SWRA198` §3.2.1.6) channel control command.
    #[cold]
    #[inline(never)]
    pub(crate) fn handle_interpan_ctl(
        &mut self,
        action: zigbee_znp::InterPanCtlAction,
        prev_channel: u8,
        now_us: u64,
    ) {
        match action {
            zigbee_znp::InterPanCtlAction::Set { channel } => {
                if self.host.is_some() {
                    self.interpan_set_at_us = Some(now_us);
                    #[cfg(feature = "radio-spinel")]
                    self.reset_phy_channel_sync();
                    self.emit_channel_switch_with_ch26_power(Some(prev_channel), channel);
                }
            }
            zigbee_znp::InterPanCtlAction::Clr => {
                self.interpan_set_at_us = None;
                if let Some(ch) = self.host.as_ref().map(|h| h.config().channel) {
                    #[cfg(feature = "radio-spinel")]
                    self.reset_phy_channel_sync();
                    self.emit_channel_switch_with_ch26_power(Some(prev_channel), ch);
                    self.flush_host_spinel(now_us);
                }
            }
            zigbee_znp::InterPanCtlAction::Reg { .. } | zigbee_znp::InterPanCtlAction::Chk => {}
        }
    }
}

/// Translate `AF_DATA_REQUEST`, `AF_DATA_REQUEST_EXT`, and `AF_DATA_REQUEST_SRC_RTG`
/// (`SWRA198` §3.2.1.2–3.2.1.4) into [`ZigbeeHost`] unicast, groupcast, broadcast, or
/// Inter-PAN TX frames.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_send_af_data(
    host: Option<&mut ZigbeeHost>,
    group_members: &mut SmallMap<u16, Vec<u16>>,
    non_ep1_group_members: &mut SmallMap<u16, Vec<(u16, u8)>>,
    non_ep1_overflowed: &mut bool,
    #[cfg(feature = "green-power")] gp_keys: &mut Vec<GpKeyEntry>,
    #[cfg(feature = "green-power")] gp_replay: &mut Option<Box<GpReplayTable>>,
    #[cfg(feature = "green-power")] gp_unverified_dedup: &mut Vec<(
        zigbee_host::GpAppId,
        u64,
        u8,
        u32,
        u64,
    )>,
    #[cfg(feature = "green-power")] gp_commissioning_until_us: &mut Option<NonZeroU64>,
    #[cfg(feature = "green-power")] gp_commissioning_exit_on_pairing: &mut bool,
    spinel_tx: &mut FrameQueue,
    evicted_confirms: &mut Vec<(u8, u8, u8)>,
    pending_spinel_tx: &mut Vec<PendingSpinelTxConfirm>,
    pending_non_ack_af_confirms: &mut Vec<PendingNonAckAfConfirm>,
    use_ot_stream_raw_meta: bool,
    direct_radio_track_tx: bool,
    interpan_channel: Option<u8>,
    fc_persist_blocked: bool,
    _last_tick_us: u64,
    registered_profile_id: Option<u16>,
    req: AfSendRequestRef<'_>,
    now_us: u64,
) -> (u8, bool, Option<(u16, u8)>, bool) {
    const AF_OPT_ACK_REQUEST: u8 = 0x10;
    const AF_OPT_SUPPRESS_ROUTE_DISC_NETWORK: u8 = 0x20;
    const AF_OPT_EN_SECURITY: u8 = 0x40;
    const AF_OPT_SKIP_ROUTING: u8 = 0x80;
    const APS_SEC_OVERHEAD: usize = 13 + 4; // extended-nonce aux header (13) + MIC-32 (4)
    let Some(host) = host else {
        return (ZnpStatus::Failure.as_u8(), false, None, false);
    };
    let interpan_off_channel = interpan_channel.is_some_and(|ch| ch != host.config().channel);
    let track_tx_status = use_ot_stream_raw_meta || direct_radio_track_tx;
    let aps_security = (req.options & AF_OPT_EN_SECURITY) != 0;

    // Inter-PAN / Touchlink TX (13-0402 §10.2.1): matches TI Z-Stack's
    // `StubAPS_InterPan(panId, endPoint)` rule so normal intra-PAN ZLL traffic
    // from an endpoint registered via `AF_INTER_PAN_CTL(Reg)` is never hijacked.
    let is_interpan =
        req.dst_endpoint == 0xFE || (req.dst_pan_id != 0 && req.dst_pan_id != host.config().pan_id);
    if is_interpan {
        if aps_security {
            return (ZnpStatus::ApsSecurityFail.as_u8(), false, None, false);
        }
        #[cfg(feature = "touchlink")]
        {
            let (status, confirm_deferred) = handle_send_af_interpan(
                host,
                spinel_tx,
                evicted_confirms,
                pending_spinel_tx,
                use_ot_stream_raw_meta,
                track_tx_status,
                interpan_channel,
                registered_profile_id,
                req,
                now_us,
            );
            return (status, false, None, confirm_deferred);
        }
        #[cfg(not(feature = "touchlink"))]
        return (ZnpStatus::UnsupportedMode.as_u8(), false, None, false);
    }

    if fc_persist_blocked
        || host.nwk_frame_counter() == u32::MAX
        || (aps_security && host.aps_frame_counter() == u32::MAX)
    {
        return (ZnpStatus::Failure.as_u8(), false, None, false);
    }

    // P0-6: Endpoint 0 is always ZDO (`PROFILE_ZDO = 0x0000`) - must be checked BEFORE
    // Green Power because ZDO `Bind_req` shares cluster ID `0x0021` with `CLUSTER_GREEN_POWER`.
    // Groupcasts (`dst_addr_mode == 0x01`) have no destination endpoint (zigpy-znp sets
    // `dst_endpoint = 0`), so they are NEVER ZDO.
    let is_zdo = req.dst_addr_mode != 0x01 && (req.dst_endpoint == 0 || req.src_endpoint == 0);
    // Green Power (14-0563 §A.1.1): EP 242 / cluster 0x0021 frames MUST be sent
    // with `profile_id = PROFILE_GP (0xA1E0)` and `src_endpoint = 242` even when
    // the host (e.g. zigbee-herdsman) submits `AF_DATA_REQUEST` from EP 1
    // (registered as `PROFILE_HA = 0x0104`). The caller still emits
    // `AF_DATA_CONFIRM` with `req.src_endpoint` so Z2M matches its pending TX.
    #[cfg(feature = "green-power")]
    let is_green_power = !is_zdo
        && (req.dst_endpoint == ENDPOINT_GREEN_POWER
            || req.src_endpoint == ENDPOINT_GREEN_POWER
            || req.cluster_id == CLUSTER_GREEN_POWER);
    #[cfg(not(feature = "green-power"))]
    let is_green_power = false;
    let (profile_id, effective_src_ep) = if is_zdo {
        (PROFILE_ZDO, req.src_endpoint)
    } else {
        #[cfg(feature = "green-power")]
        if is_green_power {
            (PROFILE_GP, ENDPOINT_GREEN_POWER)
        } else {
            (
                registered_profile_id.unwrap_or(PROFILE_HA),
                req.src_endpoint,
            )
        }
        #[cfg(not(feature = "green-power"))]
        (
            registered_profile_id.unwrap_or(PROFILE_HA),
            req.src_endpoint,
        )
    };

    let dst_short = if req.dst_addr_mode == 0x03 {
        let dst_ieee = u64::from_le_bytes(req.dst_addr);
        match host.ieee_to_short(dst_ieee) {
            Some(short) => short,
            None => return (ZnpStatus::Failure.as_u8(), false, None, false),
        }
    } else {
        req.dst_short_addr()
    };

    let mut async_confirm: Option<(u16, u8)> = None;
    let mut confirm_deferred = false;
    let tx_ok = match req.dst_addr_mode {
        // Groupcast
        0x01 => {
            if aps_security {
                return (ZnpStatus::ApsSecurityFail.as_u8(), false, None, false);
            }
            let aps_counter = host.alloc_aps_counter();
            let mut aps =
                ApsHeader::groupcast_ha(dst_short, effective_src_ep, req.cluster_id, aps_counter);
            aps.profile_id = Some(profile_id);
            match enqueue_af_broadcast_or_groupcast(
                host,
                NWK_BROADCAST_RX_ON_IDLE,
                aps,
                aps_counter,
                req,
                spinel_tx,
                evicted_confirms,
                pending_spinel_tx,
                pending_non_ack_af_confirms,
                use_ot_stream_raw_meta,
                direct_radio_track_tx,
                interpan_off_channel,
                &mut confirm_deferred,
                now_us,
            ) {
                Ok(ok) => ok,
                Err(status) => return (status, false, None, false),
            }
        }
        // Broadcast (mode 0x0F, or mode 0x02 with broadcast short addr >= 0xFFF8)
        0x0F | 0x02 if req.dst_addr_mode == 0x0F || dst_short >= 0xFFF8 => {
            if aps_security {
                return (ZnpStatus::ApsSecurityFail.as_u8(), false, None, false);
            }
            let nwk_dst = if dst_short >= 0xFFF8 {
                dst_short
            } else {
                NWK_BROADCAST_RX_ON_IDLE
            };
            let aps_counter = host.alloc_aps_counter();
            let aps = ApsHeader {
                frame_type: ApsFrameType::Data,
                delivery_mode: ApsDeliveryMode::Broadcast,
                ack_format: false,
                security: false,
                ack_request: false,
                extended_header: false,
                dst_endpoint: Some(req.dst_endpoint),
                group_id: None,
                cluster_id: Some(req.cluster_id),
                profile_id: Some(profile_id),
                src_endpoint: Some(effective_src_ep),
                aps_counter,
                ext_hdr: None,
            };
            match enqueue_af_broadcast_or_groupcast(
                host,
                nwk_dst,
                aps,
                aps_counter,
                req,
                spinel_tx,
                evicted_confirms,
                pending_spinel_tx,
                pending_non_ack_af_confirms,
                use_ot_stream_raw_meta,
                direct_radio_track_tx,
                interpan_off_channel,
                &mut confirm_deferred,
                now_us,
            ) {
                Ok(ok) => ok,
                Err(status) => return (status, false, None, false),
            }
        }
        // Short unicast (0x02 with dst_short < 0xFFF8) or IEEE unicast (0x03)
        0x02 | 0x03 => {
            if dst_short == COORD_SHORT_ADDR && is_green_power {
                if aps_security {
                    return (ZnpStatus::ApsSecurityFail.as_u8(), false, None, false);
                }
                // Local Green Power TX to coordinator (0x0000): short-circuit locally without
                // self-unicast OTA TX while still running the GP pairing/commissioning sniffer.
                true
            } else {
                // Fail closed on APS security if destination is coordinator or lacks a unique
                // (verified or install-code preconfigured) TCLK.
                if aps_security
                    && (dst_short == COORD_SHORT_ADDR || !host.has_custom_link_key_short(dst_short))
                {
                    return (ZnpStatus::ApsSecurityFail.as_u8(), false, None, false);
                }
                // Fast-fail with `0xCD NWK_NO_ROUTE` when `SUPPRESS_ROUTE_DISC_NETWORK`
                // (`options & 0x20`) is set on non-SRC_RTG unicast and no cached source route,
                // direct neighbor, or direct end-device child exists for `dst_short`.
                if req.relay_list.is_none()
                    && dst_short != COORD_SHORT_ADDR
                    && dst_short < 0xFFF8
                    && (req.options & AF_OPT_SUPPRESS_ROUTE_DISC_NETWORK) != 0
                    && host.source_routes().get(dst_short).is_none()
                    && host.neighbors().get(dst_short).is_none()
                    && !host
                        .short_to_ieee(dst_short)
                        .is_some_and(|ieee| host.is_direct_end_device_child(ieee))
                {
                    return (ZnpStatus::NwkNoRoute.as_u8(), false, None, false);
                }

                let mut skip_routing = (req.options & AF_OPT_SKIP_ROUTING) != 0;
                let ack_req = (req.options & AF_OPT_ACK_REQUEST) != 0;
                // Validate and reverse any caller-provided source route (`AF_DATA_REQUEST_SRC_RTG`)
                // and verify MTU against the candidate relay count BEFORE mutating `SourceRouteCache`.
                // TI Z-Stack `AF_DATA_REQUEST_SRC_RTG` supplies relays coordinator->destination;
                // Zigbee NWK source-route subframes & `SourceRouteCache` store destination->coordinator.
                let mut validated_relays = [0u16; zigbee_host::MAX_SOURCE_ROUTE_HOPS];
                let mut validated_relays_len: Option<usize> = None;
                let (max_payload_len, max_frag_payload_len) = if let Some(relays) = req.relay_list {
                    if !skip_routing {
                        if relays.is_empty() {
                            validated_relays_len = Some(0);
                            skip_routing = true;
                            (
                                host.max_unicast_payload_len_for_relays(dst_short, None),
                                host.max_fragmented_unicast_payload_len_for_relays(dst_short, None),
                            )
                        } else {
                            if relays.len() > zigbee_host::MAX_SOURCE_ROUTE_HOPS {
                                return (ZnpStatus::InvalidParam.as_u8(), false, None, false);
                            }
                            for (i, &hop) in relays.iter().rev().enumerate() {
                                if hop == COORD_SHORT_ADDR
                                    || hop >= 0xFFF8
                                    || hop == dst_short
                                    || validated_relays[..i].contains(&hop)
                                {
                                    return (ZnpStatus::InvalidParam.as_u8(), false, None, false);
                                }
                                validated_relays[i] = hop;
                            }
                            validated_relays_len = Some(relays.len());
                            let r = Some(&validated_relays[..relays.len()]);
                            (
                                host.max_unicast_payload_len_for_relays(dst_short, r),
                                host.max_fragmented_unicast_payload_len_for_relays(dst_short, r),
                            )
                        }
                    } else {
                        (
                            host.max_unicast_payload_len_with_options(dst_short, true),
                            host.max_fragmented_unicast_payload_len_with_options(dst_short, true),
                        )
                    }
                } else {
                    (
                        host.max_unicast_payload_len_with_options(dst_short, skip_routing),
                        host.max_fragmented_unicast_payload_len_with_options(
                            dst_short,
                            skip_routing,
                        ),
                    )
                };

                let required_len = if aps_security {
                    req.data.len().saturating_add(APS_SEC_OVERHEAD)
                } else {
                    req.data.len()
                };
                // Zigbee PRO `05-3474-23` §2.2.8.4.5: Outbound APS fragmentation is permitted for
                // acknowledged (`AF_OPT_ACK_REQUEST`), non-APS-encrypted unicast frames to remote
                // peers (`dst_short != 0 && dst_short < 0xFFF8`) up to `max_frag_payload_len`.
                let can_fragment = !aps_security
                    && ack_req
                    && dst_short != COORD_SHORT_ADDR
                    && dst_short < 0xFFF8
                    && required_len <= max_frag_payload_len;
                if required_len > max_payload_len && !can_fragment {
                    return (ZnpStatus::InvalidParam.as_u8(), false, None, false);
                }

                if let Some(n) = validated_relays_len {
                    host.seed_source_route(dst_short, &validated_relays[..n], now_us);
                }

                let mut non_ack_aps_cnt: Option<u8> = None;
                #[cfg(feature = "multipan-shaper")]
                let coalesced = if !aps_security
                    && !ack_req
                    && !skip_routing
                    && profile_id == PROFILE_HA
                    && effective_src_ep == 1
                    && req.dst_endpoint == 1
                    && host.is_in_registered_group(dst_short)
                {
                    if req.cluster_id == CLUSTER_ON_OFF {
                        parse_zcl_on_off_state(req.data).map(|on| {
                            // `false` from `command_light_on_off` means state-deduped (not full).
                            let _ = host.command_light_on_off(dst_short, on, now_us);
                            true
                        })
                    } else {
                        parse_coalesced_light_zcl(req.cluster_id, req.data).map(|cmd| {
                            host.command_light_zcl(dst_short, effective_src_ep, cmd, now_us)
                        })
                    }
                } else {
                    None
                };
                #[cfg(not(feature = "multipan-shaper"))]
                let coalesced: Option<bool> = None;
                let ok = if aps_security {
                    match host.send_aps_encrypted_unicast(
                        dst_short,
                        req.dst_endpoint,
                        effective_src_ep,
                        req.cluster_id,
                        profile_id,
                        ack_req,
                        skip_routing,
                        req.radius,
                        req.data,
                        now_us,
                    ) {
                        Ok(aps_cnt) => {
                            if ack_req {
                                async_confirm = Some((dst_short, aps_cnt));
                            } else if host.is_sleepy_reply_target(dst_short, now_us) {
                                non_ack_aps_cnt = Some(aps_cnt);
                            }
                            true
                        }
                        Err(zigbee_host::HostError::ApsZcl(
                            zigbee_host::ApsZclError::SecurityNotEnabled,
                        )) => {
                            return (ZnpStatus::ApsSecurityFail.as_u8(), false, None, false);
                        }
                        Err(zigbee_host::HostError::ApsZcl(
                            zigbee_host::ApsZclError::BufferTooSmall,
                        )) => {
                            return (ZnpStatus::InvalidParam.as_u8(), false, None, false);
                        }
                        Err(_) => false,
                    }
                } else if let Some(coalesced_ok) = coalesced {
                    coalesced_ok
                } else if let Some(aps_cnt) = host.enqueue_unicast_with_skip_routing(
                    dst_short,
                    req.dst_endpoint,
                    effective_src_ep,
                    req.cluster_id,
                    profile_id,
                    ack_req,
                    skip_routing,
                    req.radius,
                    req.data,
                ) {
                    if ack_req {
                        async_confirm = Some((dst_short, aps_cnt));
                    } else {
                        non_ack_aps_cnt = Some(aps_cnt);
                    }
                    true
                } else {
                    false
                };
                if ok
                    && (track_tx_status || host.is_sleepy_reply_target(dst_short, now_us))
                    && !is_zdo
                {
                    if let Some(aps_cnt) = non_ack_aps_cnt {
                        push_pending_non_ack_af_confirm(
                            pending_non_ack_af_confirms,
                            evicted_confirms,
                            PendingNonAckAfConfirm {
                                is_broadcast: false,
                                dst_addr: dst_short,
                                aps_counter: aps_cnt,
                                src_endpoint: req.src_endpoint,
                                trans_id: req.trans_id,
                                enqueued_at_us: now_us,
                            },
                        );
                        confirm_deferred = true;
                    }
                }
                if is_zdo {
                    // P1-5: Suppress AF_DATA_CONFIRM for ep=0 ZDO requests while ensuring
                    // the frame is still flushed to Spinel immediately.
                    async_confirm = None;
                    confirm_deferred = true;
                }
                // Y4-1: Sniff ZCL Groups commands across ALL dst_endpoint values ONLY AFTER
                // enqueue succeeds. Any non-EP1 member taints the group in StormShaper so
                // EP-1-only coalescing never actuates an EP-11 Hue bulb or EP-2 relay.
                // Guard with `!is_zdo` so `ZDO_SIMPLE_DESC_REQ (0x0004)` never collides with ZCL Groups.
                if ok && !is_zdo && req.cluster_id == CLUSTER_GROUPS {
                    if let Some(group_id) = parse_zcl_add_group_id(req.data) {
                        register_group_member_ep_in(
                            group_members,
                            non_ep1_group_members,
                            non_ep1_overflowed,
                            Some(host),
                            group_id,
                            dst_short,
                            req.dst_endpoint,
                        );
                    } else if let Some(group_id) = parse_zcl_remove_group_id(req.data) {
                        remove_from_group_ep_in(
                            group_members,
                            non_ep1_group_members,
                            Some(host),
                            group_id,
                            dst_short,
                            req.dst_endpoint,
                        );
                    } else if is_zcl_remove_all_groups(req.data) {
                        remove_from_all_groups_ep_in(
                            group_members,
                            non_ep1_group_members,
                            Some(host),
                            dst_short,
                            req.dst_endpoint,
                        );
                    }
                }
                // Y4-2: When `async_confirm` is Some, defer `flush_host_spinel_into` until
                // `ncp.rs` registers `async_af_confirm` into `pending_af_confirms`.
                if !interpan_off_channel && async_confirm.is_none() {
                    flush_host_spinel_into(
                        Some(host),
                        spinel_tx,
                        evicted_confirms,
                        pending_spinel_tx,
                        pending_non_ack_af_confirms,
                        use_ot_stream_raw_meta,
                        direct_radio_track_tx,
                        now_us,
                    );
                }
                ok
            }
        }
        _ => return (ZnpStatus::UnsupportedMode.as_u8(), false, None, false),
    };

    #[cfg(feature = "green-power")]
    let gp_keys_mutated = if tx_ok
        && !is_zdo
        && req.cluster_id == CLUSTER_GREEN_POWER
        && (matches!(req.dst_addr_mode, 0x01 | 0x0F)
            || dst_short == COORD_SHORT_ADDR
            || dst_short >= 0xFFF8)
    {
        sniff_zcl_gp_commissioning_mode(
            gp_commissioning_until_us,
            gp_commissioning_exit_on_pairing,
            req.data,
            now_us,
        );
        sniff_zcl_gp_pairing(
            gp_keys,
            gp_replay,
            gp_unverified_dedup,
            gp_commissioning_until_us,
            gp_commissioning_exit_on_pairing,
            Some(&host.config().network_key),
            req.data,
        )
    } else {
        false
    };
    #[cfg(not(feature = "green-power"))]
    let gp_keys_mutated = false;

    let status = if tx_ok {
        ZnpStatus::Success.as_u8()
    } else {
        ZnpStatus::BufferFull.as_u8()
    };
    (status, gp_keys_mutated, async_confirm, confirm_deferred)
}

/// Split-borrow-friendly `AF_INCOMING_MSG` (`SWRA198` §3.2.2.8) encoder that borrows
/// `data` directly from `ZigbeeHost`'s RX scratch buffer with zero copy and skips
/// allocating the 64-byte groupcast endpoint buffer on unicast traffic.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_af_incoming_into<N: NvStore>(
    server: &ZnpServer<N>,
    znp_tx: &mut FrameQueue,
    src_addr: u16,
    src_ep: u8,
    cluster_id: u16,
    data: &[u8],
    link_quality: u8,
    now_us: u64,
    aps_meta: Option<&RxApsMeta>,
) {
    let (
        dst_endpoint,
        group_id,
        profile_id,
        was_groupcast,
        was_broadcast,
        trans_seq_num,
        security_use,
        mac_src_addr,
        msg_result_radius,
    ) = match aps_meta {
        Some(m) => (
            m.dst_endpoint,
            m.group_id,
            m.profile_id,
            m.was_groupcast,
            u8::from(m.was_broadcast),
            m.aps_counter,
            u8::from(m.security_use),
            m.mac_src_addr,
            m.radius,
        ),
        None => (
            1,
            0x0000,
            PROFILE_HA,
            false,
            0,
            zcl_tsn(data),
            0,
            src_addr,
            30,
        ),
    };
    let timestamp = (now_us / 1_000) as u32;
    let mut emit_for_ep = |ep: u8| {
        let msg = AfIncomingMsgRef {
            group_id,
            cluster_id,
            src_addr,
            src_endpoint: src_ep,
            dst_endpoint: ep,
            was_broadcast,
            link_quality,
            security_use,
            timestamp,
            trans_seq_num,
            data,
            mac_src_addr: Some(mac_src_addr),
            msg_result_radius: Some(msg_result_radius),
        };
        let payload_len = msg.payload_len();
        if payload_len > MAX_PAYLOAD_LEN {
            return;
        }
        push_znp_frame_with_into(
            znp_tx,
            MtCmdType::Areq,
            MtSubsys::Af,
            af_cmd::INCOMING_MSG,
            payload_len,
            |buf| msg.encode_payload_into(buf).ok(),
        );
    };
    if !was_groupcast {
        if dst_endpoint == 0xFF {
            let mut matched = false;
            for ep in server.endpoints().values() {
                if ep.app_prof_id == profile_id {
                    emit_for_ep(ep.endpoint);
                    matched = true;
                }
            }
            if !matched {
                emit_for_ep(if server.endpoints().contains_key(&1) {
                    1
                } else {
                    0xFF
                });
            }
        } else if server.endpoints().contains_key(&dst_endpoint) || dst_endpoint == 242 {
            emit_for_ep(dst_endpoint);
        }
        return;
    }
    emit_af_groupcast_incoming_into(server, group_id, cluster_id, emit_for_ep);
}

#[inline]
fn zcl_tsn(payload: &[u8]) -> u8 {
    let idx = if payload.first().is_some_and(|&fc| (fc & 0x04) != 0) {
        3
    } else {
        1
    };
    payload.get(idx).copied().unwrap_or(0)
}

#[cold]
#[inline(never)]
fn emit_af_groupcast_incoming_into<N: NvStore>(
    server: &ZnpServer<N>,
    group_id: u16,
    cluster_id: u16,
    mut emit_for_ep: impl FnMut(u8),
) {
    let mut target_eps = [0u8; 64];
    let mut target_eps_len = 0usize;
    for &(ep, gid, _) in server.groups() {
        if gid == group_id
            && !target_eps[..target_eps_len].contains(&ep)
            && target_eps_len < target_eps.len()
        {
            target_eps[target_eps_len] = ep;
            target_eps_len += 1;
        }
    }
    if target_eps_len == 0 {
        emit_for_ep(if cluster_id == 0x0021 { 242 } else { 1 });
    } else {
        for &ep in &target_eps[..target_eps_len] {
            emit_for_ep(ep);
        }
    }
}

#[cfg(feature = "touchlink")]
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn handle_send_af_interpan(
    host: &mut ZigbeeHost,
    spinel_tx: &mut FrameQueue,
    evicted_confirms: &mut Vec<(u8, u8, u8)>,
    pending_spinel_tx: &mut Vec<PendingSpinelTxConfirm>,
    use_ot_stream_raw_meta: bool,
    track_tx_status: bool,
    interpan_channel: Option<u8>,
    registered_profile_id: Option<u16>,
    req: AfSendRequestRef<'_>,
    now_us: u64,
) -> (u8, bool) {
    let dst_pan_id = if req.dst_pan_id == 0 {
        MAC_BROADCAST_ADDR
    } else {
        req.dst_pan_id
    };
    let profile_id = if req.cluster_id == CLUSTER_TOUCHLINK {
        PROFILE_ZLL
    } else {
        registered_profile_id.unwrap_or(PROFILE_HA)
    };
    // Fail fast with BufferFull when all 15 tracked Spinel TIDs are in flight
    // so Inter-PAN TX never wraps or evicts an in-flight intra-PAN TID.
    if track_tx_status && pending_spinel_tx.len() >= 15 {
        return (ZnpStatus::BufferFull.as_u8(), false);
    }
    let mut spinel_buf = [0u8; MAX_PSDU_LEN + 3];
    let (interpan_mode, interpan_addr) = if req.dst_addr_mode == 0x0F {
        (0x02, [0xFF, 0xFF, 0, 0, 0, 0, 0, 0])
    } else {
        (req.dst_addr_mode, req.dst_addr)
    };
    match host.build_interpan_spinel_into(
        dst_pan_id,
        interpan_mode,
        interpan_addr,
        req.cluster_id,
        profile_id,
        req.data,
        &mut spinel_buf,
    ) {
        Ok(len) => {
            let occupied = occupied_tid_mask(pending_spinel_tx);
            let tid = push_spinel_tx_with_channel_into(
                spinel_tx,
                use_ot_stream_raw_meta,
                interpan_channel.unwrap_or(host.config().channel),
                occupied,
                track_tx_status,
                &spinel_buf[..len],
            );
            let deferred = if track_tx_status {
                if let Some(tid) = tid {
                    // `unicast_dst = None` for Inter-PAN TX so foreign-PAN
                    // Touchlink NO_ACK never touches own-PAN routing.
                    let _ = record_pending_spinel_tx_into(
                        pending_spinel_tx,
                        evicted_confirms,
                        PendingSpinelTxConfirm {
                            enqueued_at_us: now_us,
                            unicast_dst: None,
                            af_confirm: Some((req.src_endpoint, req.trans_id)),
                            aps_counter: None,
                            tid,
                        },
                    );
                    true
                } else {
                    false
                }
            } else {
                false
            };
            (ZnpStatus::Success.as_u8(), deferred)
        }
        Err(_) => (ZnpStatus::BufferFull.as_u8(), false),
    }
}

/// Shared APS broadcast / groupcast encoder and `StormShaper` enqueue helper for
/// `AF_DATA_REQUEST*` modes `0x01`, `0x0F`, and `0x02` (`dst_short >= 0xFFF8`).
#[allow(clippy::too_many_arguments)]
fn enqueue_af_broadcast_or_groupcast(
    host: &mut ZigbeeHost,
    nwk_dst: u16,
    aps: ApsHeader,
    aps_counter: u8,
    req: AfSendRequestRef<'_>,
    spinel_tx: &mut FrameQueue,
    evicted_confirms: &mut Vec<(u8, u8, u8)>,
    pending_spinel_tx: &mut Vec<PendingSpinelTxConfirm>,
    pending_non_ack_af_confirms: &mut Vec<PendingNonAckAfConfirm>,
    use_ot_stream_raw_meta: bool,
    direct_radio_track_tx: bool,
    interpan_active: bool,
    confirm_deferred: &mut bool,
    now_us: u64,
) -> Result<bool, u8> {
    let mut hdr_buf = [0u8; 16];
    let Ok(hdr_len) = aps.try_encode_into(&mut hdr_buf) else {
        return Err(ZnpStatus::InvalidParam.as_u8());
    };
    let total = hdr_len + req.data.len();
    if total > MAX_PSDU_LEN - 37 {
        return Err(ZnpStatus::InvalidParam.as_u8());
    }
    let mut aps_frame = Vec::with_capacity(total);
    aps_frame.extend_from_slice(&hdr_buf[..hdr_len]);
    aps_frame.extend_from_slice(req.data);
    let ok = host.enqueue_aps_broadcast(nwk_dst, req.radius, aps_frame);
    let is_zdo = req.dst_addr_mode != 0x01 && (req.dst_endpoint == 0 || req.src_endpoint == 0);
    let track_tx_status = use_ot_stream_raw_meta || direct_radio_track_tx;
    if ok && track_tx_status && !is_zdo {
        push_pending_non_ack_af_confirm(
            pending_non_ack_af_confirms,
            evicted_confirms,
            PendingNonAckAfConfirm {
                is_broadcast: true,
                dst_addr: 0,
                aps_counter,
                src_endpoint: req.src_endpoint,
                trans_id: req.trans_id,
                enqueued_at_us: now_us,
            },
        );
        *confirm_deferred = true;
    } else if is_zdo {
        *confirm_deferred = true;
    }
    if !interpan_active {
        flush_host_spinel_into(
            Some(host),
            spinel_tx,
            evicted_confirms,
            pending_spinel_tx,
            pending_non_ack_af_confirms,
            use_ot_stream_raw_meta,
            direct_radio_track_tx,
            now_us,
        );
    }
    Ok(ok)
}

#[cfg(all(test, feature = "radio-spinel"))]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec;
    use alloc::vec::Vec;

    use ieee802154_core::frame::{parse_frame, FrameType};
    use ieee802154_core::spinel::decode_spinel_frame;
    use zigbee_host::{
        decrypt_aps_command_payload, decrypt_nwk_frame, ApsHeader, ZigbeeHost, ZigbeeHostConfig,
        CLUSTER_ON_OFF,
    };
    use zigbee_znp::{
        af_cmd, AfDataConfirm, AfDataRequest, AfDataRequestExt, AfDataRequestSrcRtg,
        InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, ZnpStatus,
    };

    use crate::ZigbeeNcp;

    const COORD_IEEE: u64 = 0x0012_4B00_1234_5678;
    const TEST_NWK_KEY: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x01,
    ];
    const TEST_TCLK: [u8; 16] = [
        0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F,
        0x90,
    ];

    fn decode_znp(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
        let mut dec = MtFrameDecoder::new();
        let mut out = Vec::new();
        for raw in raw_frames {
            out.extend(dec.feed(raw));
        }
        out
    }

    fn new_formed_ncp() -> ZigbeeNcp<InMemoryNvStore> {
        let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x5A; 32]));
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.extended_pan_id = COORD_IEEE;
        ncp.host = Some(Box::new(ZigbeeHost::new(cfg)));
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        ncp
    }

    fn find_af_confirm(frames: &[MtFrame]) -> Option<AfDataConfirm> {
        frames.iter().find_map(|f| {
            if f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
            {
                AfDataConfirm::decode(&f.payload).ok()
            } else {
                None
            }
        })
    }

    #[test]
    fn zh9_suppress_route_disc_fast_fails_nwk_no_route_and_preserves_src_rtg_and_known_routes() {
        let mut ncp = new_formed_ncp();

        // 1. Unrouted unicast AF_DATA_REQUEST with SUPPRESS_ROUTE_DISC_NETWORK (0x20)
        //    -> fast-fails with 0xCD NWK_NO_ROUTE and zero Spinel TX.
        let req = AfDataRequest {
            dst_addr: 0x4444,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x21,
            options: 0x20,
            radius: 30,
            data: vec![0x01, 0x21, 0x01],
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), 10_000);
        let rsps = decode_znp(&ncp.drain_znp_tx());
        let cfm = find_af_confirm(&rsps).expect("AF_DATA_CONFIRM expected");
        assert_eq!(cfm.status, ZnpStatus::NwkNoRoute.as_u8());
        assert_eq!(cfm.endpoint, 1);
        assert_eq!(cfm.trans_id, 0x21);
        assert!(
            ncp.drain_spinel_tx().is_empty(),
            "0xCD fast-fail must not emit any RF TX"
        );

        // 2. AF_DATA_REQUEST_SRC_RTG with relays == [] (ZHA direct-hop bypass) and options = 0x20
        //    MUST NOT trigger 0xCD fast-fail.
        let src_rtg = AfDataRequestSrcRtg {
            dst_addr: 0x4444,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x22,
            options: 0x20,
            radius: 30,
            relay_list: vec![],
            data: vec![0x01, 0x22, 0x01],
        };
        ncp.feed_znp_bytes(&src_rtg.to_frame().encode(), 20_000);
        let rsps = decode_znp(&ncp.drain_znp_tx());
        let cfm = find_af_confirm(&rsps).expect("AF_DATA_CONFIRM expected");
        assert_eq!(cfm.status, ZnpStatus::Success.as_u8());
        assert!(
            !ncp.drain_spinel_tx().is_empty(),
            "AF_DATA_REQUEST_SRC_RTG(relays=[]) must transmit"
        );

        // 3. Seed a source route for 0x4445 -> options = 0x20 succeeds and transmits.
        ncp.host_mut()
            .unwrap()
            .seed_source_route(0x4445, &[0x2001], 25_000);
        let req_routed = AfDataRequest {
            dst_addr: 0x4445,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x23,
            options: 0x20,
            radius: 30,
            data: vec![0x01, 0x23, 0x01],
        };
        ncp.feed_znp_bytes(&req_routed.to_frame().encode(), 100_000);
        let rsps = decode_znp(&ncp.drain_znp_tx());
        let cfm = find_af_confirm(&rsps).expect("AF_DATA_CONFIRM expected");
        assert_eq!(cfm.status, ZnpStatus::Success.as_u8());
        assert!(!ncp.drain_spinel_tx().is_empty());

        // 4. Direct end-device child -> options = 0x20 must NOT fast-fail with 0xCD.
        {
            let h = ncp.host_mut().unwrap();
            h.import_backup_device(0x4446, 0x0015_8D00_0000_4446, None);
            assert!(h.mark_backup_end_device(0x4446, false));
        }
        let req_child = AfDataRequest {
            dst_addr: 0x4446,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x24,
            options: 0x20,
            radius: 30,
            data: vec![0x01, 0x24, 0x01],
        };
        ncp.feed_znp_bytes(&req_child.to_frame().encode(), 200_000);
        let rsps = decode_znp(&ncp.drain_znp_tx());
        if let Some(cfm) = find_af_confirm(&rsps) {
            assert_ne!(cfm.status, ZnpStatus::NwkNoRoute.as_u8());
        }
    }

    #[test]
    fn soft_reset_persists_source_routes_and_avoids_nwk_no_route_on_first_unicast() {
        let mut ncp = new_formed_ncp();
        {
            let h = ncp.host_mut().unwrap();
            // Multi-hop router (e.g. Philips LWA024 0x3CF5 via 0x1680)
            h.seed_source_route(0x3CF5, &[0x1680], 10_000);
            // Direct 1-hop router (e.g. IKEA bulb 0x1059, 0-hop route)
            h.seed_source_route(0x1059, &[], 10_000);
        }

        // Simulate ZHA restart: SYS_RESET_REQ (soft reset) -> ZDO_STARTUP_FROM_APP -> AF_REGISTER.
        let reset_req = MtFrame::new(
            MtCmdType::Areq,
            MtSubsys::Sys,
            zigbee_znp::sys_cmd::RESET_REQ,
            vec![0x01],
        );
        ncp.feed_znp_bytes(&reset_req.encode(), 50_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        let startup = MtFrame::new(
            MtCmdType::Sreq,
            MtSubsys::Zdo,
            zigbee_znp::zdo_cmd::STARTUP_FROM_APP,
            vec![0x00, 0x00],
        );
        ncp.feed_znp_bytes(&startup.encode(), 100_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        let af_reg = zigbee_znp::AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![],
            out_clusters: vec![],
        };
        ncp.feed_znp_bytes(&af_reg.to_frame().encode(), 110_000);
        let _ = ncp.drain_znp_tx();

        // First unicast to multi-hop router 0x3CF5 with SUPPRESS_ROUTE_DISC_NETWORK (0x20)
        // must transmit immediately without returning NWK_NO_ROUTE (0xCD).
        let req_multihop = AfDataRequest {
            dst_addr: 0x3CF5,
            dst_endpoint: 11,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x41,
            options: 0x20,
            radius: 30,
            data: vec![0x01, 0x41, 0x01],
        };
        ncp.feed_znp_bytes(&req_multihop.to_frame().encode(), 120_000);
        let rsps = decode_znp(&ncp.drain_znp_tx());
        let cfm = find_af_confirm(&rsps).expect("AF_DATA_CONFIRM expected for 0x3CF5");
        assert_eq!(cfm.status, ZnpStatus::Success.as_u8());
        assert!(
            !ncp.drain_spinel_tx().is_empty(),
            "first unicast to restored multi-hop router must emit Spinel TX"
        );

        // First unicast to direct 1-hop router 0x1059 with SUPPRESS_ROUTE_DISC_NETWORK (0x20)
        // must also transmit immediately without returning NWK_NO_ROUTE (0xCD).
        let req_direct = AfDataRequest {
            dst_addr: 0x1059,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x42,
            options: 0x20,
            radius: 30,
            data: vec![0x01, 0x42, 0x01],
        };
        ncp.feed_znp_bytes(&req_direct.to_frame().encode(), 200_000);
        let rsps = decode_znp(&ncp.drain_znp_tx());
        let cfm = find_af_confirm(&rsps).expect("AF_DATA_CONFIRM expected for 0x1059");
        assert_eq!(cfm.status, ZnpStatus::Success.as_u8());
        assert!(
            !ncp.drain_spinel_tx().is_empty(),
            "first unicast to restored direct router must emit Spinel TX"
        );
    }

    #[test]
    fn soft_reset_does_not_resurrect_cleared_or_expired_source_routes() {
        let mut ncp = new_formed_ncp();
        {
            let h = ncp.host_mut().unwrap();
            h.seed_source_route(0x3CF5, &[0x1680], 10_000);
        }

        let reset_req = MtFrame::new(
            MtCmdType::Areq,
            MtSubsys::Sys,
            zigbee_znp::sys_cmd::RESET_REQ,
            vec![0x01],
        );
        let startup = MtFrame::new(
            MtCmdType::Sreq,
            MtSubsys::Zdo,
            zigbee_znp::zdo_cmd::STARTUP_FROM_APP,
            vec![0x00, 0x00],
        );
        let af_reg = zigbee_znp::AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![],
            out_clusters: vec![],
        };

        // SoftReset #1 + startup: persists 0x3CF5 route into NVS, then restores it.
        ncp.feed_znp_bytes(&reset_req.encode(), 50_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        ncp.feed_znp_bytes(&startup.encode(), 100_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        assert_eq!(
            ncp.host().unwrap().source_routes().get_relays(0x3CF5),
            Some(&[0x1680][..]),
            "route must be restored after SoftReset #1"
        );

        // Expire/invalidate the route without touching addr_table_dirty or rx_fc_dirty.
        let expired_ts = 100_000 + 2_000_000_000; // > 30 min SOURCE_ROUTE_MAX_AGE_US
        let _ = ncp.host_mut().unwrap().tick_link_status(expired_ts);
        assert!(
            ncp.host().unwrap().source_routes().get(0x3CF5).is_none(),
            "route must be cleared after expiry"
        );
        assert!(
            !ncp.host().unwrap().has_persistable_routes(),
            "host has no remaining persistable routes"
        );

        // SoftReset #2 + startup: must overwrite NVS snapshot with empty routes so 0x3CF5 is NOT resurrected.
        ncp.feed_znp_bytes(&reset_req.encode(), expired_ts + 10_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        ncp.feed_znp_bytes(&startup.encode(), expired_ts + 20_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        ncp.feed_znp_bytes(&af_reg.to_frame().encode(), expired_ts + 30_000);
        let _ = ncp.drain_znp_tx();

        assert!(
            ncp.host().unwrap().source_routes().get(0x3CF5).is_none(),
            "SoftReset #2 must NOT resurrect cleared/expired route from NVS"
        );
        let req = AfDataRequest {
            dst_addr: 0x3CF5,
            dst_endpoint: 11,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x43,
            options: 0x20, // SUPPRESS_ROUTE_DISC_NETWORK
            radius: 30,
            data: vec![0x01, 0x43, 0x01],
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), expired_ts + 40_000);
        let rsps = decode_znp(&ncp.drain_znp_tx());
        let cfm = find_af_confirm(&rsps).expect("AF_DATA_CONFIRM expected");
        assert_eq!(cfm.status, ZnpStatus::NwkNoRoute.as_u8());
        assert!(ncp.drain_spinel_tx().is_empty());
    }

    #[test]
    fn flush_persistence_persists_new_routes_and_clears_invalidated_routes() {
        use zigbee_znp::NvStore;
        const NV_SYS_ID_INTERNAL: u8 = 0xFE;
        const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;
        const NV_SUB_HOST_SNAPSHOT: u16 = 0x0000;

        let mut ncp = new_formed_ncp();
        ncp.flush_persistence(10_000);

        // Learn a new route without touching addr_table_dirty or rx_fc_dirty.
        ncp.host_mut()
            .unwrap()
            .seed_source_route(0x3CF5, &[0x1680], 20_000);
        ncp.flush_persistence(30_000);

        let snap_bytes = ncp
            .server()
            .nv()
            .get(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT,
            )
            .expect("snapshot must be present in NV after flush_persistence");
        let snap_with_route =
            zigbee_host::decode_snapshot(&snap_bytes).expect("snapshot must decode");
        assert_eq!(snap_with_route.source_routes.len(), 1);
        assert_eq!(snap_with_route.source_routes[0].dst_addr, 0x3CF5);
        assert_eq!(
            snap_with_route.source_routes[0].relays.as_slice(),
            &[0x1680]
        );

        // Expire/invalidate the route without touching addr_table_dirty or rx_fc_dirty.
        let expired_ts = 30_000 + 2_000_000_000; // > 30 min SOURCE_ROUTE_MAX_AGE_US
        let _ = ncp.host_mut().unwrap().tick_link_status(expired_ts);
        assert!(!ncp.host().unwrap().has_persistable_routes());

        ncp.flush_persistence(expired_ts + 10_000);
        let snap_bytes_cleared = ncp
            .server()
            .nv()
            .get(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT,
            )
            .expect("snapshot must be present in NV after clearing routes");
        let snap_cleared =
            zigbee_host::decode_snapshot(&snap_bytes_cleared).expect("snapshot must decode");
        assert!(
            snap_cleared.source_routes.is_empty(),
            "flush_persistence must clear invalidated routes from NVS snapshot"
        );
    }

    #[test]
    fn zh9_af_opt_en_security_encrypts_with_verified_tclk_and_fails_closed_without() {
        let mut ncp = new_formed_ncp();
        let dev_no_key = 0x3001u16;
        let dev_with_key = 0x3002u16;
        let dev_with_key_ieee = 0x0015_8D00_0000_3002u64;
        {
            let h = ncp.host_mut().unwrap();
            h.import_backup_device(dev_no_key, 0x0015_8D00_0000_3001, None);
            h.import_backup_device(dev_with_key, dev_with_key_ieee, Some(TEST_TCLK));
        }
        let initial_aps_fc = ncp.host().unwrap().aps_frame_counter();

        // 1. Device WITHOUT verified TCLK -> fails closed synchronously at SRSP with ApsSecurityFail, zero RF TX, FC untouched.
        let req_no_key = AfDataRequest {
            dst_addr: dev_no_key,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x31,
            options: 0x40,
            radius: 30,
            data: vec![0x01, 0x31, 0x01],
        };
        ncp.feed_znp_bytes(&req_no_key.to_frame().encode(), 10_000);
        let rsps = decode_znp(&ncp.drain_znp_tx());
        assert_eq!(rsps[0].payload, vec![ZnpStatus::ApsSecurityFail.as_u8()]);
        assert!(find_af_confirm(&rsps).is_none());
        assert!(ncp.drain_spinel_tx().is_empty());
        assert_eq!(ncp.host().unwrap().aps_frame_counter(), initial_aps_fc);

        // 2. Groupcast with AF_OPT_EN_SECURITY -> fails closed synchronously at SRSP with ApsSecurityFail.
        let mut grp_addr = [0u8; 8];
        grp_addr[0..2].copy_from_slice(&0x1234u16.to_le_bytes());
        let req_grp = AfDataRequestExt {
            dst_addr_mode: 0x01,
            dst_addr: grp_addr,
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x32,
            options: 0x40,
            radius: 30,
            data: vec![0x01, 0x32, 0x01],
        };
        ncp.feed_znp_bytes(&req_grp.to_frame().encode(), 20_000);
        let rsps = decode_znp(&ncp.drain_znp_tx());
        assert_eq!(rsps[0].payload, vec![ZnpStatus::ApsSecurityFail.as_u8()]);
        assert!(ncp.drain_spinel_tx().is_empty());

        // 3. Device WITH verified TCLK -> emits NWK-encrypted + APS-CCM*-encrypted unicast frame.
        let plaintext = vec![0x01, 0x33, 0x01, 0xAB, 0xCD];
        let req_ok = AfDataRequest {
            dst_addr: dev_with_key,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x33,
            options: 0x40,
            radius: 12,
            data: plaintext.clone(),
        };
        ncp.feed_znp_bytes(&req_ok.to_frame().encode(), 30_000);
        let rsps = decode_znp(&ncp.drain_znp_tx());
        let cfm = find_af_confirm(&rsps).expect("AF_DATA_CONFIRM expected");
        assert_eq!(cfm.status, ZnpStatus::Success.as_u8());
        assert_eq!(ncp.host().unwrap().aps_frame_counter(), initial_aps_fc + 1);

        let spinel_frames = ncp.drain_spinel_tx();
        assert_eq!(
            spinel_frames.len(),
            1,
            "expected 1 encrypted Spinel TX frame"
        );
        let sp = decode_spinel_frame(&spinel_frames[0]).expect("valid Spinel frame");
        let mac = parse_frame(sp.payload).expect("valid MAC frame");
        assert_eq!(mac.prefix.fcf.frame_type, FrameType::Data);
        let dec_nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
            .expect("NWK decrypt must succeed");
        assert_eq!(dec_nwk.header.dst_addr, dev_with_key);
        assert_eq!(dec_nwk.header.radius, 12);
        let (aps_hdr, aps_hdr_len) = ApsHeader::parse(&dec_nwk.payload).expect("valid APS header");
        assert!(aps_hdr.security, "APS security bit must be set");
        assert_eq!(aps_hdr.dst_endpoint, Some(1));
        assert_eq!(aps_hdr.src_endpoint, Some(1));
        assert_eq!(aps_hdr.cluster_id, Some(CLUSTER_ON_OFF));
        let (aps_fc, decrypted_zcl) = decrypt_aps_command_payload(
            &dec_nwk.payload,
            aps_hdr_len,
            &TEST_TCLK,
            Some(COORD_IEEE),
        )
        .expect("APS CCM* decrypt with device TCLK must succeed");
        assert_eq!(aps_fc, initial_aps_fc);
        assert_eq!(decrypted_zcl, plaintext);

        // 4. Oversized payload + 17B APS security overhead -> rejected with InvalidParam, FC untouched.
        let fc_before_oversize = ncp.host().unwrap().aps_frame_counter();
        let max_plain = ncp
            .host()
            .unwrap()
            .max_unicast_payload_len_with_options(dev_with_key, false);
        let req_big = AfDataRequest {
            dst_addr: dev_with_key,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x34,
            options: 0x40,
            radius: 30,
            data: vec![0x55; max_plain.saturating_sub(16)],
        };
        ncp.feed_znp_bytes(&req_big.to_frame().encode(), 40_000);
        let rsps = decode_znp(&ncp.drain_znp_tx());
        let cfm = find_af_confirm(&rsps).expect("AF_DATA_CONFIRM expected");
        assert_eq!(cfm.status, ZnpStatus::InvalidParam.as_u8());
        assert!(ncp.drain_spinel_tx().is_empty());
        assert_eq!(ncp.host().unwrap().aps_frame_counter(), fc_before_oversize);
    }

    #[test]
    fn r3_1_af_outbound_aps_frag_tx_ota_7hop_zcl_200b_and_invalid_param_bounds() {
        use ieee802154_core::frame::{
            build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameVersion, MAX_PSDU_LEN,
        };
        use ieee802154_core::spinel::{
            encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
        };
        use zigbee_host::aps_zcl::{build_aps_frag_ack_into, ApsExtendedHeader};
        use zigbee_host::{encrypt_nwk_frame, NwkAuxSecHeader, NwkFrameControl, NwkHeader};

        let mut ncp = new_formed_ncp();
        let mut nwk_fc = 100u32;
        let send_peer_frag_ack = |ncp: &mut ZigbeeNcp<InMemoryNvStore>,
                                  peer_short: u16,
                                  peer_ieee: u64,
                                  nwk_fc: &mut u32,
                                  rx_aps: &ApsHeader,
                                  blk: u8,
                                  now_us: u64| {
            let mut ack_buf = [0u8; 12];
            let ack_len = build_aps_frag_ack_into(rx_aps, blk, 0x01, &mut ack_buf);
            *nwk_fc += 1;
            let nwk_hdr = NwkHeader {
                frame_ctrl: NwkFrameControl::data_secured(),
                dst_addr: 0x0000,
                src_addr: peer_short,
                radius: 10,
                seq_num: (*nwk_fc & 0xFF) as u8,
                dst_ieee: None,
                src_ieee: None,
                multicast_ctrl: None,
                source_route: None,
            };
            let aux = NwkAuxSecHeader::network_key(*nwk_fc, peer_ieee, 0);
            let enc = encrypt_nwk_frame(&nwk_hdr, &aux, &ack_buf[..ack_len], &TEST_NWK_KEY)
                .expect("encrypt frag ACK");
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
                    seq_num: Some((*nwk_fc & 0xFF) as u8),
                    dst_pan_id: Some(0x1A62),
                    dst_addr: Addr::Short(0x0000),
                    src_pan_id: None,
                    src_addr: Addr::Short(peer_short),
                    aux_security: None,
                    header_ies: &[],
                    payload: &enc,
                },
                &mut psdu,
            )
            .expect("build MAC");
            let mut sp_buf = [0u8; MAX_PSDU_LEN + 32];
            let sp_len = encode_spinel_frame(
                &SpinelFrame {
                    header: SpinelHeader::new(Iid::Zigbee, 0),
                    cmd: SpinelCmd::PropValueIs,
                    prop: Some(SpinelProp::StreamRaw),
                    payload: &psdu[..psdu_len],
                },
                &mut sp_buf,
            )
            .expect("encode spinel");
            let _ = ncp.feed_spinel_frame(&sp_buf[..sp_len], now_us);
        };

        let decode_spinel_aps = |frame: &[u8]| -> (ApsHeader, Vec<u8>) {
            let sp = decode_spinel_frame(frame).expect("valid Spinel");
            assert!(sp.payload.len() <= MAX_PSDU_LEN);
            let mac = parse_frame(sp.payload).expect("valid MAC");
            let dec =
                decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).expect("valid NWK");
            let (aps, aps_len) = ApsHeader::parse(&dec.payload).expect("valid APS");
            (aps, dec.payload[aps_len..].to_vec())
        };

        // 1. 67 B OTA block at 7 source-route hops with AF_OPT_ACK_REQUEST (0x10)
        //    -> 2 fragmented blocks, single AF_DATA_CONFIRM(Success) after block 1 ACK.
        let ota_dst = 0x4107u16;
        let ota_ieee = 0x0015_8D00_0000_4107u64;
        ncp.host_mut()
            .unwrap()
            .import_backup_device(ota_dst, ota_ieee, None);
        let ota_payload: Vec<u8> = (0..67u8).collect();
        let ota_req = AfDataRequestSrcRtg {
            dst_addr: ota_dst,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: 0x0019,
            trans_id: 0x51,
            options: 0x10,
            radius: 30,
            relay_list: vec![0x3101, 0x3102, 0x3103, 0x3104, 0x3105, 0x3106, 0x3107],
            data: ota_payload.clone(),
        };
        ncp.feed_znp_bytes(&ota_req.to_frame().encode(), 100_000);
        let rsps0 = decode_znp(&ncp.drain_znp_tx());
        assert_eq!(rsps0[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(
            find_af_confirm(&rsps0).is_none(),
            "AF_DATA_CONFIRM must wait until final fragment ACK"
        );
        let sp0 = ncp.drain_spinel_tx();
        assert_eq!(sp0.len(), 1);
        let (aps0, chunk0) = decode_spinel_aps(&sp0[0]);
        assert_eq!(
            aps0.ext_hdr,
            Some(ApsExtendedHeader {
                fragmentation: 0x01,
                block_number: Some(2),
                ack_bitfield: None,
            })
        );

        send_peer_frag_ack(&mut ncp, ota_dst, ota_ieee, &mut nwk_fc, &aps0, 0, 130_000);
        let rsps_mid = decode_znp(&ncp.drain_znp_tx());
        assert!(
            find_af_confirm(&rsps_mid).is_none(),
            "block 0 ACK must not emit AF_DATA_CONFIRM yet"
        );
        let sp1 = ncp.drain_spinel_tx();
        assert_eq!(sp1.len(), 1);
        let (aps1, chunk1) = decode_spinel_aps(&sp1[0]);
        assert_eq!(
            aps1.ext_hdr,
            Some(ApsExtendedHeader {
                fragmentation: 0x02,
                block_number: Some(1),
                ack_bitfield: None,
            })
        );
        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&chunk0);
        reassembled.extend_from_slice(&chunk1);
        assert_eq!(reassembled, ota_payload);

        send_peer_frag_ack(&mut ncp, ota_dst, ota_ieee, &mut nwk_fc, &aps1, 1, 160_000);
        let rsps_done = decode_znp(&ncp.drain_znp_tx());
        let cfm = find_af_confirm(&rsps_done).expect("final block ACK must emit AF_DATA_CONFIRM");
        assert_eq!(cfm.status, ZnpStatus::Success.as_u8());
        assert_eq!(cfm.trans_id, 0x51);

        // 2. Oversized (> 230 B) unicast with AF_OPT_ACK_REQUEST -> InvalidParam, 0 Spinel TX.
        let too_big = AfDataRequest {
            dst_addr: ota_dst,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: 0x0019,
            trans_id: 0x52,
            options: 0x10,
            radius: 30,
            data: vec![0xAA; 231],
        };
        ncp.feed_znp_bytes(&too_big.to_frame().encode(), 300_000);
        let rsps_big = decode_znp(&ncp.drain_znp_tx());
        let cfm_big = find_af_confirm(&rsps_big).expect("AF_DATA_CONFIRM expected");
        assert_eq!(cfm_big.status, ZnpStatus::InvalidParam.as_u8());
        assert!(ncp.drain_spinel_tx().is_empty());

        // 3. Oversized broadcast & groupcast with AF_OPT_ACK_REQUEST -> InvalidParam, 0 Spinel TX.
        let bcast_big = AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x53,
            options: 0x10,
            radius: 30,
            data: vec![0xBB; 150],
        };
        ncp.feed_znp_bytes(&bcast_big.to_frame().encode(), 350_000);
        let cfm_bcast =
            find_af_confirm(&decode_znp(&ncp.drain_znp_tx())).expect("AF_DATA_CONFIRM expected");
        assert_eq!(cfm_bcast.status, ZnpStatus::InvalidParam.as_u8());
        assert!(ncp.drain_spinel_tx().is_empty());

        let mut grp_addr = [0u8; 8];
        grp_addr[0..2].copy_from_slice(&0x0010u16.to_le_bytes());
        let grp_big = AfDataRequestExt {
            dst_addr_mode: 0x01,
            dst_addr: grp_addr,
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x54,
            options: 0x10,
            radius: 30,
            data: vec![0xCC; 150],
        };
        ncp.feed_znp_bytes(&grp_big.to_frame().encode(), 400_000);
        let cfm_grp =
            find_af_confirm(&decode_znp(&ncp.drain_znp_tx())).expect("AF_DATA_CONFIRM expected");
        assert_eq!(cfm_grp.status, ZnpStatus::InvalidParam.as_u8());
        assert!(ncp.drain_spinel_tx().is_empty());
    }
}
