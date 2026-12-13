//! TI Z-Stack `MT_AF` Subsystem (`SWRA198` §3.2, `specs/INDEX.md` #4):
//! - `AF_DATA_REQUEST`, `AF_DATA_REQUEST_EXT`, `AF_DATA_REQUEST_SRC_RTG` outbound translation.
//! - `AF_INCOMING_MSG` & `AF_INCOMING_MSG_EXT` (Inter-PAN) AREQ emission.
//! - `AF_DATA_CONFIRM` AREQ emission.
//! - `AF_INTER_PAN_CTL` channel switching.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::num::NonZeroU64;

use ieee802154_core::frame::MAX_PSDU_LEN;
use ieee802154_core::spinel::SpinelProp;
use zigbee_host::{
    ApsDeliveryMode, ApsFrameType, ApsHeader, GpReplayTable, RxApsMeta, ZigbeeHost,
    CLUSTER_GREEN_POWER, CLUSTER_GROUPS, CLUSTER_ON_OFF, CLUSTER_TOUCHLINK, ENDPOINT_GREEN_POWER,
    PROFILE_GP, PROFILE_HA, PROFILE_ZDO, PROFILE_ZLL,
};
use zigbee_znp::{
    af_cmd, AfIncomingMsgExtRef, AfIncomingMsgRef, AfSendRequestRef, MtCmdType, MtFrameRef,
    MtSubsys, NvStore, ZnpServer, ZnpStatus, MAX_PAYLOAD_LEN,
};

use crate::ncp::{
    flush_host_spinel_into, is_zcl_remove_all_groups, occupied_tid_mask, parse_coalesced_light_zcl,
    parse_zcl_add_group_id, parse_zcl_on_off_state, parse_zcl_remove_group_id,
    push_pending_non_ack_af_confirm, push_spinel_tx_with_channel_into, push_znp_frame_with_into,
    record_pending_spinel_tx_into, register_group_member_ep_in, remove_from_all_groups_ep_in,
    remove_from_group_ep_in, FrameQueue, PendingNonAckAfConfirm, PendingSpinelTxConfirm, SmallMap,
    ZigbeeNcp, COORD_SHORT_ADDR, MAC_BROADCAST_ADDR, NWK_BROADCAST_RX_ON_IDLE,
};
use crate::zstack_mt_swra198::mt_gp::{
    sniff_zcl_gp_commissioning_mode, sniff_zcl_gp_pairing, GpKeyEntry,
};

impl<N: NvStore> ZigbeeNcp<N> {
    /// Emit an `AF_INCOMING_MSG` (`SWRA198` §3.2.2.8) AREQ frame.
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
        now_us: u64,
    ) {
        match action {
            zigbee_znp::InterPanCtlAction::Set { channel } => {
                if self.host.is_some() {
                    self.interpan_set_at_us = Some(now_us);
                    self.push_spinel_set(SpinelProp::PhyChan, &[channel]);
                }
            }
            zigbee_znp::InterPanCtlAction::Clr => {
                self.interpan_set_at_us = None;
                if let Some(ch) = self.host.as_ref().map(|h| h.config().channel) {
                    self.push_spinel_set(SpinelProp::PhyChan, &[ch]);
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
    gp_keys: &mut Vec<GpKeyEntry>,
    gp_replay: &mut Option<Box<GpReplayTable>>,
    gp_unverified_dedup: &mut Vec<(zigbee_host::GpAppId, u64, u8, u32, u64)>,
    gp_commissioning_until_us: &mut Option<NonZeroU64>,
    gp_commissioning_exit_on_pairing: &mut bool,
    spinel_tx: &mut FrameQueue,
    evicted_confirms: &mut Vec<(u8, u8, u8)>,
    pending_spinel_tx: &mut Vec<PendingSpinelTxConfirm>,
    pending_non_ack_af_confirms: &mut Vec<PendingNonAckAfConfirm>,
    use_ot_stream_raw_meta: bool,
    interpan_channel: Option<u8>,
    fc_persist_blocked: bool,
    _last_tick_us: u64,
    registered_profile_id: Option<u16>,
    req: AfSendRequestRef<'_>,
    now_us: u64,
) -> (u8, bool, Option<(u16, u8)>, bool) {
    const AF_OPT_ACK_REQUEST: u8 = 0x10;
    const AF_OPT_EN_SECURITY: u8 = 0x40;
    const AF_OPT_SKIP_ROUTING: u8 = 0x80;
    let Some(host) = host else {
        return (ZnpStatus::Failure.as_u8(), false, None, false);
    };
    let interpan_off_channel = interpan_channel.is_some_and(|ch| ch != host.config().channel);

    // Inter-PAN / Touchlink TX (13-0402 §10.2.1): matches TI Z-Stack's
    // `StubAPS_InterPan(panId, endPoint)` rule so normal intra-PAN ZLL traffic
    // from an endpoint registered via `AF_INTER_PAN_CTL(Reg)` is never hijacked.
    let is_interpan =
        req.dst_endpoint == 0xFE || (req.dst_pan_id != 0 && req.dst_pan_id != host.config().pan_id);
    if is_interpan {
        let (status, confirm_deferred) = handle_send_af_interpan(
            host,
            spinel_tx,
            evicted_confirms,
            pending_spinel_tx,
            use_ot_stream_raw_meta,
            interpan_channel,
            registered_profile_id,
            req,
            now_us,
        );
        return (status, false, None, confirm_deferred);
    }

    if fc_persist_blocked || host.nwk_frame_counter() == u32::MAX {
        return (ZnpStatus::Failure.as_u8(), false, None, false);
    }
    // LL9-2 / LL10-1: Fail closed on AF_EN_SECURITY (0x40) rather than silently downgrading to plaintext.
    if (req.options & AF_OPT_EN_SECURITY) != 0 {
        return (ZnpStatus::ApsSecurityFail.as_u8(), false, None, false);
    }

    // P0-6: Endpoint 0 is always ZDO (`PROFILE_ZDO = 0x0000`) — must be checked BEFORE
    // Green Power because ZDO `Bind_req` shares cluster ID `0x0021` with `CLUSTER_GREEN_POWER`.
    // Groupcasts (`dst_addr_mode == 0x01`) have no destination endpoint (zigpy-znp sets
    // `dst_endpoint = 0`), so they are NEVER ZDO.
    let is_zdo = req.dst_addr_mode != 0x01 && (req.dst_endpoint == 0 || req.src_endpoint == 0);
    // Green Power (14-0563 §A.1.1): EP 242 / cluster 0x0021 frames MUST be sent
    // with `profile_id = PROFILE_GP (0xA1E0)` and `src_endpoint = 242` even when
    // the host (e.g. zigbee-herdsman) submits `AF_DATA_REQUEST` from EP 1
    // (registered as `PROFILE_HA = 0x0104`). The caller still emits
    // `AF_DATA_CONFIRM` with `req.src_endpoint` so Z2M matches its pending TX.
    let is_green_power = !is_zdo
        && (req.dst_endpoint == ENDPOINT_GREEN_POWER
            || req.src_endpoint == ENDPOINT_GREEN_POWER
            || req.cluster_id == CLUSTER_GREEN_POWER);
    let (profile_id, effective_src_ep) = if is_zdo {
        (PROFILE_ZDO, req.src_endpoint)
    } else if is_green_power {
        (PROFILE_GP, ENDPOINT_GREEN_POWER)
    } else {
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
                // Local Green Power TX to coordinator (0x0000): short-circuit locally without
                // self-unicast OTA TX while still running the GP pairing/commissioning sniffer.
                true
            } else {
                let mut skip_routing = (req.options & AF_OPT_SKIP_ROUTING) != 0;
                // Validate and reverse any caller-provided source route (`AF_DATA_REQUEST_SRC_RTG`)
                // and verify MTU against the candidate relay count BEFORE mutating `SourceRouteCache`.
                // TI Z-Stack `AF_DATA_REQUEST_SRC_RTG` supplies relays coordinator->destination;
                // Zigbee NWK source-route subframes & `SourceRouteCache` store destination->coordinator.
                let mut validated_relays = [0u16; zigbee_host::MAX_SOURCE_ROUTE_HOPS];
                let mut validated_relays_len: Option<usize> = None;
                let max_payload_len = if let Some(relays) = req.relay_list {
                    if !skip_routing {
                        if relays.is_empty() {
                            validated_relays_len = Some(0);
                            skip_routing = true;
                            host.max_unicast_payload_len_for_relays(dst_short, None)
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
                            host.max_unicast_payload_len_for_relays(
                                dst_short,
                                Some(&validated_relays[..relays.len()]),
                            )
                        }
                    } else {
                        host.max_unicast_payload_len_with_options(dst_short, true)
                    }
                } else {
                    host.max_unicast_payload_len_with_options(dst_short, skip_routing)
                };

                if req.data.len() > max_payload_len {
                    return (ZnpStatus::InvalidParam.as_u8(), false, None, false);
                }

                if let Some(n) = validated_relays_len {
                    host.seed_source_route(dst_short, &validated_relays[..n], now_us);
                }

                let ack_req = (req.options & AF_OPT_ACK_REQUEST) != 0;
                let mut non_ack_aps_cnt: Option<u8> = None;
                let coalesced = if !ack_req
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
                let ok = if let Some(coalesced_ok) = coalesced {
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
                    req.data.to_vec(),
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
                    && (use_ot_stream_raw_meta || host.is_sleepy_reply_target(dst_short, now_us))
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
                        now_us,
                    );
                }
                ok
            }
        }
        _ => return (ZnpStatus::UnsupportedMode.as_u8(), false, None, false),
    };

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
        } else {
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
        emit_for_ep(if cluster_id == CLUSTER_GREEN_POWER {
            ENDPOINT_GREEN_POWER
        } else {
            1
        });
    } else {
        for &ep in &target_eps[..target_eps_len] {
            emit_for_ep(ep);
        }
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn handle_send_af_interpan(
    host: &mut ZigbeeHost,
    spinel_tx: &mut FrameQueue,
    evicted_confirms: &mut Vec<(u8, u8, u8)>,
    pending_spinel_tx: &mut Vec<PendingSpinelTxConfirm>,
    use_ot_stream_raw_meta: bool,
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
    // Gate 1-1: Fail fast with BufferFull when all 15 tracked Spinel TIDs are in flight
    // so Inter-PAN TX never wraps or evicts an in-flight intra-PAN TID.
    if use_ot_stream_raw_meta && pending_spinel_tx.len() >= 15 {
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
                true,
                &spinel_buf[..len],
            );
            let deferred = if use_ot_stream_raw_meta {
                if let Some(tid) = tid {
                    // MM7-2: `unicast_dst = None` for Inter-PAN TX so foreign-PAN
                    // Touchlink NO_ACK never touches own-PAN routing.
                    let _ = record_pending_spinel_tx_into(
                        pending_spinel_tx,
                        evicted_confirms,
                        PendingSpinelTxConfirm {
                            enqueued_at_us: now_us,
                            unicast_dst: None,
                            af_confirm: Some((req.src_endpoint, req.trans_id)),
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
    if ok && use_ot_stream_raw_meta && !is_zdo {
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
            now_us,
        );
    }
    Ok(ok)
}
