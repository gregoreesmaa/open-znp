//! ZNP MT byte ingress, live NV read overlays, deferred `ZnpServer` actions,
//! and outbound ZCL sniffers.

use alloc::vec::Vec;
use core::num::NonZeroU8;

use ieee802154_core::frame::MAX_PSDU_LEN;
use ieee802154_core::spinel::SpinelProp;
use zeroize::Zeroizing;
use zigbee_host::{
    ApsDeliveryMode, ApsHeader, CoalescedZclCmd, LocalEndpointDesc, ZigbeeHost,
    CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, PROFILE_ZDO, ZCL_CMD_COLOR_MOVE_TO_COLOR,
    ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE, ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
};
use zigbee_znp::nv::{
    EX_ADDRMGR, EX_APS_KEY_DATA_TABLE, EX_DEVICE_LIST, EX_LEGACY_ZNP, EX_NWK_SEC_MATERIAL_TABLE,
    EX_TCLK_IC_TABLE, EX_TCLK_TABLE, NV_APS_LINK_KEY_TABLE, NV_NIB, NV_OSAL_SUB_ID, NV_SYS_ID_OSAL,
    NV_SYS_ID_ZSTACK,
};
use zigbee_znp::{
    af_cmd, app_cnf_cmd, bdb_notif_mode, gp_cmd, sys_cmd, zdo_cmd, AfDataRequestExtRef,
    AfDataRequestRef, AfDataRequestSrcRtgRef, MtCmdType, MtFrameRef, MtSubsys, NvStore,
    SysNvKeyReq, SysNvReadReq, SysOsalNvLengthReq, SysOsalNvReadExtReq, SysOsalNvReadReq,
    UtilAssocFindDeviceRsp, ZnpActionRef, ZnpStatus, MAX_PAYLOAD_LEN,
};

use super::{
    flush_host_spinel_into, push_znp_frame_ref_into, FrameQueue, PendingAfConfirm, SmallMap,
    ZeroizedBytes, ZigbeeNcp, COORD_SHORT_ADDR, MAX_GROUPS, NV_ITEM_HOST_FC, NV_ITEM_HOST_SNAPSHOT,
    NV_SUB_HOST_FC, NV_SUB_HOST_SNAPSHOT, NV_SYS_ID_INTERNAL,
};
use crate::zstack_mt_swra198::mt_af::handle_send_af_data;
use crate::zstack_mt_swra198::mt_zdo::{handle_send_zdo, SendZdoOutcome};

/// Maximum number of queued install codes buffered before network formation.
const MAX_PENDING_INSTALL_CODES: usize = 32;

/// Server actions deferred until `ZnpServer::handle_frame_ref_with_addr_lookup`
/// releases its mutable borrow of `self.server`, preserving SRSP-before-AREQ wire order.
enum DeferredServerAction {
    FormNetwork {
        channel_mask: u32,
        pan_id: u16,
        extended_pan_id: [u8; 8],
        network_key: Option<Zeroizing<[u8; 16]>>,
    },
    StartNetworkSteering,
    PermitJoin {
        dst_addr: u16,
        duration: u8,
        tc_significance: u8,
    },
    SetTxPower {
        dbm: i8,
    },
    InterPanCtl(zigbee_znp::InterPanCtlAction),
    SoftReset {
        clear_config: bool,
        clear_state: bool,
    },
}

impl<N: NvStore> ZigbeeNcp<N> {
    /// Feed raw serial bytes received from the ZNP host (e.g. Zigbee2MQTT / ZHA).
    ///
    /// Decodes complete MT frames without per-frame heap allocations, dispatches them
    /// through [`ZnpServer::handle_frame_ref_with_addr_lookup`], queues all immediate
    /// `SRSP`/`AREQ` responses into `znp_tx`, and executes every emitted [`ZnpActionRef`]
    /// against [`ZigbeeHost`] / Spinel `IID 1`.
    pub fn feed_znp_bytes(&mut self, bytes: &[u8], now_us: u64) {
        self.last_tick_us = self.last_tick_us.max(now_us);
        let mut decoder = core::mem::take(&mut self.decoder);
        decoder.feed_with(bytes, |frame| {
            let mut deferred: [Option<DeferredServerAction>; 2] = [None, None];
            let mut deferred_len = 0usize;
            // Live TCLK/join diagnostic ring query: SYS SREQ cmd1=0xFE -> SRSP cmd1=0xFE.
            if frame.cmd_type == MtCmdType::Sreq
                && frame.subsys == MtSubsys::Sys
                && frame.cmd1 == 0xFE
            {
                self.handle_tclk_diag_sreq();
                return;
            }

            // Track ZDO_EXT_ADD_GROUP (subsys=Zdo, cmd1=0x4B: ep(1) + group_id(2))
            // and prune empty entries on ZDO_EXT_REMOVE_GROUP (cmd1=0x47).
            if frame.subsys == MtSubsys::Zdo && frame.payload.len() >= 3 {
                if frame.cmd1 == zdo_cmd::EXT_ADD_GROUP {
                    let group_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                    if !self.non_ep1_overflowed
                        && (self.group_members.contains_key(&group_id)
                            || self.group_members.len() < MAX_GROUPS)
                    {
                        self.group_members.get_or_insert_default(group_id);
                    }
                } else if frame.cmd1 == zdo_cmd::EXT_REMOVE_GROUP {
                    let group_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                    if self.group_members.get(&group_id).is_some_and(Vec::is_empty) {
                        self.group_members.remove(&group_id);
                    }
                }
            }

            // Capture Green Power device key from GP_SEC_RSP (subsys=Gp 0x15, cmd1=0x02).
            if frame.subsys == MtSubsys::Gp && frame.cmd1 == gp_cmd::SEC_RSP {
                self.handle_mt_gp_sec_rsp(frame.payload, now_us);
            }

            // Guard against FC nonce reuse before secured AF/ZDO TX: retry NV persist once if
            // initial FC was never persisted or unpersisted FC delta reached SNAPSHOT_FC_SAFETY_JUMP.
            let fc_persist_blocked = if (frame.subsys == MtSubsys::Af
                && matches!(
                    frame.cmd1,
                    af_cmd::DATA_REQUEST | af_cmd::DATA_REQUEST_EXT | af_cmd::DATA_REQUEST_SRC_RTG
                ))
                || frame.subsys == MtSubsys::Zdo
            {
                self.check_or_retry_fc_persist_blocked(now_us)
            } else {
                false
            };

            // Pre-compute registered profile_id for AF_DATA_REQUEST* so SendAfData can run
            // zero-alloc while `self.server` is borrowed by `handle_frame_ref_with`.
            let af_registered_profile_id = if frame.subsys == MtSubsys::Af {
                let src_ep = match frame.cmd1 {
                    af_cmd::DATA_REQUEST | af_cmd::DATA_REQUEST_SRC_RTG => {
                        frame.payload.get(3).copied()
                    }
                    af_cmd::DATA_REQUEST_EXT => frame.payload.get(12).copied(),
                    _ => None,
                };
                src_ep.and_then(|ep| self.server.endpoints().get(&ep).map(|e| e.app_prof_id))
            } else {
                None
            };

            // Live NWK frame-counter overlay for SYS_NV_READ on EX_NWK_SEC_MATERIAL_TABLE[0..4]
            // so coordinator backup exports always observe the current monotonic FC without
            // hot-writing EX_NWK_SEC_MATERIAL_TABLE on every 512-frame step.
            let nv_fc_overlay: Option<(u16, [u8; 4])> =
                if frame.subsys == MtSubsys::Sys && frame.cmd1 == sys_cmd::NV_READ {
                    self.compute_nv_fc_overlay(frame.payload)
                } else {
                    None
                };

            // Invalidate pre-start snapshot cache on any NV mutation so stale cached
            // snapshot entries are never served after a backup write/clear. When the host
            // mutates Z-Stack backup device/key tables directly (`EX_ADDRMGR`, `EX_DEVICE_LIST`,
            // `EX_TCLK_TABLE`, `EX_TCLK_IC_TABLE`, `EX_APS_KEY_DATA_TABLE`, `NV_APS_LINK_KEY_TABLE`),
            // also delete the persisted `NV_ITEM_HOST_SNAPSHOT` so pre-start live NV overlays and
            // subsequent boots observe the newly restored NV tables rather than a stale snapshot.
            if frame.subsys == MtSubsys::Sys
                && matches!(
                    frame.cmd1,
                    sys_cmd::NV_CREATE
                        | sys_cmd::NV_DELETE
                        | sys_cmd::NV_WRITE
                        | sys_cmd::NV_UPDATE
                        | sys_cmd::OSAL_NV_ITEM_INIT
                        | sys_cmd::OSAL_NV_WRITE
                        | sys_cmd::OSAL_NV_WRITE_EXT
                        | sys_cmd::OSAL_NV_DELETE
                )
            {
                self.pre_start_snapshot_host = None;
                let mutates_backup_tables = match frame.cmd1 {
                    sys_cmd::NV_CREATE
                    | sys_cmd::NV_DELETE
                    | sys_cmd::NV_WRITE
                    | sys_cmd::NV_UPDATE
                        if frame.payload.len() >= 5 && frame.payload[0] == NV_SYS_ID_ZSTACK =>
                    {
                        let item_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                        let sub_id = u16::from_le_bytes([frame.payload[3], frame.payload[4]]);
                        matches!(
                            item_id,
                            EX_ADDRMGR
                                | EX_DEVICE_LIST
                                | EX_TCLK_TABLE
                                | EX_TCLK_IC_TABLE
                                | EX_APS_KEY_DATA_TABLE
                        ) || (item_id == EX_LEGACY_ZNP && sub_id == NV_APS_LINK_KEY_TABLE)
                    }
                    sys_cmd::OSAL_NV_ITEM_INIT
                    | sys_cmd::OSAL_NV_WRITE
                    | sys_cmd::OSAL_NV_WRITE_EXT
                    | sys_cmd::OSAL_NV_DELETE
                        if frame.payload.len() >= 2 =>
                    {
                        let id = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                        id == NV_APS_LINK_KEY_TABLE
                    }
                    _ => false,
                };
                if mutates_backup_tables {
                    let _ = self.server.nv_mut().delete(
                        NV_SYS_ID_INTERNAL,
                        NV_ITEM_HOST_SNAPSHOT,
                        NV_SUB_HOST_SNAPSHOT,
                    );
                }
            }

            // Authoritative deterministic live NV overlays when `self.host.is_some()` (or lazily
            // from `NV_ITEM_HOST_SNAPSHOT` pre-start for `load_network_info(load_devices=True)`).
            if frame.subsys == MtSubsys::Sys && self.try_handle_live_nv_overlay(frame) {
                return;
            }

            // ZH-9: Fail closed synchronously at SRSP with `ApsSecurityFail (0xAD)` when
            // `AF_OPT_EN_SECURITY (0x40)` targets a unicast destination without a verified TCLK.
            // Non-unicast / Inter-PAN / coordinator-self / malformed frames fall through to `ZnpServer`.
            if frame.cmd_type == MtCmdType::Sreq
                && frame.subsys == MtSubsys::Af
                && self.af_unicast_security_missing_tclk(frame)
            {
                push_znp_frame_ref_into(
                    &mut self.znp_tx,
                    MtFrameRef::srsp(
                        MtSubsys::Af,
                        frame.cmd1,
                        &[ZnpStatus::ApsSecurityFail.as_u8()],
                    ),
                );
                return;
            }

            let interpan_channel = self.server.interpan_channel();
            let interpan_off_channel = interpan_channel
                .is_some_and(|ch| self.host.as_ref().is_none_or(|h| ch != h.config().channel));
            let af_ep_sync = if frame.subsys == MtSubsys::Af && !frame.payload.is_empty() {
                match frame.cmd1 {
                    af_cmd::REGISTER => Some((true, frame.payload[0])),
                    af_cmd::DELETE => Some((false, frame.payload[0])),
                    _ => None,
                }
            } else {
                None
            };

            let mut pending_af_confirm: Option<(u8, u8, u8)> = None;
            let mut evicted_confirms: Vec<(u8, u8, u8)> = Vec::new();
            let mut async_af_confirm: Option<PendingAfConfirm> = None;
            let mut local_af_zdo_req: Option<(u16, Vec<u8>)> = None;
            let mut broadcast_af_zdo_loopback: Option<(u16, Vec<u8>)> = None;
            let mut local_zdo_rsp: Option<(u8, Vec<u8>)> = None;
            let mut local_zdo_short_rsp: Option<(u8, u8, [u8; 12])> = None;
            let mut local_leave_purged: Option<(u16, u64)> = None;
            let mut util_assoc_remove: Option<[u8; 8]> = None;
            let mut util_assoc_add: Option<(u16, [u8; 8], u8)> = None;
            let mut bumped_nwk_update_id: Option<u8> = None;
            let mut updated_channel_mask: Option<u32> = None;
            let mut updated_nwk_manager_addr: Option<u16> = None;
            let mut scheduled_channel_switch: Option<u8> = None;
            let mut sent_spinel = false;
            let mut gp_keys_mutated = false;
            let coord_ieee = self.coordinator_ieee;

            {
                let server = &mut self.server;
                let znp_tx = &mut self.znp_tx;
                let spinel_tx = &mut self.spinel_tx;
                let host = &mut self.host;
                let group_members = &mut self.group_members;
                let non_ep1_group_members = &mut self.non_ep1_group_members;
                let non_ep1_overflowed = &mut self.non_ep1_overflowed;
                let group_member_ieee = &mut self.group_member_ieee;
                let gp_keys = &mut self.gp_keys;
                let gp_replay = &mut self.gp_replay;
                let gp_unverified_dedup = &mut self.gp_unverified_dedup;
                let gp_commissioning_until_us = &mut self.gp_commissioning_until_us;
                let gp_commissioning_exit_on_pairing = &mut self.gp_commissioning_exit_on_pairing;
                let pending_install_codes = &mut self.pending_install_codes;
                let pending_spinel_tx = &mut self.pending_spinel_tx;
                let interpan_set_at_us = &mut self.interpan_set_at_us;
                let pending_non_ack_af_confirms = &mut self.pending_non_ack_af_confirms;
                let zdo_tsn = &mut self.zdo_tsn;
                let use_ot_meta = self.use_ot_stream_raw_meta;
                let last_tick_us = self.last_tick_us;

                if frame.subsys == MtSubsys::Zdo
                    && matches!(
                        frame.cmd1,
                        zdo_cmd::EXT_ROUTE_DISC | zdo_cmd::EXT_ROUTE_CHECK
                    )
                {
                    let status = if frame.payload.len() < 2 {
                        ZnpStatus::InvalidParam.as_u8()
                    } else if frame.cmd1 == zdo_cmd::EXT_ROUTE_DISC {
                        if fc_persist_blocked {
                            ZnpStatus::Failure.as_u8()
                        } else if let Some(h) = host.as_mut() {
                            let dst_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                            let options = frame.payload.get(2).copied().unwrap_or(0);
                            let radius = frame.payload.get(3).copied().unwrap_or(30);
                            // LL10-2 / MM4-3: Honor `(options & 0x01) != 0` (MTORR) with
                            // `with_route_record_table = (options & 0x02) == 0` and non-zero `radius`;
                            // originate unicast NWK Route Request (0x01) for unicast targets.
                            let effective_radius = if radius == 0 { 30 } else { radius };
                            let enqueued = if (options & 0x01) != 0
                                || dst_addr == COORD_SHORT_ADDR
                                || dst_addr >= 0xFFF8
                            {
                                h.enqueue_mtorr_with_radius((options & 0x02) == 0, effective_radius)
                            } else {
                                h.enqueue_route_request_at(
                                    dst_addr,
                                    options,
                                    effective_radius,
                                    now_us,
                                )
                            };
                            if enqueued {
                                if !interpan_off_channel {
                                    flush_host_spinel_into(
                                        Some(h),
                                        spinel_tx,
                                        &mut evicted_confirms,
                                        pending_spinel_tx,
                                        pending_non_ack_af_confirms,
                                        use_ot_meta,
                                        now_us,
                                    );
                                }
                                sent_spinel = true;
                                ZnpStatus::Success.as_u8()
                            } else {
                                ZnpStatus::BufferFull.as_u8()
                            }
                        } else {
                            ZnpStatus::Failure.as_u8()
                        }
                    } else {
                        let dst_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                        let has_route = host.as_ref().is_some_and(|h| {
                            dst_addr == COORD_SHORT_ADDR
                                || h.neighbors()
                                    .get(dst_addr)
                                    .is_some_and(|n| n.outgoing_cost > 0)
                                || h.source_routes().get(dst_addr).is_some()
                        });
                        if has_route {
                            ZnpStatus::Success.as_u8()
                        } else {
                            ZnpStatus::Failure.as_u8()
                        }
                    };
                    push_znp_frame_ref_into(
                        znp_tx,
                        MtFrameRef::srsp(MtSubsys::Zdo, frame.cmd1, &[status]),
                    );
                } else if frame.subsys == MtSubsys::Util {
                    let host_ref = host.as_deref();
                    server.handle_frame_ref_with_lookups(
                        frame,
                        |rsp| push_znp_frame_ref_into(znp_tx, rsp),
                        |act| match act {
                            ZnpActionRef::AssocRemove { ext_addr } => {
                                util_assoc_remove = Some(ext_addr);
                            }
                            ZnpActionRef::AssocAdd {
                                short_addr,
                                ext_addr,
                                node_relation,
                            } => {
                                util_assoc_add = Some((short_addr, ext_addr, node_relation));
                            }
                            _ => {}
                        },
                        |ieee| host_ref.and_then(|h| h.ieee_to_short(ieee)),
                        |short_addr| {
                            host_ref.map(|h| {
                                let nb = h.neighbors().get(short_addr);
                                let device_timeout = h
                                    .end_device_timeout_secs(short_addr)
                                    .unwrap_or(0)
                                    .min(u64::from(u32::MAX))
                                    as u32;
                                let timeout_counter = if device_timeout > 0 {
                                    nb.map_or(0, |n| {
                                        let elapsed_s =
                                            now_us.saturating_sub(n.last_seen_us) / 1_000_000;
                                        u64::from(device_timeout)
                                            .saturating_sub(elapsed_s)
                                            .min(u64::from(u32::MAX))
                                            as u32
                                    })
                                } else {
                                    0
                                };
                                zigbee_znp::AssocDeviceTelemetry {
                                    rx_lqi: nb.map_or(0, |n| n.lqi),
                                    tx_cost: nb.map_or(0, |n| n.outgoing_cost),
                                    age: nb.map_or(0, |n| n.age),
                                    in_key_seq_num: h.config().network_key_seq_num,
                                    in_frm_cntr: h.device_incoming_nwk_fc(short_addr),
                                    device_timeout,
                                    timeout_counter,
                                    keepalive_rcv: u8::from(nb.is_some()),
                                }
                            })
                        },
                    );
                } else {
                    server.handle_frame_ref_with(
                        frame,
                        |rsp| {
                            if let Some((offset, fc_bytes)) = nv_fc_overlay {
                                if rsp.subsys == MtSubsys::Sys
                                    && rsp.cmd1 == sys_cmd::NV_READ
                                    && rsp.payload.len() >= 2
                                    && rsp.payload[0] == ZnpStatus::Success.as_u8()
                                {
                                    push_znp_nv_read_with_fc_overlay(znp_tx, rsp, offset, fc_bytes);
                                    return;
                                }
                            }
                            push_znp_frame_ref_into(znp_tx, rsp);
                        },
                        |action| match action {
                            ZnpActionRef::FormNetwork {
                                channel_mask,
                                pan_id,
                                extended_pan_id,
                                network_key,
                            } => {
                                if deferred_len < deferred.len() {
                                    deferred[deferred_len] =
                                        Some(DeferredServerAction::FormNetwork {
                                            channel_mask,
                                            pan_id,
                                            extended_pan_id,
                                            network_key,
                                        });
                                    deferred_len += 1;
                                }
                            }
                            ZnpActionRef::StartNetworkSteering => {
                                if deferred_len < deferred.len() {
                                    deferred[deferred_len] =
                                        Some(DeferredServerAction::StartNetworkSteering);
                                    deferred_len += 1;
                                }
                            }
                            ZnpActionRef::PermitJoin {
                                addr_mode: _,
                                dst_addr,
                                duration,
                                tc_significance,
                            } => {
                                if deferred_len < deferred.len() {
                                    deferred[deferred_len] =
                                        Some(DeferredServerAction::PermitJoin {
                                            dst_addr,
                                            duration,
                                            tc_significance,
                                        });
                                    deferred_len += 1;
                                }
                            }
                            ZnpActionRef::SetTxPower { dbm } => {
                                if deferred_len < deferred.len() {
                                    deferred[deferred_len] =
                                        Some(DeferredServerAction::SetTxPower { dbm });
                                    deferred_len += 1;
                                }
                            }
                            ZnpActionRef::SoftReset {
                                reset_type: _,
                                clear_config,
                                clear_state,
                            } => {
                                if deferred_len < deferred.len() {
                                    deferred[deferred_len] =
                                        Some(DeferredServerAction::SoftReset {
                                            clear_config,
                                            clear_state,
                                        });
                                    deferred_len += 1;
                                }
                            }
                            ZnpActionRef::AddInstallCode {
                                format,
                                ieee_addr,
                                code,
                            } => {
                                let ieee = u64::from_le_bytes(ieee_addr);
                                if let Some(h) = host.as_mut() {
                                    match format {
                                        0x01 => {
                                            let _ = h.register_install_code(ieee, code);
                                        }
                                        0x02 => {
                                            if let Ok(key) = <[u8; 16]>::try_from(code) {
                                                let key = zeroize::Zeroizing::new(key);
                                                h.register_install_code_key(ieee, *key);
                                            }
                                        }
                                        _ => {}
                                    }
                                } else if let Some((existing_fmt, _, existing_code)) =
                                    pending_install_codes
                                        .iter_mut()
                                        .find(|(_, id, _)| *id == ieee)
                                {
                                    *existing_fmt = format;
                                    *existing_code = ZeroizedBytes(code.to_vec());
                                } else {
                                    if pending_install_codes.len() >= MAX_PENDING_INSTALL_CODES {
                                        pending_install_codes.remove(0);
                                    }
                                    pending_install_codes.push((
                                        format,
                                        ieee,
                                        ZeroizedBytes(code.to_vec()),
                                    ));
                                }
                            }
                            ZnpActionRef::SendAfData(req) => {
                                // P0-7: Intercept local coordinator (0x0000 / coord_ieee) ZDO
                                // requests sent via AF_DATA_REQUEST_EXT / SRC_RTG (dst_ep == 0).
                                let is_local_coord_zdo = req.dst_endpoint == 0
                                    && ((req.dst_addr_mode == 0x02
                                        && req.dst_short_addr() == COORD_SHORT_ADDR)
                                        || (req.dst_addr_mode == 0x03
                                            && u64::from_le_bytes(req.dst_addr) == coord_ieee));
                                if is_local_coord_zdo {
                                    local_af_zdo_req = Some((req.cluster_id, req.data.to_vec()));
                                } else {
                                    let is_interpan_tx = req.dst_endpoint == 0xFE
                                        || (req.dst_pan_id != 0
                                            && host.as_ref().is_none_or(|h| {
                                                req.dst_pan_id != h.config().pan_id
                                            }));
                                    if is_interpan_tx && interpan_set_at_us.is_some() {
                                        *interpan_set_at_us = Some(now_us);
                                    }
                                    let (status, gp_mutated, deferred_ack, confirm_deferred) =
                                        handle_send_af_data(
                                            host.as_deref_mut(),
                                            group_members,
                                            non_ep1_group_members,
                                            non_ep1_overflowed,
                                            gp_keys,
                                            gp_replay,
                                            gp_unverified_dedup,
                                            gp_commissioning_until_us,
                                            gp_commissioning_exit_on_pairing,
                                            spinel_tx,
                                            &mut evicted_confirms,
                                            pending_spinel_tx,
                                            pending_non_ack_af_confirms,
                                            use_ot_meta,
                                            interpan_channel,
                                            fc_persist_blocked,
                                            last_tick_us,
                                            af_registered_profile_id,
                                            req,
                                            now_us,
                                        );
                                    if gp_mutated {
                                        gp_keys_mutated = true;
                                    }
                                    if status == 0 && req.cluster_id == 0x0004 {
                                        sync_group_member_ieee(
                                            host.as_deref(),
                                            group_members,
                                            non_ep1_group_members,
                                            group_member_ieee,
                                        );
                                    }
                                    let is_zdo_ep = req.dst_addr_mode != 0x01
                                        && (req.dst_endpoint == 0 || req.src_endpoint == 0);
                                    let is_bcast_zdo = req.dst_endpoint == 0
                                        && (req.dst_addr_mode == 0x0F
                                            || (req.dst_addr_mode == 0x02
                                                && req.dst_short_addr() >= 0xFFF8));
                                    if is_bcast_zdo
                                        && status == 0
                                        && matches!(
                                            req.cluster_id,
                                            0x0000 | 0x0001 | 0x0006 | 0x0015 | 0x0036 | 0x0038
                                        )
                                    {
                                        broadcast_af_zdo_loopback =
                                            Some((req.cluster_id, req.data.to_vec()));
                                    }
                                    if !is_zdo_ep {
                                        if let Some((dst_addr, aps_counter)) = deferred_ack {
                                            async_af_confirm = Some(PendingAfConfirm {
                                                dst_addr,
                                                aps_counter,
                                                src_endpoint: req.src_endpoint,
                                                trans_id: req.trans_id,
                                                enqueued_at_us: now_us,
                                            });
                                        } else if !confirm_deferred {
                                            pending_af_confirm =
                                                Some((status, req.src_endpoint, req.trans_id));
                                        }
                                    }
                                    sent_spinel = true;
                                }
                            }
                            ZnpActionRef::SendZdo {
                                cluster_id,
                                payload,
                            } => {
                                match handle_send_zdo(
                                    host.as_deref_mut(),
                                    spinel_tx,
                                    &mut evicted_confirms,
                                    pending_spinel_tx,
                                    pending_non_ack_af_confirms,
                                    use_ot_meta,
                                    interpan_off_channel,
                                    fc_persist_blocked,
                                    coord_ieee,
                                    zdo_tsn,
                                    cluster_id,
                                    payload,
                                    now_us,
                                ) {
                                    SendZdoOutcome::LocalRsp(cmd1, rsp_payload) => {
                                        if cmd1 == zdo_cmd::MGMT_LEAVE_RSP {
                                            sent_spinel = true;
                                        }
                                        local_zdo_rsp = Some((cmd1, rsp_payload));
                                    }
                                    SendZdoOutcome::LocalShortRsp(cmd1, len, buf) => {
                                        if cmd1 == zdo_cmd::MGMT_LEAVE_RSP {
                                            sent_spinel = true;
                                        }
                                        local_zdo_short_rsp = Some((cmd1, len, buf));
                                    }
                                    SendZdoOutcome::LocalLeavePurged {
                                        short_addr,
                                        device_ieee,
                                    } => {
                                        sent_spinel = true;
                                        local_leave_purged = Some((short_addr, device_ieee));
                                        let mut buf = [0u8; 12];
                                        buf[2] = ZnpStatus::Success.as_u8();
                                        local_zdo_short_rsp =
                                            Some((zdo_cmd::MGMT_LEAVE_RSP, 3, buf));
                                    }
                                    SendZdoOutcome::SentRf {
                                        bumped_nwk_update_id: bumped,
                                        scheduled_channel_switch: sched_ch,
                                        updated_channel_mask: upd_mask,
                                        updated_nwk_manager_addr: upd_mgr,
                                    } => {
                                        if bumped.is_some() {
                                            bumped_nwk_update_id = bumped;
                                        }
                                        if upd_mask.is_some() {
                                            updated_channel_mask = upd_mask;
                                        }
                                        if upd_mgr.is_some() {
                                            updated_nwk_manager_addr = upd_mgr;
                                        }
                                        if sched_ch.is_some() {
                                            scheduled_channel_switch = sched_ch;
                                        }
                                        sent_spinel = true;
                                    }
                                    SendZdoOutcome::Handled {
                                        bumped_nwk_update_id: bumped,
                                        scheduled_channel_switch: sched_ch,
                                        updated_channel_mask: upd_mask,
                                        updated_nwk_manager_addr: upd_mgr,
                                    } => {
                                        if bumped.is_some() {
                                            bumped_nwk_update_id = bumped;
                                        }
                                        if upd_mask.is_some() {
                                            updated_channel_mask = upd_mask;
                                        }
                                        if upd_mgr.is_some() {
                                            updated_nwk_manager_addr = upd_mgr;
                                        }
                                        if sched_ch.is_some() {
                                            scheduled_channel_switch = sched_ch;
                                        }
                                    }
                                    SendZdoOutcome::None => {}
                                }
                            }
                            ZnpActionRef::InterPanCtl(action) => {
                                if deferred_len < deferred.len() {
                                    deferred[deferred_len] =
                                        Some(DeferredServerAction::InterPanCtl(action));
                                    deferred_len += 1;
                                }
                            }
                            ZnpActionRef::SetJoinUsesInstallCodeKey(enabled) => {
                                if let Some(h) = host.as_mut() {
                                    h.set_join_uses_install_code_key(enabled);
                                }
                            }
                            ZnpActionRef::SetTcRequireKeyExchange(require) => {
                                if let Some(h) = host.as_mut() {
                                    h.set_tc_require_key_exchange(require);
                                    h.set_allow_rejoins_with_well_known_key(!require);
                                }
                            }
                            ZnpActionRef::AssocRemove { .. } | ZnpActionRef::AssocAdd { .. } => {}
                        },
                    );
                }
            }

            if let Some((is_register, ep_id)) = af_ep_sync {
                if let Some(host) = self.host.as_mut() {
                    if is_register {
                        if let Some(ep) = self.server.endpoints().get(&ep_id) {
                            host.register_local_endpoint(LocalEndpointDesc {
                                endpoint: ep.endpoint,
                                profile_id: ep.app_prof_id,
                                device_id: ep.app_device_id,
                                device_version: ep.app_dev_ver,
                                in_clusters: ep.in_clusters.clone(),
                                out_clusters: ep.out_clusters.clone(),
                            });
                        }
                    } else {
                        host.unregister_local_endpoint(ep_id);
                    }
                }
            }

            if let Some((short_addr, device_ieee)) = local_leave_purged {
                self.remove_device_on_leave(short_addr, device_ieee);
                self.snapshot_dirty = true;
            }

            if let Some(ext_addr) = util_assoc_remove {
                let ieee = u64::from_le_bytes(ext_addr);
                let short_opt = self
                    .host
                    .as_deref()
                    .and_then(|h| h.ieee_to_short(ieee))
                    .or_else(|| {
                        self.assoc_device_ieee
                            .iter()
                            .find(|(_, e)| *e == ieee)
                            .map(|(s, _)| *s)
                    });
                if let Some(short) = short_opt {
                    self.server.remove_assoc_short_addr(short);
                    self.assoc_device_ieee.remove(&short);
                }
                if let Some(h) = self.host.as_mut() {
                    h.purge_device_state(short_opt.unwrap_or(0xFFFE), ieee);
                }
                self.snapshot_dirty = true;
            }

            if let Some((short_addr, ext_addr, node_relation)) = util_assoc_add {
                let ieee = u64::from_le_bytes(ext_addr);
                self.assoc_device_ieee.insert(short_addr, ieee);
                if let Some(h) = self.host.as_mut() {
                    h.import_backup_device(short_addr, ieee, None);
                    if node_relation == 0x01 {
                        h.mark_backup_end_device(short_addr, false);
                    } else if node_relation == 0x02 {
                        h.mark_backup_end_device(short_addr, true);
                    }
                }
                self.snapshot_dirty = true;
            }

            if let Some(new_update_id) = bumped_nwk_update_id {
                self.persist_nwk_update_fields(
                    new_update_id,
                    updated_channel_mask,
                    updated_nwk_manager_addr,
                );
            }

            if let Some(new_ch) = scheduled_channel_switch {
                const NWK_CHANNEL_SWITCH_DELAY_US: u64 = 9_000_000;
                self.pending_channel_switch = NonZeroU8::new(new_ch)
                    .map(|ch| (ch, now_us.saturating_add(NWK_CHANNEL_SWITCH_DELAY_US)));
            }

            if gp_keys_mutated {
                self.snapshot_dirty = true;
                if self.host.is_some() {
                    self.save_snapshot_now(now_us);
                }
            }

            // Drain any superseded/purged StormShaper confirms BEFORE registering the new
            // `async_af_confirm` so superseded prior entries resolve cleanly first.
            self.drain_canceled_aps_confirms_to_af_confirms();

            let mut flush_after_async_register = false;
            if let Some(entry) = async_af_confirm {
                self.resolve_pending_af_confirms(
                    entry.dst_addr,
                    entry.aps_counter,
                    ZnpStatus::ApsNoAck.as_u8(),
                );
                if self.pending_af_confirms.len() >= 64 {
                    let evicted = self.pending_af_confirms.remove(0);
                    if let Some(host) = self.host.as_mut() {
                        host.cancel_in_flight_unicast(evicted.dst_addr, evicted.aps_counter);
                    }
                    self.push_af_data_confirm(
                        ZnpStatus::BufferFull.as_u8(),
                        evicted.src_endpoint,
                        evicted.trans_id,
                    );
                }
                self.pending_af_confirms.push(entry);
                flush_after_async_register = !self
                    .server
                    .interpan_channel()
                    .is_some_and(|ch| self.host.as_ref().is_none_or(|h| ch != h.config().channel));
            }

            if flush_after_async_register {
                self.flush_host_spinel(now_us);
            }

            for (status, endpoint, trans_id) in evicted_confirms {
                self.push_af_data_confirm(status, endpoint, trans_id);
            }

            if let Some((status, endpoint, trans_id)) = pending_af_confirm {
                self.push_af_data_confirm(status, endpoint, trans_id);
            }

            if let Some((cluster_id, req_data)) = local_af_zdo_req {
                self.handle_local_af_zdo_request(cluster_id, &req_data, fc_persist_blocked, now_us);
            }
            if let Some((cluster_id, req_data)) = broadcast_af_zdo_loopback {
                self.handle_local_af_zdo_request_inner(
                    cluster_id,
                    &req_data,
                    fc_persist_blocked,
                    now_us,
                    true,
                );
            }

            if let Some((cmd1, rsp_payload)) = local_zdo_rsp {
                self.push_znp_frame_ref(MtFrameRef::areq(MtSubsys::Zdo, cmd1, &rsp_payload));
            } else if let Some((cmd1, len, buf)) = local_zdo_short_rsp {
                self.push_znp_frame_ref(MtFrameRef::areq(
                    MtSubsys::Zdo,
                    cmd1,
                    &buf[..usize::from(len)],
                ));
            }

            if !flush_after_async_register {
                self.drain_aps_tx_failures_only();
            }

            if sent_spinel {
                self.maybe_persist_host_fc(now_us);
            }

            for slot in deferred.iter_mut().take(deferred_len) {
                if let Some(act) = slot.take() {
                    self.execute_deferred_action(act, now_us);
                }
            }
        });
        self.decoder = decoder;
    }

    #[cold]
    #[inline(never)]
    fn compute_nv_fc_overlay(&self, payload: &[u8]) -> Option<(u16, [u8; 4])> {
        let host = self.host.as_ref()?;
        let req = SysNvReadReq::decode(payload).ok()?;
        if req.sys_id == NV_SYS_ID_ZSTACK
            && req.item_id == EX_NWK_SEC_MATERIAL_TABLE
            && req.sub_id == 0
            && req.offset < 4
        {
            let mut sec_buf = [0u8; 12];
            let stored_fc = if self
                .server
                .nv()
                .get_into(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &mut sec_buf)
                .is_some_and(|n| n >= 4)
            {
                u32::from_le_bytes([sec_buf[0], sec_buf[1], sec_buf[2], sec_buf[3]])
            } else {
                0
            };
            let effective = stored_fc.max(host.nwk_frame_counter());
            Some((req.offset, effective.to_le_bytes()))
        } else {
            None
        }
    }

    #[cold]
    #[inline(never)]
    fn handle_tclk_diag_sreq(&mut self) {
        let mut diag_buf = [0u8; 200];
        let len = if let Some(host) = self.host.as_ref() {
            host.encode_tclk_diag(&mut diag_buf)
        } else {
            4
        };
        self.push_znp_frame_ref(MtFrameRef::srsp(MtSubsys::Sys, 0xFE, &diag_buf[..len]));
    }

    /// Persist `nwkUpdateId` and optional `ChannelMask` / `NwkManagerAddr` into `NV_NIB`
    /// (and `NV_CHANLIST` when `channel_mask` is supplied).
    #[cold]
    #[inline(never)]
    pub(crate) fn persist_nwk_update_fields(
        &mut self,
        new_update_id: u8,
        channel_mask: Option<u32>,
        nwk_manager_addr: Option<u16>,
    ) {
        let mut nib = [0u8; 110];
        if self
            .server
            .nv()
            .get_into(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &mut nib)
            == Some(110)
        {
            let mut changed = false;
            if nib[109] != new_update_id {
                nib[109] = new_update_id;
                changed = true;
            }
            if let Some(mask) = channel_mask {
                let bytes = mask.to_le_bytes();
                if nib[36..40] != bytes {
                    nib[36..40].copy_from_slice(&bytes);
                    changed = true;
                }
            }
            if let Some(mgr) = nwk_manager_addr {
                let bytes = mgr.to_le_bytes();
                if nib[105..107] != bytes {
                    nib[105..107].copy_from_slice(&bytes);
                    changed = true;
                }
            }
            if changed {
                let _ = self
                    .server
                    .nv_mut()
                    .try_set(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &nib);
            }
        }
        if let Some(mask) = channel_mask {
            let _ = self.server.nv_mut().try_set(
                NV_SYS_ID_OSAL,
                zigbee_znp::nv::NV_CHANLIST,
                NV_OSAL_SUB_ID,
                &mask.to_le_bytes(),
            );
        }
        self.snapshot_dirty = true;
    }

    /// Returns `true` when an `AF_DATA_REQUEST*` SREQ requests `AF_OPT_EN_SECURITY (0x40)`
    /// for a unicast destination that lacks a verified Trust Center Link Key, so the NCP can
    /// fail closed synchronously at SRSP with `ApsSecurityFail (0xAD)`.
    fn af_unicast_security_missing_tclk(&self, frame: MtFrameRef<'_>) -> bool {
        const AF_OPT_EN_SECURITY: u8 = 0x40;
        let check_short = |dst_short: u16| -> bool {
            if dst_short == COORD_SHORT_ADDR || dst_short >= 0xFFF8 {
                return false;
            }
            self.host
                .as_ref()
                .is_none_or(|h| !h.has_verified_link_key_short(dst_short))
        };
        match frame.cmd1 {
            af_cmd::DATA_REQUEST => AfDataRequestRef::decode(frame.payload).is_ok_and(|req| {
                (req.options & AF_OPT_EN_SECURITY) != 0 && check_short(req.dst_addr)
            }),
            af_cmd::DATA_REQUEST_EXT => {
                AfDataRequestExtRef::decode(frame.payload).is_ok_and(|req| {
                    if (req.options & AF_OPT_EN_SECURITY) == 0 {
                        return false;
                    }
                    match req.dst_addr_mode {
                        0x02 => {
                            let dst_short = u16::from_le_bytes([req.dst_addr[0], req.dst_addr[1]]);
                            check_short(dst_short)
                        }
                        0x03 => {
                            let dst_ieee = u64::from_le_bytes(req.dst_addr);
                            self.host.as_ref().is_none_or(|h| {
                                !h.ieee_to_short(dst_ieee).is_some_and(|s| {
                                    s != COORD_SHORT_ADDR && h.has_verified_link_key_short(s)
                                })
                            })
                        }
                        _ => false,
                    }
                })
            }
            af_cmd::DATA_REQUEST_SRC_RTG => AfDataRequestSrcRtgRef::decode(frame.payload)
                .is_ok_and(|req| {
                    (req.options & AF_OPT_EN_SECURITY) != 0 && check_short(req.dst_addr)
                }),
            _ => false,
        }
    }

    /// Cold non-inlined handler for live `SYS_NV_*` / `SYS_OSAL_NV_*` overlays when
    /// `self.host.is_some()`, keeping the hot `feed_znp_bytes` stack frame minimal.
    #[cold]
    #[inline(never)]
    fn try_handle_live_nv_overlay(&mut self, frame: MtFrameRef<'_>) -> bool {
        if self.host.is_none()
            && self.pre_start_snapshot_host.is_none()
            && matches!(
                frame.cmd1,
                sys_cmd::NV_READ
                    | sys_cmd::NV_LENGTH
                    | sys_cmd::OSAL_NV_READ
                    | sys_cmd::OSAL_NV_READ_EXT
                    | sys_cmd::OSAL_NV_LENGTH
            )
        {
            if let Some(mut raw) = self.server.nv().get(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT,
            ) {
                let decoded = zigbee_host::decode_snapshot(&raw).ok();
                zeroize::Zeroize::zeroize(raw.as_mut_slice());
                if let Some(snap) = decoded {
                    let mut cfg = zigbee_host::ZigbeeHostConfig::new(
                        snap.pan_id,
                        snap.ext_addr,
                        snap.network_key,
                        snap.channel,
                    );
                    cfg.extended_pan_id = snap.extended_pan_id;
                    cfg.network_key_seq_num = snap.network_key_seq_num;
                    cfg.nwk_update_id = snap.nwk_update_id;
                    let mut h = ZigbeeHost::new_boxed(cfg);
                    h.restore_snapshot(&snap);
                    self.pre_start_snapshot_host = Some(h);
                }
            }
        }
        let Some(host) = self.host.as_mut().or(self.pre_start_snapshot_host.as_mut()) else {
            return false;
        };
        let znp_tx = &mut self.znp_tx;
        let emit_slice =
            |znp_tx: &mut FrameQueue, cmd1: u8, rec: &[u8], offset: u16, max_len: u8| {
                let off = usize::from(offset);
                if off <= rec.len() {
                    let avail = rec.len() - off;
                    let take = usize::from(max_len).min(avail);
                    let mut out = Zeroizing::new([0u8; 2 + UtilAssocFindDeviceRsp::WIRE_LEN]);
                    out[0] = ZnpStatus::Success.as_u8();
                    out[1] = take as u8;
                    out[2..2 + take].copy_from_slice(&rec[off..off + take]);
                    push_znp_frame_ref_into(
                        znp_tx,
                        MtFrameRef::srsp(MtSubsys::Sys, cmd1, &out[..2 + take]),
                    );
                } else {
                    let out = [ZnpStatus::InvalidParam.as_u8(), 0];
                    push_znp_frame_ref_into(znp_tx, MtFrameRef::srsp(MtSubsys::Sys, cmd1, &out));
                }
            };
        let emit_aps_link_key_table = |host: &mut ZigbeeHost,
                                       znp_tx: &mut FrameQueue,
                                       cmd1: u8,
                                       offset: u16,
                                       max_len: Option<u8>| {
            let cap = live_aps_link_key_cap(host);
            let max_take = max_len.map_or(248, |m| usize::from(m).min(248));
            let mut out = [0u8; 2 + 248];
            if let Some(take) = host.export_aps_link_key_table_slice(
                usize::from(offset),
                cap,
                &mut out[2..2 + max_take],
            ) {
                out[0] = ZnpStatus::Success.as_u8();
                out[1] = take as u8;
                push_znp_frame_ref_into(
                    znp_tx,
                    MtFrameRef::srsp(MtSubsys::Sys, cmd1, &out[..2 + take]),
                );
            } else {
                let err_out = [ZnpStatus::InvalidParam.as_u8(), 0];
                push_znp_frame_ref_into(znp_tx, MtFrameRef::srsp(MtSubsys::Sys, cmd1, &err_out));
            }
        };
        let emit_not_found = |znp_tx: &mut FrameQueue, cmd1: u8| {
            let out = [ZnpStatus::NvOperFailed.as_u8(), 0];
            push_znp_frame_ref_into(znp_tx, MtFrameRef::srsp(MtSubsys::Sys, cmd1, &out));
        };

        match frame.cmd1 {
            sys_cmd::NV_READ => {
                let Ok(req) = SysNvReadReq::decode(frame.payload) else {
                    return false;
                };
                if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_ADDRMGR {
                    let entry = host
                        .export_device_entry_at(usize::from(req.sub_id))
                        .map(|(s, e, lk)| (s, e, lk.is_some()));
                    if let Some((short_addr, ext_addr, has_link_key)) = entry {
                        let mut rec = [0u8; 11];
                        let mut user_type: u8 = 0;
                        if short_addr != 0 && short_addr < 0xFFF8 {
                            // Keep Assoc (0x01) strictly for direct end-device children (not keyless routers).
                            if host.is_direct_end_device_child(ext_addr) {
                                user_type |= 0x01; // ADDRMGR_USER_ASSOC
                            }
                        }
                        if has_link_key {
                            user_type |= 0x02; // ADDRMGR_USER_SECURITY
                        }
                        if user_type == 0 {
                            user_type = 0x02; // ADDRMGR_USER_SECURITY fallback
                        }
                        rec[0] = user_type;
                        rec[1..3].copy_from_slice(&short_addr.to_le_bytes());
                        rec[3..11].copy_from_slice(&ext_addr.to_le_bytes());
                        emit_slice(znp_tx, frame.cmd1, &rec, req.offset, req.len);
                    } else if req.sub_id < 64 {
                        emit_slice(znp_tx, frame.cmd1, &[0u8; 11], req.offset, req.len);
                    } else {
                        emit_not_found(znp_tx, frame.cmd1);
                    }
                    return true;
                }
                if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_DEVICE_LIST {
                    if let Some((short_addr, addr_idx, rx_on_when_idle)) =
                        host.export_direct_end_device_entry(usize::from(req.sub_id))
                    {
                        let rx_lqi = host.neighbors().get(short_addr).map_or(255, |n| n.lqi);
                        let rec = UtilAssocFindDeviceRsp {
                            short_addr,
                            addr_idx,
                            node_relation: if rx_on_when_idle { 0x02 } else { 0x01 },
                            dev_status: 0,
                            assoc_cnt: 0,
                            age: 0,
                            tx_counter: 0,
                            tx_cost: 1,
                            rx_lqi,
                            in_key_seq_num: host.config().network_key_seq_num,
                            in_frm_cntr: 0,
                            tx_failure: 0,
                            end_dev_cfg: 0,
                            device_timeout: 0,
                            timeout_counter: 0,
                            keepalive_rcv: 0,
                        }
                        .to_payload();
                        emit_slice(znp_tx, frame.cmd1, &rec, req.offset, req.len);
                    } else {
                        emit_not_found(znp_tx, frame.cmd1);
                    }
                    return true;
                }
                if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_TCLK_TABLE {
                    if req.sub_id < 64 {
                        emit_slice(znp_tx, frame.cmd1, &[0u8; 19], req.offset, req.len);
                    } else {
                        emit_not_found(znp_tx, frame.cmd1);
                    }
                    return true;
                }
                if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_APS_KEY_DATA_TABLE {
                    let cap = live_aps_link_key_cap(host);
                    if usize::from(req.sub_id) < cap {
                        let mut rec = Zeroizing::new([0u8; 24]);
                        let aps_fc = host.aps_frame_counter();
                        if let Some((lk, rx_fc)) =
                            host.export_link_key_with_rx_fc_at(usize::from(req.sub_id))
                        {
                            rec[0..16].copy_from_slice(lk);
                            rec[16..20].copy_from_slice(&aps_fc.to_le_bytes());
                            rec[20..24].copy_from_slice(&rx_fc.to_le_bytes());
                        }
                        emit_slice(znp_tx, frame.cmd1, &rec[..], req.offset, req.len);
                    } else {
                        emit_not_found(znp_tx, frame.cmd1);
                    }
                    return true;
                }
                if (req.sys_id == NV_SYS_ID_OSAL
                    && req.item_id == NV_APS_LINK_KEY_TABLE
                    && req.sub_id == NV_OSAL_SUB_ID)
                    || (req.sys_id == NV_SYS_ID_ZSTACK
                        && req.item_id == EX_LEGACY_ZNP
                        && req.sub_id == NV_APS_LINK_KEY_TABLE)
                {
                    emit_aps_link_key_table(host, znp_tx, frame.cmd1, req.offset, Some(req.len));
                    return true;
                }
                false
            }
            sys_cmd::OSAL_NV_READ => {
                let Ok(req) = SysOsalNvReadReq::decode(frame.payload) else {
                    return false;
                };
                if req.id == NV_APS_LINK_KEY_TABLE {
                    emit_aps_link_key_table(host, znp_tx, frame.cmd1, u16::from(req.offset), None);
                    true
                } else {
                    false
                }
            }
            sys_cmd::OSAL_NV_READ_EXT => {
                let Ok(req) = SysOsalNvReadExtReq::decode(frame.payload) else {
                    return false;
                };
                if req.id == NV_APS_LINK_KEY_TABLE {
                    emit_aps_link_key_table(host, znp_tx, frame.cmd1, req.offset, None);
                    true
                } else {
                    false
                }
            }
            sys_cmd::NV_LENGTH => {
                let Ok(req) = SysNvKeyReq::decode(frame.payload) else {
                    return false;
                };
                let len = if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_ADDRMGR {
                    if req.sub_id < 64 || usize::from(req.sub_id) < host.export_device_count() {
                        Some(11u32)
                    } else {
                        Some(0u32)
                    }
                } else if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_DEVICE_LIST {
                    Some(
                        if host
                            .export_direct_end_device_entry(usize::from(req.sub_id))
                            .is_some()
                        {
                            UtilAssocFindDeviceRsp::WIRE_LEN as u32
                        } else {
                            0
                        },
                    )
                } else if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_TCLK_TABLE {
                    Some(if req.sub_id < 64 { 19 } else { 0 })
                } else if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_APS_KEY_DATA_TABLE {
                    let cap = live_aps_link_key_cap(host);
                    Some(if usize::from(req.sub_id) < cap { 24 } else { 0 })
                } else if (req.sys_id == NV_SYS_ID_OSAL
                    && req.item_id == NV_APS_LINK_KEY_TABLE
                    && req.sub_id == NV_OSAL_SUB_ID)
                    || (req.sys_id == NV_SYS_ID_ZSTACK
                        && req.item_id == EX_LEGACY_ZNP
                        && req.sub_id == NV_APS_LINK_KEY_TABLE)
                {
                    Some((2 + live_aps_link_key_cap(host) * 5) as u32)
                } else {
                    None
                };
                if let Some(len) = len {
                    let len_bytes = len.to_le_bytes();
                    push_znp_frame_ref_into(
                        znp_tx,
                        MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::NV_LENGTH, &len_bytes),
                    );
                    true
                } else {
                    false
                }
            }
            sys_cmd::OSAL_NV_LENGTH => {
                let Ok(req) = SysOsalNvLengthReq::decode(frame.payload) else {
                    return false;
                };
                if req.id == NV_APS_LINK_KEY_TABLE {
                    let len =
                        (2 + live_aps_link_key_cap(host) * 5).min(usize::from(u16::MAX)) as u16;
                    let len_bytes = len.to_le_bytes();
                    push_znp_frame_ref_into(
                        znp_tx,
                        MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::OSAL_NV_LENGTH, &len_bytes),
                    );
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    // -----------------------------------------------------------------------
    // Deferred ZnpAction execution
    // -----------------------------------------------------------------------

    #[cold]
    #[inline(never)]
    fn execute_deferred_action(&mut self, action: DeferredServerAction, now_us: u64) {
        match action {
            DeferredServerAction::FormNetwork {
                channel_mask,
                pan_id,
                extended_pan_id,
                network_key,
            } => {
                self.handle_form_network(
                    channel_mask,
                    pan_id,
                    extended_pan_id,
                    network_key,
                    now_us,
                );
            }
            DeferredServerAction::StartNetworkSteering => {
                if self.check_or_retry_fc_persist_blocked(now_us) {
                    self.push_bdb_commissioning_notification(
                        ZnpStatus::Failure.as_u8(),
                        bdb_notif_mode::NWK_STEERING,
                        0,
                    );
                    return;
                }
                const STEERING_DURATION_SECS: u8 = 180;
                let Some(host) = self.host.as_mut() else {
                    self.push_bdb_commissioning_notification(
                        ZnpStatus::Failure.as_u8(),
                        bdb_notif_mode::NWK_STEERING,
                        0,
                    );
                    return;
                };
                if !host.enqueue_permit_join_broadcast(STEERING_DURATION_SECS, now_us) {
                    self.push_bdb_commissioning_notification(
                        ZnpStatus::BufferFull.as_u8(),
                        bdb_notif_mode::NWK_STEERING,
                        0,
                    );
                    return;
                }
                self.permit_join_was_open = true;
                self.flush_host_spinel(now_us);
                self.push_zdo_permit_join_ind(STEERING_DURATION_SECS);
                self.push_bdb_commissioning_notification(
                    ZnpStatus::Success.as_u8(),
                    bdb_notif_mode::NWK_STEERING,
                    0,
                );
            }
            DeferredServerAction::PermitJoin {
                dst_addr,
                duration,
                tc_significance,
            } => {
                if self.check_or_retry_fc_persist_blocked(now_us) {
                    self.push_zdo_mgmt_permit_join_rsp(
                        COORD_SHORT_ADDR,
                        ZnpStatus::Failure.as_u8(),
                    );
                    return;
                }
                // EDGE-CASE: Enforce Zigbee 3.0 (BDB 3.0.1 §8.2/§9.5) 254 s (`0xFE`) cap
                // defense-in-depth so `0xFF` is never transmitted OTA or treated as infinite.
                let duration = duration.min(254);
                if dst_addr >= 0xFFF8 {
                    let Some(host) = self.host.as_mut() else {
                        self.push_zdo_mgmt_permit_join_rsp(
                            COORD_SHORT_ADDR,
                            ZnpStatus::Failure.as_u8(),
                        );
                        return;
                    };
                    let enqueued = if tc_significance != 0 {
                        host.enqueue_permit_join_broadcast(duration, now_us)
                    } else {
                        let tsn = self.zdo_tsn;
                        self.zdo_tsn = self.zdo_tsn.wrapping_add(1);
                        let aps_counter = host.alloc_aps_counter();
                        let aps =
                            ApsHeader::zdo(ApsDeliveryMode::Broadcast, 0x0036, aps_counter, false);
                        let mut hdr_buf = [0u8; 16];
                        let Ok(hdr_len) = aps.try_encode_into(&mut hdr_buf) else {
                            self.push_zdo_mgmt_permit_join_rsp(
                                COORD_SHORT_ADDR,
                                ZnpStatus::Failure.as_u8(),
                            );
                            return;
                        };
                        let total = hdr_len + 3;
                        if total <= MAX_PSDU_LEN {
                            let mut aps_frame = Vec::with_capacity(total);
                            aps_frame.extend_from_slice(&hdr_buf[..hdr_len]);
                            aps_frame.extend_from_slice(&[tsn, duration, tc_significance]);
                            let ok = host.enqueue_aps_broadcast(dst_addr, 30, aps_frame);
                            if ok {
                                host.permit_join(duration, now_us);
                            }
                            ok
                        } else {
                            false
                        }
                    };
                    if !enqueued {
                        self.push_zdo_mgmt_permit_join_rsp(
                            COORD_SHORT_ADDR,
                            ZnpStatus::BufferFull.as_u8(),
                        );
                        return;
                    }
                    self.permit_join_was_open = duration > 0;
                    self.flush_host_spinel(now_us);
                    self.push_zdo_permit_join_ind(duration);
                    self.push_zdo_mgmt_permit_join_rsp(
                        COORD_SHORT_ADDR,
                        ZnpStatus::Success.as_u8(),
                    );
                } else if dst_addr == COORD_SHORT_ADDR {
                    let Some(host) = self.host.as_mut() else {
                        self.push_zdo_mgmt_permit_join_rsp(
                            COORD_SHORT_ADDR,
                            ZnpStatus::Failure.as_u8(),
                        );
                        return;
                    };
                    host.permit_join(duration, now_us);
                    self.permit_join_was_open = duration > 0;
                    self.push_zdo_permit_join_ind(duration);
                    self.push_zdo_mgmt_permit_join_rsp(
                        COORD_SHORT_ADDR,
                        ZnpStatus::Success.as_u8(),
                    );
                } else {
                    let Some(host) = self.host.as_mut() else {
                        self.push_zdo_mgmt_permit_join_rsp(dst_addr, ZnpStatus::Failure.as_u8());
                        return;
                    };
                    let tsn = self.zdo_tsn;
                    self.zdo_tsn = self.zdo_tsn.wrapping_add(1);
                    if !host.enqueue_unicast(
                        dst_addr,
                        0,
                        0,
                        0x0036,
                        PROFILE_ZDO,
                        alloc::vec![tsn, duration, tc_significance],
                    ) {
                        self.push_zdo_mgmt_permit_join_rsp(dst_addr, ZnpStatus::BufferFull.as_u8());
                        return;
                    }
                    if tc_significance != 0 {
                        host.permit_join(duration, now_us);
                        self.permit_join_was_open = duration > 0;
                    }
                    self.flush_host_spinel(now_us);
                    if tc_significance != 0 {
                        self.push_zdo_permit_join_ind(duration);
                    }
                }
            }
            DeferredServerAction::SetTxPower { dbm } => {
                let clamped = dbm.clamp(-20, 20);
                self.tx_power_dbm = Some(clamped);
                self.push_spinel_set(SpinelProp::PhyTxPower, &[clamped as u8]);
            }
            DeferredServerAction::InterPanCtl(action) => {
                self.handle_interpan_ctl(action, now_us);
            }
            DeferredServerAction::SoftReset {
                clear_config,
                clear_state,
            } => {
                if clear_config || clear_state {
                    self.server.nv_mut().delete(
                        NV_SYS_ID_INTERNAL,
                        NV_ITEM_HOST_SNAPSHOT,
                        NV_SUB_HOST_SNAPSHOT,
                    );
                    self.server.nv_mut().delete(
                        NV_SYS_ID_INTERNAL,
                        NV_ITEM_HOST_FC,
                        NV_SUB_HOST_FC,
                    );
                    self.snapshot_dirty = false;
                    self.rx_fc_snapshot_dirty = false;
                    self.gp_replay = None;
                    self.gp_keys.clear();
                    self.gp_commissioning_until_us = None;
                    self.gp_commissioning_exit_on_pairing = false;
                    self.gp_unverified_dedup.clear();
                    self.group_members.clear();
                    self.non_ep1_group_members.clear();
                    self.non_ep1_overflowed = false;
                    self.group_member_ieee.clear();
                } else if self.host.is_some() {
                    self.snapshot_fail_until_us = None;
                    self.fc_fail_until_us = None;
                    if let Some(host) = self.host.as_mut() {
                        if host.take_addr_table_dirty() {
                            self.snapshot_dirty = true;
                        }
                        if host.take_rx_fc_dirty() {
                            self.rx_fc_snapshot_dirty = true;
                        }
                    }
                    if self.snapshot_dirty || self.rx_fc_snapshot_dirty {
                        self.save_snapshot_now(now_us);
                    }
                }
                if !clear_config && !clear_state && self.host.is_some() {
                    let _ = self.persist_host_fc_now(true, now_us);
                }
                self.host = None;
                self.pre_start_snapshot_host = None;
                self.server.clear_assoc_devices();
                self.assoc_device_ieee.clear();
                self.boot_mtorr_due_us = None;
                self.interpan_set_at_us = None;
                self.pending_channel_switch = None;
                self.persisted_nwk_fc = 0;
                self.persisted_aps_fc = 0;
                self.last_saved_snapshot_hash = None;
                self.snapshot_fail_until_us = None;
                self.snapshot_write_blocked = false;
                self.fc_fail_until_us = None;
                self.fc_needs_reconcile = false;
                self.snapshot_fc_needs_reconcile = false;
                self.aps_backup_fc_needs_reconcile = false;
                self.permit_join_was_open = false;
                self.pending_install_codes.clear();
                self.gp_replay = None;
                self.gp_keys.clear();
                self.gp_commissioning_until_us = None;
                self.gp_commissioning_exit_on_pairing = false;
                self.gp_unverified_dedup.clear();
                self.pending_af_confirms.clear();
                self.pending_spinel_tx.clear();
                self.pending_non_ack_af_confirms.clear();
                self.push_spinel_soft_reset_iid();
            }
        }
    }

    fn push_bdb_commissioning_notification(
        &mut self,
        status: u8,
        commissioning_mode: u8,
        remaining_commissioning_modes: u8,
    ) {
        let payload = [status, commissioning_mode, remaining_commissioning_modes];
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_COMMISSIONING_NOTIFICATION,
            &payload,
        ));
    }
}

#[cold]
#[inline(never)]
fn sync_group_member_ieee(
    host: Option<&ZigbeeHost>,
    group_members: &SmallMap<u16, Vec<u16>>,
    non_ep1_group_members: &SmallMap<u16, Vec<(u16, u8)>>,
    group_member_ieee: &mut SmallMap<u16, u64>,
) {
    if let Some(h) = host {
        for members in group_members.values() {
            for &m in members {
                if let Some(ieee) = h.short_to_ieee(m) {
                    group_member_ieee.insert(m, ieee);
                }
            }
        }
        for members in non_ep1_group_members.values() {
            for &(m, _) in members {
                if let Some(ieee) = h.short_to_ieee(m) {
                    group_member_ieee.insert(m, ieee);
                }
            }
        }
    }
    group_member_ieee.retain(|&m, _| {
        group_members.values().any(|v| v.contains(&m))
            || non_ep1_group_members
                .values()
                .any(|v| v.iter().any(|&(s, _)| s == m))
    });
}

#[cold]
#[inline(never)]
fn push_znp_nv_read_with_fc_overlay(
    znp_tx: &mut FrameQueue,
    rsp: MtFrameRef<'_>,
    offset: u16,
    fc_bytes: [u8; 4],
) {
    let total = rsp.payload.len().min(MAX_PAYLOAD_LEN);
    let data_len = usize::from(rsp.payload[1]).min(total.saturating_sub(2));
    let mut patched = [0u8; MAX_PAYLOAD_LEN];
    patched[..total].copy_from_slice(&rsp.payload[..total]);
    let off = usize::from(offset);
    for (i, &b) in fc_bytes.iter().enumerate() {
        if i >= off && i - off < data_len && 2 + (i - off) < total {
            patched[2 + (i - off)] = b;
        }
    }
    push_znp_frame_ref_into(
        znp_tx,
        MtFrameRef::new(rsp.cmd_type, rsp.subsys, rsp.cmd1, &patched[..total]),
    );
}

/// Capacity of the live `NV_APS_LINK_KEY_TABLE` / `EX_APS_KEY_DATA_TABLE` overlay:
/// at least 64 slots (Z-Stack default), growing dynamically when >64 Zigbee 3.0 devices
/// have custom Trust Center Link Keys so backup exports never drop keys.
fn live_aps_link_key_cap(host: &ZigbeeHost) -> usize {
    64usize
        .max(host.verified_link_key_count())
        .min(usize::from(u16::MAX))
}

/// Parse a ZCL client-to-server cluster-specific On/Off command (`0x00` = Off, `0x01` = On)
/// eligible for `StormShaper` coalescing (`disable_default_response == 1`).
pub(crate) fn parse_zcl_on_off_state(data: &[u8]) -> Option<bool> {
    if data.len() < 3 {
        return None;
    }
    let fcf = data[0];
    // Cluster-specific (bits 0..2 == 1), no manufacturer code (bit 2 == 0),
    // client-to-server (bit 3 == 0), disable_default_response == 1 (bit 4 == 1).
    if (fcf & 0x1F) != 0x11 {
        return None;
    }
    match data[2] {
        0x00 => Some(false),
        0x01 => Some(true),
        _ => None,
    }
}

/// Parse a ZCL client-to-server cluster-specific Level Control (`0x0008`) or Color Control
/// (`0x0300`) command eligible for full-group `StormShaper` coalescing
/// (`disable_default_response == 1`).
pub(crate) fn parse_coalesced_light_zcl(cluster_id: u16, data: &[u8]) -> Option<CoalescedZclCmd> {
    if data.len() < 3 || (data[0] & 0x1F) != 0x11 {
        return None;
    }
    let cmd_id = data[2];
    let valid_len = match (cluster_id, cmd_id) {
        (CLUSTER_LEVEL_CONTROL, ZCL_CMD_LEVEL_MOVE_TO_LEVEL) => matches!(data.len(), 6 | 8),
        (CLUSTER_LEVEL_CONTROL, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF) => data.len() == 6,
        (CLUSTER_COLOR_CONTROL, ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION) => {
            matches!(data.len(), 7 | 9)
        }
        (CLUSTER_COLOR_CONTROL, ZCL_CMD_COLOR_MOVE_TO_COLOR) => matches!(data.len(), 9 | 11),
        (CLUSTER_COLOR_CONTROL, ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE) => {
            matches!(data.len(), 7 | 9)
        }
        _ => false,
    };
    if !valid_len {
        return None;
    }
    let body = &data[3..];
    let mut payload = [0u8; 8];
    payload[..body.len()].copy_from_slice(body);
    Some(CoalescedZclCmd {
        cluster_id,
        cmd_id,
        payload,
        payload_len: body.len() as u8,
    })
}

/// Parse a ZCL client-to-server Groups::AddGroup (`0x00`) command and return its `group_id`.
pub(crate) fn parse_zcl_add_group_id(data: &[u8]) -> Option<u16> {
    if data.len() < 5 {
        return None;
    }
    let fcf = data[0];
    if (fcf & 0x0F) != 0x01 {
        return None;
    }
    if data[2] != 0x00 {
        return None;
    }
    Some(u16::from_le_bytes([data[3], data[4]]))
}

/// Parse a ZCL client-to-server Groups::RemoveGroup (`0x03`) command and return its `group_id`.
pub(crate) fn parse_zcl_remove_group_id(data: &[u8]) -> Option<u16> {
    if data.len() < 5 {
        return None;
    }
    let fcf = data[0];
    if (fcf & 0x0F) != 0x01 {
        return None;
    }
    if data[2] != 0x03 {
        return None;
    }
    Some(u16::from_le_bytes([data[3], data[4]]))
}

/// Return `true` if `data` is a ZCL client-to-server Groups::RemoveAllGroups (`0x04`) command.
pub(crate) fn is_zcl_remove_all_groups(data: &[u8]) -> bool {
    data.len() >= 3 && (data[0] & 0x0F) == 0x01 && data[2] == 0x04
}
