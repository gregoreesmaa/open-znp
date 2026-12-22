// SPDX-License-Identifier: MIT OR Apache-2.0

//! ZNP MT byte ingress, live NV read overlays, deferred `ZnpServer` actions,
//! and outbound ZCL sniffers.

use alloc::vec::Vec;
use core::num::NonZeroU8;
use core::sync::atomic::{AtomicU32, Ordering};

use ieee802154_core::frame::{FrameError, MAX_PSDU_LEN};
#[cfg(feature = "radio-spinel")]
use ieee802154_core::spinel::SpinelProp;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
use zigbee_host::{
    ApsDeliveryMode, ApsHeader, HostError, LocalEndpointDesc, ZigbeeHost, PROFILE_ZDO,
};
#[cfg(feature = "multipan-shaper")]
use zigbee_host::{
    CoalescedZclCmd, CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, ZCL_CMD_COLOR_MOVE_TO_COLOR,
    ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE, ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
};
#[cfg(feature = "green-power")]
use zigbee_znp::gp_cmd;
use zigbee_znp::nv::{
    EX_ADDRMGR, EX_APS_KEY_DATA_TABLE, EX_DEVICE_LIST, EX_LEGACY_ZNP, EX_NWK_SEC_MATERIAL_TABLE,
    EX_TCLK_IC_TABLE, EX_TCLK_TABLE, NV_APS_LINK_KEY_TABLE, NV_NIB, NV_NWKKEY,
    NV_NWK_ACTIVE_KEY_INFO, NV_NWK_ALTERN_KEY_INFO, NV_OSAL_SUB_ID, NV_SYS_ID_OSAL,
    NV_SYS_ID_ZSTACK,
};
use zigbee_znp::{
    af_cmd, app_cnf_cmd, bdb_notif_mode, sys_cmd, zdo_cmd, AfDataRequestExtRef, AfDataRequestRef,
    AfDataRequestSrcRtgRef, MtCmdType, MtFrameRef, MtSubsys, NvStore, SysNvKeyReq, SysNvReadReq,
    SysOsalNvLengthReq, SysOsalNvReadExtReq, SysOsalNvReadReq, UtilAssocFindDeviceRsp,
    ZnpActionRef, ZnpStatus, MAX_PAYLOAD_LEN,
};

use super::persistence::delete_snapshot_bytes;
use super::{
    effective_tx_power_for_channel, flush_host_spinel_into, push_znp_frame_ref_into,
    push_znp_frame_with_into, FrameQueue, PendingAfConfirm, SmallMap, ZeroizedBytes, ZigbeeNcp,
    COORD_SHORT_ADDR, MAX_GROUPS, NV_ITEM_ALT_KEY_IS_STAGED, NV_ITEM_HOST_FC,
    NV_SUB_ALT_KEY_IS_STAGED, NV_SUB_HOST_FC, NV_SYS_ID_INTERNAL,
};
use crate::zstack_mt_swra198::mt_af::handle_send_af_data;
use crate::zstack_mt_swra198::mt_zdo::{handle_send_zdo, SendZdoOutcome};

/// Maximum number of queued install codes buffered before network formation.
const MAX_PENDING_INSTALL_CODES: usize = 32;

static NCP_SYS_RANDOM_COUNTER: AtomicU32 = AtomicU32::new(1);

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
    InterPanCtl {
        action: zigbee_znp::InterPanCtlAction,
        prev_channel: u8,
    },
    SoftReset {
        clear_config: bool,
        clear_state: bool,
    },
}

impl<N: NvStore> ZigbeeNcp<N> {
    /// Feed raw serial bytes received from the ZNP host (e.g. Zigbee2MQTT / ZHA).
    ///
    /// Decodes complete MT frames without per-frame heap allocations, dispatches them
    /// through [`zigbee_znp::ZnpServer::handle_frame_ref_with_addr_lookup`], queues all immediate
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

            // SYS_RANDOM (0x210C): keyed AES-MMO PRF when `tclk_seed` is present,
            // falling back to SplitMix64 when unseeded.
            if frame.cmd_type == MtCmdType::Sreq
                && frame.subsys == MtSubsys::Sys
                && frame.cmd1 == sys_cmd::RANDOM
            {
                let ctr = NCP_SYS_RANDOM_COUNTER.fetch_add(1, Ordering::Relaxed);
                let value = if let Some(ref seed) = self.tclk_seed {
                    let h = zigbee_host::aes_mmo_hash_slices(&[
                        b"ZIGBEE_SYSRAND_V1",
                        &seed[..],
                        &now_us.to_le_bytes(),
                        &ctr.to_le_bytes(),
                    ]);
                    u16::from_le_bytes([h[0], h[1]])
                } else {
                    let mut z = self.coordinator_ieee
                        ^ now_us.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                        ^ u64::from(ctr).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
                    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                    z ^= z >> 31;
                    (z as u16) ^ ((z >> 16) as u16)
                };
                let bytes = value.to_le_bytes();
                push_znp_frame_ref_into(
                    &mut self.znp_tx,
                    MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::RANDOM, &bytes),
                );
                return;
            }

            // Capture Green Power device key from GP_SEC_RSP (subsys=Gp 0x15, cmd1=0x02).
            #[cfg(feature = "green-power")]
            if frame.cmd_type == MtCmdType::Sreq
                && frame.subsys == MtSubsys::Gp
                && frame.cmd1 == gp_cmd::SEC_RSP
            {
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
            let mutates_backup_tables = if frame.subsys == MtSubsys::Sys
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
                ) {
                self.pre_start_snapshot_host = None;
                match frame.cmd1 {
                    sys_cmd::NV_CREATE
                    | sys_cmd::NV_DELETE
                    | sys_cmd::NV_WRITE
                    | sys_cmd::NV_UPDATE
                        if frame.payload.len() >= 5 =>
                    {
                        let sys_id = frame.payload[0];
                        let item_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                        let sub_id = u16::from_le_bytes([frame.payload[3], frame.payload[4]]);
                        (sys_id == NV_SYS_ID_ZSTACK
                            && (matches!(
                                item_id,
                                EX_ADDRMGR
                                    | EX_DEVICE_LIST
                                    | EX_TCLK_TABLE
                                    | EX_TCLK_IC_TABLE
                                    | EX_APS_KEY_DATA_TABLE
                            ) || (item_id == EX_LEGACY_ZNP && sub_id == NV_APS_LINK_KEY_TABLE)))
                            || (sys_id == NV_SYS_ID_OSAL
                                && item_id == NV_APS_LINK_KEY_TABLE
                                && sub_id == NV_OSAL_SUB_ID)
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
                }
            } else {
                false
            };

            // Authoritative deterministic live NV overlays when `self.host.is_some()` (or lazily
            // from `NV_ITEM_HOST_SNAPSHOT` pre-start for `load_network_info(load_devices=True)`).
            if frame.subsys == MtSubsys::Sys && self.try_handle_live_nv_overlay(frame) {
                return;
            }

            // Fail closed synchronously at SRSP with `ApsSecurityFail (0xAD)` when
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

            // Z-Stack 3.x ZDO security extension SREQs (`SWRA198` §3.12.1.40 / §3.12.1.42–43):
            // `ZDO_EXT_SEC_APS_REMOVE_REQ (0x2551)`, `ZDO_EXT_UPDATE_NWK_KEY (0x254E)`,
            // `ZDO_EXT_SWITCH_NWK_KEY (0x254F)`.
            if frame.cmd_type == MtCmdType::Sreq
                && frame.subsys == MtSubsys::Zdo
                && matches!(
                    frame.cmd1,
                    zdo_cmd::EXT_SEC_APS_REMOVE_REQ
                        | zdo_cmd::EXT_UPDATE_NWK_KEY
                        | zdo_cmd::EXT_SWITCH_NWK_KEY
                )
            {
                self.handle_zdo_ext_security_sreq(frame, fc_persist_blocked, now_us);
                return;
            }

            let interpan_channel = self.server.interpan_channel();
            let prev_active_ch = self.active_channel();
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
            let mut backup_nv_mutated = false;
            let mut zdo_ext_group_ok = false;
            let coord_ieee = self.coordinator_ieee;
            let rcp_supports_energy_scan = self.rcp_supports_energy_scan;
            let ed_scan_busy = self.pending_ed_scan.is_some();
            let mut start_local_ed_scan: Option<(u32, u8)> = None;

            {
                let server = &mut self.server;
                let znp_tx = &mut self.znp_tx;
                let spinel_tx = &mut self.spinel_tx;
                let host = &mut self.host;
                let group_members = &mut self.group_members;
                let non_ep1_group_members = &mut self.non_ep1_group_members;
                let non_ep1_overflowed = &mut self.non_ep1_overflowed;
                let group_member_ieee = &mut self.group_member_ieee;
                #[cfg(feature = "green-power")]
                let gp_keys = &mut self.gp_keys;
                #[cfg(feature = "green-power")]
                let gp_replay = &mut self.gp_replay;
                #[cfg(feature = "green-power")]
                let gp_unverified_dedup = &mut self.gp_unverified_dedup;
                #[cfg(feature = "green-power")]
                let gp_commissioning_until_us = &mut self.gp_commissioning_until_us;
                #[cfg(feature = "green-power")]
                let gp_commissioning_exit_on_pairing = &mut self.gp_commissioning_exit_on_pairing;
                let pending_install_codes = &mut self.pending_install_codes;
                let pending_spinel_tx = &mut self.pending_spinel_tx;
                let interpan_set_at_us = &mut self.interpan_set_at_us;
                let pending_non_ack_af_confirms = &mut self.pending_non_ack_af_confirms;
                let zdo_tsn = &mut self.zdo_tsn;
                let use_ot_meta = self.use_ot_stream_raw_meta;
                #[cfg(feature = "radio-direct")]
                let direct_track = self.direct_radio_track_tx && !use_ot_meta;
                #[cfg(not(feature = "radio-direct"))]
                let direct_track = false;
                let last_tick_us = self.last_tick_us;

                if frame.subsys == MtSubsys::Zdo
                    && matches!(
                        frame.cmd1,
                        zdo_cmd::EXT_ROUTE_DISC | zdo_cmd::EXT_ROUTE_CHECK
                    )
                {
                    let mut short_circuit_src_rtg: Option<(
                        u16,
                        [u16; zigbee_host::MAX_SOURCE_ROUTE_HOPS],
                        usize,
                    )> = None;
                    let status = if frame.payload.len() < 2 {
                        ZnpStatus::InvalidParam.as_u8()
                    } else if frame.cmd1 == zdo_cmd::EXT_ROUTE_DISC {
                        if fc_persist_blocked {
                            ZnpStatus::Failure.as_u8()
                        } else if let Some(h) = host.as_mut() {
                            let dst_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                            let options = frame.payload.get(2).copied().unwrap_or(0);
                            let radius = frame.payload.get(3).copied().unwrap_or(30);
                            // Honor `(options & 0x01) != 0` (MTORR) with
                            // `with_route_record_table = (options & 0x02) == 0` and non-zero `radius`;
                            // originate unicast NWK Route Request (0x01) for unicast targets, unless
                            // a fresh source route or symmetric 1-hop neighbor is already known.
                            let effective_radius = if radius == 0 { 30 } else { radius };
                            if (options & 0x01) == 0
                                && dst_addr != COORD_SHORT_ADDR
                                && dst_addr < 0xFFF8
                            {
                                let known_sr = h.source_routes().get(dst_addr).filter(|sr| {
                                    let first_hop = sr.relays.last().copied().unwrap_or(dst_addr);
                                    !h.neighbors()
                                        .get(first_hop)
                                        .is_some_and(|n| n.outgoing_cost == 0)
                                });
                                let is_sym_neighbor = h
                                    .neighbors()
                                    .get(dst_addr)
                                    .is_some_and(|n| n.outgoing_cost > 0);
                                if let Some(sr) = known_sr {
                                    let mut relays = [0u16; zigbee_host::MAX_SOURCE_ROUTE_HOPS];
                                    let slice = sr.relays.as_slice();
                                    let count = slice
                                        .len()
                                        .min(relays.len())
                                        .min((zigbee_znp::MAX_PAYLOAD_LEN - 3) / 2);
                                    relays[..count].copy_from_slice(&slice[..count]);
                                    short_circuit_src_rtg = Some((dst_addr, relays, count));
                                    ZnpStatus::Success.as_u8()
                                } else if is_sym_neighbor {
                                    short_circuit_src_rtg = Some((
                                        dst_addr,
                                        [0u16; zigbee_host::MAX_SOURCE_ROUTE_HOPS],
                                        0,
                                    ));
                                    ZnpStatus::Success.as_u8()
                                } else if h.enqueue_route_request_at(
                                    dst_addr,
                                    options,
                                    effective_radius,
                                    now_us,
                                ) {
                                    if !interpan_off_channel {
                                        flush_host_spinel_into(
                                            Some(h),
                                            spinel_tx,
                                            &mut evicted_confirms,
                                            pending_spinel_tx,
                                            pending_non_ack_af_confirms,
                                            use_ot_meta,
                                            direct_track,
                                            now_us,
                                        );
                                    }
                                    sent_spinel = true;
                                    ZnpStatus::Success.as_u8()
                                } else {
                                    ZnpStatus::BufferFull.as_u8()
                                }
                            } else if h
                                .enqueue_mtorr_with_radius((options & 0x02) == 0, effective_radius)
                            {
                                if !interpan_off_channel {
                                    flush_host_spinel_into(
                                        Some(h),
                                        spinel_tx,
                                        &mut evicted_confirms,
                                        pending_spinel_tx,
                                        pending_non_ack_af_confirms,
                                        use_ot_meta,
                                        direct_track,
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
                        if dst_addr >= 0xFFF8 {
                            ZnpStatus::InvalidParam.as_u8()
                        } else {
                            let has_route = host.as_ref().is_some_and(|h| {
                                dst_addr == COORD_SHORT_ADDR
                                    || h.neighbors()
                                        .get(dst_addr)
                                        .is_some_and(|n| n.outgoing_cost > 0)
                                    || h.short_to_ieee(dst_addr)
                                        .is_some_and(|ieee| h.is_direct_end_device_child(ieee))
                                    || h.source_routes().get(dst_addr).is_some_and(|sr| {
                                        let first_hop =
                                            sr.relays.last().copied().unwrap_or(dst_addr);
                                        !h.neighbors()
                                            .get(first_hop)
                                            .is_some_and(|n| n.outgoing_cost == 0)
                                    })
                            });
                            if has_route {
                                ZnpStatus::Success.as_u8()
                            } else {
                                ZnpStatus::Failure.as_u8()
                            }
                        }
                    };
                    push_znp_frame_ref_into(
                        znp_tx,
                        MtFrameRef::srsp(MtSubsys::Zdo, frame.cmd1, &[status]),
                    );
                    if let Some((dst_addr, relays, count)) = short_circuit_src_rtg {
                        push_znp_frame_with_into(
                            znp_tx,
                            MtCmdType::Areq,
                            MtSubsys::Zdo,
                            zdo_cmd::SRC_RTG_IND,
                            3 + count * 2,
                            |buf| {
                                buf[0..2].copy_from_slice(&dst_addr.to_le_bytes());
                                buf[2] = count as u8;
                                let mut pos = 3;
                                for &hop in &relays[..count] {
                                    buf[pos..pos + 2].copy_from_slice(&hop.to_le_bytes());
                                    pos += 2;
                                }
                                Some(pos)
                            },
                        );
                    }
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
                            if frame.cmd_type == MtCmdType::Sreq
                                && frame.subsys == MtSubsys::Zdo
                                && matches!(
                                    frame.cmd1,
                                    zdo_cmd::EXT_ADD_GROUP
                                        | zdo_cmd::EXT_REMOVE_GROUP
                                        | zdo_cmd::EXT_REMOVE_ALL_GROUPS
                                )
                                && rsp.cmd_type == MtCmdType::Srsp
                                && rsp.subsys == MtSubsys::Zdo
                                && rsp.cmd1 == frame.cmd1
                                && rsp.payload.first() == Some(&ZnpStatus::Success.as_u8())
                            {
                                zdo_ext_group_ok = true;
                            }
                            if mutates_backup_tables
                                && rsp.cmd_type == MtCmdType::Srsp
                                && rsp.subsys == MtSubsys::Sys
                                && rsp.cmd1 == frame.cmd1
                                && !rsp.payload.is_empty()
                            {
                                let st = rsp.payload[0];
                                if st == ZnpStatus::Success.as_u8()
                                    || (frame.cmd1 == sys_cmd::OSAL_NV_ITEM_INIT
                                        && st == ZnpStatus::NvItemUninit.as_u8())
                                {
                                    backup_nv_mutated = true;
                                }
                            }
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
                                let is_interpan_tx = req.dst_endpoint == 0xFE
                                    || (req.dst_pan_id != 0
                                        && host
                                            .as_ref()
                                            .is_none_or(|h| req.dst_pan_id != h.config().pan_id));
                                // P0-7: Intercept local coordinator (0x0000 / coord_ieee) ZDO
                                // requests sent via AF_DATA_REQUEST_EXT / SRC_RTG (dst_ep == 0),
                                // excluding foreign-PAN Inter-PAN frames.
                                let is_local_coord_zdo = !is_interpan_tx
                                    && req.dst_endpoint == 0
                                    && ((req.dst_addr_mode == 0x02
                                        && req.dst_short_addr() == COORD_SHORT_ADDR)
                                        || (req.dst_addr_mode == 0x03
                                            && u64::from_le_bytes(req.dst_addr) == coord_ieee));
                                if is_local_coord_zdo {
                                    local_af_zdo_req = Some((req.cluster_id, req.data.to_vec()));
                                } else {
                                    if is_interpan_tx && interpan_set_at_us.is_some() {
                                        *interpan_set_at_us = Some(now_us);
                                    }
                                    let (status, gp_mutated, deferred_ack, confirm_deferred) =
                                        handle_send_af_data(
                                            host.as_deref_mut(),
                                            group_members,
                                            non_ep1_group_members,
                                            non_ep1_overflowed,
                                            #[cfg(feature = "green-power")]
                                            gp_keys,
                                            #[cfg(feature = "green-power")]
                                            gp_replay,
                                            #[cfg(feature = "green-power")]
                                            gp_unverified_dedup,
                                            #[cfg(feature = "green-power")]
                                            gp_commissioning_until_us,
                                            #[cfg(feature = "green-power")]
                                            gp_commissioning_exit_on_pairing,
                                            spinel_tx,
                                            &mut evicted_confirms,
                                            pending_spinel_tx,
                                            pending_non_ack_af_confirms,
                                            use_ot_meta,
                                            direct_track,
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
                                    let is_zdo_ep = !is_interpan_tx
                                        && req.dst_addr_mode != 0x01
                                        && (req.dst_endpoint == 0 || req.src_endpoint == 0);
                                    let is_bcast_zdo = !is_interpan_tx
                                        && req.dst_endpoint == 0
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
                                const VALID_24GHZ_MASK: u32 = 0x07FF_F800;
                                let local_ed_req = if cluster_id == 0x0038 && payload.len() >= 11 {
                                    let raw_dst = u16::from_le_bytes([payload[0], payload[1]]);
                                    let dst_addr_mode = payload[2];
                                    let channel_mask = u32::from_le_bytes([
                                        payload[3], payload[4], payload[5], payload[6],
                                    ]);
                                    let scan_duration = payload[7];
                                    let eff_mask = channel_mask & VALID_24GHZ_MASK;
                                    if raw_dst == COORD_SHORT_ADDR
                                        && dst_addr_mode != 0xFF
                                        && (0x00..=0x05).contains(&scan_duration)
                                        && rcp_supports_energy_scan
                                        && eff_mask != 0
                                        && !ed_scan_busy
                                        && start_local_ed_scan.is_none()
                                    {
                                        Some((eff_mask, scan_duration))
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };
                                if let Some((eff_mask, scan_duration)) = local_ed_req {
                                    start_local_ed_scan = Some((eff_mask, scan_duration));
                                } else {
                                    match handle_send_zdo(
                                        host.as_deref_mut(),
                                        spinel_tx,
                                        &mut evicted_confirms,
                                        pending_spinel_tx,
                                        pending_non_ack_af_confirms,
                                        use_ot_meta,
                                        direct_track,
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
                            }
                            ZnpActionRef::InterPanCtl(action) => {
                                if deferred_len < deferred.len() {
                                    deferred[deferred_len] =
                                        Some(DeferredServerAction::InterPanCtl {
                                            action,
                                            prev_channel: prev_active_ch,
                                        });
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
                                }
                            }
                            ZnpActionRef::SetAllowRejoinTcPolicy(allow) => {
                                if let Some(h) = host.as_mut() {
                                    h.set_allow_rejoins_with_well_known_key(allow);
                                }
                            }
                            ZnpActionRef::ExtRouteDisc { .. }
                            | ZnpActionRef::ExtRouteCheck { .. }
                            | ZnpActionRef::AssocRemove { .. }
                            | ZnpActionRef::AssocAdd { .. } => {}
                        },
                    );
                }
            }

            if zdo_ext_group_ok {
                if frame.cmd1 == zdo_cmd::EXT_ADD_GROUP && frame.payload.len() >= 3 {
                    let group_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                    if !self.non_ep1_overflowed
                        && (self.group_members.contains_key(&group_id)
                            || self.group_members.len() < MAX_GROUPS)
                    {
                        self.group_members.get_or_insert_default(group_id);
                    }
                } else if frame.cmd1 == zdo_cmd::EXT_REMOVE_GROUP && frame.payload.len() >= 3 {
                    let group_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                    let still_subscribed = self
                        .server
                        .groups()
                        .iter()
                        .any(|(_, gid, _)| *gid == group_id);
                    if !still_subscribed
                        && self.group_members.get(&group_id).is_some_and(Vec::is_empty)
                    {
                        self.group_members.remove(&group_id);
                    }
                } else if frame.cmd1 == zdo_cmd::EXT_REMOVE_ALL_GROUPS && !frame.payload.is_empty()
                {
                    let groups = self.server.groups();
                    self.group_members
                        .retain(|gid, v| !v.is_empty() || groups.iter().any(|(_, g, _)| g == gid));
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
                self.remove_device_on_leave(short_opt.unwrap_or(0xFFFE), ieee);
                self.snapshot_dirty = true;
            }

            if let Some((short_addr, ext_addr, node_relation)) = util_assoc_add {
                let ieee = u64::from_le_bytes(ext_addr);
                if self
                    .group_member_ieee
                    .get(&short_addr)
                    .is_some_and(|&prev| prev != ieee)
                {
                    self.remove_from_all_groups(short_addr);
                }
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

            if backup_nv_mutated {
                delete_snapshot_bytes(self.server.nv_mut());
                self.snapshot_had_routes = false;
                self.last_saved_snapshot_hash = None;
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

            if let Some((eff_mask, scan_duration)) = start_local_ed_scan {
                self.start_spinel_ed_scan(eff_mask, scan_duration, false, 0, now_us);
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
        let req = SysNvReadReq::decode(payload).ok()?;
        if req.sys_id == NV_SYS_ID_ZSTACK
            && req.item_id == EX_NWK_SEC_MATERIAL_TABLE
            && req.sub_id == 0
            && req.offset < 4
        {
            let live_or_persisted = if let Some(host) = self.host.as_ref() {
                host.nwk_frame_counter()
            } else {
                let (persisted_nwk_fc, _, _) = self.read_persisted_fcs();
                if persisted_nwk_fc == 0 {
                    return None;
                }
                persisted_nwk_fc.saturating_add(zigbee_host::SNAPSHOT_FC_SAFETY_JUMP)
            };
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
            let effective = stored_fc.max(live_or_persisted);
            Some((req.offset, effective.to_le_bytes()))
        } else {
            None
        }
    }

    /// Handle Z-Stack 3.x ZDO security extension SREQs:
    /// - `0x2551` `ZDO_EXT_SEC_APS_REMOVE_REQ` (`[NwkAddr(2), ExtAddr(8), ParentAddr(2)]`)
    /// - `0x254E` `ZDO_EXT_UPDATE_NWK_KEY` (`[DstAddr(2), KeySeqNum(1), Key(16)]`)
    /// - `0x254F` `ZDO_EXT_SWITCH_NWK_KEY` (`[DstAddr(2), KeySeqNum(1)]`)
    #[cold]
    #[inline(never)]
    fn handle_zdo_ext_security_sreq(
        &mut self,
        frame: MtFrameRef<'_>,
        fc_persist_blocked: bool,
        now_us: u64,
    ) {
        let interpan_off_channel = self
            .server
            .interpan_channel()
            .is_some_and(|ch| self.host.as_ref().is_none_or(|h| ch != h.config().channel));

        let status = match frame.cmd1 {
            zdo_cmd::EXT_SEC_APS_REMOVE_REQ => {
                if frame.payload.len() < 12 {
                    ZnpStatus::InvalidParam.as_u8()
                } else {
                    let target_ieee = u64::from_le_bytes([
                        frame.payload[2],
                        frame.payload[3],
                        frame.payload[4],
                        frame.payload[5],
                        frame.payload[6],
                        frame.payload[7],
                        frame.payload[8],
                        frame.payload[9],
                    ]);
                    let parent_addr = u16::from_le_bytes([frame.payload[10], frame.payload[11]]);
                    if target_ieee == 0
                        || target_ieee == u64::MAX
                        || parent_addr == COORD_SHORT_ADDR
                        || parent_addr >= 0xFFF8
                    {
                        ZnpStatus::InvalidParam.as_u8()
                    } else if fc_persist_blocked {
                        ZnpStatus::Failure.as_u8()
                    } else {
                        let assoc_ieee = self.assoc_device_ieee.get(&parent_addr).copied();
                        let res = self.host.as_mut().map(|h| {
                            let Some(parent_ieee) = h.short_to_ieee(parent_addr).or(assoc_ieee)
                            else {
                                return ZnpStatus::Failure.as_u8();
                            };
                            match h.enqueue_remove_device(
                                parent_addr,
                                parent_ieee,
                                target_ieee,
                                now_us,
                            ) {
                                Ok(()) => ZnpStatus::Success.as_u8(),
                                Err(_) => ZnpStatus::Failure.as_u8(),
                            }
                        });
                        match res {
                            Some(st) if st == ZnpStatus::Success.as_u8() => {
                                if !interpan_off_channel {
                                    self.flush_host_spinel(now_us);
                                }
                                self.maybe_persist_host_fc(now_us);
                                ZnpStatus::Success.as_u8()
                            }
                            Some(st) => st,
                            None => ZnpStatus::Failure.as_u8(),
                        }
                    }
                }
            }
            zdo_cmd::EXT_UPDATE_NWK_KEY => {
                if frame.payload.len() < 19 {
                    ZnpStatus::InvalidParam.as_u8()
                } else {
                    let dst_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                    let key_seq_num = frame.payload[2];
                    let mut key = Zeroizing::new([0u8; 16]);
                    key.copy_from_slice(&frame.payload[3..19]);
                    if bool::from(key.ct_eq(&[0u8; 16])) {
                        ZnpStatus::InvalidParam.as_u8()
                    } else if fc_persist_blocked || self.host.is_none() {
                        ZnpStatus::Failure.as_u8()
                    } else {
                        let prev_alt = match self.server.nv().try_len(
                            NV_SYS_ID_OSAL,
                            NV_NWK_ALTERN_KEY_INFO,
                            NV_OSAL_SUB_ID,
                        ) {
                            Ok(None) => Ok(None),
                            Ok(Some(_)) => self
                                .server
                                .nv()
                                .get(NV_SYS_ID_OSAL, NV_NWK_ALTERN_KEY_INFO, NV_OSAL_SUB_ID)
                                .map(|v| Some(ZeroizedBytes(v)))
                                .ok_or(()),
                            Err(()) => Err(()),
                        };
                        let prev_staged = match self.server.nv().try_len(
                            NV_SYS_ID_INTERNAL,
                            NV_ITEM_ALT_KEY_IS_STAGED,
                            NV_SUB_ALT_KEY_IS_STAGED,
                        ) {
                            Ok(None) => Ok(None),
                            Ok(Some(_)) => self
                                .server
                                .nv()
                                .get(
                                    NV_SYS_ID_INTERNAL,
                                    NV_ITEM_ALT_KEY_IS_STAGED,
                                    NV_SUB_ALT_KEY_IS_STAGED,
                                )
                                .map(Some)
                                .ok_or(()),
                            Err(()) => Err(()),
                        };
                        if let (Ok(prev_alt), Ok(prev_staged)) = (prev_alt, prev_staged) {
                            let mut alt_buf = Zeroizing::new([0u8; 17]);
                            alt_buf[0] = key_seq_num;
                            alt_buf[1..17].copy_from_slice(&key[..]);
                            let alt_ok = self.server.nv_mut().try_set(
                                NV_SYS_ID_OSAL,
                                NV_NWK_ALTERN_KEY_INFO,
                                NV_OSAL_SUB_ID,
                                &alt_buf[..],
                            );
                            if !alt_ok {
                                ZnpStatus::Failure.as_u8()
                            } else if !self.server.nv_mut().try_set(
                                NV_SYS_ID_INTERNAL,
                                NV_ITEM_ALT_KEY_IS_STAGED,
                                NV_SUB_ALT_KEY_IS_STAGED,
                                &[1],
                            ) {
                                if let Some(ref old) = prev_alt {
                                    let _ = self.server.nv_mut().try_set(
                                        NV_SYS_ID_OSAL,
                                        NV_NWK_ALTERN_KEY_INFO,
                                        NV_OSAL_SUB_ID,
                                        &old.0,
                                    );
                                } else {
                                    let _ = self.server.nv_mut().delete(
                                        NV_SYS_ID_OSAL,
                                        NV_NWK_ALTERN_KEY_INFO,
                                        NV_OSAL_SUB_ID,
                                    );
                                }
                                ZnpStatus::Failure.as_u8()
                            } else {
                                let enq_res = self
                                    .host
                                    .as_mut()
                                    .expect("checked Some above")
                                    .enqueue_update_nwk_key(dst_addr, key_seq_num, *key, now_us);
                                match enq_res {
                                    Ok(()) => {
                                        if !interpan_off_channel {
                                            self.flush_host_spinel(now_us);
                                        }
                                        self.maybe_persist_host_fc(now_us);
                                        ZnpStatus::Success.as_u8()
                                    }
                                    Err(err) => {
                                        if let Some(ref old) = prev_alt {
                                            let _ = self.server.nv_mut().try_set(
                                                NV_SYS_ID_OSAL,
                                                NV_NWK_ALTERN_KEY_INFO,
                                                NV_OSAL_SUB_ID,
                                                &old.0,
                                            );
                                        } else {
                                            let _ = self.server.nv_mut().delete(
                                                NV_SYS_ID_OSAL,
                                                NV_NWK_ALTERN_KEY_INFO,
                                                NV_OSAL_SUB_ID,
                                            );
                                        }
                                        if let Some(ref old) = prev_staged {
                                            let _ = self.server.nv_mut().try_set(
                                                NV_SYS_ID_INTERNAL,
                                                NV_ITEM_ALT_KEY_IS_STAGED,
                                                NV_SUB_ALT_KEY_IS_STAGED,
                                                old,
                                            );
                                        } else {
                                            let _ = self.server.nv_mut().delete(
                                                NV_SYS_ID_INTERNAL,
                                                NV_ITEM_ALT_KEY_IS_STAGED,
                                                NV_SUB_ALT_KEY_IS_STAGED,
                                            );
                                        }
                                        match err {
                                            HostError::Frame(FrameError::BufferTooSmall) => {
                                                ZnpStatus::BufferFull.as_u8()
                                            }
                                            _ => ZnpStatus::Failure.as_u8(),
                                        }
                                    }
                                }
                            }
                        } else {
                            ZnpStatus::Failure.as_u8()
                        }
                    }
                }
            }
            zdo_cmd::EXT_SWITCH_NWK_KEY => {
                if frame.payload.len() < 3 {
                    ZnpStatus::InvalidParam.as_u8()
                } else if fc_persist_blocked || interpan_off_channel || self.host.is_none() {
                    ZnpStatus::Failure.as_u8()
                } else {
                    let _dst_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                    let key_seq_num = frame.payload[2];
                    let mut alt_buf = Zeroizing::new([0u8; 17]);
                    let alt_check = match self.server.nv().try_len(
                        NV_SYS_ID_OSAL,
                        NV_NWK_ALTERN_KEY_INFO,
                        NV_OSAL_SUB_ID,
                    ) {
                        Ok(None) => Ok(false),
                        Ok(Some(len)) => {
                            if len != 17 {
                                Ok(false)
                            } else {
                                match self.server.nv().get_into(
                                    NV_SYS_ID_OSAL,
                                    NV_NWK_ALTERN_KEY_INFO,
                                    NV_OSAL_SUB_ID,
                                    &mut alt_buf[..],
                                ) {
                                    Some(17) => Ok(true),
                                    Some(_) => Ok(false),
                                    None => Err(()),
                                }
                            }
                        }
                        Err(()) => Err(()),
                    };
                    let staged_check = match self.server.nv().try_len(
                        NV_SYS_ID_INTERNAL,
                        NV_ITEM_ALT_KEY_IS_STAGED,
                        NV_SUB_ALT_KEY_IS_STAGED,
                    ) {
                        Ok(None) => Ok(true),
                        Ok(Some(len)) => {
                            if len != 1 {
                                Ok(false)
                            } else {
                                let mut staged_buf = [0u8; 1];
                                match self.server.nv().get_into(
                                    NV_SYS_ID_INTERNAL,
                                    NV_ITEM_ALT_KEY_IS_STAGED,
                                    NV_SUB_ALT_KEY_IS_STAGED,
                                    &mut staged_buf,
                                ) {
                                    Some(1) => Ok(staged_buf[0] == 1),
                                    Some(_) => Ok(false),
                                    None => Err(()),
                                }
                            }
                        }
                        Err(()) => Err(()),
                    };
                    if alt_check.is_err() || staged_check.is_err() {
                        ZnpStatus::Failure.as_u8()
                    } else if alt_check != Ok(true)
                        || alt_buf[0] != key_seq_num
                        || staged_check != Ok(true)
                    {
                        ZnpStatus::InvalidParam.as_u8()
                    } else {
                        let mut alt_key = Zeroizing::new([0u8; 16]);
                        alt_key.copy_from_slice(&alt_buf[1..17]);
                        let precheck = if let Some(h) = self.host.as_ref() {
                            if h.validate_network_key_rotation(&alt_key, key_seq_num)
                                .is_ok()
                            {
                                Some((
                                    h.config().network_key_seq_num,
                                    Zeroizing::new(h.config().network_key),
                                    h.nwk_frame_counter(),
                                ))
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some((old_seq, old_key, old_nwk_fc)) = precheck {
                            let mut active_buf = Zeroizing::new([0u8; 17]);
                            active_buf[0] = key_seq_num;
                            active_buf[1..17].copy_from_slice(&alt_key[..]);
                            let active_ok = self.server.nv_mut().try_set(
                                NV_SYS_ID_OSAL,
                                NV_NWK_ACTIVE_KEY_INFO,
                                NV_OSAL_SUB_ID,
                                &active_buf[..],
                            );
                            let mut nwkkey_buf = Zeroizing::new([0u8; 21]);
                            nwkkey_buf[0] = key_seq_num;
                            nwkkey_buf[1..17].copy_from_slice(&alt_key[..]);
                            nwkkey_buf[17..21].copy_from_slice(&1u32.to_le_bytes());
                            let nwkkey_ok = active_ok
                                && self.server.nv_mut().try_set(
                                    NV_SYS_ID_OSAL,
                                    NV_NWKKEY,
                                    NV_OSAL_SUB_ID,
                                    &nwkkey_buf[..],
                                );
                            if !nwkkey_ok {
                                if active_ok {
                                    let mut old_active = Zeroizing::new([0u8; 17]);
                                    old_active[0] = old_seq;
                                    old_active[1..17].copy_from_slice(&old_key[..]);
                                    let _ = self.server.nv_mut().try_set(
                                        NV_SYS_ID_OSAL,
                                        NV_NWK_ACTIVE_KEY_INFO,
                                        NV_OSAL_SUB_ID,
                                        &old_active[..],
                                    );
                                }
                                ZnpStatus::Failure.as_u8()
                            } else {
                                let rotate_res = self
                                    .host
                                    .as_mut()
                                    .expect("checked Some above")
                                    .rotate_network_key(*alt_key, key_seq_num);
                                match rotate_res {
                                    Ok(switch_frame) => {
                                        let mut prev_alt_buf = Zeroizing::new([0u8; 17]);
                                        prev_alt_buf[0] = old_seq;
                                        prev_alt_buf[1..17].copy_from_slice(&old_key[..]);
                                        let _ = self.server.nv_mut().try_set(
                                            NV_SYS_ID_OSAL,
                                            NV_NWK_ALTERN_KEY_INFO,
                                            NV_OSAL_SUB_ID,
                                            &prev_alt_buf[..],
                                        );
                                        if !self.server.nv_mut().try_set(
                                            NV_SYS_ID_INTERNAL,
                                            NV_ITEM_ALT_KEY_IS_STAGED,
                                            NV_SUB_ALT_KEY_IS_STAGED,
                                            &[0],
                                        ) {
                                            let _ = self.server.nv_mut().delete(
                                                NV_SYS_ID_OSAL,
                                                NV_NWK_ALTERN_KEY_INFO,
                                                NV_OSAL_SUB_ID,
                                            );
                                        }
                                        self.push_spinel_tx(&switch_frame);
                                        let _ =
                                            self.persist_host_fc_with_rotation(true, true, now_us);
                                        self.snapshot_dirty = true;
                                        self.save_snapshot_now(now_us);
                                        ZnpStatus::Success.as_u8()
                                    }
                                    Err(_) => {
                                        let mut old_active = Zeroizing::new([0u8; 17]);
                                        old_active[0] = old_seq;
                                        old_active[1..17].copy_from_slice(&old_key[..]);
                                        let _ = self.server.nv_mut().try_set(
                                            NV_SYS_ID_OSAL,
                                            NV_NWK_ACTIVE_KEY_INFO,
                                            NV_OSAL_SUB_ID,
                                            &old_active[..],
                                        );
                                        let mut old_nwkkey = Zeroizing::new([0u8; 21]);
                                        old_nwkkey[0] = old_seq;
                                        old_nwkkey[1..17].copy_from_slice(&old_key[..]);
                                        old_nwkkey[17..21]
                                            .copy_from_slice(&old_nwk_fc.to_le_bytes());
                                        let _ = self.server.nv_mut().try_set(
                                            NV_SYS_ID_OSAL,
                                            NV_NWKKEY,
                                            NV_OSAL_SUB_ID,
                                            &old_nwkkey[..],
                                        );
                                        ZnpStatus::Failure.as_u8()
                                    }
                                }
                            }
                        } else {
                            ZnpStatus::Failure.as_u8()
                        }
                    }
                }
            }
            _ => ZnpStatus::InvalidParam.as_u8(),
        };

        self.push_znp_frame_ref(MtFrameRef::srsp(MtSubsys::Zdo, frame.cmd1, &[status]));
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
            self.server.set_primary_channel_mask(mask);
        }
        self.snapshot_dirty = true;
    }

    /// Returns `true` when an `AF_DATA_REQUEST*` SREQ requests `AF_OPT_EN_SECURITY (0x40)`
    /// for a unicast destination that lacks a unique (verified or install-code preconfigured)
    /// Trust Center Link Key, so the NCP can fail closed synchronously at SRSP with
    /// `ApsSecurityFail (0xAD)`.
    fn af_unicast_security_missing_tclk(&self, frame: MtFrameRef<'_>) -> bool {
        const AF_OPT_EN_SECURITY: u8 = 0x40;
        let check_short = |dst_short: u16| -> bool {
            if dst_short == COORD_SHORT_ADDR || dst_short >= 0xFFF8 {
                return false;
            }
            self.host
                .as_ref()
                .is_none_or(|h| !h.has_custom_link_key_short(dst_short))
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
                                    s != COORD_SHORT_ADDR && h.has_custom_link_key_short(s)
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
            if let Ok(Some(raw)) = super::persistence::load_snapshot_bytes(self.server.nv()) {
                let mut h = ZigbeeHost::new_boxed(zigbee_host::ZigbeeHostConfig::new(
                    0x1A62, 0, [0u8; 16], 15,
                ));
                let ok = h.import_snapshot_bytes(&raw.0, 0).is_ok();
                drop(raw);
                if ok {
                    let (persisted_nwk_fc, persisted_aps_fc, _) = self.read_persisted_fcs();
                    if persisted_nwk_fc > 0 {
                        h.raise_nwk_frame_counter(
                            persisted_nwk_fc.saturating_add(zigbee_host::SNAPSHOT_FC_SAFETY_JUMP),
                        );
                    }
                    if persisted_aps_fc > 0 {
                        h.raise_aps_frame_counter(
                            persisted_aps_fc.saturating_add(zigbee_host::SNAPSHOT_FC_SAFETY_JUMP),
                        );
                    }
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
                let active_ch = self.active_channel();
                let effective = effective_tx_power_for_channel(active_ch, clamped);
                self.server.set_tx_power(effective);
                #[cfg(feature = "radio-spinel")]
                self.push_spinel_set(SpinelProp::PhyTxPower, &[effective as u8]);
            }
            DeferredServerAction::InterPanCtl {
                action,
                prev_channel,
            } => {
                self.handle_interpan_ctl(action, prev_channel, now_us);
            }
            DeferredServerAction::SoftReset {
                clear_config,
                clear_state,
            } => {
                if clear_config || clear_state {
                    delete_snapshot_bytes(self.server.nv_mut());
                    self.server.nv_mut().delete(
                        NV_SYS_ID_INTERNAL,
                        NV_ITEM_HOST_FC,
                        NV_SUB_HOST_FC,
                    );
                    self.server.nv_mut().delete(
                        NV_SYS_ID_INTERNAL,
                        NV_ITEM_ALT_KEY_IS_STAGED,
                        NV_SUB_ALT_KEY_IS_STAGED,
                    );
                    self.snapshot_dirty = false;
                    self.rx_fc_snapshot_dirty = false;
                    self.snapshot_had_routes = false;
                    #[cfg(feature = "green-power")]
                    {
                        self.gp_replay = None;
                        self.gp_keys.clear();
                        self.gp_commissioning_until_us = None;
                        self.gp_commissioning_exit_on_pairing = false;
                        self.gp_unverified_dedup.clear();
                    }
                    self.group_members.clear();
                    self.non_ep1_group_members.clear();
                    self.non_ep1_overflowed = false;
                    self.group_member_ieee.clear();
                } else if self.host.is_some() {
                    if let Some((new_ch, _)) = self.pending_channel_switch.take() {
                        let ch = new_ch.get();
                        if let Some(host) = self.host.as_mut() {
                            host.set_channel(ch);
                        }
                        self.server.set_channel(ch);
                        self.snapshot_dirty = true;
                    }
                    if let Some((new_pan_id, _)) = self.pending_pan_id_switch.take() {
                        let pan = new_pan_id.get();
                        if let Some(host) = self.host.as_mut() {
                            host.set_pan_id(pan);
                        }
                        self.server.set_pan_id(pan);
                        self.snapshot_dirty = true;
                    }
                    self.snapshot_fail_until_us = None;
                    self.fc_fail_until_us = None;
                    if let Some(host) = self.host.as_mut() {
                        if host.take_addr_table_dirty() {
                            self.snapshot_dirty = true;
                        }
                        if host.take_rx_fc_dirty() {
                            self.rx_fc_snapshot_dirty = true;
                        }
                        if host.has_persistable_routes() || self.snapshot_had_routes {
                            self.snapshot_dirty = true;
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
                self.pending_pan_id_switch = None;
                self.last_pan_id_conflict_us = None;
                self.persisted_nwk_fc = 0;
                self.persisted_aps_fc = 0;
                self.last_saved_snapshot_hash = None;
                self.snapshot_fail_until_us = None;
                self.snapshot_write_blocked = false;
                self.fc_fail_until_us = None;
                self.fc_needs_reconcile = false;
                self.fc_mirror_dirty = false;
                self.fc_mirror_key_rotated = false;
                self.fc_host_write_dirty = false;
                self.snapshot_fc_needs_reconcile = false;
                self.aps_backup_fc_needs_reconcile = false;
                self.permit_join_was_open = false;
                self.pending_install_codes.clear();
                #[cfg(feature = "green-power")]
                {
                    self.gp_replay = None;
                    self.gp_keys.clear();
                    self.gp_commissioning_until_us = None;
                    self.gp_commissioning_exit_on_pairing = false;
                    self.gp_unverified_dedup.clear();
                }
                self.pending_af_confirms.clear();
                self.pending_spinel_tx.clear();
                self.pending_non_ack_af_confirms.clear();
                if self.pending_ed_scan.take().is_some() {
                    #[cfg(feature = "radio-spinel")]
                    self.push_spinel_set(
                        SpinelProp::MacScanState,
                        &[super::spinel_af_bridge::SPINEL_SCAN_STATE_IDLE],
                    );
                }
                #[cfg(feature = "radio-spinel")]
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
#[cfg(feature = "multipan-shaper")]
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
#[cfg(feature = "multipan-shaper")]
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

#[cfg(all(test, feature = "radio-spinel"))]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{NV_ITEM_ALT_KEY_IS_STAGED, NV_SUB_ALT_KEY_IS_STAGED, NV_SYS_ID_INTERNAL};

    use ieee802154_core::frame::{
        build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType,
        FrameVersion, MAX_PSDU_LEN,
    };
    use ieee802154_core::spinel::{
        decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader,
        SpinelProp,
    };
    use zigbee_host::aps_zcl::{
        parse_remove_device_aps, parse_transport_key_aps, ApsDeliveryMode, ApsFrameType, ApsHeader,
        SwitchKeyCommand, TransportKeyCommand,
    };
    use zigbee_host::nwk::{
        build_link_status_cmd, decrypt_nwk_frame, encrypt_nwk_frame, NwkAuxSecHeader,
        NwkDiscoverRoute, NwkFrameControl, NwkHeader, NWK_BROADCAST_ROUTERS,
    };
    use zigbee_znp::nv::{
        EX_NWK_SEC_MATERIAL_TABLE, NV_NWKKEY, NV_NWK_ACTIVE_KEY_INFO, NV_NWK_ALTERN_KEY_INFO,
        NV_OSAL_SUB_ID, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK,
    };
    use zigbee_znp::{
        app_cnf_cmd, bdb_mode, zdo_cmd, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys,
        NvStore, SysNvReadReq, ZnpStatus,
    };

    use super::super::ZigbeeNcp;

    const COORD_IEEE: u64 = 0x0012_4B00_0000_0001;
    const KEY_0: [u8; 16] = [0x11; 16];
    const KEY_1: [u8; 16] = [0x22; 16];

    fn decode_znp(chunks: &[Vec<u8>]) -> Vec<MtFrame> {
        let mut dec = MtFrameDecoder::new();
        let mut out = Vec::new();
        for chunk in chunks {
            dec.feed_with(chunk, |f| out.push(f.to_owned()));
        }
        out
    }

    fn feed_asymmetric_link_status(
        ncp: &mut ZigbeeNcp<InMemoryNvStore>,
        rtr_short: u16,
        rtr_ieee: u64,
        fc: u32,
        now_us: u64,
    ) {
        let ls = build_link_status_cmd(&[], true, true);
        let mut fcf = NwkFrameControl::command_secured();
        fcf.src_ieee = true;
        fcf.discover_route = NwkDiscoverRoute::Suppress;
        let hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: NWK_BROADCAST_ROUTERS,
            src_addr: rtr_short,
            radius: 1,
            seq_num: fc as u8,
            dst_ieee: None,
            src_ieee: Some(rtr_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(fc, rtr_ieee, 0);
        let nwk = encrypt_nwk_frame(&hdr, &aux, &ls, &KEY_0).expect("encrypt ls");
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let plen = build_frame(
            &FrameBuilder {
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
                seq_num: Some(fc as u8),
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(0xFFFF),
                src_pan_id: None,
                src_addr: Addr::Short(rtr_short),
                aux_security: None,
                header_ies: &[],
                payload: &nwk,
            },
            &mut psdu,
        )
        .expect("build mac");
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..plen],
        };
        let mut sbuf = [0u8; 256];
        let slen = encode_spinel_frame(&sp, &mut sbuf).expect("encode spinel");
        ncp.feed_spinel_frame(&sbuf[..slen], now_us)
            .expect("feed ls");
        let _ = ncp.drain_znp_tx();
    }

    fn send_znp<N: NvStore>(ncp: &mut ZigbeeNcp<N>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
        ncp.feed_znp_bytes(&frame.encode(), now_us);
        decode_znp(&ncp.drain_znp_tx())
    }

    fn form_test_ncp() -> ZigbeeNcp<InMemoryNvStore> {
        let mut nv = InMemoryNvStore::new();
        nv.set_osal(zigbee_znp::nv::NV_PRECFGKEY, &KEY_0);
        nv.set_osal(zigbee_znp::nv::NV_PRECFGKEYS_ENABLE, &[1]);
        nv.set_osal(zigbee_znp::nv::NV_PANID, &0x1A62u16.to_le_bytes());
        nv.set_osal(zigbee_znp::nv::NV_CHANLIST, &(1u32 << 15).to_le_bytes());
        nv.set_osal(zigbee_znp::nv::NV_LOGICAL_TYPE, &[0]);
        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, None);
        let _ = send_znp(
            &mut ncp,
            &MtFrame::sreq(
                MtSubsys::AppCnf,
                app_cnf_cmd::BDB_START_COMMISSIONING,
                vec![bdb_mode::NETWORK_FORMATION],
            ),
            1_000,
        );
        ncp.tick(1_000);
        let _ = ncp.drain_spinel_tx();
        let _ = ncp.drain_znp_tx();
        ncp
    }

    #[test]
    fn ext_route_check_hardening_broadcast_child_and_dead_first_hop() {
        let mut ncp = form_test_ncp();

        // Broadcast / reserved addresses >= 0xFFF8 -> InvalidParam.
        for addr in [0xFFF8u16, 0xFFFC, 0xFFFD, 0xFFFF] {
            let rsps = send_znp(
                &mut ncp,
                &MtFrame::sreq(
                    MtSubsys::Zdo,
                    zdo_cmd::EXT_ROUTE_CHECK,
                    addr.to_le_bytes().to_vec(),
                ),
                2_000,
            );
            assert_eq!(rsps[0].payload, vec![ZnpStatus::InvalidParam.as_u8()]);
        }

        // Direct end-device child -> Success even without a neighbor entry or source route.
        let child_short = 0x2222u16;
        let child_ieee = 0x0015_8D00_0000_2222u64;
        {
            let h = ncp.host_mut().expect("host");
            h.import_backup_device(child_short, child_ieee, None);
            h.mark_backup_end_device(child_short, false);
        }
        let rsps = send_znp(
            &mut ncp,
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::EXT_ROUTE_CHECK,
                child_short.to_le_bytes().to_vec(),
            ),
            3_000,
        );
        assert_eq!(rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);

        // Multi-hop source route with dead first hop (outgoing_cost == 0) -> Failure.
        let relay_short = 0x1111u16;
        let target_short = 0x3333u16;
        {
            let h = ncp.host_mut().expect("host");
            h.seed_source_route(target_short, &[relay_short], 4_000);
            // Initially relay is not in neighbors -> accepted.
        }
        let ok_rsp = send_znp(
            &mut ncp,
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::EXT_ROUTE_CHECK,
                target_short.to_le_bytes().to_vec(),
            ),
            4_100,
        );
        assert_eq!(ok_rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);

        // Mark relay_short with outgoing_cost == 0 in neighbors via asymmetric Link Status -> Failure!
        let relay_ieee = 0x0015_8D00_0000_1111u64;
        ncp.host_mut()
            .expect("host")
            .import_backup_device(relay_short, relay_ieee, None);
        feed_asymmetric_link_status(&mut ncp, relay_short, relay_ieee, 1, 4_200);
        let dead_rsp = send_znp(
            &mut ncp,
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::EXT_ROUTE_CHECK,
                target_short.to_le_bytes().to_vec(),
            ),
            4_300,
        );
        assert_eq!(dead_rsp[0].payload, vec![ZnpStatus::Failure.as_u8()]);

        // 0-hop source route with dead neighbor (outgoing_cost == 0) -> Failure!
        let zero_hop_dst = 0x4444u16;
        let zero_hop_ieee = 0x0015_8D00_0000_4444u64;
        {
            let h = ncp.host_mut().expect("host");
            h.import_backup_device(zero_hop_dst, zero_hop_ieee, None);
            h.seed_source_route(zero_hop_dst, &[], 4_400);
        }
        feed_asymmetric_link_status(&mut ncp, zero_hop_dst, zero_hop_ieee, 2, 4_450);
        let dead0_rsp = send_znp(
            &mut ncp,
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::EXT_ROUTE_CHECK,
                zero_hop_dst.to_le_bytes().to_vec(),
            ),
            4_500,
        );
        assert_eq!(dead0_rsp[0].payload, vec![ZnpStatus::Failure.as_u8()]);
    }

    #[test]
    fn ext_sec_aps_remove_req_sends_encrypted_remove_device() {
        let mut ncp = form_test_ncp();
        let parent_short = 0x1234u16;
        let parent_ieee = 0x0015_8D00_0000_1234u64;
        let parent_tclk = [0x55u8; 16];
        let target_short = 0x5678u16;
        let target_ieee = 0x0015_8D00_0000_5678u64;

        // Short payload -> InvalidParam.
        let bad = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_SEC_APS_REMOVE_REQ, vec![0; 11]),
            5_000,
        );
        assert_eq!(bad[0].payload, vec![ZnpStatus::InvalidParam.as_u8()]);

        // Unknown parent -> Failure.
        let mut payload = Vec::with_capacity(12);
        payload.extend_from_slice(&target_short.to_le_bytes());
        payload.extend_from_slice(&target_ieee.to_le_bytes());
        payload.extend_from_slice(&parent_short.to_le_bytes());
        let unk = send_znp(
            &mut ncp,
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::EXT_SEC_APS_REMOVE_REQ,
                payload.clone(),
            ),
            5_100,
        );
        assert_eq!(unk[0].payload, vec![ZnpStatus::Failure.as_u8()]);

        // Register parent router with verified TCLK -> Success + Remove-Device Spinel TX!
        ncp.host_mut().expect("host").import_backup_device(
            parent_short,
            parent_ieee,
            Some(parent_tclk),
        );
        let ok = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_SEC_APS_REMOVE_REQ, payload),
            5_200,
        );
        assert_eq!(ok[0].payload, vec![ZnpStatus::Success.as_u8()]);
        let spinel_frames = ncp.drain_spinel_tx();
        assert_eq!(spinel_frames.len(), 1);
        let sp = decode_spinel_frame(&spinel_frames[0]).expect("spinel");
        let mac = parse_frame(sp.payload).expect("mac");
        let dec = decrypt_nwk_frame(mac.payload, &KEY_0, Some(COORD_IEEE)).expect("nwk decrypt");
        assert_eq!(dec.header.dst_addr, parent_short);
        let (_aps_hdr, _aps_fc, rm_cmd) =
            parse_remove_device_aps(&dec.payload, &parent_tclk, Some(COORD_IEEE))
                .expect("aps decrypt Remove-Device");
        assert_eq!(rm_cmd.target_ieee, target_ieee);
    }

    #[test]
    fn ext_update_and_switch_nwk_key_and_fc_reset() {
        let mut ncp = form_test_ncp();

        // Advance NWK FC to a high value and mirror it into EX_NWK_SEC_MATERIAL_TABLE + NV_NWKKEY.
        ncp.host_mut()
            .expect("host")
            .raise_nwk_frame_counter(50_000);
        assert!(ncp.persist_host_fc_now(true, 10_000));
        let mut nwkkey_pre = [0u8; 21];
        nwkkey_pre[0] = 0;
        nwkkey_pre[1..17].copy_from_slice(&KEY_0);
        nwkkey_pre[17..21].copy_from_slice(&50_000u32.to_le_bytes());
        ncp.server_mut().nv_mut().set_osal(NV_NWKKEY, &nwkkey_pre);

        // 1. ZDO_EXT_UPDATE_NWK_KEY broadcast (0xFFFD, seq=1, KEY_1).
        let mut upd_payload = Vec::with_capacity(19);
        upd_payload.extend_from_slice(&0xFFFDu16.to_le_bytes());
        upd_payload.push(1);
        upd_payload.extend_from_slice(&KEY_1);
        let upd_rsp = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_UPDATE_NWK_KEY, upd_payload),
            20_000,
        );
        assert_eq!(upd_rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);

        // Verify NV_NWK_ALTERN_KEY_INFO was persisted with (1, KEY_1).
        let mut alt_buf = [0u8; 17];
        assert_eq!(
            ncp.server().nv().get_into(
                NV_SYS_ID_OSAL,
                NV_NWK_ALTERN_KEY_INFO,
                NV_OSAL_SUB_ID,
                &mut alt_buf
            ),
            Some(17)
        );
        assert_eq!(alt_buf[0], 1);
        assert_eq!(&alt_buf[1..17], &KEY_1);

        // Verify broadcast Transport-Key frame was emitted encrypted under KEY_0.
        let upd_frames = ncp.drain_spinel_tx();
        assert_eq!(upd_frames.len(), 1);
        let sp = decode_spinel_frame(&upd_frames[0]).expect("spinel");
        let mac = parse_frame(sp.payload).expect("mac");
        let dec = decrypt_nwk_frame(mac.payload, &KEY_0, Some(COORD_IEEE)).expect("nwk decrypt");
        assert_eq!(dec.header.dst_addr, 0xFFFD);
        let (aps_hdr, aps_len) = ApsHeader::parse(&dec.payload).expect("aps");
        assert_eq!(aps_hdr.frame_type, ApsFrameType::Command);
        assert_eq!(aps_hdr.delivery_mode, ApsDeliveryMode::Broadcast);
        assert!(!aps_hdr.security);
        let tk = TransportKeyCommand::parse(&dec.payload[aps_len..]).expect("tk");
        assert_eq!(tk.network_key, KEY_1);
        assert_eq!(tk.key_seq_num, 1);

        // Also test unicast ZDO_EXT_UPDATE_NWK_KEY encrypted under device TCLK.
        let dev_short = 0x2001u16;
        let dev_ieee = 0x0015_8D00_0000_2001u64;
        let dev_tclk = [0x88u8; 16];
        ncp.host_mut()
            .expect("host")
            .import_backup_device(dev_short, dev_ieee, Some(dev_tclk));
        let mut uupd_payload = Vec::with_capacity(19);
        uupd_payload.extend_from_slice(&dev_short.to_le_bytes());
        uupd_payload.push(1);
        uupd_payload.extend_from_slice(&KEY_1);
        let uupd_rsp = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_UPDATE_NWK_KEY, uupd_payload),
            21_000,
        );
        assert_eq!(uupd_rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
        let uframes = ncp.drain_spinel_tx();
        assert_eq!(uframes.len(), 1);
        let usp = decode_spinel_frame(&uframes[0]).expect("spinel");
        let umac = parse_frame(usp.payload).expect("mac");
        let udec = decrypt_nwk_frame(umac.payload, &KEY_0, Some(COORD_IEEE)).expect("nwk decrypt");
        assert_eq!(udec.header.dst_addr, dev_short);
        let (_, _, utk) =
            parse_transport_key_aps(&udec.payload, &dev_tclk, Some(COORD_IEEE)).expect("aps tk");
        assert_eq!(utk.network_key, KEY_1);
        assert_eq!(utk.key_seq_num, 1);

        // 2. ZDO_EXT_SWITCH_NWK_KEY with mismatched seq (seq=2) -> InvalidParam.
        let bad_sw = send_znp(
            &mut ncp,
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::EXT_SWITCH_NWK_KEY,
                vec![0xFD, 0xFF, 2],
            ),
            22_000,
        );
        assert_eq!(bad_sw[0].payload, vec![ZnpStatus::InvalidParam.as_u8()]);

        // 3. ZDO_EXT_SWITCH_NWK_KEY with matching seq=1 -> Success!
        let sw_rsp = send_znp(
            &mut ncp,
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::EXT_SWITCH_NWK_KEY,
                vec![0xFD, 0xFF, 1],
            ),
            23_000,
        );
        assert_eq!(sw_rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);

        // Verify Switch-Key broadcast was emitted encrypted under OLD KEY_0 so devices can switch.
        let sw_frames = ncp.drain_spinel_tx();
        assert_eq!(sw_frames.len(), 1);
        let sw_sp = decode_spinel_frame(&sw_frames[0]).expect("spinel");
        let sw_mac = parse_frame(sw_sp.payload).expect("mac");
        let sw_dec =
            decrypt_nwk_frame(sw_mac.payload, &KEY_0, Some(COORD_IEEE)).expect("old key decrypt");
        assert_eq!(sw_dec.header.dst_addr, 0xFFFD);
        let (_sw_aps, sw_aps_len) = ApsHeader::parse(&sw_dec.payload).expect("aps");
        let sw_cmd = SwitchKeyCommand::parse(&sw_dec.payload[sw_aps_len..]).expect("switch key");
        assert_eq!(sw_cmd.key_seq_num, 1);

        // Verify host rotated active key to KEY_1 (seq=1) and reset nwk_frame_counter = 1.
        let h = ncp.host().expect("host");
        assert_eq!(h.config().network_key, KEY_1);
        assert_eq!(h.config().network_key_seq_num, 1);
        assert_eq!(h.nwk_frame_counter(), 1);

        // Verify NV_NWK_ACTIVE_KEY_INFO == (1, KEY_1), NV_NWK_ALTERN_KEY_INFO == (0, KEY_0),
        // NV_NWKKEY == (1, KEY_1, fc=1), and EX_NWK_SEC_MATERIAL_TABLE[0..4] == 1 (NOT 50_000!).
        let mut active_buf = [0u8; 17];
        assert_eq!(
            ncp.server().nv().get_into(
                NV_SYS_ID_OSAL,
                NV_NWK_ACTIVE_KEY_INFO,
                NV_OSAL_SUB_ID,
                &mut active_buf,
            ),
            Some(17)
        );
        assert_eq!(active_buf[0], 1);
        assert_eq!(&active_buf[1..17], &KEY_1);

        let mut altern_buf = [0u8; 17];
        assert_eq!(
            ncp.server().nv().get_into(
                NV_SYS_ID_OSAL,
                NV_NWK_ALTERN_KEY_INFO,
                NV_OSAL_SUB_ID,
                &mut altern_buf,
            ),
            Some(17)
        );
        assert_eq!(altern_buf[0], 0);
        assert_eq!(&altern_buf[1..17], &KEY_0);

        let mut nwkkey_post = [0u8; 21];
        assert_eq!(
            ncp.server()
                .nv()
                .get_into(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID, &mut nwkkey_post),
            Some(21)
        );
        assert_eq!(nwkkey_post[0], 1);
        assert_eq!(&nwkkey_post[1..17], &KEY_1);
        assert_eq!(
            u32::from_le_bytes([
                nwkkey_post[17],
                nwkkey_post[18],
                nwkkey_post[19],
                nwkkey_post[20],
            ]),
            1
        );

        let mut sec_mat = [0u8; 12];
        assert_eq!(
            ncp.server().nv().get_into(
                NV_SYS_ID_ZSTACK,
                EX_NWK_SEC_MATERIAL_TABLE,
                0,
                &mut sec_mat,
            ),
            Some(12)
        );
        assert_eq!(
            u32::from_le_bytes([sec_mat[0], sec_mat[1], sec_mat[2], sec_mat[3]]),
            1
        );

        // Verify live SYS_NV_READ on EX_NWK_SEC_MATERIAL_TABLE[0..4] also returns 1, not 50_000.
        let read_rsp = send_znp(
            &mut ncp,
            &SysNvReadReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_NWK_SEC_MATERIAL_TABLE,
                sub_id: 0,
                offset: 0,
                len: 4,
            }
            .to_frame(),
            24_000,
        );
        assert_eq!(read_rsp[0].payload[0], ZnpStatus::Success.as_u8());
        assert_eq!(read_rsp[0].payload[1], 4);
        assert_eq!(
            u32::from_le_bytes([
                read_rsp[0].payload[2],
                read_rsp[0].payload[3],
                read_rsp[0].payload[4],
                read_rsp[0].payload[5],
            ]),
            1
        );
    }

    #[test]
    fn ext_update_nwk_key_reboot_then_switch_nwk_key_succeeds() {
        use zigbee_znp::nv::NV_PRECFGKEY;
        use zigbee_znp::{InMemoryNvStore, MtFrame, ZdoStartupFromAppReq};

        const COORD_IEEE: u64 = 0x0012_4B00_0000_7788;
        const KEY_0: [u8; 16] = [0x10; 16];
        const KEY_1: [u8; 16] = [0x21; 16];

        let mut nv = InMemoryNvStore::new();
        nv.set_osal(NV_PRECFGKEY, &KEY_0);
        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, None);
        let _ = send_znp(
            &mut ncp,
            &ZdoStartupFromAppReq { start_delay: 0 }.to_frame(),
            1_000,
        );
        ncp.tick(2_000);
        let _ = ncp.drain_spinel_tx();

        // 1. Stage KEY_1 (seq=1) via ZDO_EXT_UPDATE_NWK_KEY.
        let mut upd_payload = Vec::with_capacity(19);
        upd_payload.extend_from_slice(&0xFFFDu16.to_le_bytes());
        upd_payload.push(1);
        upd_payload.extend_from_slice(&KEY_1);
        let upd_rsp = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_UPDATE_NWK_KEY, upd_payload),
            10_000,
        );
        assert_eq!(upd_rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(
            ncp.server().nv().get(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_ALT_KEY_IS_STAGED,
                NV_SUB_ALT_KEY_IS_STAGED,
            ),
            Some(vec![1])
        );

        // 2. Simulate coordinator reboot / re-form from persisted NV BEFORE EXT_SWITCH_NWK_KEY.
        let persisted_nv = ncp.server().nv().clone();
        let mut ncp_rebooted = ZigbeeNcp::new(persisted_nv, COORD_IEEE, None);
        let _ = send_znp(
            &mut ncp_rebooted,
            &ZdoStartupFromAppReq { start_delay: 0 }.to_frame(),
            20_000,
        );
        let _ = ncp_rebooted.drain_spinel_tx();

        assert_eq!(
            ncp_rebooted.host().expect("host").config().network_key,
            KEY_0
        );
        assert_eq!(
            ncp_rebooted
                .host()
                .expect("host")
                .config()
                .network_key_seq_num,
            0
        );

        // 3. ZDO_EXT_SWITCH_NWK_KEY(seq=1) MUST succeed after reboot and activate (1, KEY_1).
        let sw_rsp = send_znp(
            &mut ncp_rebooted,
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::EXT_SWITCH_NWK_KEY,
                vec![0xFD, 0xFF, 1],
            ),
            30_000,
        );
        assert_eq!(sw_rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(ncp_rebooted.drain_spinel_tx().len(), 1);
        let h = ncp_rebooted.host().expect("host");
        assert_eq!(h.config().network_key, KEY_1);
        assert_eq!(h.config().network_key_seq_num, 1);
        assert_eq!(
            ncp_rebooted.server().nv().get(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_ALT_KEY_IS_STAGED,
                NV_SUB_ALT_KEY_IS_STAGED,
            ),
            Some(vec![0])
        );

        // 4. Attempting to switch back to retired key (seq=0) must be rejected as InvalidParam.
        let retired_sw = send_znp(
            &mut ncp_rebooted,
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::EXT_SWITCH_NWK_KEY,
                vec![0xFD, 0xFF, 0],
            ),
            40_000,
        );
        assert_eq!(retired_sw[0].payload, vec![ZnpStatus::InvalidParam.as_u8()]);
    }

    #[test]
    fn ext_update_and_switch_nwk_key_fail_closed_on_nv_write_error() {
        use zigbee_znp::nv::NV_PRECFGKEY;
        use zigbee_znp::{InMemoryNvStore, MtFrame, ZdoStartupFromAppReq};

        #[derive(Default)]
        struct FailOnKeyNv {
            inner: InMemoryNvStore,
            fail_key: Option<(u8, u16, u16)>,
        }
        impl NvStore for FailOnKeyNv {
            fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
                self.inner.get(sys_id, item_id, sub_id)
            }
            fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
                self.inner.set(sys_id, item_id, sub_id, value);
            }
            fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
                if self.fail_key == Some((sys_id, item_id, sub_id)) {
                    return false;
                }
                self.inner.try_set(sys_id, item_id, sub_id, value)
            }
            fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
                self.inner.delete(sys_id, item_id, sub_id)
            }
            fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
                self.inner.len(sys_id, item_id, sub_id)
            }
        }

        const COORD_IEEE: u64 = 0x0012_4B00_0000_7799;
        const KEY_0: [u8; 16] = [0x30; 16];
        const KEY_1: [u8; 16] = [0x41; 16];

        let mut nv = FailOnKeyNv::default();
        nv.inner.set_osal(NV_PRECFGKEY, &KEY_0);
        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, None);
        let _ = send_znp(
            &mut ncp,
            &ZdoStartupFromAppReq { start_delay: 0 }.to_frame(),
            1_000,
        );
        ncp.tick(2_000);
        let _ = ncp.drain_spinel_tx();

        // 1. Fail NV_NWK_ALTERN_KEY_INFO write on EXT_UPDATE_NWK_KEY -> Failure, staged flag unset,
        //    and no OTA Transport-Key queued in host or spinel_tx.
        ncp.server_mut().nv_mut().fail_key =
            Some((NV_SYS_ID_OSAL, NV_NWK_ALTERN_KEY_INFO, NV_OSAL_SUB_ID));
        let mut upd_payload = Vec::with_capacity(19);
        upd_payload.extend_from_slice(&0xFFFDu16.to_le_bytes());
        upd_payload.push(1);
        upd_payload.extend_from_slice(&KEY_1);
        let upd_fail = send_znp(
            &mut ncp,
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::EXT_UPDATE_NWK_KEY,
                upd_payload.clone(),
            ),
            10_000,
        );
        assert_eq!(upd_fail[0].payload, vec![ZnpStatus::Failure.as_u8()]);
        assert!(
            ncp.drain_spinel_tx().is_empty(),
            "EXT_UPDATE_NWK_KEY must not queue OTA Transport-Key when NV write fails"
        );
        ncp.tick(11_000);
        assert!(
            ncp.drain_spinel_tx().is_empty(),
            "host must not have a pending OTA Transport-Key after NV write failure"
        );
        assert_eq!(
            ncp.server().nv().get(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_ALT_KEY_IS_STAGED,
                NV_SUB_ALT_KEY_IS_STAGED,
            ),
            None
        );

        // 1b. Fail NV_ITEM_ALT_KEY_IS_STAGED write on EXT_UPDATE_NWK_KEY -> Failure,
        //     NV_NWK_ALTERN_KEY_INFO rolled back to prior value, and no OTA Transport-Key queued.
        let prior_alt =
            ncp.server()
                .nv()
                .get(NV_SYS_ID_OSAL, NV_NWK_ALTERN_KEY_INFO, NV_OSAL_SUB_ID);
        ncp.server_mut().nv_mut().fail_key = Some((
            NV_SYS_ID_INTERNAL,
            NV_ITEM_ALT_KEY_IS_STAGED,
            NV_SUB_ALT_KEY_IS_STAGED,
        ));
        let staged_fail = send_znp(
            &mut ncp,
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::EXT_UPDATE_NWK_KEY,
                upd_payload.clone(),
            ),
            12_000,
        );
        assert_eq!(staged_fail[0].payload, vec![ZnpStatus::Failure.as_u8()]);
        assert!(ncp.drain_spinel_tx().is_empty());
        assert_eq!(
            ncp.server()
                .nv()
                .get(NV_SYS_ID_OSAL, NV_NWK_ALTERN_KEY_INFO, NV_OSAL_SUB_ID),
            prior_alt,
            "partial NV staging failure must roll back NV_NWK_ALTERN_KEY_INFO"
        );

        // 1c. Fail enqueue_update_nwk_key (unknown unicast dst) -> NV rolled back.
        ncp.server_mut().nv_mut().fail_key = None;
        let mut bad_dst_payload = Vec::with_capacity(19);
        bad_dst_payload.extend_from_slice(&0x2345u16.to_le_bytes());
        bad_dst_payload.push(1);
        bad_dst_payload.extend_from_slice(&KEY_1);
        let bad_dst_rsp = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_UPDATE_NWK_KEY, bad_dst_payload),
            15_000,
        );
        assert_eq!(bad_dst_rsp[0].payload, vec![ZnpStatus::Failure.as_u8()]);
        assert_eq!(
            ncp.server()
                .nv()
                .get(NV_SYS_ID_OSAL, NV_NWK_ALTERN_KEY_INFO, NV_OSAL_SUB_ID),
            prior_alt
        );
        assert_eq!(
            ncp.server().nv().get(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_ALT_KEY_IS_STAGED,
                NV_SUB_ALT_KEY_IS_STAGED,
            ),
            None
        );

        // 2. Allow staging to succeed, then fail NV_NWKKEY on EXT_SWITCH_NWK_KEY.
        ncp.server_mut().nv_mut().fail_key = None;
        let upd_ok = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_UPDATE_NWK_KEY, upd_payload),
            20_000,
        );
        assert_eq!(upd_ok[0].payload, vec![ZnpStatus::Success.as_u8()]);
        let _ = ncp.drain_spinel_tx();

        ncp.server_mut().nv_mut().fail_key = Some((NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID));
        let sw_fail = send_znp(
            &mut ncp,
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::EXT_SWITCH_NWK_KEY,
                vec![0xFD, 0xFF, 1],
            ),
            30_000,
        );
        assert_eq!(sw_fail[0].payload, vec![ZnpStatus::Failure.as_u8()]);
        assert!(
            ncp.drain_spinel_tx().is_empty(),
            "switch_frame must not be queued when active-key NV persistence fails"
        );
        // Host active key and sequence number must remain unchanged (KEY_0, seq=0).
        assert_eq!(ncp.host().unwrap().config().network_key, KEY_0);
        assert_eq!(ncp.host().unwrap().config().network_key_seq_num, 0);
        // NV_NWK_ACTIVE_KEY_INFO must be restored to (0, KEY_0).
        let mut active_buf = [0u8; 17];
        assert_eq!(
            ncp.server().nv().get_into(
                NV_SYS_ID_OSAL,
                NV_NWK_ACTIVE_KEY_INFO,
                NV_OSAL_SUB_ID,
                &mut active_buf,
            ),
            Some(17)
        );
        assert_eq!(active_buf[0], 0);
        assert_eq!(&active_buf[1..17], &KEY_0);
        // NV_NWK_ALTERN_KEY_INFO must remain untouched (still staged KEY_1, seq=1).
        let mut alt_buf = [0u8; 17];
        assert_eq!(
            ncp.server().nv().get_into(
                NV_SYS_ID_OSAL,
                NV_NWK_ALTERN_KEY_INFO,
                NV_OSAL_SUB_ID,
                &mut alt_buf,
            ),
            Some(17)
        );
        assert_eq!(alt_buf[0], 1);
        assert_eq!(&alt_buf[1..17], &KEY_1);

        // 3. If clearing NV_ITEM_ALT_KEY_IS_STAGED fails after rotation, delete
        //    NV_NWK_ALTERN_KEY_INFO so retired KEY_0 cannot be mistaken for a staged key.
        ncp.server_mut().nv_mut().fail_key = Some((
            NV_SYS_ID_INTERNAL,
            NV_ITEM_ALT_KEY_IS_STAGED,
            NV_SUB_ALT_KEY_IS_STAGED,
        ));
        let sw_ok = send_znp(
            &mut ncp,
            &MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::EXT_SWITCH_NWK_KEY,
                vec![0xFD, 0xFF, 1],
            ),
            40_000,
        );
        assert_eq!(sw_ok[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(ncp.host().unwrap().config().network_key, KEY_1);
        assert_eq!(ncp.host().unwrap().config().network_key_seq_num, 1);
        assert_eq!(
            ncp.server()
                .nv()
                .get(NV_SYS_ID_OSAL, NV_NWK_ALTERN_KEY_INFO, NV_OSAL_SUB_ID),
            None,
            "NV_NWK_ALTERN_KEY_INFO must be deleted when clearing NV_ITEM_ALT_KEY_IS_STAGED fails"
        );
    }

    #[test]
    fn soft_reset_clear_state_deletes_alt_key_staged_flag_and_osal_aps_table_invalidates_snapshot()
    {
        use crate::ncp::{NV_ITEM_HOST_SNAPSHOT, NV_SUB_HOST_SNAPSHOT};
        use zigbee_znp::nv::{NV_APS_LINK_KEY_TABLE, NV_STARTUP_OPTION, NV_SYS_ID_OSAL};
        use zigbee_znp::{sys_cmd, MtFrame};

        let mut ncp = form_test_ncp();
        ncp.server_mut().nv_mut().set(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_ALT_KEY_IS_STAGED,
            NV_SUB_ALT_KEY_IS_STAGED,
            &[1],
        );
        ncp.snapshot_dirty = true;
        ncp.save_snapshot_now(5_000);
        assert!(ncp
            .server()
            .nv()
            .get(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT,
            )
            .is_some());

        // Malformed SYS_NV_WRITE (missing len/value bytes) must NOT wipe NV_ITEM_HOST_SNAPSHOT.
        let mut malformed_nv_write = Vec::new();
        malformed_nv_write.push(NV_SYS_ID_OSAL);
        malformed_nv_write.extend_from_slice(&NV_APS_LINK_KEY_TABLE.to_le_bytes());
        malformed_nv_write.extend_from_slice(&NV_OSAL_SUB_ID.to_le_bytes());
        malformed_nv_write.extend_from_slice(&0u16.to_le_bytes()); // offset
        malformed_nv_write.push(0xAA); // bogus len with no payload bytes
        let _ = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_WRITE, malformed_nv_write),
            5_500,
        );
        assert!(
            ncp.server()
                .nv()
                .get(
                    NV_SYS_ID_INTERNAL,
                    NV_ITEM_HOST_SNAPSHOT,
                    NV_SUB_HOST_SNAPSHOT,
                )
                .is_some(),
            "malformed SYS_NV_WRITE must not invalidate snapshot"
        );

        // Valid SYS_NV_WRITE to (NV_SYS_ID_OSAL, NV_APS_LINK_KEY_TABLE, NV_OSAL_SUB_ID) must
        // delete NV_ITEM_HOST_SNAPSHOT.
        ncp.server_mut().nv_mut().set(
            NV_SYS_ID_OSAL,
            NV_APS_LINK_KEY_TABLE,
            NV_OSAL_SUB_ID,
            &[0u8; 4],
        );
        let mut nv_write_payload = Vec::new();
        nv_write_payload.push(NV_SYS_ID_OSAL);
        nv_write_payload.extend_from_slice(&NV_APS_LINK_KEY_TABLE.to_le_bytes());
        nv_write_payload.extend_from_slice(&NV_OSAL_SUB_ID.to_le_bytes());
        nv_write_payload.extend_from_slice(&0u16.to_le_bytes()); // offset
        nv_write_payload.push(1); // len
        nv_write_payload.push(0xAA);
        let _ = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_WRITE, nv_write_payload),
            6_000,
        );
        assert_eq!(
            ncp.server().nv().get(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT,
            ),
            None,
            "SYS_NV_WRITE to (NV_SYS_ID_OSAL, NV_APS_LINK_KEY_TABLE, 0) must invalidate snapshot"
        );

        // SoftReset with STARTOPT_CLEAR_STATE (0x02) must delete NV_ITEM_ALT_KEY_IS_STAGED.
        ncp.server_mut()
            .nv_mut()
            .set(NV_SYS_ID_OSAL, NV_STARTUP_OPTION, NV_OSAL_SUB_ID, &[0x02]);
        let _ = send_znp(
            &mut ncp,
            &MtFrame::areq(MtSubsys::Sys, sys_cmd::RESET_REQ, vec![0x01]),
            10_000,
        );
        assert_eq!(
            ncp.server().nv().get(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_ALT_KEY_IS_STAGED,
                NV_SUB_ALT_KEY_IS_STAGED,
            ),
            None,
            "SoftReset with clear_state must delete NV_ITEM_ALT_KEY_IS_STAGED"
        );
    }

    #[test]
    fn allowrejoin_tc_policy_decoupled_from_tc_require_key_exchange() {
        use zigbee_znp::commands::{
            AppCnfBdbSetTcRequireKeyExchangeReq, AppCnfSetAllowRejoinTcPolicyReq, SysRandomRsp,
            UtilAssocCountReq, UtilAssocCountRsp, ZdoExtAddGroupReq, ZdoExtCountAllGroupsRsp,
            ZdoExtFindAllGroupsEndpointReq, ZdoExtFindAllGroupsEndpointRsp,
            ZdoExtRemoveAllGroupsReq,
        };
        use zigbee_znp::{sys_cmd, util_cmd};

        let mut ncp = form_test_ncp();

        // 1. Explicitly set allow_rejoins_with_well_known_key = false via 0x2F03.
        let rsp = send_znp(
            &mut ncp,
            &AppCnfSetAllowRejoinTcPolicyReq {
                allow_rejoin: false,
            }
            .to_frame(),
            10_000,
        );
        assert_eq!(rsp[0].cmd1, app_cnf_cmd::SET_ALLOWREJOIN_TC_POLICY);
        assert_eq!(rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(!ncp.host().unwrap().allow_rejoins_with_well_known_key());

        // 2. Toggle BDB_SET_TC_REQUIRE_KEY_EXCHANGE (0x2F09) -> true then false;
        //    allow_rejoins_with_well_known_key MUST remain false (decoupled!).
        let rsp = send_znp(
            &mut ncp,
            &AppCnfBdbSetTcRequireKeyExchangeReq {
                require_key_exchange: true,
            }
            .to_frame(),
            11_000,
        );
        assert_eq!(rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(ncp.host().unwrap().tc_require_key_exchange());
        assert!(!ncp.host().unwrap().allow_rejoins_with_well_known_key());

        let rsp = send_znp(
            &mut ncp,
            &AppCnfBdbSetTcRequireKeyExchangeReq {
                require_key_exchange: false,
            }
            .to_frame(),
            12_000,
        );
        assert_eq!(rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(!ncp.host().unwrap().tc_require_key_exchange());
        assert!(!ncp.host().unwrap().allow_rejoins_with_well_known_key());

        // 3. Enable allow_rejoins_with_well_known_key = true via 0x2F03;
        //    toggling tc_require_key_exchange = true MUST NOT clobber it!
        let rsp = send_znp(
            &mut ncp,
            &AppCnfSetAllowRejoinTcPolicyReq { allow_rejoin: true }.to_frame(),
            13_000,
        );
        assert_eq!(rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(ncp.host().unwrap().allow_rejoins_with_well_known_key());

        let rsp = send_znp(
            &mut ncp,
            &AppCnfBdbSetTcRequireKeyExchangeReq {
                require_key_exchange: true,
            }
            .to_frame(),
            14_000,
        );
        assert_eq!(rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(ncp.host().unwrap().tc_require_key_exchange());
        assert!(ncp.host().unwrap().allow_rejoins_with_well_known_key());

        // 4. SYS_RANDOM (0x210C) through NCP returns 2-byte LE u16 and varies with time/calls.
        let r1 = SysRandomRsp::decode(
            &send_znp(
                &mut ncp,
                &MtFrame::sreq(MtSubsys::Sys, sys_cmd::RANDOM, alloc::vec![]),
                15_000,
            )[0]
            .payload,
        )
        .unwrap()
        .value;
        let r2 = SysRandomRsp::decode(
            &send_znp(
                &mut ncp,
                &MtFrame::sreq(MtSubsys::Sys, sys_cmd::RANDOM, alloc::vec![]),
                16_000,
            )[0]
            .payload,
        )
        .unwrap()
        .value;
        assert_ne!(r1, r2);

        // 5. ZDO_EXT group commands end-to-end through NCP.
        let _ = send_znp(
            &mut ncp,
            &ZdoExtAddGroupReq {
                endpoint: 1,
                group_id: 0x002A,
                group_name: b"test".to_vec(),
            }
            .to_frame(),
            17_000,
        );
        let cnt = ZdoExtCountAllGroupsRsp::decode(
            &send_znp(
                &mut ncp,
                &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_COUNT_ALL_GROUPS, alloc::vec![]),
                18_000,
            )[0]
            .payload,
        )
        .unwrap()
        .group_count;
        assert_eq!(cnt, 1);

        let found = ZdoExtFindAllGroupsEndpointRsp::decode(
            &send_znp(
                &mut ncp,
                &ZdoExtFindAllGroupsEndpointReq {
                    endpoint: 1,
                    groups: 0,
                }
                .to_frame(),
                19_000,
            )[0]
            .payload,
        )
        .unwrap()
        .groups;
        assert_eq!(found, alloc::vec![0x002A]);

        let rm = send_znp(
            &mut ncp,
            &ZdoExtRemoveAllGroupsReq { endpoint: 1 }.to_frame(),
            20_000,
        );
        assert_eq!(rm[0].payload, vec![ZnpStatus::Success.as_u8()]);
        let cnt_after = ZdoExtCountAllGroupsRsp::decode(
            &send_znp(
                &mut ncp,
                &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_COUNT_ALL_GROUPS, alloc::vec![]),
                21_000,
            )[0]
            .payload,
        )
        .unwrap()
        .group_count;
        assert_eq!(cnt_after, 0);

        // 6. UTIL_ASSOC_COUNT (0x2748) through NCP.
        let mut add_p = Vec::new();
        add_p.extend_from_slice(&0x3333u16.to_le_bytes());
        add_p.extend_from_slice(&0x0015_8D00_0000_3333u64.to_le_bytes());
        add_p.push(0x02); // CHILD_RFD_RX_IDLE
        let _ = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_ADD, add_p),
            22_000,
        );
        let assoc_cnt = UtilAssocCountRsp::decode(
            &send_znp(
                &mut ncp,
                &UtilAssocCountReq {
                    start_relation: 0x01,
                    end_relation: 0x04,
                }
                .to_frame(),
                23_000,
            )[0]
            .payload,
        )
        .unwrap()
        .count;
        assert_eq!(assoc_cnt, 1);
    }

    #[test]
    fn tr_r4_soft_reset_commits_pending_channel_and_pan_id_switch() {
        let mut ncp = form_test_ncp();
        assert_ne!(ncp.server.channel(), 20);
        assert_ne!(ncp.server.pan_id(), 0x4321);

        // Arm both a deferred channel switch and a deferred PAN ID switch.
        ncp.pending_channel_switch = Some((core::num::NonZeroU8::new(20).unwrap(), 10_000_000));
        ncp.pending_pan_id_switch = Some((core::num::NonZeroU16::new(0x4321).unwrap(), 10_000_000));

        // Execute a non-clearing SoftReset before the deferred deadlines fire.
        ncp.execute_deferred_action(
            super::DeferredServerAction::SoftReset {
                clear_config: false,
                clear_state: false,
            },
            5_000_000,
        );

        assert!(ncp.pending_channel_switch.is_none());
        assert!(ncp.pending_pan_id_switch.is_none());
        assert_eq!(ncp.server.channel(), 20);
        assert_eq!(ncp.server.pan_id(), 0x4321);

        let raw = super::super::persistence::load_snapshot_bytes(ncp.server.nv())
            .expect("load_snapshot_bytes must succeed")
            .expect("snapshot must be persisted on non-clearing SoftReset");
        let snap =
            zigbee_host::persist::decode_snapshot(&raw.0).expect("persisted snapshot must decode");
        assert_eq!(
            snap.channel, 20,
            "new channel must persist across SoftReset"
        );
        assert_eq!(
            snap.pan_id, 0x4321,
            "new PAN ID must persist across SoftReset"
        );
    }
}
