// SPDX-License-Identifier: MIT OR Apache-2.0

//! TI Z-Stack `MT_ZDO` Subsystem (`SWRA198` §3.12, `docs/SPEC_INDEX.md` #4):
//! - Outbound ZDO SREQ -> OTA ZDO TX translation (`handle_send_zdo`).
//! - Typed `ZDO_*_RSP` (`0x4580..=0x45B8`) and `ZDO_MSG_CB_INCOMING` (`0x45FF`) AREQ emission.
//! - `END_DEVICE_ANNCE_IND`, `LEAVE_IND`, `TC_DEV_IND`, `SRC_RTG_IND`, `PERMIT_JOIN_IND`, and
//!   `MGMT_PERMIT_JOIN_RSP` AREQ helpers.

use alloc::vec::Vec;

use ieee802154_core::frame::MAX_PSDU_LEN;
#[cfg(feature = "radio-spinel")]
use ieee802154_core::spinel::SpinelProp;
use zigbee_host::{
    ApsDeliveryMode, ApsHeader, DeviceAnnce, DeviceType, RxApsMeta, ZigbeeHost, PROFILE_ZDO,
};
use zigbee_znp::{
    zdo_cmd, MtCmdType, MtFrameRef, MtSubsys, NvStore, ZdoMsgCbIncomingRef, ZnpServer, ZnpStatus,
    MAX_PAYLOAD_LEN,
};

use crate::ncp::{
    first_channel_from_mask, flush_host_spinel_into, push_znp_frame_with_into, FrameQueue,
    PendingEdScan, PendingNonAckAfConfirm, PendingSpinelTxConfirm, ZigbeeNcp, COORD_SHORT_ADDR,
    MAC_BROADCAST_ADDR, NWK_BROADCAST_RX_ON_IDLE, ZDO_DEVICE_ANNCE_CLUSTER,
};

impl<N: NvStore> ZigbeeNcp<N> {
    /// Emit `ZDO_PERMIT_JOIN_IND` (`SWRA198` §3.12.2.28).
    pub(crate) fn push_zdo_permit_join_ind(&mut self, duration: u8) {
        let payload = [duration];
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Zdo,
            zdo_cmd::PERMIT_JOIN_IND,
            &payload,
        ));
    }

    /// Emit `ZDO_MGMT_PERMIT_JOIN_RSP` (`SWRA198` §3.12.2.21).
    pub(crate) fn push_zdo_mgmt_permit_join_rsp(&mut self, src_addr: u16, status: u8) {
        let s = src_addr.to_le_bytes();
        let payload = [s[0], s[1], status];
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Zdo,
            zdo_cmd::MGMT_PERMIT_JOIN_RSP,
            &payload,
        ));
    }

    /// Emit `ZDO_TC_DEV_IND` (`SWRA198` §3.12.2.30) after synchronizing the address table.
    pub(crate) fn push_zdo_tc_dev_ind(
        &mut self,
        src_nwk_addr: u16,
        ext_addr: [u8; 8],
        parent_addr: u16,
    ) {
        self.register_device_addr_synced(ext_addr, src_nwk_addr);
        let mut payload = [0u8; 12];
        payload[0..2].copy_from_slice(&src_nwk_addr.to_le_bytes());
        payload[2..10].copy_from_slice(&ext_addr);
        payload[10..12].copy_from_slice(&parent_addr.to_le_bytes());
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Zdo,
            zdo_cmd::TC_DEV_IND,
            &payload,
        ));
    }

    /// Emit `ZDO_END_DEVICE_ANNCE_IND` (`SWRA198` §3.12.2.25) after synchronizing the address table.
    pub(crate) fn push_zdo_end_device_annce_ind(
        &mut self,
        src_addr: u16,
        nwk_addr: u16,
        ieee_addr: [u8; 8],
        capabilities: u8,
    ) {
        self.register_device_addr_synced(ieee_addr, nwk_addr);
        let mut payload = [0u8; 13];
        payload[0..2].copy_from_slice(&src_addr.to_le_bytes());
        payload[2..4].copy_from_slice(&nwk_addr.to_le_bytes());
        payload[4..12].copy_from_slice(&ieee_addr);
        payload[12] = capabilities;
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Zdo,
            zdo_cmd::END_DEVICE_ANNCE_IND,
            &payload,
        ));
    }

    /// Emit `ZDO_END_DEVICE_ANNCE_IND` + optional `ZDO_MSG_CB_INCOMING` (`0x0013`) and persist
    /// the host snapshot if the address table changed.
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_zdo_device_announced(&mut self, annce: &DeviceAnnce, now_us: u64) {
        self.push_zdo_end_device_annce_ind(
            annce.nwk_addr,
            annce.nwk_addr,
            annce.ieee_addr.to_le_bytes(),
            annce.capability,
        );
        // Record real Z-Stack nodeRelation (`SWRA198` pp. 128–129):
        // 0x05 = neighbor (FFD router), 0x02 = child_rfd_rx_idle, 0x01 = child_rfd (sleepy),
        // 0x06 = other (multi-hop end device, NOT a direct child of coordinator).
        let is_direct_child = self
            .host
            .as_deref()
            .is_some_and(|h| h.is_direct_end_device_child(annce.ieee_addr));
        let node_relation = if annce.is_ffd() {
            0x05
        } else if is_direct_child {
            if (annce.capability & 0x08) != 0 {
                0x02
            } else {
                0x01
            }
        } else {
            0x06
        };
        self.server
            .set_assoc_node_relation(annce.nwk_addr, node_relation);

        // Also emit ZDO_MSG_CB_INCOMING if the host registered for 0x0013.
        if self.server.has_zdo_callback(ZDO_DEVICE_ANNCE_CLUSTER) {
            let mut zdo_data = [0u8; 11];
            zdo_data[0..2].copy_from_slice(&annce.nwk_addr.to_le_bytes());
            zdo_data[2..10].copy_from_slice(&annce.ieee_addr.to_le_bytes());
            zdo_data[10] = annce.capability;
            let cb = ZdoMsgCbIncomingRef {
                src_addr: annce.nwk_addr,
                was_broadcast: 1,
                cluster_id: ZDO_DEVICE_ANNCE_CLUSTER,
                security_use: 0,
                seq_num: annce.tsn,
                mac_dst_addr: MAC_BROADCAST_ADDR,
                data: &zdo_data,
            };
            let mut buf = [0u8; 20];
            if let Ok(len) = cb.encode_payload_into(&mut buf) {
                self.push_znp_frame_ref(MtFrameRef::areq(
                    MtSubsys::Zdo,
                    zdo_cmd::MSG_CB_INCOMING,
                    &buf[..len],
                ));
            }
        }
        if self
            .host
            .as_deref_mut()
            .is_some_and(ZigbeeHost::take_addr_table_dirty)
        {
            let _ = now_us;
            self.snapshot_dirty = true;
        }
    }

    /// Emit `ZDO_MSG_CB_INCOMING (0x45FF)` (`SWRA198` §3.12.2.31 p. 201) for a coordinator-handled
    /// ZDO request (`Node_Desc_req`, `Match_Desc_req`, etc.) if the host registered that cluster ID.
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_zdo_request_cb_incoming(
        &mut self,
        src_addr: u16,
        cluster_id: u16,
        tsn: u8,
        aps_meta: Option<&zigbee_host::RxApsMeta>,
    ) {
        if !self.server.has_zdo_callback(cluster_id) {
            return;
        }
        let (was_broadcast, mac_dst_addr, data): (u8, u16, &[u8]) = match aps_meta {
            Some(m) => {
                let zdo_body = if m.raw_zcl.len() > 1 {
                    &m.raw_zcl[1..]
                } else {
                    &[]
                };
                (
                    u8::from(m.was_broadcast),
                    if m.was_broadcast {
                        MAC_BROADCAST_ADDR
                    } else {
                        COORD_SHORT_ADDR
                    },
                    zdo_body,
                )
            }
            None => (0, COORD_SHORT_ADDR, &[]),
        };
        let cb = ZdoMsgCbIncomingRef {
            src_addr,
            was_broadcast,
            cluster_id,
            security_use: aps_meta.map_or(0, |m| u8::from(m.security_use)),
            seq_num: tsn,
            mac_dst_addr,
            data,
        };
        let payload_len = cb.payload_len();
        if payload_len > MAX_PAYLOAD_LEN {
            return;
        }
        self.push_znp_frame_with(
            MtCmdType::Areq,
            MtSubsys::Zdo,
            zdo_cmd::MSG_CB_INCOMING,
            payload_len,
            |buf| cb.encode_payload_into(buf).ok(),
        );
    }

    /// Emit `ZDO_LEAVE_IND` (`SWRA198` §3.12.2.29), purge group membership when not rejoining,
    /// and persist the host snapshot.
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_zdo_leave_ind(
        &mut self,
        short_addr: u16,
        ieee: u64,
        rejoin: bool,
        now_us: u64,
    ) {
        if !rejoin {
            self.remove_device_on_leave(short_addr, ieee);
        }
        let (request, remove_children) = self
            .host
            .as_deref()
            .map_or((false, false), ZigbeeHost::last_device_left_flags);
        let mut payload = [0u8; 13];
        payload[0..2].copy_from_slice(&short_addr.to_le_bytes());
        payload[2..10].copy_from_slice(&ieee.to_le_bytes());
        payload[10] = u8::from(request);
        payload[11] = u8::from(remove_children);
        payload[12] = u8::from(rejoin);
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Zdo,
            zdo_cmd::LEAVE_IND,
            &payload,
        ));
        if self
            .host
            .as_deref_mut()
            .is_some_and(ZigbeeHost::take_addr_table_dirty)
        {
            self.prune_stale_assoc_and_groups();
            self.save_snapshot_ota(now_us);
        }
    }

    /// Emit `ZDO_SRC_RTG_IND` (`SWRA198` §3.12.2.27) when a NWK Route Record is received.
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_zdo_src_rtg_ind(&mut self, src_addr: u16) {
        let mut relays = [0u16; zigbee_host::MAX_SOURCE_ROUTE_HOPS];
        let count = match self
            .host
            .as_ref()
            .and_then(|h| h.source_routes().get(src_addr))
        {
            Some(entry) => {
                let slice = entry.relays.as_slice();
                let n = slice.len().min(relays.len()).min((MAX_PAYLOAD_LEN - 3) / 2);
                relays[..n].copy_from_slice(&slice[..n]);
                n
            }
            None => return,
        };
        self.push_znp_frame_with(
            MtCmdType::Areq,
            MtSubsys::Zdo,
            zdo_cmd::SRC_RTG_IND,
            3 + count * 2,
            |buf| {
                buf[0..2].copy_from_slice(&src_addr.to_le_bytes());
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

    /// P0-7: Handle a local coordinator (`0x0000`) ZDO request submitted via
    /// `AF_DATA_REQUEST_EXT` / `AF_DATA_REQUEST_SRC_RTG` (`dst_ep == 0`, `dst_short == 0x0000`),
    /// emitting `ZDO_MSG_CB_INCOMING (0x45FF)` with `cluster_id = req_cluster | 0x8000`
    /// and `seq_num = req_data[0]` when the host registered a ZDO callback.
    #[cold]
    #[inline(never)]
    pub(crate) fn handle_local_af_zdo_request(
        &mut self,
        cluster_id: u16,
        req_data: &[u8],
        fc_persist_blocked: bool,
        now_us: u64,
    ) {
        self.handle_local_af_zdo_request_inner(
            cluster_id,
            req_data,
            fc_persist_blocked,
            now_us,
            false,
        );
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn handle_local_af_zdo_request_inner(
        &mut self,
        cluster_id: u16,
        req_data: &[u8],
        fc_persist_blocked: bool,
        now_us: u64,
        is_broadcast: bool,
    ) {
        let Some((&seq_num, body)) = req_data.split_first() else {
            return;
        };
        let rsp_cluster_id = cluster_id | 0x8000;
        let coord_ieee = self.coordinator_ieee;

        let rsp_body: Option<Vec<u8>> = match cluster_id {
            // NWK_Addr_req (0x0000): body = [IEEE(8), ReqType(1), StartIndex(1)]
            0x0000 if body.len() >= 10 => {
                let req_ieee = u64::from_le_bytes([
                    body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                ]);
                let req_type = body[8];
                let start_index = body[9];
                if req_ieee == coord_ieee {
                    Some(build_local_ota_addr_rsp(
                        self.host.as_deref(),
                        coord_ieee,
                        COORD_SHORT_ADDR,
                        req_type,
                        start_index,
                    ))
                } else if let Some(short) = self.host.as_deref().and_then(|h| {
                    h.ieee_to_short(req_ieee)
                        .filter(|&s| {
                            h.neighbors()
                                .get(s)
                                .is_some_and(|n| n.device_type == DeviceType::EndDevice)
                        })
                        .or_else(|| {
                            h.neighbors()
                                .iter()
                                .find(|n| {
                                    n.device_type == DeviceType::EndDevice
                                        && n.ext_addr == Some(req_ieee)
                                })
                                .map(|n| n.short_addr)
                        })
                }) {
                    Some(build_local_ota_addr_rsp(
                        self.host.as_deref(),
                        req_ieee,
                        short,
                        req_type,
                        start_index,
                    ))
                } else if is_broadcast {
                    None
                } else {
                    let mut out = Vec::with_capacity(11);
                    out.push(0x81); // ZDO_STATUS_DEVICE_NOT_FOUND
                    out.extend_from_slice(&req_ieee.to_le_bytes());
                    out.extend_from_slice(&0xFFFEu16.to_le_bytes());
                    Some(out)
                }
            }
            // IEEE_Addr_req (0x0001): body = [ShortAddr(2), ReqType(1), StartIndex(1)]
            0x0001 if body.len() >= 4 => {
                let short_addr = u16::from_le_bytes([body[0], body[1]]);
                let req_type = body[2];
                let start_index = body[3];
                if short_addr == COORD_SHORT_ADDR {
                    Some(build_local_ota_addr_rsp(
                        self.host.as_deref(),
                        coord_ieee,
                        COORD_SHORT_ADDR,
                        req_type,
                        start_index,
                    ))
                } else if let Some(child_ieee) = self.host.as_deref().and_then(|h| {
                    h.neighbors()
                        .get(short_addr)
                        .filter(|n| n.device_type == DeviceType::EndDevice)
                        .and_then(|n| n.ext_addr.or_else(|| h.short_to_ieee(short_addr)))
                }) {
                    Some(build_local_ota_addr_rsp(
                        self.host.as_deref(),
                        child_ieee,
                        short_addr,
                        req_type,
                        start_index,
                    ))
                } else if is_broadcast {
                    None
                } else {
                    let mut out = Vec::with_capacity(11);
                    out.push(0x81); // ZDO_STATUS_DEVICE_NOT_FOUND
                    out.extend_from_slice(&0u64.to_le_bytes());
                    out.extend_from_slice(&short_addr.to_le_bytes());
                    Some(out)
                }
            }
            // Node_Desc_req (0x0002): body = [NWKAddrOfInterest(2)]
            0x0002 if body.len() >= 2 => {
                let nwk_addr = u16::from_le_bytes([body[0], body[1]]);
                if nwk_addr != COORD_SHORT_ADDR {
                    Some(alloc::vec![0x81, body[0], body[1]])
                } else {
                    let mut out = Vec::with_capacity(16);
                    out.push(ZnpStatus::Success.as_u8());
                    out.extend_from_slice(&COORD_SHORT_ADDR.to_le_bytes());
                    out.push(0x00); // logicaltype=Coordinator | complex/user=0
                    out.push(0x40); // apsflags=0 | freqband=2.4GHz
                    out.push(0x8F); // maccapflags
                    out.extend_from_slice(&0x0000u16.to_le_bytes()); // manufacturercode
                    out.push(82); // maxbuffersize
                    out.extend_from_slice(&82u16.to_le_bytes()); // maxintransfersize
                    out.extend_from_slice(&0x2C41u16.to_le_bytes()); // servermask
                    out.extend_from_slice(&82u16.to_le_bytes()); // maxouttransfersize
                    out.push(0x00); // descriptorcap
                    Some(out)
                }
            }
            // Power_Desc_req (0x0003): body = [NWKAddrOfInterest(2)]
            0x0003 if body.len() >= 2 => {
                let nwk_addr = u16::from_le_bytes([body[0], body[1]]);
                if nwk_addr != COORD_SHORT_ADDR {
                    Some(alloc::vec![0x81, body[0], body[1]])
                } else {
                    let [p0, p1] = 0xC110u16.to_le_bytes();
                    Some(alloc::vec![ZnpStatus::Success.as_u8(), 0x00, 0x00, p0, p1])
                }
            }
            // Simple_Desc_req (0x0004): body = [NWKAddrOfInterest(2), Endpoint(1)]
            0x0004 if body.len() >= 3 => {
                let nwk_addr = u16::from_le_bytes([body[0], body[1]]);
                let ep_id = body[2];
                if nwk_addr != COORD_SHORT_ADDR {
                    Some(alloc::vec![0x81, body[0], body[1], 0x00])
                } else if let Some(ep) = self.server.endpoints().get(&ep_id) {
                    let max_clusters = (MAX_PAYLOAD_LEN - 23) / 2;
                    let in_count = ep.in_clusters.len().min(max_clusters);
                    let out_count = ep.out_clusters.len().min(max_clusters - in_count);
                    let desc_len = 8 + in_count * 2 + out_count * 2;
                    let mut out = Vec::with_capacity(4 + desc_len);
                    out.push(ZnpStatus::Success.as_u8());
                    out.extend_from_slice(&COORD_SHORT_ADDR.to_le_bytes());
                    out.push(desc_len as u8);
                    out.push(ep.endpoint);
                    out.extend_from_slice(&ep.app_prof_id.to_le_bytes());
                    out.extend_from_slice(&ep.app_device_id.to_le_bytes());
                    out.push(ep.app_dev_ver);
                    out.push(in_count as u8);
                    for &c in ep.in_clusters.iter().take(in_count) {
                        out.extend_from_slice(&c.to_le_bytes());
                    }
                    out.push(out_count as u8);
                    for &c in ep.out_clusters.iter().take(out_count) {
                        out.extend_from_slice(&c.to_le_bytes());
                    }
                    Some(out)
                } else {
                    let status = if matches!(ep_id, 1..=240 | 242) {
                        0x83 // ZDO_NOT_ACTIVE
                    } else {
                        0x82 // ZDO_INVALID_EP
                    };
                    Some(alloc::vec![status, 0x00, 0x00, 0x00])
                }
            }
            // Active_EP_req (0x0005): body = [NWKAddrOfInterest(2)]
            0x0005 if body.len() >= 2 => {
                let nwk_addr = u16::from_le_bytes([body[0], body[1]]);
                if nwk_addr != COORD_SHORT_ADDR {
                    Some(alloc::vec![0x81, body[0], body[1], 0x00])
                } else {
                    let max_eps = MAX_PAYLOAD_LEN - 13;
                    let count = self.server.endpoints().len().min(max_eps);
                    let mut out = Vec::with_capacity(4 + count);
                    out.push(ZnpStatus::Success.as_u8());
                    out.extend_from_slice(&COORD_SHORT_ADDR.to_le_bytes());
                    out.push(count as u8);
                    for &ep in self.server.endpoints().keys().take(count) {
                        out.push(ep);
                    }
                    Some(out)
                }
            }
            // Match_Desc_req (0x0006): body = [NWKAddrOfInterest(2), ProfileID(2), NumIn(1), In..., NumOut(1), Out...]
            0x0006 if body.len() >= 6 => {
                let nwk_addr = u16::from_le_bytes([body[0], body[1]]);
                let num_in = usize::from(body[4]);
                let out_cnt_off = 5 + num_in * 2;
                let valid = body.get(out_cnt_off).is_some_and(|&num_out| {
                    body.len() >= out_cnt_off + 1 + usize::from(num_out) * 2
                });
                if !valid {
                    None
                } else if nwk_addr != COORD_SHORT_ADDR && nwk_addr < 0xFFF8 {
                    if is_broadcast {
                        None
                    } else {
                        Some(alloc::vec![0x81, body[0], body[1], 0x00])
                    }
                } else {
                    let profile_id = u16::from_le_bytes([body[2], body[3]]);
                    let num_out = usize::from(body[out_cnt_off]);
                    let in_bytes = &body[5..out_cnt_off];
                    let out_bytes = &body[out_cnt_off + 1..out_cnt_off + 1 + num_out * 2];
                    let mut out = Vec::with_capacity(4 + self.server.endpoints().len());
                    out.push(ZnpStatus::Success.as_u8());
                    out.extend_from_slice(&COORD_SHORT_ADDR.to_le_bytes());
                    out.push(0); // count placeholder
                    let max_eps = MAX_PAYLOAD_LEN - 13;
                    let mut count = 0usize;
                    for ep in self.server.endpoints().values() {
                        if count >= max_eps {
                            break;
                        }
                        if ep.app_prof_id != profile_id && profile_id != 0xFFFF {
                            continue;
                        }
                        let in_match = in_bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .any(|&c| ep.in_clusters.contains(&u16::from_le_bytes(c)));
                        let out_match = out_bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .any(|&c| ep.out_clusters.contains(&u16::from_le_bytes(c)));
                        if in_match || out_match {
                            out.push(ep.endpoint);
                            count += 1;
                        }
                    }
                    out[3] = count as u8;
                    if is_broadcast && count == 0 {
                        None
                    } else {
                        Some(out)
                    }
                }
            }
            // System_Server_Discovery_req (0x0015): body = [ServerMask(2)]
            0x0015 if body.len() >= 2 => {
                const COORD_SERVER_MASK: u16 = 0x2C41;
                let req_mask = u16::from_le_bytes([body[0], body[1]]);
                let matched = req_mask & COORD_SERVER_MASK;
                if matched != 0 {
                    let [m0, m1] = matched.to_le_bytes();
                    Some(alloc::vec![ZnpStatus::Success.as_u8(), m0, m1])
                } else if is_broadcast {
                    None
                } else {
                    Some(alloc::vec![0x84, 0x00, 0x00])
                }
            }
            // Bind_req (0x0021) / Unbind_req (0x0022)
            0x0021 | 0x0022 => Some(alloc::vec![0x84]), // ZDO_STATUS_NOT_SUPPORTED
            // Mgmt_Lqi_req (0x0031): body = [StartIndex(1)]
            0x0031 if !body.is_empty() => {
                let mt = build_local_mgmt_lqi_rsp(self.host.as_deref(), body[0]);
                Some(mt[2..].to_vec())
            }
            // Mgmt_Rtg_req (0x0032): body = [StartIndex(1)]
            0x0032 if !body.is_empty() => {
                let mt = build_local_mgmt_rtg_rsp(self.host.as_deref(), body[0]);
                Some(mt[2..].to_vec())
            }
            // Mgmt_Bind_req (0x0033): body = [StartIndex(1)]
            0x0033 if !body.is_empty() => {
                Some(alloc::vec![ZnpStatus::Success.as_u8(), 0x00, body[0], 0x00])
            }
            // Mgmt_Leave_req (0x0034): body = [DeviceAddress(8), OTA_Flags(1)]
            // OTA_Flags: bit 7 = Rejoin, bit 6 = RemoveChildren.
            0x0034 if body.len() >= 9 => {
                let mut mt_payload = [0u8; 11];
                mt_payload[0..2].copy_from_slice(&COORD_SHORT_ADDR.to_le_bytes());
                mt_payload[2..10].copy_from_slice(&body[0..8]);
                let ota_flags = body[8];
                mt_payload[10] = ((ota_flags >> 7) & 0x01) | ((ota_flags >> 5) & 0x02);
                let interpan_off_channel = self
                    .server
                    .interpan_channel()
                    .is_some_and(|ch| self.host.as_ref().is_none_or(|h| ch != h.config().channel));
                #[cfg(feature = "radio-direct")]
                let direct_track = self.direct_radio_track_tx && !self.use_ot_stream_raw_meta;
                #[cfg(not(feature = "radio-direct"))]
                let direct_track = false;
                let mut evicted = Vec::new();
                let outcome = handle_send_zdo(
                    self.host.as_deref_mut(),
                    &mut self.spinel_tx,
                    &mut evicted,
                    &mut self.pending_spinel_tx,
                    &mut self.pending_non_ack_af_confirms,
                    self.use_ot_stream_raw_meta,
                    direct_track,
                    interpan_off_channel,
                    fc_persist_blocked,
                    coord_ieee,
                    &mut self.zdo_tsn,
                    0x0034,
                    &mt_payload,
                    now_us,
                );
                for (st, ep, tid) in evicted {
                    self.push_af_data_confirm(st, ep, tid);
                }
                let status = match outcome {
                    SendZdoOutcome::LocalLeavePurged {
                        short_addr,
                        device_ieee,
                    } => {
                        self.remove_device_on_leave(short_addr, device_ieee);
                        self.snapshot_dirty = true;
                        self.maybe_persist_host_fc(now_us);
                        ZnpStatus::Success.as_u8()
                    }
                    SendZdoOutcome::LocalShortRsp(_, _, buf) => {
                        if buf[2] == ZnpStatus::Success.as_u8() {
                            self.maybe_persist_host_fc(now_us);
                        }
                        buf[2]
                    }
                    _ => ZnpStatus::Failure.as_u8(),
                };
                Some(alloc::vec![status])
            }
            // Mgmt_Permit_Joining_req (0x0036): body = [PermitDuration(1), TC_Significance(1)]
            // Local coordinator loopback: update permit-join locally without duplicate OTA TX.
            0x0036 if body.len() >= 2 => {
                let duration = body[0].min(254);
                let status = if let Some(host) = self.host.as_mut() {
                    host.permit_join(duration, now_us);
                    self.permit_join_was_open = duration > 0;
                    self.push_zdo_permit_join_ind(duration);
                    ZnpStatus::Success.as_u8()
                } else {
                    ZnpStatus::Failure.as_u8()
                };
                if is_broadcast {
                    None
                } else {
                    Some(alloc::vec![status])
                }
            }
            // Mgmt_NWK_Update_req (0x0038): body = [ScanChannels(4), ScanDuration(1), ...]
            0x0038 => {
                const VALID_24GHZ_MASK: u32 = 0x07FF_F800;
                const NWK_CHANNEL_SWITCH_DELAY_US: u64 = 9_000_000;
                if body.len() < 5 {
                    if is_broadcast {
                        None
                    } else {
                        Some(alloc::vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                    }
                } else {
                    let scan_channels = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                    let scan_duration = body[4];
                    match scan_duration {
                        0x00..=0x05 => {
                            if is_broadcast {
                                None
                            } else {
                                let eff_mask = scan_channels & VALID_24GHZ_MASK;
                                if self.rcp_supports_energy_scan
                                    && eff_mask != 0
                                    && self.pending_ed_scan.is_none()
                                {
                                    self.start_spinel_ed_scan(
                                        eff_mask,
                                        scan_duration,
                                        true,
                                        seq_num,
                                        now_us,
                                    );
                                    None
                                } else {
                                    let list_count = eff_mask.count_ones() as u8;
                                    let mut out = Vec::with_capacity(10 + usize::from(list_count));
                                    out.push(0x84); // ZDO_STATUS_NOT_SUPPORTED
                                    out.extend_from_slice(&eff_mask.to_le_bytes());
                                    out.extend_from_slice(&[0, 0, 0, 0]); // total_tx = 0, tx_failures = 0
                                    out.push(list_count);
                                    out.resize(10 + usize::from(list_count), 0);
                                    Some(out)
                                }
                            }
                        }
                        0xFE => {
                            if (scan_channels & !VALID_24GHZ_MASK) != 0
                                || scan_channels.count_ones() != 1
                                || body.len() < 6
                            {
                                if is_broadcast {
                                    None
                                } else {
                                    Some(alloc::vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                                }
                            } else if let Some(new_ch) = first_channel_from_mask(scan_channels) {
                                let new_update_id = body[5];
                                if let Some(host) = self.host.as_mut() {
                                    host.set_nwk_update_id(new_update_id);
                                    self.persist_nwk_update_fields(new_update_id, None, None);
                                    self.pending_channel_switch = core::num::NonZeroU8::new(new_ch)
                                        .map(|ch| {
                                            (ch, now_us.saturating_add(NWK_CHANNEL_SWITCH_DELAY_US))
                                        });
                                }
                                None
                            } else {
                                None
                            }
                        }
                        0xFF => {
                            if (scan_channels & VALID_24GHZ_MASK) == 0
                                || (scan_channels & !VALID_24GHZ_MASK) != 0
                                || body.len() < 8
                            {
                                if is_broadcast {
                                    None
                                } else {
                                    Some(alloc::vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                                }
                            } else {
                                let new_update_id = body[5];
                                let nwk_manager_addr = u16::from_le_bytes([body[6], body[7]]);
                                if let Some(host) = self.host.as_mut() {
                                    host.set_nwk_update_id(new_update_id);
                                    self.persist_nwk_update_fields(
                                        new_update_id,
                                        Some(scan_channels),
                                        Some(nwk_manager_addr),
                                    );
                                }
                                None
                            }
                        }
                        _ => {
                            if is_broadcast {
                                None
                            } else {
                                Some(alloc::vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                            }
                        }
                    }
                }
            }
            _ => {
                if is_broadcast {
                    None
                } else {
                    Some(alloc::vec![0x84]) // ZDO_STATUS_NOT_SUPPORTED
                }
            }
        };

        if let Some(data) = rsp_body {
            if self.server.has_zdo_callback(rsp_cluster_id) {
                let cb = ZdoMsgCbIncomingRef {
                    src_addr: COORD_SHORT_ADDR,
                    was_broadcast: 0,
                    cluster_id: rsp_cluster_id,
                    security_use: 0,
                    seq_num,
                    mac_dst_addr: COORD_SHORT_ADDR,
                    data: &data,
                };
                let payload_len = cb.payload_len();
                if payload_len <= MAX_PAYLOAD_LEN {
                    self.push_znp_frame_with(
                        MtCmdType::Areq,
                        MtSubsys::Zdo,
                        zdo_cmd::MSG_CB_INCOMING,
                        payload_len,
                        |buf| cb.encode_payload_into(buf).ok(),
                    );
                }
            }
        }
    }

    /// Start an IEEE 802.15.4 Energy Detection (ED) scan over Spinel (`MacScanMask`,
    /// `MacScanPeriod`, `MacScanState = 2`) and arm `self.pending_ed_scan`.
    #[cold]
    #[inline(never)]
    pub(crate) fn start_spinel_ed_scan(
        &mut self,
        scan_channels_mask: u32,
        scan_duration: u8,
        from_af_zdo: bool,
        zdo_seq: u8,
        now_us: u64,
    ) {
        let eff_mask = scan_channels_mask & 0x07FF_F800;
        let mut channels = [0u8; 16];
        let mut ch_len = 0usize;
        for ch in 11u8..=26 {
            if (eff_mask & (1u32 << ch)) != 0 {
                channels[ch_len] = ch;
                ch_len += 1;
            }
        }
        // IEEE 802.15.4: aBaseSuperframeDuration (15.36 ms) * (2^scan_duration + 1).
        let period_ms = ((((1u32 << scan_duration.min(5)) + 1) * 1536) / 100) as u16;
        let per_ch_ms = u64::from(period_ms).max(500);
        let timeout_us = per_ch_ms
            .saturating_mul(ch_len as u64)
            .saturating_add(500)
            .saturating_mul(1_000);

        #[cfg(feature = "radio-spinel")]
        {
            self.push_spinel_set(SpinelProp::MacScanMask, &channels[..ch_len]);
            self.push_spinel_set(SpinelProp::MacScanPeriod, &period_ms.to_le_bytes());
            self.push_spinel_set(SpinelProp::MacScanState, &[2]); // SPINEL_SCAN_STATE_ENERGY
        }
        #[cfg(not(feature = "radio-spinel"))]
        let _ = &channels;

        self.pending_ed_scan = Some(PendingEdScan {
            scan_channels_mask: eff_mask,
            period_ms,
            ed_values: [0u8; 16],
            received_mask: 0,
            started_at_us: now_us,
            timeout_us,
            from_af_zdo,
            zdo_seq,
        });
    }

    /// Complete or abort an active [`PendingEdScan`] and emit the ZNP response
    /// (`ZDO_MSG_CB_INCOMING` `0x8038` when `from_af_zdo == true`, or
    /// `ZDO_MGMT_NWK_UPDATE_NOTIFY` `0x45B8` when `from_af_zdo == false`).
    #[cold]
    #[inline(never)]
    pub(crate) fn finish_pending_ed_scan(&mut self, status: u8) {
        let Some(scan) = self.pending_ed_scan.take() else {
            return;
        };
        let eff_mask = scan.scan_channels_mask & 0x07FF_F800;
        let list_count = eff_mask.count_ones() as u8;
        let use_real_ed = status == ZnpStatus::Success.as_u8();

        if scan.from_af_zdo {
            if !self.server.has_zdo_callback(0x8038) {
                return;
            }
            let mut data = Vec::with_capacity(10 + usize::from(list_count));
            data.push(status);
            data.extend_from_slice(&eff_mask.to_le_bytes());
            data.extend_from_slice(&[0, 0, 0, 0]); // total_tx = 0, tx_failures = 0
            data.push(list_count);
            for ch in 11u8..=26 {
                if (eff_mask & (1u32 << ch)) != 0 {
                    let val = if use_real_ed {
                        scan.ed_values[usize::from(ch - 11)]
                    } else {
                        0
                    };
                    data.push(val);
                }
            }
            let cb = ZdoMsgCbIncomingRef {
                src_addr: COORD_SHORT_ADDR,
                was_broadcast: 0,
                cluster_id: 0x8038,
                security_use: 0,
                seq_num: scan.zdo_seq,
                mac_dst_addr: COORD_SHORT_ADDR,
                data: &data,
            };
            let payload_len = cb.payload_len();
            if payload_len <= MAX_PAYLOAD_LEN {
                self.push_znp_frame_with(
                    MtCmdType::Areq,
                    MtSubsys::Zdo,
                    zdo_cmd::MSG_CB_INCOMING,
                    payload_len,
                    |buf| cb.encode_payload_into(buf).ok(),
                );
            }
        } else {
            let mut payload = Vec::with_capacity(12 + usize::from(list_count));
            payload.extend_from_slice(&COORD_SHORT_ADDR.to_le_bytes());
            payload.push(status);
            payload.extend_from_slice(&eff_mask.to_le_bytes());
            payload.extend_from_slice(&[0, 0, 0, 0]);
            payload.push(list_count);
            for ch in 11u8..=26 {
                if (eff_mask & (1u32 << ch)) != 0 {
                    let val = if use_real_ed {
                        scan.ed_values[usize::from(ch - 11)]
                    } else {
                        0
                    };
                    payload.push(val);
                }
            }
            self.push_znp_frame_ref(MtFrameRef::areq(
                MtSubsys::Zdo,
                zdo_cmd::MGMT_NWK_UPDATE_NOTIFY,
                &payload,
            ));
        }
    }
}

/// Split-borrow-friendly encoder for typed MT `ZDO_*_RSP` (`0x4580..=0x45B8`) and optional
/// `ZDO_MSG_CB_INCOMING` (`0x45FF`) AREQ frames, allowing `handle_host_event` to borrow
/// `ZigbeeHost::last_rx_zcl_payload()` directly with zero copy.
pub(crate) fn emit_zdo_incoming_rsp_into<N: NvStore>(
    server: &ZnpServer<N>,
    znp_tx: &mut FrameQueue,
    src_addr: u16,
    cluster_id: u16,
    payload: &[u8],
    aps_meta: Option<&RxApsMeta>,
) {
    // 1. Emit typed MT ZDO response AREQ (0x4580..=0x45B8) for remote
    //    0x80xx ZDO responses. `zigbee-herdsman`'s `zStackAdapter.sendZdo()`
    //    waits on these typed AREQs rather than `ZDO_MSG_CB_INCOMING`.
    if payload.len() >= 2 {
        if let Some(cmd1) = zdo_rsp_cluster_to_mt_cmd1(cluster_id) {
            let zdo_body = &payload[1..];
            if matches!(cmd1, zdo_cmd::NWK_ADDR_RSP | zdo_cmd::IEEE_ADDR_RSP) {
                // TI Z-Stack MT omits leading SrcAddr for NWK/IEEE_ADDR_RSP,
                // mandates a 13-byte minimum payload (SWRA198 §3.12.2.1–3.12.2.2,
                // pp. 165–166), and places `startindex` before `numassocdev`
                // (bytes 11 & 12 swapped relative to OTA ZDO).
                let out_len = zdo_body.len().max(13);
                push_znp_frame_with_into(
                    znp_tx,
                    MtCmdType::Areq,
                    MtSubsys::Zdo,
                    cmd1,
                    out_len,
                    |buf| {
                        if out_len > buf.len() {
                            return None;
                        }
                        if zdo_body.len() < 12 {
                            buf[..zdo_body.len()].copy_from_slice(zdo_body);
                            buf[zdo_body.len()..13].fill(0);
                        } else if zdo_body.len() == 12 {
                            buf[..11].copy_from_slice(&zdo_body[..11]);
                            buf[11] = 0; // StartIndex
                            buf[12] = 0; // NumAssocDev (0 entries present in 12-byte body)
                        } else {
                            buf[..zdo_body.len()].copy_from_slice(zdo_body);
                            buf.swap(11, 12);
                            let max_entries = ((out_len - 13) / 2).min(usize::from(u8::MAX)) as u8;
                            buf[12] = buf[12].min(max_entries);
                        }
                        Some(out_len)
                    },
                );
            } else {
                let min_len: usize = match cmd1 {
                    zdo_cmd::NODE_DESC_RSP => 18,
                    zdo_cmd::POWER_DESC_RSP => 7,
                    zdo_cmd::SIMPLE_DESC_RSP
                    | zdo_cmd::ACTIVE_EP_RSP
                    | zdo_cmd::MATCH_DESC_RSP
                    | zdo_cmd::COMPLEX_DESC_RSP
                    | zdo_cmd::USER_DESC_RSP
                    | zdo_cmd::MGMT_NWK_DISC_RSP
                    | zdo_cmd::MGMT_LQI_RSP
                    | zdo_cmd::MGMT_RTG_RSP
                    | zdo_cmd::MGMT_BIND_RSP => 6,
                    zdo_cmd::MGMT_NWK_UPDATE_NOTIFY => 12,
                    zdo_cmd::SERVER_DISC_RSP | zdo_cmd::USER_DESC_CONF => 5,
                    _ => 3,
                };
                let body_end = 2 + zdo_body.len();
                let total = body_end.max(min_len);
                push_znp_frame_with_into(
                    znp_tx,
                    MtCmdType::Areq,
                    MtSubsys::Zdo,
                    cmd1,
                    total,
                    |buf| {
                        if total > buf.len() {
                            return None;
                        }
                        buf[0..2].copy_from_slice(&src_addr.to_le_bytes());
                        buf[2..body_end].copy_from_slice(zdo_body);
                        if body_end < total {
                            buf[body_end..total].fill(0);
                        }
                        // Clamp declared list/length counts against actual remaining payload bytes
                        // so truncated responses from non-compliant devices (Innr/Orvibo/Moes)
                        // cannot cause ZHA/Z2M parsers to read past the frame end.
                        match cmd1 {
                            zdo_cmd::SIMPLE_DESC_RSP
                            | zdo_cmd::ACTIVE_EP_RSP
                            | zdo_cmd::MATCH_DESC_RSP
                            | zdo_cmd::COMPLEX_DESC_RSP
                            | zdo_cmd::USER_DESC_RSP
                                if total >= 6 =>
                            {
                                let max_len = (total - 6).min(usize::from(u8::MAX)) as u8;
                                buf[5] = buf[5].min(max_len);
                            }
                            zdo_cmd::MGMT_NWK_DISC_RSP if total >= 6 => {
                                let max_entries =
                                    ((total - 6) / 12).min(usize::from(u8::MAX)) as u8;
                                buf[5] = buf[5].min(max_entries);
                            }
                            zdo_cmd::MGMT_LQI_RSP if total >= 6 => {
                                let max_entries =
                                    ((total - 6) / 22).min(usize::from(u8::MAX)) as u8;
                                buf[5] = buf[5].min(max_entries);
                            }
                            zdo_cmd::MGMT_RTG_RSP if total >= 6 => {
                                let max_entries = ((total - 6) / 5).min(usize::from(u8::MAX)) as u8;
                                buf[5] = buf[5].min(max_entries);
                            }
                            zdo_cmd::MGMT_BIND_RSP if total >= 6 => {
                                let mut off = 6usize;
                                let mut valid: u8 = 0;
                                while valid < buf[5] && off + 12 <= total {
                                    let entry_len = match buf[off + 11] {
                                        0x01 => 14,
                                        0x03 => 21,
                                        _ => break,
                                    };
                                    if off + entry_len > total {
                                        break;
                                    }
                                    off += entry_len;
                                    valid += 1;
                                }
                                buf[5] = valid;
                            }
                            zdo_cmd::MGMT_NWK_UPDATE_NOTIFY if total >= 12 => {
                                let max_entries = (total - 12).min(usize::from(u8::MAX)) as u8;
                                buf[11] = buf[11].min(max_entries);
                            }
                            _ => {}
                        }
                        Some(total)
                    },
                );
            }
        }
    }

    // 2. Also emit ZDO_MSG_CB_INCOMING (0x45FF) when the host registered
    //    a callback for this cluster (matching TI Z-Stack behavior).
    if server.has_zdo_callback(cluster_id) {
        let (seq_num, data): (u8, &[u8]) = if let Some((&seq, rest)) = payload.split_first() {
            (seq, rest)
        } else {
            (0, &[])
        };
        let was_broadcast = aps_meta.map_or(0, |m| u8::from(m.was_broadcast));
        let mac_dst_addr = if was_broadcast != 0 {
            MAC_BROADCAST_ADDR
        } else {
            COORD_SHORT_ADDR
        };
        let cb = ZdoMsgCbIncomingRef {
            src_addr,
            was_broadcast,
            cluster_id,
            security_use: aps_meta.map_or(0, |m| u8::from(m.security_use)),
            seq_num,
            mac_dst_addr,
            data,
        };
        let payload_len = cb.payload_len();
        if payload_len > MAX_PAYLOAD_LEN {
            return;
        }
        push_znp_frame_with_into(
            znp_tx,
            MtCmdType::Areq,
            MtSubsys::Zdo,
            zdo_cmd::MSG_CB_INCOMING,
            payload_len,
            |buf| cb.encode_payload_into(buf).ok(),
        );
    }
}

/// Outcome of [`handle_send_zdo`].
pub(crate) enum SendZdoOutcome {
    /// Answered locally with a typed MT `ZDO_*_RSP` AREQ `(cmd1, payload)` (no RF TX).
    LocalRsp(u8, Vec<u8>),
    /// Answered locally with a short (<= 12-byte) typed MT `ZDO_*_RSP` AREQ without heap alloc.
    LocalShortRsp(u8, u8, [u8; 12]),
    /// Local coordinator `ZDO_MGMT_LEAVE_REQ(dst_addr == 0x0000, !rejoin)` purged device state
    /// and enqueued an OTA `NWK Leave(request=1, rejoin=0)` frame.
    LocalLeavePurged { short_addr: u16, device_ieee: u64 },
    /// Enqueued an OTA ZDO frame over RF (with optional newly-bumped `nwkUpdateId` and
    /// optional deferred 9 s channel switch target from `ZDO_MGMT_NWK_UPDATE_REQ` `0xFE`).
    SentRf {
        bumped_nwk_update_id: Option<u8>,
        scheduled_channel_switch: Option<u8>,
        updated_channel_mask: Option<u32>,
        updated_nwk_manager_addr: Option<u16>,
    },
    /// Handled locally without transmitting an RF frame (e.g., `ZDO_MGMT_NWK_UPDATE_REQ`
    /// `0xFE`/`0xFF` addressed unicast to the local coordinator).
    Handled {
        bumped_nwk_update_id: Option<u8>,
        scheduled_channel_switch: Option<u8>,
        updated_channel_mask: Option<u32>,
        updated_nwk_manager_addr: Option<u16>,
    },
    /// Dropped (no host, FC persist blocked, or malformed payload).
    None,
}

/// Translate an outbound `MT_ZDO` SREQ (`SWRA198` §3.12.1) into either a local coordinator
/// typed MT `ZDO_*_RSP` AREQ (when targeting `0x0000` / coordinator IEEE) or an OTA ZDO
/// broadcast/unicast frame via [`ZigbeeHost`].
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_send_zdo(
    host: Option<&mut ZigbeeHost>,
    spinel_tx: &mut FrameQueue,
    evicted_confirms: &mut Vec<(u8, u8, u8)>,
    pending_spinel_tx: &mut Vec<PendingSpinelTxConfirm>,
    pending_non_ack_af_confirms: &mut Vec<PendingNonAckAfConfirm>,
    use_ot_stream_raw_meta: bool,
    direct_radio_track_tx: bool,
    interpan_active: bool,
    fc_persist_blocked: bool,
    coord_ieee: u64,
    zdo_tsn: &mut u8,
    cluster_id: u16,
    payload: &[u8],
    now_us: u64,
) -> SendZdoOutcome {
    // 1. Intercept local coordinator (0x0000 / coord_ieee) ZDO queries so Z2M Network Map
    //    and coordinator discovery are answered locally with typed MT AREQs instead of
    //    transmitting over RF to self (SWRA198 §3.12.1.1–3.12.1.2, §3.12.1.17–3.12.1.19).
    match cluster_id {
        // ZDO_NWK_ADDR_REQ (0x0000): [IEEE(8), ReqType(1), StartIndex(1)]
        0x0000 if payload.len() >= 10 => {
            let req_ieee = u64::from_le_bytes([
                payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
                payload[7],
            ]);
            if req_ieee == coord_ieee {
                let rsp = build_local_addr_rsp(
                    host.as_deref(),
                    coord_ieee,
                    COORD_SHORT_ADDR,
                    payload[8],
                    payload[9],
                );
                return SendZdoOutcome::LocalRsp(zdo_cmd::NWK_ADDR_RSP, rsp);
            }
            if let Some(h) = host.as_deref() {
                let child_short = h
                    .ieee_to_short(req_ieee)
                    .filter(|&s| {
                        h.neighbors()
                            .get(s)
                            .is_some_and(|n| n.device_type == DeviceType::EndDevice)
                    })
                    .or_else(|| {
                        h.neighbors()
                            .iter()
                            .find(|n| {
                                n.device_type == DeviceType::EndDevice
                                    && n.ext_addr == Some(req_ieee)
                            })
                            .map(|n| n.short_addr)
                    });
                if let Some(short) = child_short {
                    let rsp =
                        build_local_addr_rsp(Some(h), req_ieee, short, payload[8], payload[9]);
                    return SendZdoOutcome::LocalRsp(zdo_cmd::NWK_ADDR_RSP, rsp);
                }
            }
        }
        // ZDO_IEEE_ADDR_REQ (0x0001): [ShortAddr(2), ReqType(1), StartIndex(1)]
        0x0001 if payload.len() >= 4 => {
            let short_addr = u16::from_le_bytes([payload[0], payload[1]]);
            if short_addr == COORD_SHORT_ADDR {
                let rsp = build_local_addr_rsp(
                    host.as_deref(),
                    coord_ieee,
                    COORD_SHORT_ADDR,
                    payload[2],
                    payload[3],
                );
                return SendZdoOutcome::LocalRsp(zdo_cmd::IEEE_ADDR_RSP, rsp);
            }
            if let Some(h) = host.as_deref() {
                if let Some(child_ieee) = h
                    .neighbors()
                    .get(short_addr)
                    .filter(|n| n.device_type == DeviceType::EndDevice)
                    .and_then(|n| n.ext_addr.or_else(|| h.short_to_ieee(short_addr)))
                {
                    let rsp = build_local_addr_rsp(
                        Some(h),
                        child_ieee,
                        short_addr,
                        payload[2],
                        payload[3],
                    );
                    return SendZdoOutcome::LocalRsp(zdo_cmd::IEEE_ADDR_RSP, rsp);
                }
            }
        }
        // ZDO_BIND_REQ (0x0021) / ZDO_UNBIND_REQ (0x0022): [DstAddr(2), ...]
        0x0021 | 0x0022 if payload.len() >= 16 => {
            let dst_addr = u16::from_le_bytes([payload[0], payload[1]]);
            if dst_addr == COORD_SHORT_ADDR {
                let rsp_cmd = if cluster_id == 0x0021 {
                    zdo_cmd::BIND_RSP
                } else {
                    zdo_cmd::UNBIND_RSP
                };
                // 0x84 = ZDO_STATUS_NOT_SUPPORTED (coordinator has no local binding table).
                let mut buf = [0u8; 12];
                buf[2] = 0x84;
                return SendZdoOutcome::LocalShortRsp(rsp_cmd, 3, buf);
            }
        }
        // ZDO_MGMT_LQI_REQ (0x0031): [DstAddr(2), StartIndex(1)]
        0x0031 if payload.len() >= 3 => {
            let dst_addr = u16::from_le_bytes([payload[0], payload[1]]);
            if dst_addr == COORD_SHORT_ADDR {
                let rsp = build_local_mgmt_lqi_rsp(host.as_deref(), payload[2]);
                return SendZdoOutcome::LocalRsp(zdo_cmd::MGMT_LQI_RSP, rsp);
            }
        }
        // ZDO_MGMT_RTG_REQ (0x0032): [DstAddr(2), StartIndex(1)]
        0x0032 if payload.len() >= 3 => {
            let dst_addr = u16::from_le_bytes([payload[0], payload[1]]);
            if dst_addr == COORD_SHORT_ADDR {
                let rsp = build_local_mgmt_rtg_rsp(host.as_deref(), payload[2]);
                return SendZdoOutcome::LocalRsp(zdo_cmd::MGMT_RTG_RSP, rsp);
            }
        }
        // ZDO_MGMT_BIND_REQ (0x0033): [DstAddr(2), StartIndex(1)]
        0x0033 if payload.len() >= 3 => {
            let dst_addr = u16::from_le_bytes([payload[0], payload[1]]);
            if dst_addr == COORD_SHORT_ADDR {
                let mut buf = [0u8; 12];
                buf[2] = ZnpStatus::Success.as_u8();
                buf[4] = payload[2];
                return SendZdoOutcome::LocalShortRsp(zdo_cmd::MGMT_BIND_RSP, 6, buf);
            }
        }
        // ZDO_MGMT_LEAVE_REQ (0x0034): [DstAddr(2), DeviceAddress(8), RemoveChildren_Rejoin(1)]
        0x0034 if payload.len() >= 11 => {
            let dst_addr = u16::from_le_bytes([payload[0], payload[1]]);
            if dst_addr == COORD_SHORT_ADDR {
                let device_ieee = u64::from_le_bytes([
                    payload[2], payload[3], payload[4], payload[5], payload[6], payload[7],
                    payload[8], payload[9],
                ]);
                let raw = payload[10];
                let rejoin = (raw & 0x01) != 0;
                let remove_children = (raw & 0x02) != 0;
                let status = if let Some(host) = host {
                    if device_ieee != 0 && device_ieee != coord_ieee {
                        if let Some(child_short) = host
                            .ieee_to_short(device_ieee)
                            .filter(|&s| s != COORD_SHORT_ADDR && s < 0xFFF8)
                        {
                            if fc_persist_blocked || host.nwk_frame_counter() == u32::MAX {
                                ZnpStatus::Failure.as_u8()
                            } else {
                                let was_sleepy = host.is_sleepy_reply_target(child_short, now_us);
                                match host.build_encrypted_nwk_leave_request_spinel(
                                    child_short,
                                    device_ieee,
                                    remove_children,
                                    rejoin,
                                ) {
                                    Ok(frame) => {
                                        if !rejoin {
                                            // (`05-3474-23` §3.6.1.10.2): Purge coordinator
                                            // state for local `Mgmt_Leave_req(!rejoin)` and keep
                                            // the indirect `NWK Leave` pollable via alias if sleepy.
                                            host.purge_device_state(child_short, device_ieee);
                                            // VENDOR-QUIRK(innr-orvibo-moes): Suppress passive
                                            // re-binding and re-send Leave(rejoin=0) for stubborn
                                            // recently-left devices while Permit-Join is closed.
                                            host.mark_recently_left(device_ieee, now_us);
                                            if was_sleepy {
                                                host.enqueue_indirect_spinel_for_ieee(
                                                    device_ieee,
                                                    frame,
                                                    now_us,
                                                );
                                                if host.indirect_tx_len(device_ieee) > 0 {
                                                    host.register_rejoin_poll_alias(
                                                        child_short,
                                                        device_ieee,
                                                    );
                                                }
                                            } else {
                                                host.enqueue_indirect_or_immediate_for_ieee(
                                                    device_ieee,
                                                    child_short,
                                                    frame,
                                                    now_us,
                                                );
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
                                            return SendZdoOutcome::LocalLeavePurged {
                                                short_addr: child_short,
                                                device_ieee,
                                            };
                                        }
                                        host.purge_device_queues_keep_groups(child_short);
                                        host.enqueue_indirect_or_immediate_for_ieee(
                                            device_ieee,
                                            child_short,
                                            frame,
                                            now_us,
                                        );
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
                                        ZnpStatus::Success.as_u8()
                                    }
                                    Err(_) => ZnpStatus::Failure.as_u8(),
                                }
                            }
                        } else {
                            0x81 // ZDO_STATUS_DEVICE_NOT_FOUND
                        }
                    } else {
                        0x84 // ZDO_STATUS_NOT_SUPPORTED (coordinator self-leave)
                    }
                } else {
                    0x81 // ZDO_STATUS_DEVICE_NOT_FOUND
                };
                let mut buf = [0u8; 12];
                buf[2] = status;
                return SendZdoOutcome::LocalShortRsp(zdo_cmd::MGMT_LEAVE_RSP, 3, buf);
            }
        }
        // ZDO_MGMT_NWK_UPDATE_REQ (0x0038): [DstAddr(2), DstAddrMode(1), ChannelMask(4),
        // ScanDuration(1), ScanCount(1), NwkManagerAddr(2)]
        0x0038 if payload.len() >= 11 => {
            let raw_dst = u16::from_le_bytes([payload[0], payload[1]]);
            let dst_addr_mode = payload[2];
            if raw_dst == COORD_SHORT_ADDR && dst_addr_mode != 0xFF {
                let scan_duration = payload[7];
                match scan_duration {
                    0x00..=0x05 => {
                        let mut buf = [0u8; 12];
                        buf[2] = 0x84;
                        return SendZdoOutcome::LocalShortRsp(
                            zdo_cmd::MGMT_NWK_UPDATE_NOTIFY,
                            12,
                            buf,
                        );
                    }
                    0xFE => {
                        let channel_mask =
                            u32::from_le_bytes([payload[3], payload[4], payload[5], payload[6]]);
                        if (channel_mask & !0x07FFF800) != 0 || channel_mask.count_ones() != 1 {
                            let mut buf = [0u8; 12];
                            buf[2] = 0x80;
                            return SendZdoOutcome::LocalShortRsp(
                                zdo_cmd::MGMT_NWK_UPDATE_NOTIFY,
                                12,
                                buf,
                            );
                        }
                        let scheduled_channel_switch = first_channel_from_mask(channel_mask);
                        let bumped_nwk_update_id = host.map(ZigbeeHost::bump_nwk_update_id);
                        return SendZdoOutcome::Handled {
                            bumped_nwk_update_id,
                            scheduled_channel_switch,
                            updated_channel_mask: None,
                            updated_nwk_manager_addr: None,
                        };
                    }
                    0xFF => {
                        const VALID_24GHZ_MASK: u32 = 0x07FF_F800;
                        let channel_mask =
                            u32::from_le_bytes([payload[3], payload[4], payload[5], payload[6]]);
                        if (channel_mask & VALID_24GHZ_MASK) == 0
                            || (channel_mask & !VALID_24GHZ_MASK) != 0
                        {
                            let mut buf = [0u8; 12];
                            buf[2] = 0x80;
                            return SendZdoOutcome::LocalShortRsp(
                                zdo_cmd::MGMT_NWK_UPDATE_NOTIFY,
                                12,
                                buf,
                            );
                        }
                        let nwk_manager_addr = u16::from_le_bytes([payload[9], payload[10]]);
                        let bumped_nwk_update_id = host.map(ZigbeeHost::bump_nwk_update_id);
                        return SendZdoOutcome::Handled {
                            bumped_nwk_update_id,
                            scheduled_channel_switch: None,
                            updated_channel_mask: Some(channel_mask),
                            updated_nwk_manager_addr: Some(nwk_manager_addr),
                        };
                    }
                    _ => {
                        let mut buf = [0u8; 12];
                        buf[2] = 0x80;
                        return SendZdoOutcome::LocalShortRsp(
                            zdo_cmd::MGMT_NWK_UPDATE_NOTIFY,
                            12,
                            buf,
                        );
                    }
                }
            }
        }
        _ => {}
    }

    let Some(host) = host else {
        return SendZdoOutcome::None;
    };
    if fc_persist_blocked || host.nwk_frame_counter() == u32::MAX {
        return SendZdoOutcome::None;
    }
    let mut leave_body = [0u8; 9];
    let mut nwk_upd_body = [0u8; 8];
    let mut bumped_nwk_update_id: Option<u8> = None;
    let mut pending_nwk_update_bump = false;
    let mut candidate_channel_switch: Option<u8> = None;
    let mut candidate_channel_mask: Option<u32> = None;
    let mut candidate_nwk_manager_addr: Option<u16> = None;
    let (dst_short, body): (u16, &[u8]) = match cluster_id {
        // ZDO_NWK_ADDR_REQ (0x0000): MT payload is [IEEE(8), ReqType(1), StartIndex(1)]
        // with no leading DstAddr; broadcast to all rx-on-when-idle devices (0xFFFD).
        0x0000 => {
            if payload.len() < 10 {
                return SendZdoOutcome::None;
            }
            (NWK_BROADCAST_RX_ON_IDLE, payload)
        }
        // ZDO_IEEE_ADDR_REQ (0x0001): MT payload starts with ShortAddr(2) which is
        // both the destination address and the first field of the OTA ZDO body.
        0x0001 => {
            if payload.len() < 4 {
                return SendZdoOutcome::None;
            }
            (u16::from_le_bytes([payload[0], payload[1]]), payload)
        }
        // ZDO_BIND_REQ (0x0021) / ZDO_UNBIND_REQ (0x0022): ZNP MT pads DstAddress to
        // 8 B + DstEndpoint (1 B), whereas Zigbee PRO §2.4.3.2.2 group mode
        // (DstAddrMode == 0x01 at body[11]) carries only 2-byte GroupId (14 B total),
        // and IEEE mode (DstAddrMode == 0x03) carries 8-byte IEEE + 1-byte Ep (21 B total).
        0x0021 | 0x0022 => {
            if payload.len() < 16 {
                return SendZdoOutcome::None;
            }
            let dst = u16::from_le_bytes([payload[0], payload[1]]);
            let mut body = &payload[2..];
            match body[11] {
                0x01 => {
                    if body.len() < 14 {
                        return SendZdoOutcome::None;
                    }
                    body = &body[..14];
                }
                0x03 => {
                    if body.len() < 21 {
                        return SendZdoOutcome::None;
                    }
                    body = &body[..21];
                }
                _ => return SendZdoOutcome::None,
            }
            (dst, body)
        }
        // ZDO_MGMT_LEAVE_REQ (0x0034): TI ZNP payload is [DstAddr(2), DeviceAddress(8),
        // RemoveChildren_Rejoin(1)] where bit 0 = Rejoin and bit 1 = RemoveChildren.
        // Zigbee PRO §2.4.3.3.4 OTA flags place Rejoin in bit 7 and RemoveChildren in bit 6.
        0x0034 => {
            if payload.len() < 11 {
                return SendZdoOutcome::None;
            }
            let dst = u16::from_le_bytes([payload[0], payload[1]]);
            leave_body[0..8].copy_from_slice(&payload[2..10]);
            let raw = payload[10];
            leave_body[8] = ((raw & 0x01) << 7) | ((raw & 0x02) << 5);
            (dst, &leave_body[..])
        }
        // ZDO_MGMT_NWK_UPDATE_REQ (MT 0x2537 -> OTA cluster 0x0038, Zigbee R23.1 §2.4.3.3.9):
        // MT payload: [DstAddr(2), DstAddrMode(1), ChannelMask(4), ScanDuration(1),
        //              ScanCount(1), NwkManagerAddr(2)]
        // OTA body:   [ScanChannels(4), ScanDuration(1), (ScanCount | nwkUpdateId | nwkUpdateId+NwkManagerAddr)]
        0x0038 => {
            if payload.len() < 11 {
                return SendZdoOutcome::None;
            }
            let raw_dst = u16::from_le_bytes([payload[0], payload[1]]);
            let dst_addr_mode = payload[2];
            let dst = if dst_addr_mode == 0xFF && raw_dst < 0xFFF8 {
                NWK_BROADCAST_RX_ON_IDLE
            } else {
                raw_dst
            };
            nwk_upd_body[0..4].copy_from_slice(&payload[3..7]); // ScanChannels
            let scan_duration = payload[7];
            nwk_upd_body[4] = scan_duration;
            let body_len = match scan_duration {
                0x00..=0x05 => {
                    nwk_upd_body[5] = payload[8]; // ScanCount
                    6
                }
                0xFE => {
                    let channel_mask =
                        u32::from_le_bytes([payload[3], payload[4], payload[5], payload[6]]);
                    if (channel_mask & !0x07FF_F800) != 0 || channel_mask.count_ones() != 1 {
                        return SendZdoOutcome::None;
                    }
                    if dst >= 0xFFF8 {
                        candidate_channel_switch = first_channel_from_mask(channel_mask);
                    }
                    let candidate_id = host.config().nwk_update_id.wrapping_add(1);
                    pending_nwk_update_bump = true;
                    nwk_upd_body[5] = candidate_id;
                    6
                }
                0xFF => {
                    const VALID_24GHZ_MASK: u32 = 0x07FF_F800;
                    let channel_mask =
                        u32::from_le_bytes([payload[3], payload[4], payload[5], payload[6]]);
                    if (channel_mask & VALID_24GHZ_MASK) == 0
                        || (channel_mask & !VALID_24GHZ_MASK) != 0
                    {
                        return SendZdoOutcome::None;
                    }
                    let candidate_id = host.config().nwk_update_id.wrapping_add(1);
                    pending_nwk_update_bump = true;
                    if dst >= 0xFFF8 {
                        candidate_channel_mask = Some(channel_mask);
                        candidate_nwk_manager_addr =
                            Some(u16::from_le_bytes([payload[9], payload[10]]));
                    }
                    nwk_upd_body[5] = candidate_id;
                    nwk_upd_body[6..8].copy_from_slice(&payload[9..11]); // NwkManagerAddr
                    8
                }
                _ => return SendZdoOutcome::None,
            };
            (dst, &nwk_upd_body[..body_len])
        }
        _ => {
            if payload.len() < 2 {
                return SendZdoOutcome::None;
            }
            (u16::from_le_bytes([payload[0], payload[1]]), &payload[2..])
        }
    };
    let tsn = *zdo_tsn;
    *zdo_tsn = zdo_tsn.wrapping_add(1);

    let enqueued = if dst_short >= 0xFFF8 {
        let aps_counter = host.alloc_aps_counter();
        let aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, cluster_id, aps_counter, false);
        let mut hdr_buf = [0u8; 16];
        let Ok(hdr_len) = aps.try_encode_into(&mut hdr_buf) else {
            return SendZdoOutcome::None;
        };
        let total = hdr_len + 1 + body.len();
        if total <= MAX_PSDU_LEN - 37 {
            let mut aps_frame = Vec::with_capacity(total);
            aps_frame.extend_from_slice(&hdr_buf[..hdr_len]);
            aps_frame.push(tsn);
            aps_frame.extend_from_slice(body);
            host.enqueue_aps_broadcast(dst_short, 30, aps_frame)
        } else {
            false
        }
    } else {
        let mut ota_zdo = Vec::with_capacity(1 + body.len());
        ota_zdo.push(tsn);
        ota_zdo.extend_from_slice(body);
        host.enqueue_unicast(dst_short, 0, 0, cluster_id, PROFILE_ZDO, ota_zdo)
    };
    if !enqueued {
        return SendZdoOutcome::None;
    }
    if pending_nwk_update_bump {
        bumped_nwk_update_id = Some(host.bump_nwk_update_id());
    }
    let scheduled_channel_switch = candidate_channel_switch;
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
    SendZdoOutcome::SentRf {
        bumped_nwk_update_id,
        scheduled_channel_switch,
        updated_channel_mask: candidate_channel_mask,
        updated_nwk_manager_addr: candidate_nwk_manager_addr,
    }
}

/// Build local coordinator OTA ZDO `NWK_Addr_rsp` (`0x8000`) or `IEEE_Addr_rsp` (`0x8001`)
/// body (post-TSN) per Zigbee PRO §2.4.4.1.1: `[Status(1), IEEE(8), NwkAddr(2), (NumAssocDev(1), StartIndex(1), AssocList(2*N))]`.
#[cold]
#[inline(never)]
fn build_local_ota_addr_rsp(
    host: Option<&ZigbeeHost>,
    target_ieee: u64,
    target_short: u16,
    req_type: u8,
    start_index: u8,
) -> Vec<u8> {
    if req_type > 0x01 {
        let mut out = Vec::with_capacity(11);
        out.push(0x80); // ZDO_STATUS_INV_REQUESTTYPE
        out.extend_from_slice(&target_ieee.to_le_bytes());
        out.extend_from_slice(&target_short.to_le_bytes());
        return out;
    }
    if req_type == 0x01 {
        let mut sorted = [0u16; zigbee_host::MAX_NEIGHBORS];
        let mut total = 0usize;
        if target_short == COORD_SHORT_ADDR {
            if let Some(host) = host {
                for n in host.neighbors().iter() {
                    if n.device_type == zigbee_host::DeviceType::EndDevice && total < sorted.len() {
                        sorted[total] = n.short_addr;
                        total += 1;
                    }
                }
            }
        }
        if total == 0 {
            let mut out = Vec::with_capacity(12);
            out.push(ZnpStatus::Success.as_u8());
            out.extend_from_slice(&target_ieee.to_le_bytes());
            out.extend_from_slice(&target_short.to_le_bytes());
            out.push(0); // NumAssocDev = 0 (omit StartIndex per Zigbee PRO §2.4.4.1.1)
            return out;
        }
        sorted[..total].sort_unstable();
        let mut out = Vec::with_capacity(13 + 35 * 2);
        out.push(ZnpStatus::Success.as_u8());
        out.extend_from_slice(&target_ieee.to_le_bytes());
        out.extend_from_slice(&target_short.to_le_bytes());
        out.push(0); // NumAssocDev placeholder (OTA byte 11)
        out.push(start_index); // StartIndex (OTA byte 12)
        let mut count = 0u8;
        for &short_addr in sorted[..total]
            .iter()
            .skip(usize::from(start_index))
            .take(35)
        {
            out.extend_from_slice(&short_addr.to_le_bytes());
            count += 1;
        }
        out[11] = count;
        return out;
    }
    let mut out = Vec::with_capacity(11);
    out.push(ZnpStatus::Success.as_u8());
    out.extend_from_slice(&target_ieee.to_le_bytes());
    out.extend_from_slice(&target_short.to_le_bytes());
    out
}

/// Build local coordinator `ZDO_NWK_ADDR_RSP` (`0x4580`) or `ZDO_IEEE_ADDR_RSP` (`0x4581`)
/// payload (`SWRA198` §3.12.2.1–3.12.2.2, pp. 165–166: 13-byte minimum, `startindex` at [11],
/// `numassocdev` at [12]).
#[cold]
#[inline(never)]
fn build_local_addr_rsp(
    host: Option<&ZigbeeHost>,
    target_ieee: u64,
    target_short: u16,
    req_type: u8,
    start_index: u8,
) -> Vec<u8> {
    if req_type > 0x01 {
        let mut out = Vec::with_capacity(13);
        out.push(0x80); // ZDO_STATUS_INV_REQUESTTYPE
        out.extend_from_slice(&target_ieee.to_le_bytes());
        out.extend_from_slice(&target_short.to_le_bytes());
        out.push(0x00); // StartIndex
        out.push(0x00); // NumAssocDev
        return out;
    }
    if req_type == 0x01 && target_short == COORD_SHORT_ADDR {
        if let Some(host) = host {
            let mut out = Vec::with_capacity(13 + 35 * 2);
            out.push(ZnpStatus::Success.as_u8());
            out.extend_from_slice(&target_ieee.to_le_bytes());
            out.extend_from_slice(&target_short.to_le_bytes());
            out.push(start_index);
            out.push(0); // NumAssocDev placeholder
            let mut sorted = [0u16; zigbee_host::MAX_NEIGHBORS];
            let mut total = 0usize;
            for n in host.neighbors().iter() {
                if n.device_type == zigbee_host::DeviceType::EndDevice && total < sorted.len() {
                    sorted[total] = n.short_addr;
                    total += 1;
                }
            }
            sorted[..total].sort_unstable();
            let mut count = 0u8;
            for &short_addr in sorted[..total]
                .iter()
                .skip(usize::from(start_index))
                .take(35)
            {
                out.extend_from_slice(&short_addr.to_le_bytes());
                count += 1;
            }
            out[12] = count;
            return out;
        }
    }
    let mut out = Vec::with_capacity(13);
    out.push(ZnpStatus::Success.as_u8());
    out.extend_from_slice(&target_ieee.to_le_bytes());
    out.extend_from_slice(&target_short.to_le_bytes());
    out.push(0x00); // StartIndex
    out.push(0x00); // NumAssocDev
    out
}

/// Build local coordinator `ZDO_MGMT_LQI_RSP` (`0x45B1`, `SWRA198` §3.12.2.16, pp. 177–178).
#[cold]
#[inline(never)]
fn build_local_mgmt_lqi_rsp(host: Option<&ZigbeeHost>, start_index: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + 3 * 22);
    out.extend_from_slice(&COORD_SHORT_ADDR.to_le_bytes());
    out.push(ZnpStatus::Success.as_u8());
    if let Some(host) = host {
        let total = host.neighbors().len().min(usize::from(u8::MAX)) as u8;
        out.push(total);
        out.push(start_index);
        let count_pos = out.len();
        out.push(0);
        let mut sorted = [0u16; zigbee_host::MAX_NEIGHBORS];
        let mut sorted_len = 0usize;
        for n in host.neighbors().iter() {
            if sorted_len < sorted.len() {
                sorted[sorted_len] = n.short_addr;
                sorted_len += 1;
            }
        }
        sorted[..sorted_len].sort_unstable();
        let mut count = 0u8;
        let ext_pan = host.config().extended_pan_id.to_le_bytes();
        for &short_addr in sorted[..sorted_len]
            .iter()
            .skip(usize::from(start_index))
            .take(3)
        {
            let Some(n) = host.neighbors().get(short_addr) else {
                continue;
            };
            let dev_type: u8 = match n.device_type {
                DeviceType::Coordinator => 0x00,
                DeviceType::Router => 0x01,
                DeviceType::EndDevice => 0x02,
            };
            let rx_on: u8 = if host.is_sleepy_direct_neighbor(n.short_addr) {
                0x00
            } else {
                0x01
            };
            let rel: u8 = if n.device_type == DeviceType::EndDevice {
                0x01 // Child
            } else {
                0x02 // Sibling
            };
            let permit_joining: u8 = match n.device_type {
                DeviceType::EndDevice => 0x00,
                DeviceType::Router | DeviceType::Coordinator => 0x02,
            };
            let ext_addr = n
                .ext_addr
                .or_else(|| host.short_to_ieee(n.short_addr))
                .unwrap_or(u64::MAX);
            out.extend_from_slice(&ext_pan);
            out.extend_from_slice(&ext_addr.to_le_bytes());
            out.extend_from_slice(&n.short_addr.to_le_bytes());
            out.push((dev_type & 0x03) | ((rx_on & 0x03) << 2) | ((rel & 0x07) << 4));
            out.push(permit_joining);
            out.push(1); // depth
            out.push(n.lqi);
            count += 1;
        }
        out[count_pos] = count;
    } else {
        out.extend_from_slice(&[0x00, start_index, 0x00]);
    }
    out
}

/// Build local coordinator `ZDO_MGMT_RTG_RSP` (`0x45B2`, `SWRA198` §3.12.2.17, pp. 178–179).
#[cold]
#[inline(never)]
fn build_local_mgmt_rtg_rsp(host: Option<&ZigbeeHost>, start_index: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + 15 * 5);
    out.extend_from_slice(&COORD_SHORT_ADDR.to_le_bytes());
    out.push(ZnpStatus::Success.as_u8());
    if let Some(host) = host {
        let total = host
            .source_routes()
            .iter_primary()
            .count()
            .min(usize::from(u8::MAX)) as u8;
        out.push(total);
        out.push(start_index);
        let count_pos = out.len();
        out.push(0);
        let mut count = 0u8;
        for sr in host
            .source_routes()
            .iter_primary()
            .skip(usize::from(start_index))
            .take(15)
        {
            let next_hop = *sr.relays.last().unwrap_or(&sr.dst_addr);
            out.extend_from_slice(&sr.dst_addr.to_le_bytes());
            out.push(0x00); // Active
            out.extend_from_slice(&next_hop.to_le_bytes());
            count += 1;
        }
        out[count_pos] = count;
    } else {
        out.extend_from_slice(&[0x00, start_index, 0x00]);
    }
    out
}

/// Map a Zigbee ZDO response cluster ID (`0x80xx`) to its typed TI Z-Stack MT
/// `ZDO` (`0x45`) AREQ `cmd1`, or `None` if the cluster has no typed MT AREQ.
pub(crate) const fn zdo_rsp_cluster_to_mt_cmd1(cluster_id: u16) -> Option<u8> {
    match cluster_id {
        0x8000 => Some(zdo_cmd::NWK_ADDR_RSP),
        0x8001 => Some(zdo_cmd::IEEE_ADDR_RSP),
        0x8002 => Some(zdo_cmd::NODE_DESC_RSP),
        0x8003 => Some(zdo_cmd::POWER_DESC_RSP),
        0x8004 => Some(zdo_cmd::SIMPLE_DESC_RSP),
        0x8005 => Some(zdo_cmd::ACTIVE_EP_RSP),
        0x8006 => Some(zdo_cmd::MATCH_DESC_RSP),
        0x8010 => Some(zdo_cmd::COMPLEX_DESC_RSP),
        0x8011 => Some(zdo_cmd::USER_DESC_RSP),
        0x8014 => Some(zdo_cmd::USER_DESC_CONF),
        0x8015 => Some(zdo_cmd::SERVER_DISC_RSP),
        0x8020 => Some(zdo_cmd::END_DEVICE_BIND_RSP),
        0x8021 => Some(zdo_cmd::BIND_RSP),
        0x8022 => Some(zdo_cmd::UNBIND_RSP),
        0x8030 => Some(zdo_cmd::MGMT_NWK_DISC_RSP),
        0x8031 => Some(zdo_cmd::MGMT_LQI_RSP),
        0x8032 => Some(zdo_cmd::MGMT_RTG_RSP),
        0x8033 => Some(zdo_cmd::MGMT_BIND_RSP),
        0x8034 => Some(zdo_cmd::MGMT_LEAVE_RSP),
        0x8035 => Some(zdo_cmd::MGMT_DIRECT_JOIN_RSP),
        0x8036 => Some(zdo_cmd::MGMT_PERMIT_JOIN_RSP),
        0x8038 => Some(zdo_cmd::MGMT_NWK_UPDATE_NOTIFY),
        _ => None,
    }
}
