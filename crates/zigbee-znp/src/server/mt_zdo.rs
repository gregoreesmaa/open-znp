// SPDX-License-Identifier: MIT OR Apache-2.0

//! ZDO_* MT subsystem handlers for [ZnpServer].

use crate::commands::*;
use crate::frame::{MtCmdType, MtFrameRef, MtSubsys, MAX_PAYLOAD_LEN};
use crate::nv::*;

use super::{
    emit_rpc_error, emit_status_srsp, ZnpActionRef, ZnpServer, MAX_GROUPS, MAX_ZDO_CALLBACKS,
};

impl<N: NvStore> ZnpServer<N> {
    #[inline(never)]
    pub(super) fn handle_zdo_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        on_action: &mut dyn FnMut(ZnpActionRef<'_>),
    ) {
        match frame.cmd1 {
            zdo_cmd::STARTUP_FROM_APP => match ZdoStartupFromAppReq::decode(frame.payload) {
                Ok(_) => {
                    let mut flag_buf = [0u8; 2];
                    let restored = self
                        .nv
                        .get_into(
                            NV_SYS_ID_OSAL,
                            NV_BDBNODEISONANETWORK,
                            NV_OSAL_SUB_ID,
                            &mut flag_buf,
                        )
                        .is_some_and(|n| n >= 1 && flag_buf[0] != 0);
                    self.device_state = ZdoDeviceState::CoordStarting;
                    // 0x00 = RestoredNetworkState, 0x01 = NewNetworkState.
                    let status = if restored { 0x00 } else { 0x01 };
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::STARTUP_FROM_APP,
                        status,
                        on_response,
                    );
                    let _ = self.reconcile_nwk_cfg();
                    on_action(self.build_form_network_action_ref());
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::STARTUP_FROM_APP,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            zdo_cmd::ACTIVE_EP_REQ
            | zdo_cmd::NODE_DESC_REQ
            | zdo_cmd::SIMPLE_DESC_REQ
            | zdo_cmd::POWER_DESC_REQ
            | zdo_cmd::MATCH_DESC_REQ => {
                let valid = match frame.cmd1 {
                    zdo_cmd::SIMPLE_DESC_REQ => frame.payload.len() >= 5,
                    zdo_cmd::MATCH_DESC_REQ => {
                        frame.payload.len() >= 8 && {
                            let num_in = usize::from(frame.payload[6]);
                            let out_cnt_off = 7 + num_in * 2;
                            frame.payload.get(out_cnt_off).is_some_and(|&num_out| {
                                frame.payload.len() >= out_cnt_off + 1 + usize::from(num_out) * 2
                            })
                        }
                    }
                    _ => frame.payload.len() >= 4,
                };
                if !valid {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        frame.cmd1,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                    return;
                }
                emit_status_srsp(
                    MtSubsys::Zdo,
                    frame.cmd1,
                    ZnpStatus::Success.as_u8(),
                    on_response,
                );
                let dst_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                if dst_addr == self.short_addr {
                    self.handle_zdo_local_desc(frame.cmd1, frame.payload, on_response);
                } else {
                    on_action(ZnpActionRef::SendZdo {
                        cluster_id: u16::from(frame.cmd1),
                        payload: frame.payload,
                    });
                }
            }
            zdo_cmd::MGMT_NWK_UPDATE_REQ => {
                // SWRA198 §3.12.1.23 (pp. 140–141): 11-byte payload maps to Zigbee PRO
                // §2.4.3.3.9 OTA cluster 0x0038 (`Mgmt_NWK_Update_req`), NOT 0x0037.
                if frame.payload.len() < 11 {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MGMT_NWK_UPDATE_REQ,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                    return;
                }
                emit_status_srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::MGMT_NWK_UPDATE_REQ,
                    ZnpStatus::Success.as_u8(),
                    on_response,
                );
                on_action(ZnpActionRef::SendZdo {
                    cluster_id: 0x0038,
                    payload: frame.payload,
                });
            }
            zdo_cmd::NWK_ADDR_REQ
            | zdo_cmd::IEEE_ADDR_REQ
            | zdo_cmd::BIND_REQ
            | zdo_cmd::UNBIND_REQ
            | zdo_cmd::MGMT_LQI_REQ
            | zdo_cmd::MGMT_RTG_REQ
            | zdo_cmd::MGMT_BIND_REQ
            | zdo_cmd::MGMT_LEAVE_REQ => {
                let valid_len = match frame.cmd1 {
                    zdo_cmd::NWK_ADDR_REQ => frame.payload.len() >= 10,
                    zdo_cmd::IEEE_ADDR_REQ => frame.payload.len() >= 4,
                    zdo_cmd::BIND_REQ | zdo_cmd::UNBIND_REQ => {
                        frame.payload.len() >= 16
                            && matches!(frame.payload[13], 0x01 | 0x03)
                            && (frame.payload[13] != 0x03 || frame.payload.len() >= 23)
                    }
                    zdo_cmd::MGMT_LQI_REQ | zdo_cmd::MGMT_RTG_REQ | zdo_cmd::MGMT_BIND_REQ => {
                        frame.payload.len() >= 3
                    }
                    zdo_cmd::MGMT_LEAVE_REQ => frame.payload.len() >= 11,
                    _ => true,
                };
                if !valid_len {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        frame.cmd1,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                    return;
                }
                emit_status_srsp(
                    MtSubsys::Zdo,
                    frame.cmd1,
                    ZnpStatus::Success.as_u8(),
                    on_response,
                );
                on_action(ZnpActionRef::SendZdo {
                    cluster_id: u16::from(frame.cmd1),
                    payload: frame.payload,
                });
            }
            // SWRA198 §3.12.1.37–38 define 4-byte payloads (`dst_addr(2) + options/rt_status(1)
            // + radius/options(1)`), but we permissively accept `>= 2` bytes and default omitted
            // trailing fields for legacy callers (covered by `znp_protocol_compliance`).
            zdo_cmd::EXT_ROUTE_DISC => {
                if frame.payload.len() < 2 {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::EXT_ROUTE_DISC,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                } else {
                    let dst_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                    let options = frame.payload.get(2).copied().unwrap_or(0);
                    let radius = frame.payload.get(3).copied().unwrap_or(30);
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::EXT_ROUTE_DISC,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::ExtRouteDisc {
                        dst_addr,
                        options,
                        radius,
                    });
                }
            }
            zdo_cmd::EXT_ROUTE_CHECK => {
                if frame.payload.len() < 2 {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::EXT_ROUTE_CHECK,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                } else {
                    let dst_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                    let rt_status = frame.payload.get(2).copied().unwrap_or(0);
                    let options = frame.payload.get(3).copied().unwrap_or(0);
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::EXT_ROUTE_CHECK,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::ExtRouteCheck {
                        dst_addr,
                        rt_status,
                        options,
                    });
                }
            }
            zdo_cmd::EXT_FIND_GROUP => self.handle_zdo_ext_find_group(frame.payload, on_response),
            zdo_cmd::EXT_ADD_GROUP => {
                let status = match ZdoExtAddGroupReq::decode(frame.payload) {
                    Ok(req) => {
                        if self
                            .groups
                            .iter()
                            .any(|(ep, gid, _)| *ep == req.endpoint && *gid == req.group_id)
                        {
                            ZnpStatus::DuplicateEntry.as_u8()
                        } else if self.groups.len() >= MAX_GROUPS {
                            ZnpStatus::MemError.as_u8()
                        } else {
                            self.groups
                                .push((req.endpoint, req.group_id, req.group_name));
                            ZnpStatus::Success.as_u8()
                        }
                    }
                    Err(_) => ZnpStatus::InvalidParam.as_u8(),
                };
                emit_status_srsp(MtSubsys::Zdo, zdo_cmd::EXT_ADD_GROUP, status, on_response);
            }
            zdo_cmd::EXT_REMOVE_GROUP => {
                let status =
                    match ZdoExtRemoveGroupReq::decode(frame.payload) {
                        Ok(req) => {
                            if let Some(pos) = self.groups.iter().position(|(ep, gid, _)| {
                                *ep == req.endpoint && *gid == req.group_id
                            }) {
                                self.groups.swap_remove(pos);
                                ZnpStatus::Success.as_u8()
                            } else {
                                ZnpStatus::Failure.as_u8()
                            }
                        }
                        Err(_) => ZnpStatus::InvalidParam.as_u8(),
                    };
                emit_status_srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::EXT_REMOVE_GROUP,
                    status,
                    on_response,
                );
            }
            zdo_cmd::EXT_REMOVE_ALL_GROUPS => {
                let status = match ZdoExtRemoveAllGroupsReq::decode(frame.payload) {
                    Ok(req) => {
                        self.groups.retain(|(ep, _, _)| *ep != req.endpoint);
                        ZnpStatus::Success.as_u8()
                    }
                    Err(_) => ZnpStatus::InvalidParam.as_u8(),
                };
                emit_status_srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::EXT_REMOVE_ALL_GROUPS,
                    status,
                    on_response,
                );
            }
            zdo_cmd::EXT_FIND_ALL_GROUPS_ENDPOINT => {
                self.handle_zdo_ext_find_all_groups_endpoint(frame.payload, on_response);
            }
            zdo_cmd::EXT_COUNT_ALL_GROUPS => {
                let count = self.groups.len().min(u8::MAX as usize) as u8;
                let buf = [count];
                on_response(MtFrameRef::srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::EXT_COUNT_ALL_GROUPS,
                    &buf,
                ));
            }
            zdo_cmd::EXT_NWK_INFO => {
                let _ = self.reconcile_nwk_cfg();
                let payload = ZdoExtNwkInfoRsp {
                    short_addr: self.short_addr,
                    dev_state: self.device_state.as_u8(),
                    pan_id: self.pan_id,
                    parent_addr: 0xFFFE,
                    extended_pan_id: self.extended_pan_id,
                    extended_parent_addr: [0u8; 8],
                    channel: self.channel,
                }
                .to_payload();
                on_response(MtFrameRef::srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::EXT_NWK_INFO,
                    &payload,
                ));
            }
            zdo_cmd::MSG_CB_REGISTER => {
                let status = match ZdoMsgCbRegisterReq::decode(frame.payload) {
                    Ok(req) => {
                        if self.zdo_callbacks.len() < MAX_ZDO_CALLBACKS
                            || self.zdo_callbacks.contains(&req.cluster_id)
                        {
                            self.zdo_callbacks.insert(req.cluster_id);
                            if req.cluster_id == 0xFFFF {
                                self.zdo_wildcard_cb = true;
                            }
                            ZnpStatus::Success.as_u8()
                        } else {
                            ZnpStatus::MemError.as_u8()
                        }
                    }
                    Err(_) => ZnpStatus::InvalidParam.as_u8(),
                };
                emit_status_srsp(MtSubsys::Zdo, zdo_cmd::MSG_CB_REGISTER, status, on_response);
            }
            zdo_cmd::MSG_CB_REMOVE => {
                let status = match ZdoMsgCbRegisterReq::decode(frame.payload) {
                    Ok(req) => {
                        if self.zdo_callbacks.remove(&req.cluster_id) {
                            if req.cluster_id == 0xFFFF {
                                self.zdo_wildcard_cb = false;
                            }
                            ZnpStatus::Success.as_u8()
                        } else {
                            ZnpStatus::Failure.as_u8()
                        }
                    }
                    Err(_) => ZnpStatus::InvalidParam.as_u8(),
                };
                emit_status_srsp(MtSubsys::Zdo, zdo_cmd::MSG_CB_REMOVE, status, on_response);
            }
            zdo_cmd::MGMT_PERMIT_JOIN_REQ => match ZdoMgmtPermitJoinReq::decode(frame.payload) {
                Ok(req) => {
                    // EDGE-CASE: Legacy ZNP hosts may pass `0xFF` ("always open"), but
                    // Zigbee 3.0 (BDB 3.0.1 §8.2/§9.5) caps permit-join at 254 s (`0xFE`)
                    // and forbids permanent open joining.
                    let duration = req.duration.min(254);
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MGMT_PERMIT_JOIN_REQ,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::PermitJoin {
                        addr_mode: req.addr_mode,
                        dst_addr: req.dst_addr,
                        duration,
                        tc_significance: req.tc_significance,
                    });
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MGMT_PERMIT_JOIN_REQ,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_rpc_error(rpc_err::COMMAND_ID_NOT_SUPPORTED, frame, on_response);
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn handle_zdo_ext_find_all_groups_endpoint(
        &self,
        payload: &[u8],
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
    ) {
        let max_groups = (MAX_PAYLOAD_LEN - 1) / 2;
        let mut buf = [0u8; MAX_PAYLOAD_LEN];
        let mut count = 0usize;
        if let Ok(req) = ZdoExtFindAllGroupsEndpointReq::decode(payload) {
            for &(ep, gid, _) in &self.groups {
                if ep == req.endpoint && count < max_groups {
                    let off = 1 + count * 2;
                    buf[off..off + 2].copy_from_slice(&gid.to_le_bytes());
                    count += 1;
                }
            }
        }
        buf[0] = count as u8;
        on_response(MtFrameRef::srsp(
            MtSubsys::Zdo,
            zdo_cmd::EXT_FIND_ALL_GROUPS_ENDPOINT,
            &buf[..1 + count * 2],
        ));
    }

    #[cold]
    #[inline(never)]
    fn handle_zdo_ext_find_group(
        &self,
        payload: &[u8],
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
    ) {
        match ZdoExtFindGroupReq::decode(payload) {
            Ok(req) => {
                match self
                    .groups
                    .iter()
                    .find(|(ep, gid, _)| *ep == req.endpoint && *gid == req.group_id)
                {
                    Some((_, _, name)) => {
                        let name_len = name.len().min(MAX_PAYLOAD_LEN - 4);
                        let mut buf = [0u8; MAX_PAYLOAD_LEN];
                        buf[0] = ZnpStatus::Success.as_u8();
                        buf[1..3].copy_from_slice(&req.group_id.to_le_bytes());
                        buf[3] = name_len as u8;
                        buf[4..4 + name_len].copy_from_slice(&name[..name_len]);
                        on_response(MtFrameRef::srsp(
                            MtSubsys::Zdo,
                            zdo_cmd::EXT_FIND_GROUP,
                            &buf[..4 + name_len],
                        ));
                    }
                    None => {
                        let buf = [ZnpStatus::Failure.as_u8(), 0x00, 0x00, 0x00];
                        on_response(MtFrameRef::srsp(
                            MtSubsys::Zdo,
                            zdo_cmd::EXT_FIND_GROUP,
                            &buf,
                        ));
                    }
                }
            }
            Err(_) => {
                let buf = [ZnpStatus::InvalidParam.as_u8(), 0x00, 0x00, 0x00];
                on_response(MtFrameRef::srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::EXT_FIND_GROUP,
                    &buf,
                ));
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn handle_zdo_local_desc(
        &self,
        cmd1: u8,
        payload: &[u8],
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
    ) {
        let nwk_addr_of_interest = u16::from_le_bytes([payload[2], payload[3]]);
        match cmd1 {
            zdo_cmd::ACTIVE_EP_REQ => {
                if nwk_addr_of_interest != self.short_addr {
                    emit_zdo_not_found(
                        self.short_addr,
                        nwk_addr_of_interest,
                        zdo_cmd::ACTIVE_EP_RSP,
                        6,
                        on_response,
                    );
                } else {
                    let count = self.endpoints.len().min(MAX_PAYLOAD_LEN - 6);
                    let mut p = [0u8; MAX_PAYLOAD_LEN];
                    p[0..2].copy_from_slice(&self.short_addr.to_le_bytes()); // srcaddr
                    p[2] = ZnpStatus::Success.as_u8(); // status
                    p[3..5].copy_from_slice(&self.short_addr.to_le_bytes()); // nwkaddr
                    p[5] = count as u8; // activeepcount
                    for (slot, &ep) in p[6..6 + count].iter_mut().zip(self.endpoints.keys()) {
                        *slot = ep;
                    }
                    on_response(MtFrameRef::areq(
                        MtSubsys::Zdo,
                        zdo_cmd::ACTIVE_EP_RSP,
                        &p[..6 + count],
                    ));
                }
            }
            zdo_cmd::NODE_DESC_REQ => {
                if nwk_addr_of_interest != self.short_addr {
                    emit_zdo_not_found(
                        self.short_addr,
                        nwk_addr_of_interest,
                        zdo_cmd::NODE_DESC_RSP,
                        18,
                        on_response,
                    );
                } else {
                    let mut p = [0u8; 18];
                    p[0..2].copy_from_slice(&self.short_addr.to_le_bytes()); // srcaddr
                    p[2] = ZnpStatus::Success.as_u8(); // status
                    p[3..5].copy_from_slice(&self.short_addr.to_le_bytes()); // nwkaddr
                    p[5] = 0x00; // logicaltype=Coordinator(0) | complex/user=0
                    p[6] = 0x40; // apsflags=0 | freqband=2.4GHz (bit 6)
                    p[7] = 0x8F; // maccapflags (Coordinator, FFD, mains, rxOn, allocAddr)
                    p[8..10].copy_from_slice(&0x0000u16.to_le_bytes()); // manufacturercode
                    p[10] = 82; // maxbuffersize (82, matching aps_zcl.rs)
                    p[11..13].copy_from_slice(&82u16.to_le_bytes()); // maxintransfersize (82)
                    p[13..15].copy_from_slice(&0x2C41u16.to_le_bytes()); // servermask (Primary TC | Network Manager | Stack Rev 22)
                    p[15..17].copy_from_slice(&82u16.to_le_bytes()); // maxouttransfersize (82)
                    p[17] = 0x00; // descriptorcap
                    on_response(MtFrameRef::areq(MtSubsys::Zdo, zdo_cmd::NODE_DESC_RSP, &p));
                }
            }
            zdo_cmd::SIMPLE_DESC_REQ => {
                if nwk_addr_of_interest != self.short_addr {
                    emit_zdo_not_found(
                        self.short_addr,
                        nwk_addr_of_interest,
                        zdo_cmd::SIMPLE_DESC_RSP,
                        6,
                        on_response,
                    );
                } else {
                    let ep_id = payload[4];
                    if let Some(ep) = self.endpoints.get(&ep_id) {
                        let max_clusters = (MAX_PAYLOAD_LEN - 14) / 2;
                        let in_count = ep.in_clusters.len().min(max_clusters);
                        let out_count = ep.out_clusters.len().min(max_clusters - in_count);
                        let desc_len = 8 + in_count * 2 + out_count * 2;
                        let mut p = [0u8; MAX_PAYLOAD_LEN];
                        p[0..2].copy_from_slice(&self.short_addr.to_le_bytes()); // srcaddr
                        p[2] = ZnpStatus::Success.as_u8(); // status
                        p[3..5].copy_from_slice(&self.short_addr.to_le_bytes()); // nwkaddr
                        p[5] = desc_len as u8; // len
                        p[6] = ep.endpoint;
                        p[7..9].copy_from_slice(&ep.app_prof_id.to_le_bytes());
                        p[9..11].copy_from_slice(&ep.app_device_id.to_le_bytes());
                        p[11] = ep.app_dev_ver;
                        p[12] = in_count as u8;
                        let mut off = 13;
                        for &c in ep.in_clusters.iter().take(in_count) {
                            p[off..off + 2].copy_from_slice(&c.to_le_bytes());
                            off += 2;
                        }
                        p[off] = out_count as u8;
                        off += 1;
                        for &c in ep.out_clusters.iter().take(out_count) {
                            p[off..off + 2].copy_from_slice(&c.to_le_bytes());
                            off += 2;
                        }
                        on_response(MtFrameRef::areq(
                            MtSubsys::Zdo,
                            zdo_cmd::SIMPLE_DESC_RSP,
                            &p[..off],
                        ));
                    } else {
                        let mut p = [0u8; 6];
                        p[0..2].copy_from_slice(&self.short_addr.to_le_bytes());
                        p[2] = if matches!(ep_id, 1..=240 | 242) {
                            0x83 // ZDO_NOT_ACTIVE
                        } else {
                            0x82 // ZDO_INVALID_EP
                        };
                        p[3..5].copy_from_slice(&self.short_addr.to_le_bytes());
                        p[5] = 0;
                        on_response(MtFrameRef::areq(
                            MtSubsys::Zdo,
                            zdo_cmd::SIMPLE_DESC_RSP,
                            &p,
                        ));
                    }
                }
            }
            zdo_cmd::POWER_DESC_REQ => {
                if nwk_addr_of_interest != self.short_addr {
                    emit_zdo_not_found(
                        self.short_addr,
                        nwk_addr_of_interest,
                        zdo_cmd::POWER_DESC_RSP,
                        7,
                        on_response,
                    );
                } else {
                    // SWRA198 §3.12.2.4: [SrcAddr(2), Status(1), NwkAddr(2), PowerDesc(2)]
                    // PowerDesc = 0xC110 (constant mains power, receiver on when idle, full level).
                    let mut p = [0u8; 7];
                    p[0..2].copy_from_slice(&self.short_addr.to_le_bytes());
                    p[2] = ZnpStatus::Success.as_u8();
                    p[3..5].copy_from_slice(&self.short_addr.to_le_bytes());
                    p[5..7].copy_from_slice(&0xC110u16.to_le_bytes());
                    on_response(MtFrameRef::areq(MtSubsys::Zdo, zdo_cmd::POWER_DESC_RSP, &p));
                }
            }
            zdo_cmd::MATCH_DESC_REQ => {
                if nwk_addr_of_interest != self.short_addr && nwk_addr_of_interest < 0xFFF8 {
                    emit_zdo_not_found(
                        self.short_addr,
                        nwk_addr_of_interest,
                        zdo_cmd::MATCH_DESC_RSP,
                        6,
                        on_response,
                    );
                } else {
                    let num_in = usize::from(payload[6]);
                    let out_cnt_off = 7 + num_in * 2;
                    let num_out = usize::from(payload[out_cnt_off]);
                    let total_req_len = out_cnt_off + 1 + num_out * 2;
                    let profile_id = u16::from_le_bytes([payload[4], payload[5]]);
                    let in_bytes = &payload[7..out_cnt_off];
                    let out_bytes = &payload[out_cnt_off + 1..total_req_len];
                    let mut p = [0u8; MAX_PAYLOAD_LEN];
                    p[0..2].copy_from_slice(&self.short_addr.to_le_bytes());
                    p[2] = ZnpStatus::Success.as_u8();
                    p[3..5].copy_from_slice(&self.short_addr.to_le_bytes());
                    let mut count = 0usize;
                    let max_eps = MAX_PAYLOAD_LEN - 6;
                    for ep in self.endpoints.values() {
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
                            p[6 + count] = ep.endpoint;
                            count += 1;
                        }
                    }
                    p[5] = count as u8;
                    on_response(MtFrameRef::areq(
                        MtSubsys::Zdo,
                        zdo_cmd::MATCH_DESC_RSP,
                        &p[..6 + count],
                    ));
                }
            }
            _ => {}
        }
    }
}

#[cold]
#[inline(never)]
fn emit_zdo_not_found(
    src_addr: u16,
    nwk_addr: u16,
    rsp_cmd1: u8,
    len: usize,
    on_response: &mut dyn FnMut(MtFrameRef<'_>),
) {
    let mut p = [0u8; 18];
    p[0..2].copy_from_slice(&src_addr.to_le_bytes());
    p[2] = 0x81; // ZDO_DEVICE_NOT_FOUND
    p[3..5].copy_from_slice(&nwk_addr.to_le_bytes());
    on_response(MtFrameRef::areq(
        MtSubsys::Zdo,
        rsp_cmd1,
        &p[..len.min(p.len())],
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::MtFrame;
    use alloc::vec;

    #[test]
    fn zdo_ext_groups_find_all_count_all_and_remove_all() {
        let mut server = ZnpServer::new(InMemoryNvStore::new(), [0xAA; 8]);

        // Initial count = 0
        let out = server.handle_frame(&MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_COUNT_ALL_GROUPS,
            vec![],
        ));
        assert_eq!(
            ZdoExtCountAllGroupsRsp::decode(&out.responses[0].payload)
                .unwrap()
                .group_count,
            0
        );

        // Add groups across endpoints 1 and 2
        for (ep, gid, name) in [
            (1u8, 0x0001u16, b"g1".as_slice()),
            (1u8, 0x0005u16, b"g5".as_slice()),
            (2u8, 0x0010u16, b"g10".as_slice()),
        ] {
            let out = server.handle_frame(
                &ZdoExtAddGroupReq {
                    endpoint: ep,
                    group_id: gid,
                    group_name: name.to_vec(),
                }
                .to_frame(),
            );
            assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        }

        // Count all groups -> 3
        let out = server.handle_frame(&MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_COUNT_ALL_GROUPS,
            vec![],
        ));
        assert_eq!(out.responses[0].cmd1, zdo_cmd::EXT_COUNT_ALL_GROUPS);
        assert_eq!(
            ZdoExtCountAllGroupsRsp::decode(&out.responses[0].payload)
                .unwrap()
                .group_count,
            3
        );

        // Find all groups on endpoint 1 -> [0x0001, 0x0005]
        let out = server.handle_frame(
            &ZdoExtFindAllGroupsEndpointReq {
                endpoint: 1,
                groups: 0,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].cmd1, zdo_cmd::EXT_FIND_ALL_GROUPS_ENDPOINT);
        let found_ep1 = ZdoExtFindAllGroupsEndpointRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(found_ep1.groups, vec![0x0001, 0x0005]);

        // Also accept 1-byte minimal payload for EXT_FIND_ALL_GROUPS_ENDPOINT
        let out = server.handle_frame(&MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_FIND_ALL_GROUPS_ENDPOINT,
            vec![2],
        ));
        let found_ep2 = ZdoExtFindAllGroupsEndpointRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(found_ep2.groups, vec![0x0010]);

        // Remove all groups on endpoint 1 (endpoint 2 remains)
        let out = server.handle_frame(&ZdoExtRemoveAllGroupsReq { endpoint: 1 }.to_frame());
        assert_eq!(out.responses[0].cmd1, zdo_cmd::EXT_REMOVE_ALL_GROUPS);
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

        // Verify endpoint 1 empty, endpoint 2 intact, total count = 1
        let out = server.handle_frame(
            &ZdoExtFindAllGroupsEndpointReq {
                endpoint: 1,
                groups: 0,
            }
            .to_frame(),
        );
        assert!(
            ZdoExtFindAllGroupsEndpointRsp::decode(&out.responses[0].payload)
                .unwrap()
                .groups
                .is_empty()
        );
        let out = server.handle_frame(&MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_COUNT_ALL_GROUPS,
            vec![],
        ));
        assert_eq!(
            ZdoExtCountAllGroupsRsp::decode(&out.responses[0].payload)
                .unwrap()
                .group_count,
            1
        );

        // Truncated EXT_REMOVE_ALL_GROUPS -> InvalidParam
        let out = server.handle_frame(&MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_REMOVE_ALL_GROUPS,
            vec![],
        ));
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }
}
