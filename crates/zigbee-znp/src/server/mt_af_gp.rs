// SPDX-License-Identifier: MIT OR Apache-2.0

//! AF_* and GP_* MT subsystem handlers for [ZnpServer].

use crate::commands::*;
use crate::frame::{MtCmdType, MtFrameRef, MtSubsys};
use crate::nv::NvStore;

use super::{
    emit_rpc_error, emit_status_srsp, AfEndpoint, AfSendRequestRef, InterPanCtlAction,
    ZnpActionRef, ZnpServer, MAX_AF_ENDPOINTS,
};

impl<N: NvStore> ZnpServer<N> {
    #[allow(clippy::too_many_arguments)]
    fn validate_af_send_request(
        &self,
        dst_addr_mode: u8,
        dst_short: u16,
        dst_endpoint: u8,
        dst_pan_id: u16,
        src_endpoint: u8,
        cluster_id: u16,
        options: u8,
    ) -> Result<(), ZnpStatus> {
        const AF_OPT_EN_SECURITY: u8 = 0x40;
        #[cfg(feature = "green-power")]
        const ENDPOINT_GREEN_POWER: u8 = 242;
        #[cfg(feature = "green-power")]
        const CLUSTER_GREEN_POWER: u16 = 0x0021;

        if dst_addr_mode == 0x00 {
            return Err(ZnpStatus::UnsupportedMode);
        }
        if !matches!(dst_addr_mode, 0x01 | 0x02 | 0x03 | 0x0F) {
            return Err(ZnpStatus::InvalidParam);
        }
        let is_interpan = dst_endpoint == 0xFE || (dst_pan_id != 0 && dst_pan_id != self.pan_id);
        if (options & AF_OPT_EN_SECURITY) != 0 {
            // APS security (`AF_OPT_EN_SECURITY = 0x40`) is unicast-only and intra-PAN only.
            // Fail closed synchronously for non-unicast / Inter-PAN / coordinator-self destinations;
            // unicast targets proceed to `ZigbeeHost` to verify per-device TCLK availability.
            let is_unicast = !is_interpan
                && (dst_addr_mode == 0x03
                    || (dst_addr_mode == 0x02 && dst_short != 0x0000 && dst_short < 0xFFF8));
            if !is_unicast {
                return Err(ZnpStatus::ApsSecurityFail);
            }
        }
        if !is_interpan && matches!(dst_addr_mode, 0x02 | 0x0F) {
            if dst_short == 0xFFFE || (0xFFF8..=0xFFFA).contains(&dst_short) {
                return Err(ZnpStatus::InvalidParam);
            }
            if dst_addr_mode == 0x02 && dst_short == 0x0000 {
                let is_zdo = dst_endpoint == 0 || src_endpoint == 0;
                #[cfg(feature = "green-power")]
                let is_green_power = dst_endpoint == ENDPOINT_GREEN_POWER
                    || src_endpoint == ENDPOINT_GREEN_POWER
                    || cluster_id == CLUSTER_GREEN_POWER;
                #[cfg(not(feature = "green-power"))]
                let is_green_power = {
                    let _ = cluster_id;
                    false
                };
                if !is_zdo && !is_green_power {
                    return Err(ZnpStatus::InvalidParam);
                }
            }
        }
        Ok(())
    }

    #[inline(never)]
    pub(super) fn handle_af_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        on_action: &mut dyn FnMut(ZnpActionRef<'_>),
    ) {
        match frame.cmd1 {
            af_cmd::REGISTER => {
                let status = match AfRegisterReq::decode(frame.payload) {
                    Ok(req) => {
                        if !matches!(req.endpoint, 1..=240 | 242) {
                            ZnpStatus::InvalidParam.as_u8()
                        } else if self.endpoints.contains_key(&req.endpoint) {
                            ZnpStatus::DuplicateEntry.as_u8()
                        } else if self.endpoints.len() >= MAX_AF_ENDPOINTS {
                            ZnpStatus::MemError.as_u8()
                        } else {
                            self.endpoints.insert(
                                req.endpoint,
                                AfEndpoint {
                                    endpoint: req.endpoint,
                                    app_prof_id: req.app_prof_id,
                                    app_device_id: req.app_device_id,
                                    app_dev_ver: req.app_dev_ver,
                                    latency_req: req.latency_req,
                                    in_clusters: req.in_clusters,
                                    out_clusters: req.out_clusters,
                                },
                            );
                            ZnpStatus::Success.as_u8()
                        }
                    }
                    Err(_) => ZnpStatus::InvalidParam.as_u8(),
                };
                emit_status_srsp(MtSubsys::Af, af_cmd::REGISTER, status, on_response);
            }
            af_cmd::DELETE => {
                let status = match AfDeleteReq::decode(frame.payload) {
                    Ok(req) => {
                        if self.interpan_endpoint == Some(req.endpoint) {
                            self.interpan_endpoint = None;
                        }
                        self.groups.retain(|(ep, _, _)| *ep != req.endpoint);
                        if self.endpoints.remove(&req.endpoint).is_some() {
                            ZnpStatus::Success.as_u8()
                        } else {
                            ZnpStatus::Failure.as_u8()
                        }
                    }
                    Err(_) => ZnpStatus::InvalidParam.as_u8(),
                };
                emit_status_srsp(MtSubsys::Af, af_cmd::DELETE, status, on_response);
            }
            af_cmd::DATA_REQUEST => match AfDataRequestRef::decode(frame.payload) {
                Ok(req) => {
                    let dst_addr_mode = if req.dst_addr >= 0xFFF8 { 0x0F } else { 0x02 };
                    if let Err(st) = self.validate_af_send_request(
                        dst_addr_mode,
                        req.dst_addr,
                        req.dst_endpoint,
                        self.pan_id,
                        req.src_endpoint,
                        req.cluster_id,
                        req.options,
                    ) {
                        emit_status_srsp(
                            MtSubsys::Af,
                            af_cmd::DATA_REQUEST,
                            st.as_u8(),
                            on_response,
                        );
                        return;
                    }
                    let mut dst_addr = [0u8; 8];
                    dst_addr[0..2].copy_from_slice(&req.dst_addr.to_le_bytes());
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::SendAfData(AfSendRequestRef {
                        dst_addr_mode,
                        dst_addr,
                        dst_endpoint: req.dst_endpoint,
                        dst_pan_id: self.pan_id,
                        src_endpoint: req.src_endpoint,
                        cluster_id: req.cluster_id,
                        trans_id: req.trans_id,
                        options: req.options,
                        radius: req.radius,
                        relay_list: None,
                        data: req.data,
                    }));
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            af_cmd::DATA_REQUEST_EXT => match AfDataRequestExtRef::decode(frame.payload) {
                Ok(req) => {
                    let dst_short = u16::from_le_bytes([req.dst_addr[0], req.dst_addr[1]]);
                    if let Err(st) = self.validate_af_send_request(
                        req.dst_addr_mode,
                        dst_short,
                        req.dst_endpoint,
                        req.dst_pan_id,
                        req.src_endpoint,
                        req.cluster_id,
                        req.options,
                    ) {
                        emit_status_srsp(
                            MtSubsys::Af,
                            af_cmd::DATA_REQUEST_EXT,
                            st.as_u8(),
                            on_response,
                        );
                        return;
                    }
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST_EXT,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::SendAfData(AfSendRequestRef {
                        dst_addr_mode: req.dst_addr_mode,
                        dst_addr: req.dst_addr,
                        dst_endpoint: req.dst_endpoint,
                        dst_pan_id: req.dst_pan_id,
                        src_endpoint: req.src_endpoint,
                        cluster_id: req.cluster_id,
                        trans_id: req.trans_id,
                        options: req.options,
                        radius: req.radius,
                        relay_list: None,
                        data: req.data,
                    }));
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST_EXT,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            af_cmd::DATA_REQUEST_SRC_RTG => match AfDataRequestSrcRtgRef::decode(frame.payload) {
                Ok(req) if req.relays().len() <= 12 => {
                    let dst_addr_mode = if req.dst_addr >= 0xFFF8 { 0x0F } else { 0x02 };
                    if let Err(st) = self.validate_af_send_request(
                        dst_addr_mode,
                        req.dst_addr,
                        req.dst_endpoint,
                        self.pan_id,
                        req.src_endpoint,
                        req.cluster_id,
                        req.options,
                    ) {
                        emit_status_srsp(
                            MtSubsys::Af,
                            af_cmd::DATA_REQUEST_SRC_RTG,
                            st.as_u8(),
                            on_response,
                        );
                        return;
                    }
                    let mut dst_addr = [0u8; 8];
                    dst_addr[0..2].copy_from_slice(&req.dst_addr.to_le_bytes());
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST_SRC_RTG,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::SendAfData(AfSendRequestRef {
                        dst_addr_mode,
                        dst_addr,
                        dst_endpoint: req.dst_endpoint,
                        dst_pan_id: self.pan_id,
                        src_endpoint: req.src_endpoint,
                        cluster_id: req.cluster_id,
                        trans_id: req.trans_id,
                        options: req.options,
                        radius: req.radius,
                        relay_list: Some(req.relays()),
                        data: req.data,
                    }));
                }
                Ok(_) | Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST_SRC_RTG,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            af_cmd::INTER_PAN_CTL => {
                let (status, action) = match AfInterPanCtlReq::decode(frame.payload) {
                    Ok(req) => match InterPanCtlCmd::from_u8(req.cmd) {
                        Some(InterPanCtlCmd::Clr) => {
                            self.interpan_channel = None;
                            (ZnpStatus::Success.as_u8(), Some(InterPanCtlAction::Clr))
                        }
                        Some(InterPanCtlCmd::Set)
                            if req.data_len >= 1 && (11..=26).contains(&req.data[0]) =>
                        {
                            let ch = req.data[0];
                            self.interpan_channel = Some(ch);
                            (
                                ZnpStatus::Success.as_u8(),
                                Some(InterPanCtlAction::Set { channel: ch }),
                            )
                        }
                        Some(InterPanCtlCmd::Reg)
                            if req.data_len >= 1 && self.endpoints.contains_key(&req.data[0]) =>
                        {
                            let ep = req.data[0];
                            self.interpan_endpoint = Some(ep);
                            (
                                ZnpStatus::Success.as_u8(),
                                Some(InterPanCtlAction::Reg { endpoint: ep }),
                            )
                        }
                        Some(InterPanCtlCmd::Chk) if req.data_len >= 3 => {
                            let pan_id = u16::from_le_bytes([req.data[0], req.data[1]]);
                            let ep = req.data[2];
                            let st = if ep == 0xFE || (pan_id != 0 && pan_id != self.pan_id) {
                                ZnpStatus::Success.as_u8()
                            } else {
                                ZnpStatus::Failure.as_u8()
                            };
                            (st, None)
                        }
                        _ => (ZnpStatus::InvalidParam.as_u8(), None),
                    },
                    Err(_) => (ZnpStatus::InvalidParam.as_u8(), None),
                };
                emit_status_srsp(MtSubsys::Af, af_cmd::INTER_PAN_CTL, status, on_response);
                if let Some(act) = action {
                    on_action(ZnpActionRef::InterPanCtl(act));
                }
            }
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_rpc_error(rpc_err::COMMAND_ID_NOT_SUPPORTED, frame, on_response);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // GP (Green Power) subsystem
    // -----------------------------------------------------------------------

    #[inline(never)]
    pub(super) fn handle_gp_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
    ) {
        if frame.cmd_type != MtCmdType::Sreq {
            return;
        }
        #[cfg(feature = "green-power")]
        match frame.cmd1 {
            gp_cmd::DATA_REQ => {
                // Match TI Z-Stack `gpTxQueueFull = 1` with `BufferFull` rather than fake `Success`,
                // while rejecting truncated `GP_DATA_REQ` payloads (< 23 B fixed header).
                let status = if frame.payload.len() < 23 {
                    ZnpStatus::InvalidParam.as_u8()
                } else {
                    ZnpStatus::BufferFull.as_u8()
                };
                emit_status_srsp(MtSubsys::Gp, frame.cmd1, status, on_response);
            }
            gp_cmd::SEC_RSP => {
                // Reject truncated `GP_SEC_RSP` payloads (< 34 B up through the 16-byte key).
                let status = if frame.payload.len() < 34 {
                    ZnpStatus::InvalidParam.as_u8()
                } else {
                    ZnpStatus::Success.as_u8()
                };
                emit_status_srsp(MtSubsys::Gp, frame.cmd1, status, on_response);
            }
            _ => emit_rpc_error(rpc_err::COMMAND_ID_NOT_SUPPORTED, frame, on_response),
        }
        #[cfg(not(feature = "green-power"))]
        {
            emit_rpc_error(rpc_err::SUBSYSTEM_NOT_SUPPORTED, frame, on_response);
        }
    }
}
