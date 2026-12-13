//! AF_* and GP_* MT subsystem handlers for [ZnpServer].

use crate::commands::*;
use crate::frame::{MtCmdType, MtFrameRef, MtSubsys};
use crate::nv::NvStore;

use super::{
    emit_rpc_error, emit_status_srsp, AfEndpoint, AfSendRequestRef, ZnpActionRef, ZnpServer,
};

impl<N: NvStore> ZnpServer<N> {
    #[inline(never)]
    pub(super) fn handle_af_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        on_action: &mut dyn FnMut(ZnpActionRef<'_>),
    ) {
        match frame.cmd1 {
            af_cmd::REGISTER => match AfRegisterReq::decode(frame.payload) {
                Ok(req) => {
                    let status = if req.endpoint == 0 || req.endpoint == 0xFF {
                        ZnpStatus::InvalidParam.as_u8()
                    } else if let alloc::collections::btree_map::Entry::Vacant(e) =
                        self.endpoints.entry(req.endpoint)
                    {
                        e.insert(AfEndpoint {
                            endpoint: req.endpoint,
                            app_prof_id: req.app_prof_id,
                            app_device_id: req.app_device_id,
                            app_dev_ver: req.app_dev_ver,
                            latency_req: req.latency_req,
                            in_clusters: req.in_clusters,
                            out_clusters: req.out_clusters,
                        });
                        ZnpStatus::Success.as_u8()
                    } else {
                        ZnpStatus::DuplicateEntry.as_u8()
                    };
                    emit_status_srsp(MtSubsys::Af, af_cmd::REGISTER, status, on_response);
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::REGISTER,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            af_cmd::DELETE => match AfDeleteReq::decode(frame.payload) {
                Ok(req) => {
                    if self.interpan_endpoint == Some(req.endpoint) {
                        self.interpan_endpoint = None;
                    }
                    self.groups.retain(|(ep, _, _)| *ep != req.endpoint);
                    let status = if self.endpoints.remove(&req.endpoint).is_some() {
                        ZnpStatus::Success.as_u8()
                    } else {
                        ZnpStatus::Failure.as_u8()
                    };
                    emit_status_srsp(MtSubsys::Af, af_cmd::DELETE, status, on_response);
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DELETE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            af_cmd::DATA_REQUEST => match AfDataRequestRef::decode(frame.payload) {
                Ok(req) => {
                    let mut dst_addr = [0u8; 8];
                    dst_addr[0..2].copy_from_slice(&req.dst_addr.to_le_bytes());
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::SendAfData(AfSendRequestRef {
                        dst_addr_mode: if req.dst_addr >= 0xFFF8 { 0x0F } else { 0x02 },
                        dst_addr,
                        dst_endpoint: req.dst_endpoint,
                        dst_pan_id: self.pan_id,
                        src_endpoint: req.src_endpoint,
                        cluster_id: req.cluster_id,
                        trans_id: req.trans_id,
                        options: req.options,
                        radius: req.radius,
                        relay_list: &[],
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
                Ok(req) if matches!(req.dst_addr_mode, 0x00 | 0x01 | 0x02 | 0x03 | 0x0F) => {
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
                        relay_list: &[],
                        data: req.data,
                    }));
                }
                Ok(_) | Err(_) => {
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
                    let mut dst_addr = [0u8; 8];
                    dst_addr[0..2].copy_from_slice(&req.dst_addr.to_le_bytes());
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST_SRC_RTG,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::SendAfData(AfSendRequestRef {
                        dst_addr_mode: if req.dst_addr >= 0xFFF8 { 0x0F } else { 0x02 },
                        dst_addr,
                        dst_endpoint: req.dst_endpoint,
                        dst_pan_id: self.pan_id,
                        src_endpoint: req.src_endpoint,
                        cluster_id: req.cluster_id,
                        trans_id: req.trans_id,
                        options: req.options,
                        radius: req.radius,
                        relay_list: req.relays(),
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
            af_cmd::INTER_PAN_CTL => match AfInterPanCtlReq::decode(frame.payload) {
                Ok(req) => match InterPanCtlCmd::from_u8(req.cmd) {
                    Some(InterPanCtlCmd::Clr) => {
                        self.interpan_channel = None;
                        emit_status_srsp(
                            MtSubsys::Af,
                            af_cmd::INTER_PAN_CTL,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        on_action(ZnpActionRef::InterPanCtl {
                            cmd: InterPanCtlCmd::Clr.as_u8(),
                            channel: None,
                            endpoint: None,
                        });
                    }
                    Some(InterPanCtlCmd::Set)
                        if req.data_len >= 1 && (11..=26).contains(&req.data[0]) =>
                    {
                        let ch = req.data[0];
                        self.interpan_channel = Some(ch);
                        emit_status_srsp(
                            MtSubsys::Af,
                            af_cmd::INTER_PAN_CTL,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        on_action(ZnpActionRef::InterPanCtl {
                            cmd: InterPanCtlCmd::Set.as_u8(),
                            channel: Some(ch),
                            endpoint: None,
                        });
                    }
                    Some(InterPanCtlCmd::Reg)
                        if req.data_len >= 1 && self.endpoints.contains_key(&req.data[0]) =>
                    {
                        let ep = req.data[0];
                        self.interpan_endpoint = Some(ep);
                        emit_status_srsp(
                            MtSubsys::Af,
                            af_cmd::INTER_PAN_CTL,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        on_action(ZnpActionRef::InterPanCtl {
                            cmd: InterPanCtlCmd::Reg.as_u8(),
                            channel: None,
                            endpoint: Some(ep),
                        });
                    }
                    Some(InterPanCtlCmd::Chk) if req.data_len >= 3 => {
                        let pan_id = u16::from_le_bytes([req.data[0], req.data[1]]);
                        let ep = req.data[2];
                        let status = if ep == 0xFE || (pan_id != 0 && pan_id != self.pan_id) {
                            ZnpStatus::Success.as_u8()
                        } else {
                            ZnpStatus::Failure.as_u8()
                        };
                        emit_status_srsp(MtSubsys::Af, af_cmd::INTER_PAN_CTL, status, on_response);
                    }
                    _ => {
                        emit_status_srsp(
                            MtSubsys::Af,
                            af_cmd::INTER_PAN_CTL,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                },
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::INTER_PAN_CTL,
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

    // -----------------------------------------------------------------------
    // GP (Green Power) subsystem
    // -----------------------------------------------------------------------

    #[inline(never)]
    pub(super) fn handle_gp_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
    ) {
        match frame.cmd1 {
            gp_cmd::DATA_REQ => {
                // LL10-4: Match TI Z-Stack `gpTxQueueFull = 1` with `BufferFull` rather than fake `Success`.
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_status_srsp(
                        MtSubsys::Gp,
                        frame.cmd1,
                        ZnpStatus::BufferFull.as_u8(),
                        on_response,
                    );
                }
            }
            gp_cmd::SEC_RSP => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_status_srsp(
                        MtSubsys::Gp,
                        frame.cmd1,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                }
            }
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_rpc_error(rpc_err::COMMAND_ID_NOT_SUPPORTED, frame, on_response);
                }
            }
        }
    }
}
