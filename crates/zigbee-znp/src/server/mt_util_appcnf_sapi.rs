//! UTIL_*, APP_CNF_*, and SAPI_* MT subsystem handlers for [ZnpServer].

use zeroize::Zeroizing;

use crate::commands::*;
use crate::frame::{MtCmdType, MtFrameRef, MtSubsys, MAX_PAYLOAD_LEN};
use crate::nv::*;

use super::nv_engine::fill_nv_default;
use super::{
    emit_rpc_error, emit_status_srsp, first_channel_from_mask, AssocDeviceTelemetry, ZnpActionRef,
    ZnpServer, DEFAULT_SECURITY_LEVEL, MAX_ASSOC_DEVICES,
};

impl<N: NvStore> ZnpServer<N> {
    #[inline(never)]
    pub(super) fn handle_util_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        lookup_short: &dyn Fn(u64) -> Option<u16>,
        lookup_assoc: &dyn Fn(u16) -> Option<AssocDeviceTelemetry>,
    ) {
        match frame.cmd1 {
            util_cmd::GET_DEVICE_INFO => {
                let _ = self.reconcile_extaddr();
                let count = self.assoc_devices.len().min(MAX_ASSOC_DEVICES);
                let mut buf = [0u8; MAX_PAYLOAD_LEN];
                buf[0] = ZnpStatus::Success.as_u8();
                buf[1..9].copy_from_slice(&self.ieee_addr);
                buf[9..11].copy_from_slice(&self.short_addr.to_le_bytes());
                buf[11] = 0x07; // Coordinator | Router | EndDevice capable
                buf[12] = self.device_state.as_u8();
                buf[13] = count as u8;
                let mut off = 14;
                for &dev in self.assoc_devices.iter().take(count) {
                    buf[off..off + 2].copy_from_slice(&dev.to_le_bytes());
                    off += 2;
                }
                on_response(MtFrameRef::srsp(
                    MtSubsys::Util,
                    util_cmd::GET_DEVICE_INFO,
                    &buf[..off],
                ));
            }
            util_cmd::GET_NV_INFO => {
                let _ = self.reconcile_extaddr();
                let _ = self.reconcile_nwk_cfg();
                let mut sec_buf = [0u8; 1];
                let security_level = match self.nv.get_into(
                    NV_SYS_ID_OSAL,
                    NV_SECURITY_LEVEL,
                    NV_OSAL_SUB_ID,
                    &mut sec_buf,
                ) {
                    Some(n) if n >= 1 => sec_buf[0],
                    _ => DEFAULT_SECURITY_LEVEL,
                };
                let mut payload = Zeroizing::new([0u8; 32]);
                payload[0] = ZnpStatus::Success.as_u8();
                payload[1..9].copy_from_slice(&self.ieee_addr);
                payload[9..13].copy_from_slice(&self.primary_channel_mask.to_le_bytes());
                payload[13..15].copy_from_slice(&self.pan_id.to_le_bytes());
                payload[15] = security_level;
                if self.nv.get_into(
                    NV_SYS_ID_OSAL,
                    NV_PRECFGKEY,
                    NV_OSAL_SUB_ID,
                    &mut payload[16..32],
                ) != Some(16)
                {
                    payload[0] |= 1 << 4;
                    payload[16..32].fill(0xFF);
                }
                on_response(MtFrameRef::srsp(
                    MtSubsys::Util,
                    util_cmd::GET_NV_INFO,
                    &payload[..],
                ));
            }
            util_cmd::LED_CONTROL => match UtilLedControlReq::decode(frame.payload) {
                Ok(_) => {
                    emit_status_srsp(
                        MtSubsys::Util,
                        util_cmd::LED_CONTROL,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Util,
                        util_cmd::LED_CONTROL,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            util_cmd::ASSOC_FIND_DEVICE => match UtilAssocFindDeviceReq::decode(frame.payload) {
                Ok(req) => {
                    let idx = usize::from(req.number);
                    let rsp = if let Some(&short_addr) = self.assoc_devices.get(idx) {
                        let tel = lookup_assoc(short_addr).unwrap_or_default();
                        UtilAssocFindDeviceRsp {
                            short_addr,
                            addr_idx: idx as u16,
                            node_relation: self
                                .assoc_relations
                                .get(&short_addr)
                                .copied()
                                .unwrap_or(0x02),
                            age: tel.age,
                            tx_cost: tel.tx_cost,
                            rx_lqi: tel.rx_lqi,
                            in_key_seq_num: tel.in_key_seq_num,
                            in_frm_cntr: tel.in_frm_cntr,
                            device_timeout: tel.device_timeout,
                            timeout_counter: tel.timeout_counter,
                            keepalive_rcv: tel.keepalive_rcv,
                            ..UtilAssocFindDeviceRsp::not_found()
                        }
                    } else {
                        UtilAssocFindDeviceRsp::not_found()
                    };
                    let payload = rsp.to_payload();
                    on_response(MtFrameRef::srsp(
                        MtSubsys::Util,
                        util_cmd::ASSOC_FIND_DEVICE,
                        &payload,
                    ));
                }
                Err(_) => {
                    let payload = UtilAssocFindDeviceRsp::not_found().to_payload();
                    on_response(MtFrameRef::srsp(
                        MtSubsys::Util,
                        util_cmd::ASSOC_FIND_DEVICE,
                        &payload,
                    ));
                }
            },
            util_cmd::ASSOC_GET_WITH_ADDRESS => {
                // Request payload: extaddr(8 LE) + nwkaddr(2 LE) = 10 bytes.
                // Response payload: 28-byte associated_devices_t struct (same layout as ASSOC_FIND_DEVICE).
                let rsp = if frame.payload.len() >= 10 {
                    let mut ext = [0u8; 8];
                    ext.copy_from_slice(&frame.payload[0..8]);
                    let req_nwk = u16::from_le_bytes([frame.payload[8], frame.payload[9]]);
                    let fallback_nwk =
                        (req_nwk != 0x0000 && req_nwk != 0xFFFE && req_nwk != 0xFFFF)
                            .then_some(req_nwk);
                    let short = if ext != [0u8; 8] {
                        let ext_u64 = u64::from_le_bytes(ext);
                        self.addr_mgr
                            .get(&ext_u64)
                            .copied()
                            .or_else(|| lookup_short(ext_u64))
                            .or(fallback_nwk)
                    } else {
                        fallback_nwk
                    };
                    if let Some(s) = short {
                        if let Some(idx) = self.assoc_devices.iter().position(|&a| a == s) {
                            let tel = lookup_assoc(s).unwrap_or_default();
                            UtilAssocFindDeviceRsp {
                                short_addr: s,
                                addr_idx: u16::try_from(idx).unwrap_or(u16::MAX),
                                node_relation: self
                                    .assoc_relations
                                    .get(&s)
                                    .copied()
                                    .unwrap_or(0x02),
                                age: tel.age,
                                tx_cost: tel.tx_cost,
                                rx_lqi: tel.rx_lqi,
                                in_key_seq_num: tel.in_key_seq_num,
                                in_frm_cntr: tel.in_frm_cntr,
                                device_timeout: tel.device_timeout,
                                timeout_counter: tel.timeout_counter,
                                keepalive_rcv: tel.keepalive_rcv,
                                ..UtilAssocFindDeviceRsp::not_found()
                            }
                        } else {
                            UtilAssocFindDeviceRsp::not_found()
                        }
                    } else {
                        UtilAssocFindDeviceRsp::not_found()
                    }
                } else {
                    UtilAssocFindDeviceRsp::not_found()
                };
                let payload = rsp.to_payload();
                on_response(MtFrameRef::srsp(
                    MtSubsys::Util,
                    util_cmd::ASSOC_GET_WITH_ADDRESS,
                    &payload,
                ));
            }
            util_cmd::ADDRMGR_EXT_ADDR_LOOKUP => {
                let _ = self.reconcile_extaddr();
                match UtilAddrMgrExtAddrLookupReq::decode(frame.payload) {
                    Ok(req) => {
                        let short = if req.ext_addr == self.ieee_addr {
                            self.short_addr
                        } else {
                            let ext_u64 = u64::from_le_bytes(req.ext_addr);
                            self.addr_mgr
                                .get(&ext_u64)
                                .copied()
                                .or_else(|| lookup_short(ext_u64))
                                .unwrap_or(0xFFFE)
                        };
                        let bytes = short.to_le_bytes();
                        on_response(MtFrameRef::srsp(
                            MtSubsys::Util,
                            util_cmd::ADDRMGR_EXT_ADDR_LOOKUP,
                            &bytes,
                        ));
                    }
                    Err(_) => {
                        let bytes = 0xFFFEu16.to_le_bytes();
                        on_response(MtFrameRef::srsp(
                            MtSubsys::Util,
                            util_cmd::ADDRMGR_EXT_ADDR_LOOKUP,
                            &bytes,
                        ));
                    }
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
    // APP_CNF subsystem
    // -----------------------------------------------------------------------

    #[inline(never)]
    pub(super) fn handle_app_cnf_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        on_action: &mut dyn FnMut(ZnpActionRef<'_>),
    ) {
        match frame.cmd1 {
            app_cnf_cmd::BDB_SET_CHANNEL => match AppCnfBdbSetChannelReq::decode(frame.payload) {
                Ok(req) => {
                    let status = if req.is_primary {
                        if self.set_osal_if_changed(NV_CHANLIST, &req.channel_mask.to_le_bytes()) {
                            self.primary_channel_mask = req.channel_mask;
                            if let Some(ch) = first_channel_from_mask(req.channel_mask) {
                                self.channel = ch;
                            }
                            ZnpStatus::Success
                        } else {
                            ZnpStatus::NvOperFailed
                        }
                    } else {
                        self.secondary_channel_mask = req.channel_mask;
                        ZnpStatus::Success
                    };
                    emit_status_srsp(
                        MtSubsys::AppCnf,
                        app_cnf_cmd::BDB_SET_CHANNEL,
                        status.as_u8(),
                        on_response,
                    );
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::AppCnf,
                        app_cnf_cmd::BDB_SET_CHANNEL,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            app_cnf_cmd::BDB_START_COMMISSIONING => {
                match AppCnfBdbStartCommissioningReq::decode(frame.payload) {
                    Ok(req) => {
                        let form = (req.mode & bdb_mode::NETWORK_FORMATION) != 0
                            || req.mode == bdb_mode::INITIALIZATION;
                        if form {
                            self.device_state = ZdoDeviceState::CoordStarting;
                        }
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_START_COMMISSIONING,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        if form {
                            let _ = self.reconcile_nwk_cfg();
                            on_action(self.build_form_network_action_ref());
                        }
                        if (req.mode & bdb_mode::NETWORK_STEERING) != 0 {
                            on_action(ZnpActionRef::StartNetworkSteering);
                        }
                    }
                    Err(_) => {
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_START_COMMISSIONING,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                }
            }
            app_cnf_cmd::BDB_ADD_INSTALLCODE => {
                if frame.payload.len() >= 10 {
                    let format = frame.payload[0];
                    let mut ieee_addr = [0u8; 8];
                    ieee_addr.copy_from_slice(&frame.payload[1..9]);
                    let code = &frame.payload[9..];
                    let valid = (format == 0x01 && matches!(code.len(), 8 | 10 | 14 | 18) && {
                        let (body, crc_bytes) = code.split_at(code.len() - 2);
                        let expected_crc = u16::from_le_bytes([crc_bytes[0], crc_bytes[1]]);
                        zigbee_install_code_crc16(body) == expected_crc
                    }) || (format == 0x02 && code.len() == 16);
                    if valid {
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_ADD_INSTALLCODE,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        on_action(ZnpActionRef::AddInstallCode {
                            format,
                            ieee_addr,
                            code,
                        });
                    } else {
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_ADD_INSTALLCODE,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                } else {
                    emit_status_srsp(
                        MtSubsys::AppCnf,
                        app_cnf_cmd::BDB_ADD_INSTALLCODE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            }
            app_cnf_cmd::BDB_SET_JOIN_USES_INSTALL_CODE_KEY => {
                match AppCnfBdbSetJoinUsesInstallCodeKeyReq::decode(frame.payload) {
                    Ok(req) => {
                        self.join_uses_install_code_key = req.join_uses_install_code_key;
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_SET_JOIN_USES_INSTALL_CODE_KEY,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        on_action(ZnpActionRef::SetJoinUsesInstallCodeKey(
                            req.join_uses_install_code_key,
                        ));
                    }
                    Err(_) => {
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_SET_JOIN_USES_INSTALL_CODE_KEY,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                }
            }
            app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE => {
                match AppCnfBdbSetTcRequireKeyExchangeReq::decode(frame.payload) {
                    Ok(req) => {
                        self.tc_require_key_exchange = req.require_key_exchange;
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        on_action(ZnpActionRef::SetTcRequireKeyExchange(
                            req.require_key_exchange,
                        ));
                    }
                    Err(_) => {
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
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
    // SAPI subsystem
    // -----------------------------------------------------------------------

    #[inline(never)]
    pub(super) fn handle_sapi_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
    ) {
        match frame.cmd1 {
            sapi_cmd::READ_CONFIGURATION => match SapiReadConfigurationReq::decode(frame.payload) {
                Ok(req) => {
                    let id = u16::from(req.config_id);
                    let mut buf = Zeroizing::new([0u8; MAX_PAYLOAD_LEN]);
                    let fetched = self
                        .nv
                        .get_into(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID, &mut buf[3..])
                        .or_else(|| {
                            if !matches!(
                                self.nv.try_len(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID),
                                Ok(None)
                            ) {
                                return None;
                            }
                            self.nv_default_len_active(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID)?;
                            fill_nv_default(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID, &mut buf[3..])
                        });
                    match fetched {
                        Some(full_len) => {
                            let take = full_len.min(MAX_PAYLOAD_LEN - 3);
                            buf[0] = ZnpStatus::Success.as_u8();
                            buf[1] = req.config_id;
                            buf[2] = take as u8;
                            on_response(MtFrameRef::srsp(
                                MtSubsys::Sapi,
                                sapi_cmd::READ_CONFIGURATION,
                                &buf[..3 + take],
                            ));
                        }
                        None => {
                            let err_buf = [ZnpStatus::NvOperFailed.as_u8(), req.config_id, 0];
                            on_response(MtFrameRef::srsp(
                                MtSubsys::Sapi,
                                sapi_cmd::READ_CONFIGURATION,
                                &err_buf,
                            ));
                        }
                    }
                }
                Err(_) => {
                    let err_buf = [ZnpStatus::InvalidParam.as_u8(), 0, 0];
                    on_response(MtFrameRef::srsp(
                        MtSubsys::Sapi,
                        sapi_cmd::READ_CONFIGURATION,
                        &err_buf,
                    ));
                }
            },
            sapi_cmd::WRITE_CONFIGURATION => {
                if frame.payload.len() >= 2 {
                    let config_id = frame.payload[0];
                    let len = usize::from(frame.payload[1]);
                    if let Some(value) = frame.payload.get(2..2 + len) {
                        let id = u16::from(config_id);
                        let status = if self.set_osal_if_changed(id, value) {
                            self.sync_from_osal_nv(id, value);
                            ZnpStatus::Success.as_u8()
                        } else {
                            ZnpStatus::NvOperFailed.as_u8()
                        };
                        emit_status_srsp(
                            MtSubsys::Sapi,
                            sapi_cmd::WRITE_CONFIGURATION,
                            status,
                            on_response,
                        );
                    } else {
                        emit_status_srsp(
                            MtSubsys::Sapi,
                            sapi_cmd::WRITE_CONFIGURATION,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                } else {
                    emit_status_srsp(
                        MtSubsys::Sapi,
                        sapi_cmd::WRITE_CONFIGURATION,
                        ZnpStatus::InvalidParam.as_u8(),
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

/// Zigbee 3.0 BDB (`13-0402` §10.1.1) install code CRC-16-X25
/// (reflected polynomial `0x8408`, init `0xFFFF`, final XOR `0xFFFF`).
fn zigbee_install_code_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            if (crc & 0x0001) != 0 {
                crc = (crc >> 1) ^ 0x8408;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}
