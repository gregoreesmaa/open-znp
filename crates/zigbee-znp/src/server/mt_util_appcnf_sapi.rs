// SPDX-License-Identifier: MIT OR Apache-2.0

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
        on_action: &mut dyn FnMut(ZnpActionRef<'_>),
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
                let mut sec_buf = [0u8; 2];
                let security_level = match self.nv.get_into(
                    NV_SYS_ID_OSAL,
                    NV_SECURITY_LEVEL,
                    NV_OSAL_SUB_ID,
                    &mut sec_buf,
                ) {
                    Some(n) if n >= 1 => sec_buf[0],
                    _ => DEFAULT_SECURITY_LEVEL,
                };
                let mut payload = Zeroizing::new([0u8; 33]);
                payload[0] = ZnpStatus::Success.as_u8();
                payload[1..9].copy_from_slice(&self.ieee_addr);
                payload[9..13].copy_from_slice(&self.primary_channel_mask.to_le_bytes());
                payload[13..15].copy_from_slice(&self.pan_id.to_le_bytes());
                payload[15] = security_level;
                if self.nv.get_into(
                    NV_SYS_ID_OSAL,
                    NV_PRECFGKEY,
                    NV_OSAL_SUB_ID,
                    &mut payload[16..33],
                ) != Some(16)
                {
                    payload[0] |= 1 << 4;
                    payload[16..32].fill(0xFF);
                }
                on_response(MtFrameRef::srsp(
                    MtSubsys::Util,
                    util_cmd::GET_NV_INFO,
                    &payload[..32],
                ));
            }
            util_cmd::LED_CONTROL => {
                let status = if UtilLedControlReq::decode(frame.payload).is_ok() {
                    ZnpStatus::Success.as_u8()
                } else {
                    ZnpStatus::InvalidParam.as_u8()
                };
                emit_status_srsp(MtSubsys::Util, util_cmd::LED_CONTROL, status, on_response);
            }
            util_cmd::ASSOC_COUNT => {
                let count = match UtilAssocCountReq::decode(frame.payload) {
                    Ok(req) => self
                        .assoc_devices
                        .iter()
                        .filter(|&&short_addr| {
                            let rel = self.assoc_relation_get(short_addr).unwrap_or(0x02);
                            rel >= req.start_relation && rel <= req.end_relation
                        })
                        .count()
                        .min(u16::MAX as usize) as u16,
                    Err(_) => 0,
                };
                let bytes = count.to_le_bytes();
                on_response(MtFrameRef::srsp(
                    MtSubsys::Util,
                    util_cmd::ASSOC_COUNT,
                    &bytes,
                ));
            }
            util_cmd::ASSOC_FIND_DEVICE => {
                let rsp = UtilAssocFindDeviceReq::decode(frame.payload)
                    .ok()
                    .and_then(|req| {
                        let idx = usize::from(req.number);
                        self.assoc_devices.get(idx).map(|&short_addr| {
                            self.build_assoc_device_rsp(short_addr, idx as u16, lookup_assoc)
                        })
                    })
                    .unwrap_or_else(UtilAssocFindDeviceRsp::not_found);
                let payload = rsp.to_payload();
                on_response(MtFrameRef::srsp(
                    MtSubsys::Util,
                    util_cmd::ASSOC_FIND_DEVICE,
                    &payload,
                ));
            }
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
                        self.addr_mgr_get(ext_u64).or_else(|| lookup_short(ext_u64))
                    } else {
                        fallback_nwk
                    };
                    if let Some(s) = short {
                        if let Some(idx) = self.assoc_devices.iter().position(|&a| a == s) {
                            self.build_assoc_device_rsp(
                                s,
                                u16::try_from(idx).unwrap_or(u16::MAX),
                                lookup_assoc,
                            )
                        } else {
                            UtilAssocFindDeviceRsp::not_found()
                        }
                    } else {
                        UtilAssocFindDeviceRsp::not_found()
                    }
                } else {
                    UtilAssocFindDeviceRsp::not_found()
                };
                let payload = rsp.to_assoc_get_with_address_payload();
                on_response(MtFrameRef::srsp(
                    MtSubsys::Util,
                    util_cmd::ASSOC_GET_WITH_ADDRESS,
                    &payload,
                ));
            }
            util_cmd::ADDRMGR_EXT_ADDR_LOOKUP => {
                let _ = self.reconcile_extaddr();
                let short = match UtilAddrMgrExtAddrLookupReq::decode(frame.payload) {
                    Ok(req) if req.ext_addr == self.ieee_addr => self.short_addr,
                    Ok(req) => {
                        let ext_u64 = u64::from_le_bytes(req.ext_addr);
                        self.addr_mgr_get(ext_u64)
                            .or_else(|| lookup_short(ext_u64))
                            .unwrap_or(0xFFFE)
                    }
                    Err(_) => 0xFFFE,
                };
                let bytes = short.to_le_bytes();
                on_response(MtFrameRef::srsp(
                    MtSubsys::Util,
                    util_cmd::ADDRMGR_EXT_ADDR_LOOKUP,
                    &bytes,
                ));
            }
            util_cmd::ASSOC_REMOVE => {
                // Request: extAddr(8 LE). Response: status(1).
                let parsed = if frame.payload.len() >= 8 {
                    let mut ext = [0u8; 8];
                    ext.copy_from_slice(&frame.payload[0..8]);
                    let ext_u64 = u64::from_le_bytes(ext);
                    (ext_u64 != 0 && ext_u64 != u64::MAX).then_some((ext, ext_u64))
                } else {
                    None
                };
                if let Some((ext, ext_u64)) = parsed {
                    if let Some(short) =
                        self.addr_mgr_get(ext_u64).or_else(|| lookup_short(ext_u64))
                    {
                        self.remove_assoc_short_addr(short);
                    }
                    self.addr_mgr.retain(|&(k, _)| k != ext_u64);
                    emit_status_srsp(
                        MtSubsys::Util,
                        util_cmd::ASSOC_REMOVE,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::AssocRemove { ext_addr: ext });
                } else {
                    emit_status_srsp(
                        MtSubsys::Util,
                        util_cmd::ASSOC_REMOVE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            }
            util_cmd::ASSOC_ADD => {
                // Request: shortAddr(2 LE) + extAddr(8 LE) + nodeRelation(1) = 11 bytes.
                let parsed = if frame.payload.len() >= 11 {
                    let short_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                    let mut ext = [0u8; 8];
                    ext.copy_from_slice(&frame.payload[2..10]);
                    let ext_u64 = u64::from_le_bytes(ext);
                    let node_relation = frame.payload[10];
                    (short_addr != 0x0000
                        && short_addr < 0xFFF8
                        && ext_u64 != 0
                        && ext_u64 != u64::MAX)
                        .then_some((short_addr, ext, node_relation))
                } else {
                    None
                };
                if let Some((short_addr, ext, node_relation)) = parsed {
                    self.register_device_addr(ext, short_addr);
                    self.set_assoc_node_relation(short_addr, node_relation);
                    emit_status_srsp(
                        MtSubsys::Util,
                        util_cmd::ASSOC_ADD,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::AssocAdd {
                        short_addr,
                        ext_addr: ext,
                        node_relation,
                    });
                } else {
                    emit_status_srsp(
                        MtSubsys::Util,
                        util_cmd::ASSOC_ADD,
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

    fn build_assoc_device_rsp(
        &self,
        short_addr: u16,
        addr_idx: u16,
        lookup_assoc: &dyn Fn(u16) -> Option<AssocDeviceTelemetry>,
    ) -> UtilAssocFindDeviceRsp {
        let tel = lookup_assoc(short_addr).unwrap_or_default();
        UtilAssocFindDeviceRsp {
            short_addr,
            addr_idx,
            node_relation: self.assoc_relation_get(short_addr).unwrap_or(0x02),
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
            app_cnf_cmd::BDB_SET_CHANNEL => {
                const VALID_24GHZ_MASK: u32 = 0x07FF_F800; // channels 11..=26
                let status = match AppCnfBdbSetChannelReq::decode(frame.payload) {
                    Ok(req) if (req.channel_mask & !VALID_24GHZ_MASK) != 0 => {
                        ZnpStatus::InvalidParam
                    }
                    Ok(req) => {
                        if req.is_primary {
                            if self
                                .set_osal_if_changed(NV_CHANLIST, &req.channel_mask.to_le_bytes())
                            {
                                self.primary_channel_mask = req.channel_mask;
                                let current_in_mask = (11..=26).contains(&self.channel)
                                    && (req.channel_mask & (1u32 << self.channel)) != 0;
                                if !current_in_mask {
                                    if let Some(ch) = first_channel_from_mask(req.channel_mask)
                                        .or_else(|| {
                                            first_channel_from_mask(self.secondary_channel_mask)
                                        })
                                    {
                                        self.channel = ch;
                                    }
                                }
                                ZnpStatus::Success
                            } else {
                                ZnpStatus::NvOperFailed
                            }
                        } else {
                            self.secondary_channel_mask = req.channel_mask;
                            if self.primary_channel_mask == 0 {
                                let current_in_mask = (11..=26).contains(&self.channel)
                                    && (req.channel_mask & (1u32 << self.channel)) != 0;
                                if !current_in_mask {
                                    if let Some(ch) = first_channel_from_mask(req.channel_mask) {
                                        self.channel = ch;
                                    }
                                }
                            }
                            ZnpStatus::Success
                        }
                    }
                    Err(_) => ZnpStatus::InvalidParam,
                };
                emit_status_srsp(
                    MtSubsys::AppCnf,
                    app_cnf_cmd::BDB_SET_CHANNEL,
                    status.as_u8(),
                    on_response,
                );
            }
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
                        if (req.mode & bdb_mode::TOUCHLINK) != 0 {
                            let notif = [ZnpStatus::Failure.as_u8(), bdb_notif_mode::TOUCHLINK, 0];
                            on_response(MtFrameRef::areq(
                                MtSubsys::AppCnf,
                                app_cnf_cmd::BDB_COMMISSIONING_NOTIFICATION,
                                &notif,
                            ));
                        }
                        if (req.mode & bdb_mode::FINDING_AND_BINDING) != 0 {
                            let notif = [
                                ZnpStatus::Failure.as_u8(),
                                bdb_notif_mode::FINDING_BINDING,
                                0,
                            ];
                            on_response(MtFrameRef::areq(
                                MtSubsys::AppCnf,
                                app_cnf_cmd::BDB_COMMISSIONING_NOTIFICATION,
                                &notif,
                            ));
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
                let parsed = if frame.payload.len() >= 10 {
                    let format = frame.payload[0];
                    let mut ieee_addr = [0u8; 8];
                    ieee_addr.copy_from_slice(&frame.payload[1..9]);
                    let ieee_u64 = u64::from_le_bytes(ieee_addr);
                    let code = &frame.payload[9..];
                    let ieee_ok =
                        ieee_u64 != 0 && ieee_u64 != u64::MAX && ieee_addr != self.ieee_addr;
                    let valid = ieee_ok
                        && ((format == 0x01 && matches!(code.len(), 8 | 10 | 14 | 18) && {
                            let (body, crc_bytes) = code.split_at(code.len() - 2);
                            let expected_crc = u16::from_le_bytes([crc_bytes[0], crc_bytes[1]]);
                            zigbee_install_code_crc16(body) == expected_crc
                        }) || (format == 0x02 && code.len() == 16 && code != [0u8; 16]));
                    valid.then_some((format, ieee_addr, code))
                } else {
                    None
                };
                let status = if parsed.is_some() {
                    ZnpStatus::Success.as_u8()
                } else {
                    ZnpStatus::InvalidParam.as_u8()
                };
                emit_status_srsp(
                    MtSubsys::AppCnf,
                    app_cnf_cmd::BDB_ADD_INSTALLCODE,
                    status,
                    on_response,
                );
                if let Some((format, ieee_addr, code)) = parsed {
                    on_action(ZnpActionRef::AddInstallCode {
                        format,
                        ieee_addr,
                        code,
                    });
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
            app_cnf_cmd::SET_ALLOWREJOIN_TC_POLICY => {
                match AppCnfSetAllowRejoinTcPolicyReq::decode(frame.payload) {
                    Ok(req) => {
                        self.allow_rejoin_tc_policy = Some(req.allow_rejoin);
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::SET_ALLOWREJOIN_TC_POLICY,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        on_action(ZnpActionRef::SetAllowRejoinTcPolicy(req.allow_rejoin));
                    }
                    Err(_) => {
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::SET_ALLOWREJOIN_TC_POLICY,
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
                            self.nv_default_len_active(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID)?;
                            if !matches!(
                                self.nv.try_len(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID),
                                Ok(None)
                            ) {
                                return None;
                            }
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
                let status = if frame.payload.len() >= 2 {
                    let config_id = frame.payload[0];
                    let len = usize::from(frame.payload[1]);
                    if let Some(value) = frame.payload.get(2..2 + len) {
                        let id = u16::from(config_id);
                        if self.set_osal_if_changed(id, value) {
                            self.sync_from_osal_nv(id, value);
                            ZnpStatus::Success.as_u8()
                        } else {
                            ZnpStatus::NvOperFailed.as_u8()
                        }
                    } else {
                        ZnpStatus::InvalidParam.as_u8()
                    }
                } else {
                    ZnpStatus::InvalidParam.as_u8()
                };
                emit_status_srsp(
                    MtSubsys::Sapi,
                    sapi_cmd::WRITE_CONFIGURATION,
                    status,
                    on_response,
                );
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
#[cold]
#[inline(never)]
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::MtFrame;
    use alloc::vec;

    #[test]
    fn util_assoc_count_filters_by_relation_range() {
        let mut server = ZnpServer::new(InMemoryNvStore::new(), [0xBB; 8]);

        // Empty table -> 0
        let out = server.handle_frame(
            &UtilAssocCountReq {
                start_relation: 0x00,
                end_relation: 0x06,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].cmd1, util_cmd::ASSOC_COUNT);
        assert_eq!(
            UtilAssocCountRsp::decode(&out.responses[0].payload)
                .unwrap()
                .count,
            0
        );

        // Add devices with relations: CHILD_RFD (1), CHILD_RFD_RX_IDLE (2), CHILD_FFD_RX_IDLE (4), NEIGHBOR (5)
        for (short, ext_lo, rel) in [
            (0x1001u16, 1u8, 0x01u8),
            (0x1002u16, 2u8, 0x02u8),
            (0x1003u16, 3u8, 0x02u8),
            (0x1004u16, 4u8, 0x04u8),
            (0x1005u16, 5u8, 0x05u8),
        ] {
            let mut p = vec![];
            p.extend_from_slice(&short.to_le_bytes());
            p.extend_from_slice(&[ext_lo, 0, 0, 0, 0, 0, 0, 0x01]);
            p.push(rel);
            let out = server.handle_frame(&MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_ADD, p));
            assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        }

        // All children (1..=4) -> 4
        let out = server.handle_frame(
            &UtilAssocCountReq {
                start_relation: 0x01,
                end_relation: 0x04,
            }
            .to_frame(),
        );
        assert_eq!(
            UtilAssocCountRsp::decode(&out.responses[0].payload)
                .unwrap()
                .count,
            4
        );

        // Exact CHILD_RFD_RX_IDLE (2..=2) -> 2
        let out = server.handle_frame(
            &UtilAssocCountReq {
                start_relation: 0x02,
                end_relation: 0x02,
            }
            .to_frame(),
        );
        assert_eq!(
            UtilAssocCountRsp::decode(&out.responses[0].payload)
                .unwrap()
                .count,
            2
        );

        // Inverted range (4..=1) -> 0
        let out = server.handle_frame(
            &UtilAssocCountReq {
                start_relation: 0x04,
                end_relation: 0x01,
            }
            .to_frame(),
        );
        assert_eq!(
            UtilAssocCountRsp::decode(&out.responses[0].payload)
                .unwrap()
                .count,
            0
        );

        // Truncated payload -> 0
        let out = server.handle_frame(&MtFrame::sreq(
            MtSubsys::Util,
            util_cmd::ASSOC_COUNT,
            vec![1],
        ));
        assert_eq!(
            UtilAssocCountRsp::decode(&out.responses[0].payload)
                .unwrap()
                .count,
            0
        );
    }

    #[test]
    fn app_cnf_set_allowrejoin_tc_policy_wire_and_validation() {
        let mut server = ZnpServer::new(InMemoryNvStore::new(), [0xCC; 8]);
        let out =
            server.handle_frame(&AppCnfSetAllowRejoinTcPolicyReq { allow_rejoin: true }.to_frame());
        assert_eq!(
            out.responses[0].cmd1,
            app_cnf_cmd::SET_ALLOWREJOIN_TC_POLICY
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

        let out = server.handle_frame(
            &AppCnfSetAllowRejoinTcPolicyReq {
                allow_rejoin: false,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

        // Truncated payload -> InvalidParam
        let out = server.handle_frame(&MtFrame::sreq(
            MtSubsys::AppCnf,
            app_cnf_cmd::SET_ALLOWREJOIN_TC_POLICY,
            vec![],
        ));
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }
}
