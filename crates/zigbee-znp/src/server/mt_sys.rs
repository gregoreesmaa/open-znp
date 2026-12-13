//! SYS_* MT subsystem handlers for [ZnpServer].

use alloc::vec;

use zeroize::{Zeroize, Zeroizing};

use crate::commands::*;
use crate::frame::{MtCmdType, MtFrameRef, MtSubsys};
use crate::nv::*;

use super::nv_engine::normalize_nv_key;
use super::{
    emit_rpc_error, emit_status_srsp, ZnpActionRef, ZnpServer, DEFAULT_CHANNEL,
    DEFAULT_CHANNEL_MASK, DEFAULT_PAN_ID, MAX_NV_ITEM_LEN,
};

impl<N: NvStore> ZnpServer<N> {
    #[inline(never)]
    pub(super) fn handle_sys_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        on_action: &mut dyn FnMut(ZnpActionRef<'_>),
    ) {
        match frame.cmd1 {
            sys_cmd::RESET_REQ => {
                let reset_type = SysResetReq::decode(frame.payload)
                    .map(|r| r.reset_type)
                    .unwrap_or(0x01);

                // Honor NV_STARTUP_OPTION clear-state / clear-config bits if set.
                let mut opt_buf = [0u8; 1];
                let opt = if self
                    .nv
                    .get_into(
                        NV_SYS_ID_OSAL,
                        NV_STARTUP_OPTION,
                        NV_OSAL_SUB_ID,
                        &mut opt_buf,
                    )
                    .is_some_and(|len| len >= 1)
                {
                    opt_buf[0]
                } else {
                    0
                };
                let clear_config = (opt & 0x01) != 0;
                let clear_state = (opt & 0x02) != 0;
                if clear_config || clear_state {
                    self.nv.delete_osal(NV_BDBNODEISONANETWORK);
                    self.nv.delete_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK3);
                    self.nv.delete_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK1);
                    self.nv.set_osal(NV_STARTUP_OPTION, &[0x00]);
                    self.nv.delete_osal(NV_NIB);
                    self.nv.delete_osal(NV_NWK_ACTIVE_KEY_INFO);
                    self.nv.delete_osal(NV_NWK_ALTERN_KEY_INFO);
                    // Re-seed NV_NWKKEY (21 zero bytes) matching ZnpServer::new() so
                    // Z2M 2.14.4 AdapterNvMemory.init() never crashes on null NV_NWKKEY.
                    self.nv.set_osal(NV_NWKKEY, &[0u8; 21]);
                    for sub_id in 0u16..2 {
                        self.nv
                            .delete(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, sub_id);
                    }
                }
                if clear_state {
                    self.assoc_devices.clear();
                    self.assoc_relations.clear();
                    self.addr_mgr.clear();
                    self.groups.clear();
                    self.deleted_virtual_nv.clear();
                    self.nv.delete_osal(NV_APS_LINK_KEY_TABLE);
                    self.nv.delete_osal(NV_TCLK_SEED);
                    self.nv.delete_osal(NV_DEVICE_LIST);
                    self.nv.delete_osal(NV_ADDRMGR);
                    for item_id in [
                        EX_ADDRMGR,
                        EX_BINDING_TABLE,
                        EX_DEVICE_LIST,
                        EX_TCLK_TABLE,
                        EX_TCLK_IC_TABLE,
                        EX_APS_KEY_DATA_TABLE,
                    ] {
                        for sub_id in 0u16..256 {
                            self.nv.delete(NV_SYS_ID_ZSTACK, item_id, sub_id);
                        }
                    }
                }
                if clear_config {
                    self.nv.delete_osal(NV_PRECFGKEY);
                    self.nv.delete_osal(NV_PANID);
                    self.nv.delete_osal(NV_EXTENDED_PAN_ID);
                    self.nv.delete_osal(NV_CHANLIST);
                    self.nv.delete_osal(NV_APS_USE_EXT_PANID);
                    self.nv.delete_osal(NV_PRECFGKEYS_ENABLE);
                    self.nv.delete_osal(NV_SECURITY_LEVEL);
                    self.nv.delete_osal(NV_LOGICAL_TYPE);
                    self.nv.delete_osal(NV_ZDO_DIRECT_CB);
                    let _ = self.reconcile_extaddr();
                    self.pan_id = DEFAULT_PAN_ID;
                    self.extended_pan_id = self.ieee_addr;
                    self.primary_channel_mask = DEFAULT_CHANNEL_MASK;
                    self.channel = DEFAULT_CHANNEL;
                }

                self.device_state = ZdoDeviceState::Hold;
                self.endpoints.clear();
                self.zdo_callbacks.clear();
                self.interpan_channel = None;
                self.interpan_endpoint = None;
                self.tc_require_key_exchange = false;
                self.join_uses_install_code_key = false;

                on_action(ZnpActionRef::SoftReset {
                    reset_type,
                    clear_config,
                    clear_state,
                });
                let ind = SysResetInd {
                    reason: if reset_type == 0x00 { 0x00 } else { 0x01 },
                    transportrev: self.version.transportrev,
                    product: self.version.product,
                    majorrel: self.version.majorrel,
                    minorrel: self.version.minorrel,
                    hwrev: 0x00,
                }
                .to_payload();
                on_response(MtFrameRef::areq(MtSubsys::Sys, sys_cmd::RESET_IND, &ind));
            }
            sys_cmd::PING => {
                let bytes = self.capabilities.to_le_bytes();
                on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::PING, &bytes));
            }
            sys_cmd::VERSION => {
                let mut buf = [0u8; 9];
                let len = self.version.encode_payload_into(&mut buf);
                on_response(MtFrameRef::srsp(
                    MtSubsys::Sys,
                    sys_cmd::VERSION,
                    &buf[..len],
                ));
            }
            sys_cmd::SET_EXTADDR => match SysSetExtAddrReq::decode(frame.payload) {
                Ok(req) => {
                    let status = if self.set_osal_if_changed(NV_EXTADDR, &req.ext_addr) {
                        self.ieee_addr = req.ext_addr;
                        self.extaddr_needs_reconcile = false;
                        ZnpStatus::Success.as_u8()
                    } else {
                        ZnpStatus::NvOperFailed.as_u8()
                    };
                    emit_status_srsp(MtSubsys::Sys, sys_cmd::SET_EXTADDR, status, on_response);
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::SET_EXTADDR,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            sys_cmd::GET_EXTADDR => {
                let _ = self.reconcile_extaddr();
                let addr = self.ieee_addr;
                on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::GET_EXTADDR, &addr));
            }
            sys_cmd::OSAL_NV_ITEM_INIT => {
                let parsed = if frame.payload.len() >= 5 {
                    let id = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                    let item_len = u16::from_le_bytes([frame.payload[2], frame.payload[3]]);
                    let init_len = usize::from(frame.payload[4]);
                    frame
                        .payload
                        .get(5..5 + init_len)
                        .map(|init_data| (id, item_len, init_data))
                } else {
                    None
                };
                match parsed {
                    Some((id, item_len, init_data)) => {
                        let status =
                            match self.nv_try_effective_len(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID) {
                                Err(()) => ZnpStatus::NvOperFailed.as_u8(),
                                Ok(Some(_)) => ZnpStatus::Success.as_u8(),
                                Ok(None) => {
                                    let target_len = usize::from(item_len).max(init_data.len());
                                    if target_len > MAX_NV_ITEM_LEN {
                                        ZnpStatus::NvBadItemLen.as_u8()
                                    } else if target_len <= 256 {
                                        let mut buf = Zeroizing::new([0u8; 256]);
                                        let copy_len = init_data.len().min(target_len);
                                        buf[..copy_len].copy_from_slice(&init_data[..copy_len]);
                                        if self.nv.try_set(
                                            NV_SYS_ID_OSAL,
                                            id,
                                            NV_OSAL_SUB_ID,
                                            &buf[..target_len],
                                        ) {
                                            self.clear_virtual_nv_tombstone(
                                                NV_SYS_ID_OSAL,
                                                id,
                                                NV_OSAL_SUB_ID,
                                            );
                                            self.sync_from_osal_nv(id, &buf[..target_len]);
                                            ZnpStatus::NvItemUninit.as_u8()
                                        } else {
                                            ZnpStatus::NvOperFailed.as_u8()
                                        }
                                    } else {
                                        let mut buf = vec![0u8; target_len];
                                        let copy_len = init_data.len().min(target_len);
                                        buf[..copy_len].copy_from_slice(&init_data[..copy_len]);
                                        let status = if self.nv.try_set(
                                            NV_SYS_ID_OSAL,
                                            id,
                                            NV_OSAL_SUB_ID,
                                            &buf,
                                        ) {
                                            self.clear_virtual_nv_tombstone(
                                                NV_SYS_ID_OSAL,
                                                id,
                                                NV_OSAL_SUB_ID,
                                            );
                                            self.sync_from_osal_nv(id, &buf);
                                            ZnpStatus::NvItemUninit.as_u8()
                                        } else {
                                            ZnpStatus::NvOperFailed.as_u8()
                                        };
                                        buf.as_mut_slice().zeroize();
                                        status
                                    }
                                }
                            };
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::OSAL_NV_ITEM_INIT,
                            status,
                            on_response,
                        );
                    }
                    None => {
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::OSAL_NV_ITEM_INIT,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                }
            }
            sys_cmd::OSAL_NV_READ => match SysOsalNvReadReq::decode(frame.payload) {
                Ok(req) => {
                    self.emit_nv_read_rsp(
                        sys_cmd::OSAL_NV_READ,
                        NV_SYS_ID_OSAL,
                        req.id,
                        NV_OSAL_SUB_ID,
                        usize::from(req.offset),
                        None,
                        on_response,
                    );
                }
                Err(_) => {
                    let buf = [ZnpStatus::InvalidParam.as_u8(), 0];
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::OSAL_NV_READ, &buf));
                }
            },
            sys_cmd::OSAL_NV_WRITE => {
                if frame.payload.len() >= 4 {
                    let id = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                    let offset = usize::from(frame.payload[2]);
                    let len = usize::from(frame.payload[3]);
                    if let Some(value) = frame.payload.get(4..4 + len) {
                        let status =
                            self.write_nv_slice(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID, offset, value);
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::OSAL_NV_WRITE,
                            status,
                            on_response,
                        );
                    } else {
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::OSAL_NV_WRITE,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                } else {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_WRITE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            }
            sys_cmd::OSAL_NV_DELETE => match SysOsalNvDeleteReq::decode(frame.payload) {
                Ok(req) => {
                    let status = match self.nv.try_len(NV_SYS_ID_OSAL, req.id, NV_OSAL_SUB_ID) {
                        Err(()) => ZnpStatus::NvOperFailed.as_u8(),
                        Ok(Some(len)) if len != usize::from(req.item_len) => {
                            ZnpStatus::NvBadItemLen.as_u8()
                        }
                        Ok(Some(_)) => {
                            if self.nv.delete_osal(req.id) {
                                let _ = self.tombstone_virtual_nv(
                                    NV_SYS_ID_OSAL,
                                    req.id,
                                    NV_OSAL_SUB_ID,
                                );
                                ZnpStatus::Success.as_u8()
                            } else {
                                ZnpStatus::NvOperFailed.as_u8()
                            }
                        }
                        Ok(None) => {
                            match self.nv_default_len_active(NV_SYS_ID_OSAL, req.id, NV_OSAL_SUB_ID)
                            {
                                None => ZnpStatus::NvItemUninit.as_u8(),
                                Some(len) if len != usize::from(req.item_len) => {
                                    ZnpStatus::NvBadItemLen.as_u8()
                                }
                                Some(_) => {
                                    let _ = self.tombstone_virtual_nv(
                                        NV_SYS_ID_OSAL,
                                        req.id,
                                        NV_OSAL_SUB_ID,
                                    );
                                    ZnpStatus::Success.as_u8()
                                }
                            }
                        }
                    };
                    emit_status_srsp(MtSubsys::Sys, sys_cmd::OSAL_NV_DELETE, status, on_response);
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_DELETE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            sys_cmd::OSAL_NV_LENGTH => match SysOsalNvLengthReq::decode(frame.payload) {
                Ok(req) => {
                    let len = self
                        .nv_effective_len(NV_SYS_ID_OSAL, req.id, NV_OSAL_SUB_ID)
                        .unwrap_or(0)
                        .min(u16::MAX as usize) as u16;
                    let bytes = len.to_le_bytes();
                    on_response(MtFrameRef::srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_LENGTH,
                        &bytes,
                    ));
                }
                Err(_) => {
                    let bytes = 0u16.to_le_bytes();
                    on_response(MtFrameRef::srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_LENGTH,
                        &bytes,
                    ));
                }
            },
            sys_cmd::OSAL_NV_READ_EXT => match SysOsalNvReadExtReq::decode(frame.payload) {
                Ok(req) => {
                    self.emit_nv_read_rsp(
                        sys_cmd::OSAL_NV_READ_EXT,
                        NV_SYS_ID_OSAL,
                        req.id,
                        NV_OSAL_SUB_ID,
                        usize::from(req.offset),
                        None,
                        on_response,
                    );
                }
                Err(_) => {
                    let buf = [ZnpStatus::InvalidParam.as_u8(), 0];
                    on_response(MtFrameRef::srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_READ_EXT,
                        &buf,
                    ));
                }
            },
            sys_cmd::OSAL_NV_WRITE_EXT => {
                if frame.payload.len() >= 5 {
                    let id = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                    let offset =
                        usize::from(u16::from_le_bytes([frame.payload[2], frame.payload[3]]));
                    let len = usize::from(frame.payload[4]);
                    if let Some(value) = frame.payload.get(5..5 + len) {
                        let status =
                            self.write_nv_slice(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID, offset, value);
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::OSAL_NV_WRITE_EXT,
                            status,
                            on_response,
                        );
                    } else {
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::OSAL_NV_WRITE_EXT,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                } else {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_WRITE_EXT,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            }
            sys_cmd::STACK_TUNE => match SysStackTuneReq::decode(frame.payload) {
                Ok(req) => {
                    if req.operation == 0x00 {
                        self.tx_power = req.value;
                    }
                    // LL10-6 / MM5-5: For op 0x01 (RxOnWhenIdle), Coordinator always has
                    // RxOnWhenIdle = true (1) regardless of requested value.
                    let rsp_val = if req.operation == 0x01 {
                        1u8
                    } else {
                        req.value as u8
                    };
                    let buf = [rsp_val];
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::STACK_TUNE, &buf));
                    if req.operation == 0x00 {
                        on_action(ZnpActionRef::SetTxPower { dbm: req.value });
                    }
                }
                Err(_) => {
                    let buf = [self.tx_power as u8];
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::STACK_TUNE, &buf));
                }
            },
            sys_cmd::SET_TX_POWER => match SysSetTxPowerReq::decode(frame.payload) {
                Ok(req) => {
                    let clamped = req.tx_power.clamp(-20, 20);
                    self.tx_power = clamped;
                    let buf = [clamped as u8];
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::SET_TX_POWER, &buf));
                    on_action(ZnpActionRef::SetTxPower { dbm: clamped });
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::SET_TX_POWER,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            sys_cmd::NV_CREATE => match SysNvCreateReq::decode(frame.payload) {
                Ok(req) => {
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(req.sys_id, req.item_id, req.sub_id);
                    let status = match self.nv.try_len(sys_id, item_id, sub_id) {
                        Err(()) | Ok(Some(_)) => ZnpStatus::NvOperFailed.as_u8(),
                        Ok(None) if req.length as usize > MAX_NV_ITEM_LEN => {
                            ZnpStatus::NvBadItemLen.as_u8()
                        }
                        Ok(None) => {
                            static ZEROS: [u8; 256] = [0u8; 256];
                            let len = req.length as usize;
                            let written = if len <= ZEROS.len() {
                                self.nv.try_set(sys_id, item_id, sub_id, &ZEROS[..len])
                            } else {
                                let zeros = vec![0u8; len];
                                self.nv.try_set(sys_id, item_id, sub_id, &zeros)
                            };
                            if written {
                                self.clear_virtual_nv_tombstone(sys_id, item_id, sub_id);
                                ZnpStatus::Success.as_u8()
                            } else {
                                ZnpStatus::NvOperFailed.as_u8()
                            }
                        }
                    };
                    emit_status_srsp(MtSubsys::Sys, sys_cmd::NV_CREATE, status, on_response);
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_CREATE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            sys_cmd::NV_DELETE => match SysNvKeyReq::decode(frame.payload) {
                Ok(req) => {
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(req.sys_id, req.item_id, req.sub_id);
                    let status = match self.nv.try_len(sys_id, item_id, sub_id) {
                        Err(()) => ZnpStatus::NvOperFailed.as_u8(),
                        Ok(Some(_)) => {
                            if self.nv.delete(sys_id, item_id, sub_id) {
                                let _ = self.tombstone_virtual_nv(sys_id, item_id, sub_id);
                                ZnpStatus::Success.as_u8()
                            } else {
                                ZnpStatus::NvOperFailed.as_u8()
                            }
                        }
                        Ok(None) => {
                            if self.tombstone_virtual_nv(sys_id, item_id, sub_id) {
                                ZnpStatus::Success.as_u8()
                            } else {
                                ZnpStatus::NvOperFailed.as_u8()
                            }
                        }
                    };
                    emit_status_srsp(MtSubsys::Sys, sys_cmd::NV_DELETE, status, on_response);
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_DELETE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            sys_cmd::NV_LENGTH => match SysNvKeyReq::decode(frame.payload) {
                Ok(req) => {
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(req.sys_id, req.item_id, req.sub_id);
                    let len = self.nv_effective_len(sys_id, item_id, sub_id).unwrap_or(0) as u32;
                    let bytes = len.to_le_bytes();
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::NV_LENGTH, &bytes));
                }
                Err(_) => {
                    let bytes = 0u32.to_le_bytes();
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::NV_LENGTH, &bytes));
                }
            },
            sys_cmd::NV_READ => match SysNvReadReq::decode(frame.payload) {
                Ok(req) => {
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(req.sys_id, req.item_id, req.sub_id);
                    self.emit_nv_read_rsp(
                        sys_cmd::NV_READ,
                        sys_id,
                        item_id,
                        sub_id,
                        usize::from(req.offset),
                        Some(usize::from(req.len)),
                        on_response,
                    );
                }
                Err(_) => {
                    let buf = [ZnpStatus::InvalidParam.as_u8(), 0];
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::NV_READ, &buf));
                }
            },
            sys_cmd::NV_WRITE => {
                if frame.payload.len() >= 8 {
                    let raw_sys_id = frame.payload[0];
                    let raw_item_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                    let raw_sub_id = u16::from_le_bytes([frame.payload[3], frame.payload[4]]);
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(raw_sys_id, raw_item_id, raw_sub_id);
                    let offset =
                        usize::from(u16::from_le_bytes([frame.payload[5], frame.payload[6]]));
                    let len = usize::from(frame.payload[7]);
                    if let Some(value) = frame.payload.get(8..8 + len) {
                        let status = if offset.checked_add(value.len()).is_none() {
                            ZnpStatus::InvalidParam.as_u8()
                        } else if offset + value.len() > MAX_NV_ITEM_LEN {
                            ZnpStatus::NvBadItemLen.as_u8()
                        } else {
                            match self.nv.try_len(sys_id, item_id, sub_id) {
                                Ok(Some(existing_len)) => self.write_nv_slice_with_len(
                                    sys_id,
                                    item_id,
                                    sub_id,
                                    offset,
                                    value,
                                    Some(existing_len),
                                ),
                                Ok(None)
                                    if self
                                        .nv_default_len_active(sys_id, item_id, sub_id)
                                        .is_some() =>
                                {
                                    self.write_nv_slice_with_len(
                                        sys_id, item_id, sub_id, offset, value, None,
                                    )
                                }
                                Err(())
                                    if self
                                        .nv_default_len_active(sys_id, item_id, sub_id)
                                        .is_some() =>
                                {
                                    ZnpStatus::NvOperFailed.as_u8()
                                }
                                Ok(None) | Err(()) => ZnpStatus::NvItemUninit.as_u8(),
                            }
                        };
                        emit_status_srsp(MtSubsys::Sys, sys_cmd::NV_WRITE, status, on_response);
                    } else {
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::NV_WRITE,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                } else {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_WRITE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            }
            sys_cmd::NV_UPDATE => {
                if frame.payload.len() >= 6 {
                    let raw_sys_id = frame.payload[0];
                    let raw_item_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                    let raw_sub_id = u16::from_le_bytes([frame.payload[3], frame.payload[4]]);
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(raw_sys_id, raw_item_id, raw_sub_id);
                    let len = usize::from(frame.payload[5]);
                    if let Some(value) = frame.payload.get(6..6 + len) {
                        let status = if self.set_nv_if_changed(sys_id, item_id, sub_id, value) {
                            if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
                                self.sync_from_osal_nv(item_id, value);
                            }
                            ZnpStatus::Success.as_u8()
                        } else {
                            ZnpStatus::NvOperFailed.as_u8()
                        };
                        emit_status_srsp(MtSubsys::Sys, sys_cmd::NV_UPDATE, status, on_response);
                    } else {
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::NV_UPDATE,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                } else {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_UPDATE,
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
