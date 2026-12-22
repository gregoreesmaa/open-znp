// SPDX-License-Identifier: MIT OR Apache-2.0

//! SYS_* MT subsystem handlers for [ZnpServer].

use alloc::vec;
use core::sync::atomic::{AtomicU32, Ordering};

use zeroize::{Zeroize, Zeroizing};

use crate::commands::*;
use crate::frame::{MtCmdType, MtFrameRef, MtSubsys};
use crate::nv::*;

use super::nv_engine::normalize_nv_key;
use super::{
    emit_rpc_error, emit_status_srsp, ZnpActionRef, ZnpServer, DEFAULT_CHANNEL,
    DEFAULT_CHANNEL_MASK, DEFAULT_PAN_ID, MAX_NV_ITEM_LEN,
};

static ZEROS_256: [u8; 256] = [0u8; 256];
static SYS_RANDOM_COUNTER: AtomicU32 = AtomicU32::new(1);

impl<N: NvStore> ZnpServer<N> {
    #[cold]
    #[inline(never)]
    fn handle_sys_reset(
        &mut self,
        payload: &[u8],
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        on_action: &mut dyn FnMut(ZnpActionRef<'_>),
    ) {
        let reset_type = SysResetReq::decode(payload)
            .map(|r| r.reset_type)
            .unwrap_or(0x01);

        // Honor NV_STARTUP_OPTION clear-state / clear-config bits if set.
        let mut opt_buf = [0u8; 2];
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
            for id in [
                NV_BDBNODEISONANETWORK,
                NV_ZNP_HAS_CONFIGURED_ZSTACK3,
                NV_ZNP_HAS_CONFIGURED_ZSTACK1,
                NV_NIB,
                NV_NWK_ACTIVE_KEY_INFO,
                NV_NWK_ALTERN_KEY_INFO,
            ] {
                self.nv.delete_osal(id);
            }
            self.nv.set_osal(NV_STARTUP_OPTION, &[0x00]);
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
            for id in [
                NV_APS_LINK_KEY_TABLE,
                NV_TCLK_SEED,
                NV_DEVICE_LIST,
                NV_ADDRMGR,
            ] {
                self.nv.delete_osal(id);
            }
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
            for id in [
                NV_PRECFGKEY,
                NV_PANID,
                NV_EXTENDED_PAN_ID,
                NV_CHANLIST,
                NV_APS_USE_EXT_PANID,
                NV_PRECFGKEYS_ENABLE,
                NV_SECURITY_LEVEL,
                NV_LOGICAL_TYPE,
                NV_ZDO_DIRECT_CB,
            ] {
                self.nv.delete_osal(id);
            }
            for id in [
                NV_STARTUP_OPTION,
                NV_BCAST_DELIVERY_TIME,
                NV_CONCENTRATOR_ENABLE,
                NV_CONCENTRATOR_DISCOVERY,
                NV_CONCENTRATOR_RC,
                NV_SRC_RTG_EXPIRY_TIME,
                NV_NWK_CHILD_AGE_ENABLE,
                NV_LOGICAL_TYPE,
                NV_ZDO_DIRECT_CB,
            ] {
                self.clear_virtual_nv_tombstone(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID);
            }
            self.pan_id = DEFAULT_PAN_ID;
            self.extended_pan_id = self.ieee_addr;
            self.primary_channel_mask = DEFAULT_CHANNEL_MASK;
            self.channel = DEFAULT_CHANNEL;
        } else {
            self.nwk_cfg_needs_reconcile = true;
            let _ = self.reconcile_nwk_cfg();
        }
        // P0-4: Always reconcile NV_EXTADDR on reset so deleting EXTADDR followed by
        // SYS_RESET_REQ (zigpy-znp reset/restore flow) re-seeds the hardware IEEE address.
        self.extaddr_needs_reconcile = true;
        let _ = self.reconcile_extaddr();
        if clear_config {
            self.extended_pan_id = self.ieee_addr;
        }

        self.device_state = ZdoDeviceState::Hold;
        self.endpoints.clear();
        self.zdo_callbacks.clear();
        self.zdo_wildcard_cb = false;
        self.interpan_channel = None;
        self.interpan_endpoint = None;
        self.tc_require_key_exchange = true;
        self.allow_rejoin_tc_policy = None;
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

    fn commit_osal_init(&mut self, id: u16, data: &[u8]) -> u8 {
        if self.nv.try_set(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID, data) {
            self.clear_virtual_nv_tombstone(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID);
            self.sync_from_osal_nv(id, data);
            ZnpStatus::NvItemUninit.as_u8()
        } else {
            ZnpStatus::NvOperFailed.as_u8()
        }
    }

    #[cold]
    #[inline(never)]
    fn handle_sys_osal_nv_item_init(
        &mut self,
        payload: &[u8],
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
    ) {
        let parsed = if payload.len() >= 5 {
            let id = u16::from_le_bytes([payload[0], payload[1]]);
            let item_len = u16::from_le_bytes([payload[2], payload[3]]);
            let init_len = usize::from(payload[4]);
            payload
                .get(5..5 + init_len)
                .map(|init_data| (id, item_len, init_data))
        } else {
            None
        };
        let status = match parsed {
            Some((id, item_len, init_data)) => {
                match self.nv_try_effective_len(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID) {
                    Err(()) => ZnpStatus::NvOperFailed.as_u8(),
                    Ok(Some(_)) => ZnpStatus::Success.as_u8(),
                    Ok(None) => {
                        let target_len = usize::from(item_len).max(init_data.len());
                        if target_len > MAX_NV_ITEM_LEN {
                            ZnpStatus::NvBadItemLen.as_u8()
                        } else if init_data.len() == target_len {
                            self.commit_osal_init(id, init_data)
                        } else if init_data.is_empty() && target_len <= ZEROS_256.len() {
                            self.commit_osal_init(id, &ZEROS_256[..target_len])
                        } else if target_len <= 256 {
                            let mut buf = Zeroizing::new([0u8; 256]);
                            buf[..init_data.len()].copy_from_slice(init_data);
                            self.commit_osal_init(id, &buf[..target_len])
                        } else {
                            let mut buf = vec![0u8; target_len];
                            buf[..init_data.len()].copy_from_slice(init_data);
                            let st = self.commit_osal_init(id, &buf);
                            buf.as_mut_slice().zeroize();
                            st
                        }
                    }
                }
            }
            None => ZnpStatus::InvalidParam.as_u8(),
        };
        emit_status_srsp(
            MtSubsys::Sys,
            sys_cmd::OSAL_NV_ITEM_INIT,
            status,
            on_response,
        );
    }

    #[inline(never)]
    pub(super) fn handle_sys_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        on_action: &mut dyn FnMut(ZnpActionRef<'_>),
    ) {
        match frame.cmd1 {
            sys_cmd::RESET_REQ => self.handle_sys_reset(frame.payload, on_response, on_action),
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
            sys_cmd::SET_EXTADDR => {
                let status = match SysSetExtAddrReq::decode(frame.payload) {
                    Ok(req) => {
                        if self.set_osal_if_changed(NV_EXTADDR, &req.ext_addr) {
                            self.ieee_addr = req.ext_addr;
                            self.extaddr_needs_reconcile = false;
                            ZnpStatus::Success.as_u8()
                        } else {
                            ZnpStatus::NvOperFailed.as_u8()
                        }
                    }
                    Err(_) => ZnpStatus::InvalidParam.as_u8(),
                };
                emit_status_srsp(MtSubsys::Sys, sys_cmd::SET_EXTADDR, status, on_response);
            }
            sys_cmd::GET_EXTADDR => {
                let _ = self.reconcile_extaddr();
                let addr = self.ieee_addr;
                on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::GET_EXTADDR, &addr));
            }
            sys_cmd::OSAL_NV_ITEM_INIT => {
                self.handle_sys_osal_nv_item_init(frame.payload, on_response);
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
                let status = if frame.payload.len() >= 4 {
                    let id = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                    let offset = usize::from(frame.payload[2]);
                    let len = usize::from(frame.payload[3]);
                    if let Some(value) = frame.payload.get(4..4 + len) {
                        self.write_nv_slice(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID, offset, value)
                    } else {
                        ZnpStatus::InvalidParam.as_u8()
                    }
                } else {
                    ZnpStatus::InvalidParam.as_u8()
                };
                emit_status_srsp(MtSubsys::Sys, sys_cmd::OSAL_NV_WRITE, status, on_response);
            }
            sys_cmd::RANDOM => {
                let ctr = SYS_RANDOM_COUNTER.fetch_add(1, Ordering::Relaxed);
                let mut z = u64::from_le_bytes(self.ieee_addr)
                    ^ u64::from(ctr).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    ^ (u64::from(self.pan_id) << 16)
                    ^ (u64::from(self.channel) << 32)
                    ^ ((self.assoc_devices.len() as u64) << 40);
                z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                let value = (z as u16) ^ ((z >> 16) as u16);
                let bytes = value.to_le_bytes();
                on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::RANDOM, &bytes));
            }
            sys_cmd::OSAL_NV_DELETE => {
                let status = match SysOsalNvDeleteReq::decode(frame.payload) {
                    Ok(req) => match self.nv.try_len(NV_SYS_ID_OSAL, req.id, NV_OSAL_SUB_ID) {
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
                    },
                    Err(_) => ZnpStatus::InvalidParam.as_u8(),
                };
                emit_status_srsp(MtSubsys::Sys, sys_cmd::OSAL_NV_DELETE, status, on_response);
            }
            sys_cmd::OSAL_NV_LENGTH => {
                let len = SysOsalNvLengthReq::decode(frame.payload)
                    .ok()
                    .and_then(|req| self.nv_effective_len(NV_SYS_ID_OSAL, req.id, NV_OSAL_SUB_ID))
                    .unwrap_or(0)
                    .min(u16::MAX as usize) as u16;
                let bytes = len.to_le_bytes();
                on_response(MtFrameRef::srsp(
                    MtSubsys::Sys,
                    sys_cmd::OSAL_NV_LENGTH,
                    &bytes,
                ));
            }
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
                // Support both TI Z-Stack 3.x / zigpy-znp 16-bit LE `len`
                // (`Id:u16, Offset:u16, Len:u16, Value:[u8; Len]`) and legacy 8-bit `len`
                // (`Id:u16, Offset:u16, Len:u8, Value:[u8; Len]`).
                let parsed = if frame.payload.len() >= 6
                    && frame.payload.len()
                        == 6 + usize::from(u16::from_le_bytes([frame.payload[4], frame.payload[5]]))
                {
                    let id = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                    let offset =
                        usize::from(u16::from_le_bytes([frame.payload[2], frame.payload[3]]));
                    Some((id, offset, &frame.payload[6..]))
                } else if frame.payload.len() >= 5
                    && frame.payload.len() == 5 + usize::from(frame.payload[4])
                {
                    let id = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                    let offset =
                        usize::from(u16::from_le_bytes([frame.payload[2], frame.payload[3]]));
                    Some((id, offset, &frame.payload[5..]))
                } else {
                    None
                };
                let status = match parsed {
                    Some((id, offset, value)) => {
                        self.write_nv_slice(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID, offset, value)
                    }
                    None => ZnpStatus::InvalidParam.as_u8(),
                };
                emit_status_srsp(
                    MtSubsys::Sys,
                    sys_cmd::OSAL_NV_WRITE_EXT,
                    status,
                    on_response,
                );
            }
            sys_cmd::STACK_TUNE => match SysStackTuneReq::decode(frame.payload) {
                Ok(req) => {
                    let clamped_val = if req.operation == 0x00 {
                        let active_ch = self.interpan_channel.unwrap_or(self.channel);
                        let clamped = req.value.clamp(-20, 20);
                        let effective = if active_ch == 26 {
                            clamped.min(0)
                        } else {
                            clamped
                        };
                        self.tx_power = effective;
                        effective
                    } else {
                        req.value
                    };
                    // For op 0x01 (RxOnWhenIdle), Coordinator always has
                    // RxOnWhenIdle = true (1) regardless of requested value.
                    let rsp_val = if req.operation == 0x01 {
                        1u8
                    } else {
                        clamped_val as u8
                    };
                    let buf = [rsp_val];
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::STACK_TUNE, &buf));
                    if req.operation == 0x00 {
                        on_action(ZnpActionRef::SetTxPower { dbm: clamped_val });
                    }
                }
                Err(_) => {
                    let buf = [self.tx_power as u8];
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::STACK_TUNE, &buf));
                }
            },
            sys_cmd::SET_TX_POWER => match SysSetTxPowerReq::decode(frame.payload) {
                Ok(req) => {
                    let active_ch = self.interpan_channel.unwrap_or(self.channel);
                    let clamped = req.tx_power.clamp(-20, 20);
                    let effective = if active_ch == 26 {
                        clamped.min(0)
                    } else {
                        clamped
                    };
                    self.tx_power = effective;
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::SET_TX_POWER,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::SetTxPower { dbm: effective });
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
            sys_cmd::NV_CREATE => {
                let status = match SysNvCreateReq::decode(frame.payload) {
                    Ok(req) => {
                        let (sys_id, item_id, sub_id) =
                            normalize_nv_key(req.sys_id, req.item_id, req.sub_id);
                        if sys_id == NV_SYS_ID_INTERNAL {
                            ZnpStatus::InvalidParam.as_u8()
                        } else {
                            match self.nv_try_effective_len(sys_id, item_id, sub_id) {
                                Err(()) | Ok(Some(_)) => ZnpStatus::NvOperFailed.as_u8(),
                                Ok(None)
                                    if req.length == 0 || req.length as usize > MAX_NV_ITEM_LEN =>
                                {
                                    ZnpStatus::NvBadItemLen.as_u8()
                                }
                                Ok(None) => {
                                    let len = req.length as usize;
                                    let written = if len <= ZEROS_256.len() {
                                        self.nv.try_set(sys_id, item_id, sub_id, &ZEROS_256[..len])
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
                            }
                        }
                    }
                    Err(_) => ZnpStatus::InvalidParam.as_u8(),
                };
                emit_status_srsp(MtSubsys::Sys, sys_cmd::NV_CREATE, status, on_response);
            }
            sys_cmd::NV_DELETE => {
                let status = match SysNvKeyReq::decode(frame.payload) {
                    Ok(req) => {
                        let (sys_id, item_id, sub_id) =
                            normalize_nv_key(req.sys_id, req.item_id, req.sub_id);
                        if sys_id == NV_SYS_ID_INTERNAL {
                            ZnpStatus::InvalidParam.as_u8()
                        } else {
                            match self.nv.try_len(sys_id, item_id, sub_id) {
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
                            }
                        }
                    }
                    Err(_) => ZnpStatus::InvalidParam.as_u8(),
                };
                emit_status_srsp(MtSubsys::Sys, sys_cmd::NV_DELETE, status, on_response);
            }
            sys_cmd::NV_LENGTH => {
                let len = SysNvKeyReq::decode(frame.payload)
                    .ok()
                    .and_then(|req| {
                        let (sys_id, item_id, sub_id) =
                            normalize_nv_key(req.sys_id, req.item_id, req.sub_id);
                        if sys_id == NV_SYS_ID_INTERNAL {
                            None
                        } else {
                            self.nv_effective_len(sys_id, item_id, sub_id)
                        }
                    })
                    .unwrap_or(0) as u32;
                let bytes = len.to_le_bytes();
                on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::NV_LENGTH, &bytes));
            }
            sys_cmd::NV_READ => match SysNvReadReq::decode(frame.payload) {
                Ok(req) => {
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(req.sys_id, req.item_id, req.sub_id);
                    if sys_id == NV_SYS_ID_INTERNAL {
                        let buf = [ZnpStatus::InvalidParam.as_u8(), 0];
                        on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::NV_READ, &buf));
                    } else {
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
                }
                Err(_) => {
                    let buf = [ZnpStatus::InvalidParam.as_u8(), 0];
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::NV_READ, &buf));
                }
            },
            sys_cmd::NV_WRITE => {
                let status = if frame.payload.len() >= 8 {
                    let raw_sys_id = frame.payload[0];
                    let raw_item_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                    let raw_sub_id = u16::from_le_bytes([frame.payload[3], frame.payload[4]]);
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(raw_sys_id, raw_item_id, raw_sub_id);
                    let offset =
                        usize::from(u16::from_le_bytes([frame.payload[5], frame.payload[6]]));
                    let len = usize::from(frame.payload[7]);
                    if sys_id == NV_SYS_ID_INTERNAL {
                        ZnpStatus::InvalidParam.as_u8()
                    } else if let Some(value) = frame.payload.get(8..8 + len) {
                        if offset.checked_add(value.len()).is_none() {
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
                                Err(()) => ZnpStatus::NvOperFailed.as_u8(),
                                Ok(None) => ZnpStatus::NvItemUninit.as_u8(),
                            }
                        }
                    } else {
                        ZnpStatus::InvalidParam.as_u8()
                    }
                } else {
                    ZnpStatus::InvalidParam.as_u8()
                };
                emit_status_srsp(MtSubsys::Sys, sys_cmd::NV_WRITE, status, on_response);
            }
            sys_cmd::NV_UPDATE => {
                let status = if frame.payload.len() >= 6 {
                    let raw_sys_id = frame.payload[0];
                    let raw_item_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                    let raw_sub_id = u16::from_le_bytes([frame.payload[3], frame.payload[4]]);
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(raw_sys_id, raw_item_id, raw_sub_id);
                    let len = usize::from(frame.payload[5]);
                    if sys_id == NV_SYS_ID_INTERNAL {
                        ZnpStatus::InvalidParam.as_u8()
                    } else if let Some(value) = frame.payload.get(6..6 + len) {
                        if self.set_nv_if_changed(sys_id, item_id, sub_id, value) {
                            if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
                                self.sync_from_osal_nv(item_id, value);
                            }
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
                emit_status_srsp(MtSubsys::Sys, sys_cmd::NV_UPDATE, status, on_response);
            }
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_rpc_error(rpc_err::COMMAND_ID_NOT_SUPPORTED, frame, on_response);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::MtFrame;

    #[test]
    fn sys_random_returns_2byte_non_constant_u16() {
        let mut server = ZnpServer::new(
            InMemoryNvStore::new(),
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        );
        let req = MtFrame::sreq(MtSubsys::Sys, sys_cmd::RANDOM, vec![]);
        let mut seen = alloc::collections::BTreeSet::new();
        for _ in 0..8 {
            let out = server.handle_frame(&req);
            assert_eq!(out.responses.len(), 1);
            assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
            assert_eq!(out.responses[0].subsys, MtSubsys::Sys);
            assert_eq!(out.responses[0].cmd1, sys_cmd::RANDOM);
            assert_eq!(out.responses[0].payload.len(), 2);
            let rsp = SysRandomRsp::decode(&out.responses[0].payload).unwrap();
            seen.insert(rsp.value);
        }
        assert!(seen.len() > 1, "SYS_RANDOM must vary across calls");
    }

    #[test]
    fn sys_nv_commands_reject_internal_sys_id() {
        let mut nv = InMemoryNvStore::new();
        let secret = [0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44];
        nv.set(NV_SYS_ID_INTERNAL, 0x0001, 0x0000, &secret);
        let mut server = ZnpServer::new(nv, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);

        // 1. SYS_NV_CREATE against 0xFE -> InvalidParam, does not create item.
        let create_req = SysNvCreateReq {
            sys_id: NV_SYS_ID_INTERNAL,
            item_id: 0x0009,
            sub_id: 0x0000,
            length: 8,
        }
        .to_frame();
        let out = server.handle_frame(&create_req);
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert_eq!(server.nv().get(NV_SYS_ID_INTERNAL, 0x0009, 0x0000), None);

        // 2. SYS_NV_DELETE against 0xFE -> InvalidParam, does not delete item.
        let delete_req = SysNvKeyReq {
            sys_id: NV_SYS_ID_INTERNAL,
            item_id: 0x0001,
            sub_id: 0x0000,
        }
        .to_frame(sys_cmd::NV_DELETE);
        let out = server.handle_frame(&delete_req);
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert_eq!(
            server
                .nv()
                .get(NV_SYS_ID_INTERNAL, 0x0001, 0x0000)
                .as_deref(),
            Some(secret.as_slice())
        );

        // 3. SYS_NV_LENGTH against 0xFE -> 0u32 (hides internal items).
        let length_req = SysNvKeyReq {
            sys_id: NV_SYS_ID_INTERNAL,
            item_id: 0x0001,
            sub_id: 0x0000,
        }
        .to_frame(sys_cmd::NV_LENGTH);
        let out = server.handle_frame(&length_req);
        assert_eq!(out.responses[0].payload, 0u32.to_le_bytes().to_vec());

        // 4. SYS_NV_READ against 0xFE -> [InvalidParam, 0] (never leaks secret).
        let read_req = SysNvReadReq {
            sys_id: NV_SYS_ID_INTERNAL,
            item_id: 0x0001,
            sub_id: 0x0000,
            offset: 0,
            len: 8,
        }
        .to_frame();
        let out = server.handle_frame(&read_req);
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8(), 0]
        );

        // 5. SYS_NV_WRITE against 0xFE -> InvalidParam, does not overwrite item.
        let write_req = SysNvWriteReq {
            sys_id: NV_SYS_ID_INTERNAL,
            item_id: 0x0001,
            sub_id: 0x0000,
            offset: 0,
            value: vec![0xAA; 8],
        }
        .to_frame();
        let out = server.handle_frame(&write_req);
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert_eq!(
            server
                .nv()
                .get(NV_SYS_ID_INTERNAL, 0x0001, 0x0000)
                .as_deref(),
            Some(secret.as_slice())
        );

        // 6. SYS_NV_UPDATE against 0xFE -> InvalidParam, does not overwrite item.
        let update_req = SysNvUpdateReq {
            sys_id: NV_SYS_ID_INTERNAL,
            item_id: 0x0001,
            sub_id: 0x0000,
            value: vec![0xBB; 8],
        }
        .to_frame();
        let out = server.handle_frame(&update_req);
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert_eq!(
            server
                .nv()
                .get(NV_SYS_ID_INTERNAL, 0x0001, 0x0000)
                .as_deref(),
            Some(secret.as_slice())
        );
    }

    #[test]
    fn ch26_fcc_tx_power_cap_clamps_sys_set_tx_power_and_stack_tune() {
        let mut server = ZnpServer::new(
            InMemoryNvStore::new(),
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        );

        // On default channel 15, +20 dBm is allowed.
        let out = server.handle_frame(
            &SysStackTuneReq {
                operation: 0x00,
                value: 20,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![20u8]);
        assert_eq!(server.tx_power(), 20);

        // On channel 26, SYS_STACK_TUNE(0x00, +20) clamps SRSP, stored power, and action to 0 dBm.
        server.set_channel(26);
        let out = server.handle_frame(
            &SysStackTuneReq {
                operation: 0x00,
                value: 20,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![0u8]);
        assert_eq!(server.tx_power(), 0);
        assert!(matches!(
            out.actions.as_slice(),
            [crate::ZnpAction::SetTxPower { dbm: 0 }]
        ));

        // On channel 26, SYS_SET_TX_POWER(+20) clamps stored power and action to 0 dBm.
        let out = server.handle_frame(&SysSetTxPowerReq { tx_power: 20 }.to_frame());
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(server.tx_power(), 0);
        assert!(matches!(
            out.actions.as_slice(),
            [crate::ZnpAction::SetTxPower { dbm: 0 }]
        ));

        // Negative power (-5 dBm) on channel 26 is preserved without raising to 0.
        let out = server.handle_frame(
            &SysStackTuneReq {
                operation: 0x00,
                value: -5,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![(-5i8) as u8]);
        assert_eq!(server.tx_power(), -5);
        assert!(matches!(
            out.actions.as_slice(),
            [crate::ZnpAction::SetTxPower { dbm: -5 }]
        ));

        // Inter-PAN override onto channel 26 also enforces the cap even when home channel is 15.
        server.set_channel(15);
        let ip_set = AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set as u8,
            data: [26, 0, 0, 0],
            data_len: 1,
        }
        .to_frame();
        let _ = server.handle_frame(&ip_set);
        let out = server.handle_frame(
            &SysStackTuneReq {
                operation: 0x00,
                value: 12,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![0u8]);
        assert_eq!(server.tx_power(), 0);
    }
}
