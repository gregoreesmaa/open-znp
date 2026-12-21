// SPDX-License-Identifier: MIT OR Apache-2.0

//! Virtual NV overlay and OSAL/extended NV read/write/delete helpers for [ZnpServer].

use alloc::vec;
use alloc::vec::Vec;

use zeroize::{Zeroize, Zeroizing};

use crate::commands::ZnpStatus;
use crate::frame::{MtFrameRef, MtSubsys};
use crate::nv::*;

use super::{first_channel_from_mask, ZnpServer, MAX_NV_ITEM_LEN};

impl<N: NvStore> ZnpServer<N> {
    #[inline]
    fn is_virtual_nv_deleted(&self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        !self.deleted_virtual_nv.is_empty()
            && self
                .deleted_virtual_nv
                .contains(&pack_key(sys_id, item_id, sub_id))
    }

    #[inline]
    pub(super) fn clear_virtual_nv_tombstone(&mut self, sys_id: u8, item_id: u16, sub_id: u16) {
        if !self.deleted_virtual_nv.is_empty() {
            let key = pack_key(sys_id, item_id, sub_id);
            if let Some(pos) = self.deleted_virtual_nv.iter().position(|&k| k == key) {
                self.deleted_virtual_nv.swap_remove(pos);
            }
        }
    }

    pub(super) fn tombstone_virtual_nv(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        if nv_default_len(sys_id, item_id, sub_id).is_none() {
            return false;
        }
        let key = pack_key(sys_id, item_id, sub_id);
        if self.deleted_virtual_nv.contains(&key) {
            false
        } else {
            self.deleted_virtual_nv.push(key);
            true
        }
    }

    #[inline]
    pub(super) fn nv_default_len_active(
        &self,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
    ) -> Option<usize> {
        let len = nv_default_len(sys_id, item_id, sub_id)?;
        if self.is_virtual_nv_deleted(sys_id, item_id, sub_id) {
            None
        } else {
            Some(len)
        }
    }

    #[inline]
    pub(super) fn nv_effective_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.nv_try_effective_len(sys_id, item_id, sub_id)
            .ok()
            .flatten()
    }

    #[inline]
    pub(super) fn nv_try_effective_len(
        &self,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
    ) -> Result<Option<usize>, ()> {
        match self.nv.try_len(sys_id, item_id, sub_id)? {
            Some(len) => Ok(Some(len)),
            None => Ok(self.nv_default_len_active(sys_id, item_id, sub_id)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub(super) fn emit_nv_read_rsp(
        &self,
        cmd1: u8,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        offset: usize,
        max_len: Option<usize>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
    ) {
        let mut buf = Zeroizing::new([0u8; 2 + 257]);
        let total = self.read_nv_slice_into(sys_id, item_id, sub_id, offset, max_len, &mut buf);
        on_response(MtFrameRef::srsp(MtSubsys::Sys, cmd1, &buf[..total]));
    }

    /// Slow path for [`Self::read_nv_slice_into`] when `offset + take` exceeds
    /// the inline stack buffer.
    #[cold]
    #[inline(never)]
    fn read_nv_slice_slow_into(
        &self,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        offset: usize,
        max_len: Option<usize>,
        buf: &mut [u8; 2 + 257],
    ) -> usize {
        if let Some(mut data) = self.nv.get(sys_id, item_id, sub_id) {
            if offset > data.len() {
                data.as_mut_slice().zeroize();
                buf[0] = ZnpStatus::InvalidParam.as_u8();
                buf[1] = 0;
                return 2;
            }
            let avail = &data[offset..];
            let take = max_len.map_or(avail.len(), |m| m.min(avail.len())).min(248);
            buf[0] = ZnpStatus::Success.as_u8();
            buf[1] = take as u8;
            buf[2..2 + take].copy_from_slice(&avail[..take]);
            data.as_mut_slice().zeroize();
            return 2 + take;
        }
        if let Some(def_len) = self.nv_default_len_active(sys_id, item_id, sub_id) {
            if matches!(self.nv.try_len(sys_id, item_id, sub_id), Ok(None)) {
                if offset > def_len {
                    buf[0] = ZnpStatus::InvalidParam.as_u8();
                    buf[1] = 0;
                    return 2;
                }
                let avail_len = def_len - offset;
                let take = max_len.map_or(avail_len, |m| m.min(avail_len)).min(248);
                buf[0] = ZnpStatus::Success.as_u8();
                buf[1] = take as u8;
                fill_nv_default_slice(sys_id, item_id, sub_id, offset, &mut buf[2..2 + take]);
                return 2 + take;
            }
        }
        buf[0] = ZnpStatus::NvOperFailed.as_u8();
        buf[1] = 0;
        2
    }

    /// Read an NV item slice into `buf[2..]` and write the `[status, len]` header
    /// into `buf[0..2]`, returning the total response payload length (`2 + take`).
    #[inline(never)]
    fn read_nv_slice_into(
        &self,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        offset: usize,
        max_len: Option<usize>,
        buf: &mut [u8; 2 + 257],
    ) -> usize {
        if offset >= buf.len() - 2 {
            return self.read_nv_slice_slow_into(sys_id, item_id, sub_id, offset, max_len, buf);
        }

        let fetched = self
            .nv
            .get_into(sys_id, item_id, sub_id, &mut buf[2..])
            .or_else(|| {
                self.nv_default_len_active(sys_id, item_id, sub_id)?;
                if !matches!(self.nv.try_len(sys_id, item_id, sub_id), Ok(None)) {
                    return None;
                }
                fill_nv_default(sys_id, item_id, sub_id, &mut buf[2..])
            });

        match fetched {
            Some(full_len) => {
                if offset > full_len {
                    buf[0] = ZnpStatus::InvalidParam.as_u8();
                    buf[1] = 0;
                    return 2;
                }
                let avail_len = full_len - offset;
                let take = max_len.map_or(avail_len, |m| m.min(avail_len)).min(248);
                if offset + take <= buf.len() - 2 {
                    if offset > 0 && take > 0 {
                        buf.copy_within(2 + offset..2 + offset + take, 2);
                    }
                    buf[0] = ZnpStatus::Success.as_u8();
                    buf[1] = take as u8;
                    2 + take
                } else {
                    self.read_nv_slice_slow_into(sys_id, item_id, sub_id, offset, max_len, buf)
                }
            }
            None => {
                buf[0] = ZnpStatus::NvOperFailed.as_u8();
                buf[1] = 0;
                2
            }
        }
    }

    #[inline(never)]
    pub(super) fn set_nv_if_changed(
        &mut self,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        value: &[u8],
    ) -> bool {
        if value.len() <= 256 {
            let mut buf = Zeroizing::new([0u8; 257]);
            if let Some(existing_len) =
                self.nv
                    .get_into(sys_id, item_id, sub_id, &mut buf[..value.len() + 1])
            {
                if existing_len == value.len() && &buf[..existing_len] == value {
                    self.clear_virtual_nv_tombstone(sys_id, item_id, sub_id);
                    return true;
                }
            }
        } else if let Some(mut existing) = self.nv.get(sys_id, item_id, sub_id) {
            let unchanged = existing.as_slice() == value;
            existing.as_mut_slice().zeroize();
            if unchanged {
                self.clear_virtual_nv_tombstone(sys_id, item_id, sub_id);
                return true;
            }
        }
        if self.nv.try_set(sys_id, item_id, sub_id, value) {
            self.clear_virtual_nv_tombstone(sys_id, item_id, sub_id);
            true
        } else {
            false
        }
    }

    #[inline]
    pub(super) fn set_osal_if_changed(&mut self, item_id: u16, value: &[u8]) -> bool {
        self.set_nv_if_changed(NV_SYS_ID_OSAL, item_id, NV_OSAL_SUB_ID, value)
    }

    #[inline]
    pub(super) fn write_nv_slice(
        &mut self,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        offset: usize,
        chunk: &[u8],
    ) -> u8 {
        let end = match offset.checked_add(chunk.len()) {
            Some(e) => e,
            None => return ZnpStatus::InvalidParam.as_u8(),
        };
        if end > MAX_NV_ITEM_LEN {
            return ZnpStatus::NvBadItemLen.as_u8();
        }
        let existing_len = match self.nv.try_len(sys_id, item_id, sub_id) {
            Ok(len) => len,
            Err(()) => return ZnpStatus::NvOperFailed.as_u8(),
        };
        self.write_nv_slice_with_len(sys_id, item_id, sub_id, offset, chunk, existing_len)
    }

    #[inline(never)]
    pub(super) fn write_nv_slice_with_len(
        &mut self,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        offset: usize,
        chunk: &[u8],
        existing_len: Option<usize>,
    ) -> u8 {
        let end = match offset.checked_add(chunk.len()) {
            Some(e) => e,
            None => return ZnpStatus::InvalidParam.as_u8(),
        };
        if end > MAX_NV_ITEM_LEN {
            return ZnpStatus::NvBadItemLen.as_u8();
        }
        if end <= 256 {
            let default_len = if existing_len.is_none() {
                self.nv_default_len_active(sys_id, item_id, sub_id)
            } else {
                None
            };
            let cur_len = existing_len.or(default_len).unwrap_or(0);
            if offset == 0 && existing_len.is_none() && default_len.is_none() {
                if !self.nv.try_set(sys_id, item_id, sub_id, chunk) {
                    return ZnpStatus::NvOperFailed.as_u8();
                }
                self.clear_virtual_nv_tombstone(sys_id, item_id, sub_id);
                if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
                    self.sync_from_osal_nv(item_id, chunk);
                }
                return ZnpStatus::Success.as_u8();
            }
            if cur_len <= 256 {
                let mut stack_buf = Zeroizing::new([0u8; 257]);
                let populated_len = if existing_len.is_some() {
                    let Some(n) =
                        self.nv
                            .get_into(sys_id, item_id, sub_id, &mut stack_buf[..cur_len + 1])
                    else {
                        return ZnpStatus::NvOperFailed.as_u8();
                    };
                    n.min(cur_len)
                } else if let Some(def_len) = default_len {
                    let _ = fill_nv_default(sys_id, item_id, sub_id, &mut stack_buf[..def_len]);
                    def_len
                } else {
                    0
                };
                if (existing_len.is_some() || default_len.is_some())
                    && end <= populated_len
                    && &stack_buf[offset..end] == chunk
                {
                    if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
                        self.sync_from_osal_nv(item_id, &stack_buf[..populated_len]);
                    }
                    return ZnpStatus::Success.as_u8();
                }
                let final_len = populated_len.max(end);
                stack_buf[offset..end].copy_from_slice(chunk);
                if !self
                    .nv
                    .try_set(sys_id, item_id, sub_id, &stack_buf[..final_len])
                {
                    return ZnpStatus::NvOperFailed.as_u8();
                }
                self.clear_virtual_nv_tombstone(sys_id, item_id, sub_id);
                if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
                    self.sync_from_osal_nv(item_id, &stack_buf[..final_len]);
                }
                return ZnpStatus::Success.as_u8();
            }
        }
        self.write_nv_slice_slow(sys_id, item_id, sub_id, offset, end, chunk, existing_len)
    }

    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(never)]
    fn write_nv_slice_slow(
        &mut self,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        offset: usize,
        end: usize,
        chunk: &[u8],
        existing_len: Option<usize>,
    ) -> u8 {
        let existing = self.nv.get(sys_id, item_id, sub_id);
        let mut data = match existing {
            Some(mut d) => {
                if end <= d.len() && &d[offset..end] == chunk {
                    if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
                        self.sync_from_osal_nv(item_id, &d);
                    }
                    d.as_mut_slice().zeroize();
                    return ZnpStatus::Success.as_u8();
                }
                d
            }
            None if existing_len.is_some() => {
                return ZnpStatus::NvOperFailed.as_u8();
            }
            None => match self.nv_default_len_active(sys_id, item_id, sub_id) {
                Some(def_len) => {
                    let mut d = vec![0u8; def_len];
                    let _ = fill_nv_default(sys_id, item_id, sub_id, &mut d);
                    if end <= d.len() && &d[offset..end] == chunk {
                        if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
                            self.sync_from_osal_nv(item_id, &d);
                        }
                        d.as_mut_slice().zeroize();
                        return ZnpStatus::Success.as_u8();
                    }
                    d
                }
                None => Vec::new(),
            },
        };
        if end > data.len() {
            data.resize(end, 0);
        }
        data[offset..end].copy_from_slice(chunk);
        if !self.nv.try_set(sys_id, item_id, sub_id, &data) {
            data.as_mut_slice().zeroize();
            return ZnpStatus::NvOperFailed.as_u8();
        }
        self.clear_virtual_nv_tombstone(sys_id, item_id, sub_id);
        if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
            self.sync_from_osal_nv(item_id, &data);
        }
        data.as_mut_slice().zeroize();
        ZnpStatus::Success.as_u8()
    }

    pub(super) fn sync_from_osal_nv(&mut self, id: u16, data: &[u8]) {
        match id {
            NV_EXTADDR if data.len() >= 8 => {
                self.ieee_addr.copy_from_slice(&data[..8]);
                self.extaddr_needs_reconcile = false;
            }
            NV_NIB if data.len() >= 61 => {
                let nib_pan = u16::from_le_bytes([data[33], data[34]]);
                if nib_pan != 0 && nib_pan < 0xFFFF {
                    self.pan_id = nib_pan;
                }
                let nib_mask = u32::from_le_bytes([data[36], data[37], data[38], data[39]]);
                if nib_mask != 0 {
                    self.primary_channel_mask = nib_mask;
                }
                let nib_ch = data[22];
                if (11..=26).contains(&nib_ch) {
                    self.channel = nib_ch;
                    if nib_mask == 0 {
                        self.primary_channel_mask = 1u32 << nib_ch;
                    }
                } else if nib_mask != 0 {
                    if let Some(ch) = first_channel_from_mask(nib_mask) {
                        self.channel = ch;
                    }
                }
                if data[53..61] != [0u8; 8] {
                    self.extended_pan_id.copy_from_slice(&data[53..61]);
                }
            }
            NV_PANID if data.len() >= 2 => {
                self.pan_id = u16::from_le_bytes([data[0], data[1]]);
            }
            NV_EXTENDED_PAN_ID if data.len() >= 8 => {
                self.extended_pan_id.copy_from_slice(&data[..8]);
            }
            NV_CHANLIST if data.len() >= 4 => {
                let mask = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                self.primary_channel_mask = mask;
                if !(11..=26).contains(&self.channel) || (mask & (1u32 << self.channel)) == 0 {
                    if let Some(ch) = first_channel_from_mask(mask) {
                        self.channel = ch;
                    }
                }
            }
            _ => {}
        }
    }

    pub(super) fn read_configured_network_key(&self) -> Option<Zeroizing<[u8; 16]>> {
        let mut buf = Zeroizing::new([0u8; 18]);
        if let Some(len) = self.nv.get_into(
            NV_SYS_ID_OSAL,
            NV_NWK_ACTIVE_KEY_INFO,
            NV_OSAL_SUB_ID,
            &mut buf[..18],
        ) {
            if len >= 17 && buf[1..17] != [0u8; 16] {
                let mut key = Zeroizing::new([0u8; 16]);
                key.copy_from_slice(&buf[1..17]);
                return Some(key);
            }
        }
        if self
            .nv
            .get_into(NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID, &mut buf[..17])
            == Some(16)
            && buf[..16] != [0u8; 16]
        {
            let mut key = Zeroizing::new([0u8; 16]);
            key.copy_from_slice(&buf[..16]);
            return Some(key);
        }
        None
    }
}

/// Normalize Z-Stack 3.x extended legacy ZNP keys `(NV_SYS_ID_ZSTACK, EX_LEGACY_ZNP, sub_id)`
/// to their canonical legacy OSAL representation `(NV_SYS_ID_OSAL, sub_id, NV_OSAL_SUB_ID)`.
#[inline]
pub(super) const fn normalize_nv_key(sys_id: u8, item_id: u16, sub_id: u16) -> (u8, u16, u16) {
    if sys_id == NV_SYS_ID_ZSTACK && item_id == EX_LEGACY_ZNP {
        (NV_SYS_ID_OSAL, sub_id, NV_OSAL_SUB_ID)
    } else {
        (sys_id, item_id, sub_id)
    }
}

/// Zero-flash virtual defaults for Z-Stack 3.x.0 OSAL configuration items and
/// backup-restore tables.
///
/// Returning `None` for `sub_id >= table_cap` ensures `zigbee-herdsman`'s
/// `readTable` loop terminates cleanly on blank NVS.
#[inline]
const fn nv_default_len(sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
    match (sys_id, item_id, sub_id) {
        (
            NV_SYS_ID_OSAL,
            NV_STARTUP_OPTION
            | NV_BCAST_DELIVERY_TIME
            | NV_CONCENTRATOR_ENABLE
            | NV_CONCENTRATOR_DISCOVERY
            | NV_CONCENTRATOR_RC
            | NV_SRC_RTG_EXPIRY_TIME
            | NV_NWK_CHILD_AGE_ENABLE
            | NV_LOGICAL_TYPE
            | NV_ZDO_DIRECT_CB,
            NV_OSAL_SUB_ID,
        ) => Some(1),
        (NV_SYS_ID_OSAL, NV_APS_LINK_KEY_TABLE, NV_OSAL_SUB_ID) => Some(2 + 64 * 5),
        (NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0..64) => Some(11),
        (NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0..64) => Some(19),
        (NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 0..64) => Some(24),
        (NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0..2) => Some(12),
        _ => None,
    }
}

/// Populate `out` with bytes `[offset..offset + out.len()]` of the virtual default
/// for `(sys_id, item_id, sub_id)`. Caller guarantees `offset + out.len() <= def_len`.
fn fill_nv_default_slice(sys_id: u8, item_id: u16, sub_id: u16, offset: usize, out: &mut [u8]) {
    if out.is_empty() {
        return;
    }
    if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
        let scalar_default = match item_id {
            NV_STARTUP_OPTION => Some(0x00u8),
            NV_BCAST_DELIVERY_TIME => Some(30u8),
            NV_CONCENTRATOR_ENABLE => Some(0x01u8),
            NV_CONCENTRATOR_DISCOVERY => Some(120u8),
            NV_CONCENTRATOR_RC => Some(0x01u8),
            NV_SRC_RTG_EXPIRY_TIME => Some(10u8),
            NV_NWK_CHILD_AGE_ENABLE => Some(0x01u8),
            NV_LOGICAL_TYPE => Some(0x00u8),
            NV_ZDO_DIRECT_CB => Some(0x01u8),
            _ => None,
        };
        if let Some(val) = scalar_default {
            if offset == 0 {
                out[0] = val;
            }
            return;
        }
    }
    if sys_id == NV_SYS_ID_OSAL && item_id == NV_APS_LINK_KEY_TABLE && sub_id == NV_OSAL_SUB_ID {
        const EMPTY_APS_LINK_KEY_ENTRY: [u8; 5] = [0xFE, 0xFF, 0xFF, 0xFF, 0x00];
        let mut cur_off = offset;
        let mut dst = out;
        if cur_off == 0 {
            dst[0] = 64; // 64 entries (u16 LE low byte)
            dst = &mut dst[1..];
            cur_off = 1;
        }
        if cur_off == 1 && !dst.is_empty() {
            dst[0] = 0; // u16 LE high byte
            dst = &mut dst[1..];
            cur_off = 2;
        }
        if !dst.is_empty() {
            let phase = (cur_off - 2) % 5;
            if phase != 0 {
                let lead = (5 - phase).min(dst.len());
                dst[..lead].copy_from_slice(&EMPTY_APS_LINK_KEY_ENTRY[phase..phase + lead]);
                dst = &mut dst[lead..];
            }
            let (chunks, rem) = dst.as_chunks_mut::<5>();
            for chunk in chunks {
                *chunk = EMPTY_APS_LINK_KEY_ENTRY;
            }
            rem.copy_from_slice(&EMPTY_APS_LINK_KEY_ENTRY[..rem.len()]);
        }
    } else {
        out.fill(0);
    }
}

/// Populate `out` with the virtual empty-table default for `(sys_id, item_id, sub_id)`,
/// returning the full default byte length if a virtual default exists.
pub(super) fn fill_nv_default(
    sys_id: u8,
    item_id: u16,
    sub_id: u16,
    out: &mut [u8],
) -> Option<usize> {
    let len = nv_default_len(sys_id, item_id, sub_id)?;
    let n = len.min(out.len());
    fill_nv_default_slice(sys_id, item_id, sub_id, 0, &mut out[..n]);
    Some(len)
}
