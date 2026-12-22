// SPDX-License-Identifier: MIT OR Apache-2.0

//! C FFI (`extern "C"`) bindings for `zigbee-ncp`.
//!
//! Matches `include/zigbee_ncp_ffi.h` exactly. This is the ONLY module in
//! `zigbee-ncp` that uses `unsafe`.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
#[cfg(feature = "nv-ram-cache")]
use core::cell::RefCell;
use core::ffi::c_void;
use core::slice;

use zeroize::{Zeroize, Zeroizing};
#[cfg(feature = "nv-ram-cache")]
use zigbee_znp::nv::pack_key;
#[cfg(feature = "nv-ffi-fallback")]
use zigbee_znp::InMemoryNvStore;
use zigbee_znp::NvStore;

#[cfg(feature = "radio-direct")]
use crate::ncp::DirectRadioConfig;
use crate::ncp::ZigbeeNcp;

/// Maximum buffer size when reading an NV item whose `len` callback is not supplied.
const DEFAULT_NV_READ_CAP: usize = 512;

/// Maximum NV item byte length cached in RAM by [`FfiNvStore`].
#[cfg(feature = "nv-ram-cache")]
const MAX_CACHED_ITEM_BYTES: usize = 256;

/// Maximum number of NV keys cached in RAM by [`FfiNvStore`].
#[cfg(feature = "nv-ram-cache")]
const MAX_CACHE_ENTRIES: usize = 128;

/// Maximum total cached NV payload bytes in RAM by [`FfiNvStore`].
#[cfg(feature = "nv-ram-cache")]
const MAX_CACHE_TOTAL_BYTES: usize = 8192;

/// Sentinel return code from C `get`/`len` callbacks indicating `NOT_FOUND`
/// (eligible for negative caching; codes `< -1` represent transient I/O errors
/// and are never negative-cached).
const NV_NOT_FOUND: i32 = -1;

/// Default per-channel Energy Detection scan dwell time in milliseconds when
/// starting a radio-direct ED scan.
#[cfg(feature = "radio-direct")]
const DEFAULT_ED_SCAN_PERIOD_MS: u16 = 138;

/// Internal Spinel status code for `SPINEL_STATUS_DROPPED` (`14`) used when the
/// 300 ms in-flight TX watchdog expires without `zigbee_ncp_on_radio_tx_done`.
#[cfg(feature = "radio-direct")]
const SPINEL_STATUS_DROPPED_U8: u8 = 14;

/// Internal Spinel status code for `SPINEL_STATUS_CCA_FAILURE` (`18`) used when
/// feeding synchronous `tx_psdu` errors back into [`ZigbeeNcp::on_radio_tx_done`].
#[cfg(feature = "radio-direct")]
const SPINEL_STATUS_CCA_FAILURE_U8: u8 = 18;

/// Safety watchdog timeout (300 ms, strictly greater than `rail_driver.c`'s 250 ms
/// TX timeout) for `in_flight_tx_token` so a lost `zigbee_ncp_on_radio_tx_done`
/// callback can never deadlock outbound TX.
#[cfg(feature = "radio-direct")]
const DIRECT_TX_IN_FLIGHT_WATCHDOG_US: u64 = 300_000;

/// Maximum duration (500 ms) an outbound frame stays at the front of the queue when
/// `radio.tx_psdu` repeatedly returns non-zero (`BUSY`) before being dropped as `CCA_FAIL`.
#[cfg(feature = "radio-direct")]
const DIRECT_TX_BUSY_TIMEOUT_US: u64 = 500_000;

/// Maximum number of queued outbound MAC PSDUs in [`DirectTxQueue`].
#[cfg(feature = "radio-direct")]
const MAX_DIRECT_TX_FRAMES: usize = 24;

/// Maximum total queued outbound MAC PSDU bytes in [`DirectTxQueue`].
#[cfg(feature = "radio-direct")]
const MAX_DIRECT_TX_BYTES: usize = 3072;

/// Minimum consumed prefix bytes before [`DirectTxQueue`] compacts in-place.
#[cfg(feature = "radio-direct")]
const DIRECT_TX_COMPACT_MIN_BYTES: usize = 512;

/// Minimum consumed prefix entries before [`DirectTxQueue`] compacts in-place.
#[cfg(feature = "radio-direct")]
const DIRECT_TX_COMPACT_MIN_ENTRIES: usize = 8;

/// Outbound frame transmission callback (`zigbee_ncp_tx_fn`).
pub type ZigbeeNcpTxFn =
    Option<unsafe extern "C" fn(data: *const u8, len: usize, ctx: *mut c_void)>;

/// Non-volatile storage vtable (`zigbee_ncp_nv_vtable_t`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ZigbeeNcpNvVtable {
    pub ctx: *mut c_void,
    pub get: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            sys_id: u8,
            item_id: u16,
            sub_id: u16,
            out_buf: *mut u8,
            buf_cap: usize,
        ) -> i32,
    >,
    pub set: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            sys_id: u8,
            item_id: u16,
            sub_id: u16,
            data: *const u8,
            len: usize,
        ) -> i32,
    >,
    pub del: Option<
        unsafe extern "C" fn(ctx: *mut c_void, sys_id: u8, item_id: u16, sub_id: u16) -> i32,
    >,
    pub len: Option<
        unsafe extern "C" fn(ctx: *mut c_void, sys_id: u8, item_id: u16, sub_id: u16) -> i32,
    >,
}

#[cfg(feature = "nv-ram-cache")]
enum CacheEntry {
    Present(Box<[u8]>),
    Missing,
}

#[cfg(feature = "nv-ram-cache")]
impl Drop for CacheEntry {
    fn drop(&mut self) {
        if let Self::Present(ref mut v) = self {
            v.zeroize();
        }
    }
}

#[cfg(feature = "nv-ram-cache")]
struct FfiNvCache {
    /// Sorted by packed `u64` key; bounded by [`MAX_CACHE_ENTRIES`] (128) and
    /// [`MAX_CACHE_TOTAL_BYTES`] (8192).
    /// Eliminates `BTreeMap<u64, CacheEntry>` codegen/node overhead and packs
    /// each entry to 16 B on 32-bit targets (24 B on 64-bit) via `Box<[u8]>`.
    entries: Vec<(u64, CacheEntry)>,
    total_payload_bytes: usize,
}

#[cfg(feature = "nv-ram-cache")]
impl FfiNvCache {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
            total_payload_bytes: 0,
        }
    }

    #[inline]
    fn entry_len(entry: &CacheEntry) -> usize {
        match entry {
            CacheEntry::Present(v) => v.len(),
            CacheEntry::Missing => 0,
        }
    }

    #[inline]
    fn get(&self, key: u64) -> Option<&CacheEntry> {
        let idx = self.entries.binary_search_by_key(&key, |&(k, _)| k).ok()?;
        Some(&self.entries[idx].1)
    }

    fn remove(&mut self, key: u64) {
        if let Ok(idx) = self.entries.binary_search_by_key(&key, |&(k, _)| k) {
            let (_, removed) = self.entries.remove(idx);
            self.total_payload_bytes = self
                .total_payload_bytes
                .saturating_sub(Self::entry_len(&removed));
        }
    }

    fn evict_for_bytes(&mut self, needed: usize, skip_idx: Option<usize>) -> usize {
        let mut adjusted_idx = skip_idx.unwrap_or(usize::MAX);
        while self.total_payload_bytes.saturating_add(needed) > MAX_CACHE_TOTAL_BYTES {
            let Some(pos) = self.entries.iter().enumerate().find_map(|(i, (_, v))| {
                (i != adjusted_idx && matches!(v, CacheEntry::Present(_))).then_some(i)
            }) else {
                break;
            };
            let (_, removed) = self.entries.remove(pos);
            self.total_payload_bytes = self
                .total_payload_bytes
                .saturating_sub(Self::entry_len(&removed));
            if pos < adjusted_idx {
                adjusted_idx -= 1;
            }
        }
        adjusted_idx
    }

    fn insert(&mut self, key: u64, entry: CacheEntry) {
        let new_len = Self::entry_len(&entry);
        match self.entries.binary_search_by_key(&key, |&(k, _)| k) {
            Ok(idx) => {
                let old_len = Self::entry_len(&self.entries[idx].1);
                self.total_payload_bytes = self.total_payload_bytes.saturating_sub(old_len);
                self.entries[idx].1 = CacheEntry::Missing;
                let idx = if new_len > 0 {
                    self.evict_for_bytes(new_len, Some(idx))
                } else {
                    idx
                };
                self.entries[idx].1 = entry;
                self.total_payload_bytes = self.total_payload_bytes.saturating_add(new_len);
            }
            Err(mut idx) => {
                if self.entries.len() >= MAX_CACHE_ENTRIES {
                    if let Some(removed) = self.evict_one() {
                        if removed < idx {
                            idx -= 1;
                        }
                    }
                }
                if new_len > 0 {
                    while self.total_payload_bytes.saturating_add(new_len) > MAX_CACHE_TOTAL_BYTES {
                        let Some(pos) = self
                            .entries
                            .iter()
                            .position(|(_, v)| matches!(v, CacheEntry::Present(_)))
                        else {
                            break;
                        };
                        let (_, removed) = self.entries.remove(pos);
                        self.total_payload_bytes = self
                            .total_payload_bytes
                            .saturating_sub(Self::entry_len(&removed));
                        if pos < idx {
                            idx -= 1;
                        }
                    }
                }
                self.entries.insert(idx, (key, entry));
                self.total_payload_bytes = self.total_payload_bytes.saturating_add(new_len);
            }
        }
    }

    fn insert_slice(&mut self, key: u64, value: &[u8]) {
        match self.entries.binary_search_by_key(&key, |&(k, _)| k) {
            Ok(idx) => {
                if let CacheEntry::Present(existing) = &mut self.entries[idx].1 {
                    if existing.len() == value.len() {
                        existing.copy_from_slice(value);
                        return;
                    }
                }
                let old_len = Self::entry_len(&self.entries[idx].1);
                self.total_payload_bytes = self.total_payload_bytes.saturating_sub(old_len);
                self.entries[idx].1 = CacheEntry::Missing;
                let idx = self.evict_for_bytes(value.len(), Some(idx));
                self.entries[idx].1 = CacheEntry::Present(value.into());
                self.total_payload_bytes = self.total_payload_bytes.saturating_add(value.len());
            }
            Err(mut idx) => {
                if self.entries.len() >= MAX_CACHE_ENTRIES {
                    if let Some(removed) = self.evict_one() {
                        if removed < idx {
                            idx -= 1;
                        }
                    }
                }
                while self.total_payload_bytes.saturating_add(value.len()) > MAX_CACHE_TOTAL_BYTES {
                    let Some(pos) = self
                        .entries
                        .iter()
                        .position(|(_, v)| matches!(v, CacheEntry::Present(_)))
                    else {
                        break;
                    };
                    let (_, removed) = self.entries.remove(pos);
                    self.total_payload_bytes = self
                        .total_payload_bytes
                        .saturating_sub(Self::entry_len(&removed));
                    if pos < idx {
                        idx -= 1;
                    }
                }
                self.entries
                    .insert(idx, (key, CacheEntry::Present(value.into())));
                self.total_payload_bytes = self.total_payload_bytes.saturating_add(value.len());
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn evict_one(&mut self) -> Option<usize> {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|(_, v)| matches!(v, CacheEntry::Missing))
        {
            self.entries.remove(pos);
            Some(pos)
        } else {
            let last = self.entries.len().checked_sub(1)?;
            let (_, removed) = self.entries.pop()?;
            self.total_payload_bytes = self
                .total_payload_bytes
                .saturating_sub(Self::entry_len(&removed));
            Some(last)
        }
    }
}

/// [`NvStore`] adapter backed by a C vtable, with an optional compact RAM
/// read-through / write-through / negative cache (`nv-ram-cache` feature) and
/// optional fallback to [`InMemoryNvStore`] (when feature `nv-ffi-fallback` is
/// enabled) if both `get` and `set` function pointers are `NULL`.
pub struct FfiNvStore {
    vtable: ZigbeeNcpNvVtable,
    #[cfg(feature = "nv-ram-cache")]
    cache: RefCell<FfiNvCache>,
    #[cfg(feature = "nv-ffi-fallback")]
    fallback: Option<InMemoryNvStore>,
}

impl FfiNvStore {
    /// Construct a new [`FfiNvStore`] backed by a C vtable.
    ///
    /// # Safety
    /// Any non-null function pointers and `vtable.ctx` must remain valid for
    /// the lifetime of this [`FfiNvStore`], and `get` must respect `buf_cap`.
    pub unsafe fn new(vtable: ZigbeeNcpNvVtable) -> Self {
        #[cfg(feature = "nv-ffi-fallback")]
        let fallback = if vtable.get.is_none() && vtable.set.is_none() {
            Some(InMemoryNvStore::new())
        } else {
            None
        };
        Self {
            vtable,
            #[cfg(feature = "nv-ram-cache")]
            cache: RefCell::new(FfiNvCache::new()),
            #[cfg(feature = "nv-ffi-fallback")]
            fallback,
        }
    }
}

impl NvStore for FfiNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        #[cfg(feature = "nv-ffi-fallback")]
        if let Some(ref mem) = self.fallback {
            return mem.get(sys_id, item_id, sub_id);
        }
        #[cfg(feature = "nv-ram-cache")]
        let key = pack_key(sys_id, item_id, sub_id);
        #[cfg(feature = "nv-ram-cache")]
        match self.cache.borrow().get(key) {
            Some(CacheEntry::Present(v)) => return Some(v.to_vec()),
            Some(CacheEntry::Missing) => return None,
            None => {}
        }

        let get_fn = self.vtable.get?;
        #[cfg(feature = "nv-ram-cache")]
        let has_len_fn = self.vtable.len.is_some();
        let cap = if let Some(len_fn) = self.vtable.len {
            // SAFETY: Caller guarantees `vtable.len` and `vtable.ctx` are valid.
            let n = unsafe { len_fn(self.vtable.ctx, sys_id, item_id, sub_id) };
            if n == NV_NOT_FOUND {
                #[cfg(feature = "nv-ram-cache")]
                self.cache.borrow_mut().insert(key, CacheEntry::Missing);
                return None;
            }
            if n < 0 {
                return None;
            }
            (n as usize).max(1)
        } else {
            DEFAULT_NV_READ_CAP
        };
        let mut buf = vec![0u8; cap];
        // SAFETY: `buf` is valid for `cap` writable bytes; caller guarantees
        // `vtable.get` respects `buf_cap` and `vtable.ctx` outlives the handle.
        let n = unsafe {
            get_fn(
                self.vtable.ctx,
                sys_id,
                item_id,
                sub_id,
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        if n == NV_NOT_FOUND {
            buf.zeroize();
            #[cfg(feature = "nv-ram-cache")]
            self.cache.borrow_mut().insert(key, CacheEntry::Missing);
            return None;
        }
        if n < 0 {
            buf.zeroize();
            return None;
        }
        let written = (n as usize).min(buf.len());
        #[cfg(feature = "nv-ram-cache")]
        let complete = has_len_fn || (n as usize) < buf.len();
        buf.truncate(written);
        #[cfg(feature = "nv-ram-cache")]
        if complete && written <= MAX_CACHED_ITEM_BYTES {
            self.cache.borrow_mut().insert_slice(key, &buf);
        }
        Some(buf)
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        #[cfg(feature = "nv-ffi-fallback")]
        if let Some(ref mem) = self.fallback {
            return mem.get_into(sys_id, item_id, sub_id, out);
        }
        #[cfg(feature = "nv-ram-cache")]
        let key = pack_key(sys_id, item_id, sub_id);
        #[cfg(feature = "nv-ram-cache")]
        match self.cache.borrow().get(key) {
            Some(CacheEntry::Present(v)) => {
                let n = v.len().min(out.len());
                out[..n].copy_from_slice(&v[..n]);
                return Some(v.len());
            }
            Some(CacheEntry::Missing) => return None,
            None => {}
        }

        if out.is_empty() {
            return self.len(sys_id, item_id, sub_id);
        }

        let get_fn = self.vtable.get?;
        // SAFETY: `out` is valid for `out.len()` writable bytes; caller guarantees
        // `vtable.get` respects `buf_cap` and `vtable.ctx` outlives the handle.
        let n = unsafe {
            get_fn(
                self.vtable.ctx,
                sys_id,
                item_id,
                sub_id,
                out.as_mut_ptr(),
                out.len(),
            )
        };
        if n == NV_NOT_FOUND {
            #[cfg(feature = "nv-ram-cache")]
            self.cache.borrow_mut().insert(key, CacheEntry::Missing);
            return None;
        }
        if n < 0 {
            return self.get_into_oversized_fallback(
                #[cfg(feature = "nv-ram-cache")]
                key,
                sys_id,
                item_id,
                sub_id,
                out,
                get_fn,
            );
        }
        let n_usize = n as usize;
        if n_usize < out.len() {
            #[cfg(feature = "nv-ram-cache")]
            if n_usize <= MAX_CACHED_ITEM_BYTES {
                self.cache.borrow_mut().insert_slice(key, &out[..n_usize]);
            }
            return Some(n_usize);
        }
        if let Some(len_fn) = self.vtable.len {
            // SAFETY: Caller guarantees `vtable.len` and `vtable.ctx` are valid.
            let full = unsafe { len_fn(self.vtable.ctx, sys_id, item_id, sub_id) };
            if full >= 0 {
                let full_usize = full as usize;
                #[cfg(feature = "nv-ram-cache")]
                if full_usize == n_usize && n_usize <= out.len() && n_usize <= MAX_CACHED_ITEM_BYTES
                {
                    self.cache.borrow_mut().insert_slice(key, &out[..n_usize]);
                }
                return Some(full_usize.max(n_usize));
            }
        }
        Some(n_usize)
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        let _ = self.try_set(sys_id, item_id, sub_id, value);
    }

    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        #[cfg(feature = "nv-ffi-fallback")]
        if let Some(ref mut mem) = self.fallback {
            return mem.try_set(sys_id, item_id, sub_id, value);
        }
        let Some(set_fn) = self.vtable.set else {
            return false;
        };
        #[cfg(feature = "nv-ram-cache")]
        let key = pack_key(sys_id, item_id, sub_id);
        #[cfg(feature = "nv-ram-cache")]
        let cache = self.cache.get_mut();
        #[cfg(feature = "nv-ram-cache")]
        if let Some(CacheEntry::Present(cached)) = cache.get(key) {
            if &**cached == value {
                return true;
            }
        }
        // SAFETY: `value` is valid for `value.len()` readable bytes.
        let rc = unsafe {
            set_fn(
                self.vtable.ctx,
                sys_id,
                item_id,
                sub_id,
                value.as_ptr(),
                value.len(),
            )
        };
        #[cfg(feature = "nv-ram-cache")]
        if rc == 0 {
            if value.len() <= MAX_CACHED_ITEM_BYTES {
                cache.insert_slice(key, value);
            } else {
                cache.remove(key);
            }
        } else {
            cache.remove(key);
        }
        rc == 0
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        #[cfg(feature = "nv-ffi-fallback")]
        if let Some(ref mut mem) = self.fallback {
            return mem.delete(sys_id, item_id, sub_id);
        }
        #[cfg(feature = "nv-ram-cache")]
        let key = pack_key(sys_id, item_id, sub_id);
        #[cfg(feature = "nv-ram-cache")]
        let cache = self.cache.get_mut();
        #[cfg(feature = "nv-ram-cache")]
        if matches!(cache.get(key), Some(CacheEntry::Missing)) {
            return false;
        }
        if let Some(del_fn) = self.vtable.del {
            // SAFETY: Caller guarantees `vtable.del` and `vtable.ctx` are valid.
            let rc = unsafe { del_fn(self.vtable.ctx, sys_id, item_id, sub_id) };
            #[cfg(feature = "nv-ram-cache")]
            if rc >= 0 {
                cache.insert(key, CacheEntry::Missing);
            } else {
                cache.remove(key);
            }
            rc > 0
        } else {
            false
        }
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.try_len(sys_id, item_id, sub_id).ok().flatten()
    }

    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        #[cfg(feature = "nv-ffi-fallback")]
        if let Some(ref mem) = self.fallback {
            return mem.try_len(sys_id, item_id, sub_id);
        }
        #[cfg(feature = "nv-ram-cache")]
        let key = pack_key(sys_id, item_id, sub_id);
        #[cfg(feature = "nv-ram-cache")]
        match self.cache.borrow().get(key) {
            Some(CacheEntry::Present(v)) => return Ok(Some(v.len())),
            Some(CacheEntry::Missing) => return Ok(None),
            None => {}
        }

        if let Some(len_fn) = self.vtable.len {
            // SAFETY: Caller guarantees `vtable.len` and `vtable.ctx` are valid.
            let n = unsafe { len_fn(self.vtable.ctx, sys_id, item_id, sub_id) };
            if n == NV_NOT_FOUND {
                #[cfg(feature = "nv-ram-cache")]
                self.cache.borrow_mut().insert(key, CacheEntry::Missing);
                Ok(None)
            } else if n >= 0 {
                Ok(Some(n as usize))
            } else {
                Err(())
            }
        } else {
            self.try_len_via_get(
                #[cfg(feature = "nv-ram-cache")]
                key,
                sys_id,
                item_id,
                sub_id,
            )
        }
    }
}

impl FfiNvStore {
    #[cold]
    #[inline(never)]
    fn get_into_oversized_fallback(
        &self,
        #[cfg(feature = "nv-ram-cache")] key: u64,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        out: &mut [u8],
        get_fn: unsafe extern "C" fn(*mut c_void, u8, u16, u16, *mut u8, usize) -> i32,
    ) -> Option<usize> {
        if let Some(len_fn) = self.vtable.len {
            // SAFETY: Caller guarantees `vtable.len` and `vtable.ctx` are valid.
            let full = unsafe { len_fn(self.vtable.ctx, sys_id, item_id, sub_id) };
            if full >= 0 && (full as usize) > out.len() {
                let full_usize = full as usize;
                let mut data = vec![0u8; full_usize.max(1)];
                // SAFETY: `data` is valid for `data.len()` writable bytes.
                let m = unsafe {
                    get_fn(
                        self.vtable.ctx,
                        sys_id,
                        item_id,
                        sub_id,
                        data.as_mut_ptr(),
                        data.len(),
                    )
                };
                if m < 0 {
                    data.zeroize();
                    return None;
                }
                let written = (m as usize).min(data.len());
                let copy_len = written.min(out.len());
                out[..copy_len].copy_from_slice(&data[..copy_len]);
                #[cfg(feature = "nv-ram-cache")]
                {
                    if written <= MAX_CACHED_ITEM_BYTES {
                        if written == data.len() && written == data.capacity() {
                            self.cache
                                .borrow_mut()
                                .insert(key, CacheEntry::Present(data.into_boxed_slice()));
                        } else {
                            self.cache.borrow_mut().insert_slice(key, &data[..written]);
                            data.zeroize();
                        }
                    } else {
                        data.zeroize();
                    }
                }
                #[cfg(not(feature = "nv-ram-cache"))]
                {
                    data.zeroize();
                }
                return Some(written);
            }
        } else if out.len() < DEFAULT_NV_READ_CAP {
            let mut data = self.get(sys_id, item_id, sub_id)?;
            let full_len = data.len();
            let copy_len = full_len.min(out.len());
            out[..copy_len].copy_from_slice(&data[..copy_len]);
            data.zeroize();
            return Some(full_len);
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn try_len_via_get(
        &self,
        #[cfg(feature = "nv-ram-cache")] key: u64,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
    ) -> Result<Option<usize>, ()> {
        // Fallback: probe via `get` if `len` was not supplied.
        let Some(get_fn) = self.vtable.get else {
            return Err(());
        };
        let mut buf = vec![0u8; DEFAULT_NV_READ_CAP];
        // SAFETY: Caller guarantees `vtable.get` and `vtable.ctx` are valid,
        // and `buf` provides `buf.len()` writable bytes.
        let n = unsafe {
            get_fn(
                self.vtable.ctx,
                sys_id,
                item_id,
                sub_id,
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        if n == NV_NOT_FOUND {
            buf.zeroize();
            #[cfg(feature = "nv-ram-cache")]
            self.cache.borrow_mut().insert(key, CacheEntry::Missing);
            Ok(None)
        } else if n >= 0 {
            let n_usize = n as usize;
            let written = n_usize.min(buf.len());
            #[cfg(feature = "nv-ram-cache")]
            if n_usize < buf.len() && written <= MAX_CACHED_ITEM_BYTES {
                self.cache.borrow_mut().insert_slice(key, &buf[..written]);
            }
            buf.zeroize();
            Ok(Some(written))
        } else {
            buf.zeroize();
            Err(())
        }
    }
}

/// Direct-radio MAC TX completion status (`zigbee_ncp_tx_status_t`).
#[cfg(feature = "radio-direct")]
pub type ZigbeeNcpTxStatus = u8;

/// Direct-radio TX succeeded (and received ACK if requested).
#[cfg(feature = "radio-direct")]
pub const ZIGBEE_NCP_TX_OK: ZigbeeNcpTxStatus = 0;

/// Direct-radio TX succeeded on air but did not receive the requested IEEE 802.15.4 ACK.
#[cfg(feature = "radio-direct")]
pub const ZIGBEE_NCP_TX_NO_ACK: ZigbeeNcpTxStatus = 1;

/// Direct-radio TX failed due to CCA / channel access failure.
#[cfg(feature = "radio-direct")]
pub const ZIGBEE_NCP_TX_CCA_FAIL: ZigbeeNcpTxStatus = 2;

/// Direct-radio TX was aborted / dropped by the radio driver.
#[cfg(feature = "radio-direct")]
pub const ZIGBEE_NCP_TX_ABORTED: ZigbeeNcpTxStatus = 3;

#[cfg(feature = "radio-direct")]
#[inline]
fn map_tx_status_to_spinel(status: ZigbeeNcpTxStatus) -> u8 {
    match status {
        ZIGBEE_NCP_TX_OK => 0,        // SPINEL_STATUS_OK
        ZIGBEE_NCP_TX_NO_ACK => 17,   // SPINEL_STATUS_NO_ACK
        ZIGBEE_NCP_TX_CCA_FAIL => 18, // SPINEL_STATUS_CCA_FAILURE
        ZIGBEE_NCP_TX_ABORTED => 14,  // SPINEL_STATUS_DROPPED
        _ => 1,                       // generic failure
    }
}

/// Direct-RAIL / onboard IEEE 802.15.4 radio driver vtable (`zigbee_ncp_radio_vtable_t`).
#[cfg(feature = "radio-direct")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ZigbeeNcpRadioVtable {
    pub ctx: *mut c_void,
    pub tx_psdu: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            psdu: *const u8,
            psdu_len: usize,
            channel: u8,
            ack_req: bool,
            tx_token: u8,
        ) -> i32,
    >,
    pub set_enabled: Option<unsafe extern "C" fn(ctx: *mut c_void, enabled: bool)>,
    pub set_channel: Option<unsafe extern "C" fn(ctx: *mut c_void, channel: u8)>,
    pub set_tx_power: Option<unsafe extern "C" fn(ctx: *mut c_void, power_dbm: i8) -> i8>,
    pub set_pan_id: Option<unsafe extern "C" fn(ctx: *mut c_void, pan_id: u16)>,
    pub set_short_addr: Option<unsafe extern "C" fn(ctx: *mut c_void, short_addr: u16)>,
    pub set_ext_addr: Option<unsafe extern "C" fn(ctx: *mut c_void, ext_addr: u64)>,
    pub src_match_enable: Option<unsafe extern "C" fn(ctx: *mut c_void, enabled: bool)>,
    pub src_match_short: Option<unsafe extern "C" fn(ctx: *mut c_void, short_addr: u16, add: bool)>,
    pub src_match_ext: Option<unsafe extern "C" fn(ctx: *mut c_void, ext_addr: u64, add: bool)>,
    pub src_match_clear: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub start_energy_scan:
        Option<unsafe extern "C" fn(ctx: *mut c_void, channel_mask: u32, period_ms: u16)>,
    pub stop_energy_scan: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub reset: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

/// O(1) cursor-based queue for outbound raw MAC PSDU frames in radio-direct mode,
/// avoiding `O(N^2)` shifts when popping frames one-by-one during bursts.
#[cfg(feature = "radio-direct")]
struct DirectTxQueue {
    buf: Vec<u8>,
    entries: Vec<(u16, u8, bool, u8)>,
    head_idx: usize,
    head_offset: usize,
}

#[cfg(feature = "radio-direct")]
impl DirectTxQueue {
    const fn new() -> Self {
        Self {
            buf: Vec::new(),
            entries: Vec::new(),
            head_idx: 0,
            head_offset: 0,
        }
    }

    fn clear(&mut self) {
        if !self.buf.is_empty() {
            self.buf.as_mut_slice().zeroize();
            self.buf.clear();
        }
        self.entries.clear();
        self.head_idx = 0;
        self.head_offset = 0;
    }

    fn live_frames(&self) -> usize {
        self.entries.len().saturating_sub(self.head_idx)
    }

    fn live_bytes(&self) -> usize {
        self.buf.len().saturating_sub(self.head_offset)
    }

    fn compact(&mut self) {
        if self.head_idx == 0 {
            return;
        }
        let remaining = self.buf.len().saturating_sub(self.head_offset);
        if remaining > 0 {
            self.buf.copy_within(self.head_offset.., 0);
        }
        self.buf[remaining..].zeroize();
        self.buf.truncate(remaining);
        self.entries.drain(..self.head_idx);
        self.head_idx = 0;
        self.head_offset = 0;
    }

    fn maybe_compact(&mut self) {
        if self.head_idx > 0
            && (self.head_offset >= DIRECT_TX_COMPACT_MIN_BYTES
                || self.head_idx >= DIRECT_TX_COMPACT_MIN_ENTRIES)
        {
            self.compact();
        }
    }

    fn push(&mut self, psdu: &[u8], channel: u8, ack_req: bool, tx_token: u8) -> bool {
        let Ok(len_u16) = u16::try_from(psdu.len()) else {
            return false;
        };
        if self.head_idx >= self.entries.len() && !self.entries.is_empty() {
            self.clear();
        }
        if self.live_frames() >= MAX_DIRECT_TX_FRAMES
            || self.live_bytes().saturating_add(psdu.len()) > MAX_DIRECT_TX_BYTES
        {
            return false;
        }
        self.maybe_compact();
        if self.head_idx > 0
            && (self.buf.len().saturating_add(psdu.len()) > self.buf.capacity()
                || self.entries.len() == self.entries.capacity())
        {
            self.compact();
        }
        self.buf.extend_from_slice(psdu);
        self.entries.push((len_u16, channel, ack_req, tx_token));
        true
    }

    fn peek(&self) -> Option<(&[u8], u8, bool, u8)> {
        let &(len_u16, channel, ack_req, tx_token) = self.entries.get(self.head_idx)?;
        let len = usize::from(len_u16);
        let end = self.head_offset.checked_add(len)?;
        let psdu = self.buf.get(self.head_offset..end)?;
        Some((psdu, channel, ack_req, tx_token))
    }

    fn pop_front(&mut self) -> bool {
        let Some(&(len_u16, _, _, _)) = self.entries.get(self.head_idx) else {
            return false;
        };
        let end = self
            .head_offset
            .saturating_add(usize::from(len_u16))
            .min(self.buf.len());
        self.buf[self.head_offset..end].zeroize();
        self.head_offset = end;
        self.head_idx += 1;
        if self.head_idx >= self.entries.len() {
            self.clear();
        } else {
            self.maybe_compact();
        }
        true
    }
}

#[cfg(feature = "radio-direct")]
impl Drop for DirectTxQueue {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            self.buf.as_mut_slice().zeroize();
        }
    }
}

#[cfg(feature = "radio-direct")]
struct DirectRadioState {
    vtable: ZigbeeNcpRadioVtable,
    last_config: Option<DirectRadioConfig>,
    hw_reset_pending: bool,
    src_match_enabled: bool,
    last_src_match_short: Vec<u16>,
    last_src_match_ext: Vec<u64>,
    scratch_src_match_short: Vec<u16>,
    scratch_src_match_ext: Vec<u64>,
    in_flight_tx_token: Option<u8>,
    direct_tx_started_us: u64,
    direct_tx_busy_since_us: Option<u64>,
    tx_queue: DirectTxQueue,
}

/// Opaque handle exposed to C callers as `ZigbeeNcpHandle*`.
pub struct ZigbeeNcpHandle {
    ncp: Box<ZigbeeNcp<FfiNvStore>>,
    znp_tx_cb: ZigbeeNcpTxFn,
    znp_tx_ctx: *mut c_void,
    spinel_tx_cb: ZigbeeNcpTxFn,
    spinel_tx_ctx: *mut c_void,
    znp_tx_batching: bool,
    #[cfg(feature = "radio-direct")]
    radio: Option<DirectRadioState>,
    #[cfg(feature = "radio-direct")]
    last_now_us: u64,
}

impl ZigbeeNcpHandle {
    fn flush_znp_tx(&mut self) {
        if let Some(cb) = self.znp_tx_cb {
            let ctx = self.znp_tx_ctx;
            if self.znp_tx_batching {
                self.ncp.drain_znp_tx_contiguous(|bytes| {
                    // SAFETY: `bytes` is valid for `bytes.len()` bytes during callback.
                    unsafe { cb(bytes.as_ptr(), bytes.len(), ctx) };
                });
            } else {
                self.ncp.drain_znp_tx_with(|frame| {
                    // SAFETY: `frame` is valid for `frame.len()` bytes during callback.
                    unsafe { cb(frame.as_ptr(), frame.len(), ctx) };
                });
            }
        } else {
            self.ncp.clear_znp_tx();
        }
    }

    #[cfg(feature = "radio-direct")]
    fn sync_direct_radio_config(&mut self) {
        let Some(ref mut radio_state) = self.radio else {
            return;
        };
        let mut cfg = self.ncp.radio_config_snapshot();
        let prev = radio_state.last_config;
        let vtable = radio_state.vtable;
        let ctx = vtable.ctx;

        // If disabling, stop any active scan, clear source-match, and disable/reset the radio first.
        if prev.is_some_and(|p| p.enabled) && !cfg.enabled {
            if prev.and_then(|p| p.energy_scan_mask).is_some() && cfg.energy_scan_mask.is_none() {
                if let Some(f) = vtable.stop_energy_scan {
                    // SAFETY: Caller guarantees `radio.stop_energy_scan` and `ctx` are valid.
                    unsafe { f(ctx) };
                }
            }
            if radio_state.src_match_enabled {
                if let Some(f) = vtable.src_match_enable {
                    // SAFETY: Caller guarantees `radio.src_match_enable` and `ctx` are valid.
                    unsafe { f(ctx, false) };
                }
                radio_state.src_match_enabled = false;
            }
            if !radio_state.last_src_match_short.is_empty()
                || !radio_state.last_src_match_ext.is_empty()
            {
                if let Some(f) = vtable.src_match_clear {
                    // SAFETY: Caller guarantees `radio.src_match_clear` and `ctx` are valid.
                    unsafe { f(ctx) };
                } else {
                    if let Some(f) = vtable.src_match_short {
                        for &addr in &radio_state.last_src_match_short {
                            // SAFETY: Caller guarantees `radio.src_match_short` and `ctx` are valid.
                            unsafe { f(ctx, addr, false) };
                        }
                    }
                    if let Some(f) = vtable.src_match_ext {
                        for &addr in &radio_state.last_src_match_ext {
                            // SAFETY: Caller guarantees `radio.src_match_ext` and `ctx` are valid.
                            unsafe { f(ctx, addr, false) };
                        }
                    }
                }
                radio_state.last_src_match_short.clear();
                radio_state.last_src_match_ext.clear();
            }
            radio_state.in_flight_tx_token = None;
            radio_state.direct_tx_busy_since_us = None;
            radio_state.tx_queue.clear();
            if let Some(f) = vtable.set_enabled {
                // SAFETY: Caller guarantees `radio.set_enabled` and `ctx` are valid.
                unsafe { f(ctx, false) };
            }
            if let Some(f) = vtable.reset {
                // SAFETY: Caller guarantees `radio.reset` and `ctx` are valid.
                unsafe { f(ctx) };
                radio_state.hw_reset_pending = true;
            }
        }

        let config_prev = if cfg.enabled && radio_state.hw_reset_pending {
            radio_state.hw_reset_pending = false;
            None
        } else {
            prev
        };

        if config_prev.is_none_or(|p| p.ext_addr != cfg.ext_addr) {
            if let Some(f) = vtable.set_ext_addr {
                // SAFETY: Caller guarantees `radio.set_ext_addr` and `ctx` are valid.
                unsafe { f(ctx, cfg.ext_addr) };
            }
        }
        if config_prev.is_none_or(|p| p.short_addr != cfg.short_addr) {
            if let Some(f) = vtable.set_short_addr {
                // SAFETY: Caller guarantees `radio.set_short_addr` and `ctx` are valid.
                unsafe { f(ctx, cfg.short_addr) };
            }
        }
        if config_prev.is_none_or(|p| p.pan_id != cfg.pan_id) {
            if let Some(f) = vtable.set_pan_id {
                // SAFETY: Caller guarantees `radio.set_pan_id` and `ctx` are valid.
                unsafe { f(ctx, cfg.pan_id) };
            }
        }
        let need_channel = config_prev.is_none_or(|p| p.channel != cfg.channel);
        let need_tx_power = config_prev.is_none_or(|p| p.tx_power_dbm != cfg.tx_power_dbm);
        if cfg.channel == 26 {
            // FCC 15.247: lower TX power to <= 0 dBm before tuning onto Channel 26.
            if need_tx_power {
                if let Some(f) = vtable.set_tx_power {
                    // SAFETY: Caller guarantees `radio.set_tx_power` and `ctx` are valid.
                    let actual = unsafe { f(ctx, cfg.tx_power_dbm) };
                    cfg.tx_power_dbm = actual;
                    self.ncp.apply_direct_radio_tx_power(actual);
                }
            }
            if need_channel {
                if let Some(f) = vtable.set_channel {
                    // SAFETY: Caller guarantees `radio.set_channel` and `ctx` are valid.
                    unsafe { f(ctx, cfg.channel) };
                }
            }
        } else {
            // Leaving Channel 26 (or normal channel): tune channel before raising TX power.
            if need_channel {
                if let Some(f) = vtable.set_channel {
                    // SAFETY: Caller guarantees `radio.set_channel` and `ctx` are valid.
                    unsafe { f(ctx, cfg.channel) };
                }
            }
            if need_tx_power {
                if let Some(f) = vtable.set_tx_power {
                    // SAFETY: Caller guarantees `radio.set_tx_power` and `ctx` are valid.
                    let actual = unsafe { f(ctx, cfg.tx_power_dbm) };
                    cfg.tx_power_dbm = actual;
                    self.ncp.apply_direct_radio_tx_power(actual);
                }
            }
        }

        // Apply `set_enabled` after address/channel/power setup when enabling (or on initial sync).
        if prev.is_none_or(|p| !p.enabled && cfg.enabled) {
            if let Some(f) = vtable.set_enabled {
                // SAFETY: Caller guarantees `radio.set_enabled` and `ctx` are valid.
                unsafe { f(ctx, cfg.enabled) };
            }
        }

        // Sync hardware Frame-Pending source-match table when radio is enabled.
        if cfg.enabled {
            if !radio_state.src_match_enabled {
                if let Some(f) = vtable.src_match_clear {
                    // SAFETY: Caller guarantees `radio.src_match_clear` and `ctx` are valid.
                    unsafe { f(ctx) };
                }
                if let Some(f) = vtable.src_match_enable {
                    // SAFETY: Caller guarantees `radio.src_match_enable` and `ctx` are valid.
                    unsafe { f(ctx, true) };
                }
                radio_state.src_match_enabled = true;
                radio_state.last_src_match_short.clear();
                radio_state.last_src_match_ext.clear();
            }
            if vtable.src_match_short.is_some() || vtable.src_match_ext.is_some() {
                self.ncp.fill_indirect_tx_src_match_addrs(
                    &mut radio_state.scratch_src_match_short,
                    &mut radio_state.scratch_src_match_ext,
                );
                if radio_state.scratch_src_match_short != radio_state.last_src_match_short {
                    if let Some(f) = vtable.src_match_short {
                        for &old in &radio_state.last_src_match_short {
                            if radio_state
                                .scratch_src_match_short
                                .binary_search(&old)
                                .is_err()
                            {
                                // SAFETY: Caller guarantees `radio.src_match_short` and `ctx` are valid.
                                unsafe { f(ctx, old, false) };
                            }
                        }
                        for &new in &radio_state.scratch_src_match_short {
                            if radio_state
                                .last_src_match_short
                                .binary_search(&new)
                                .is_err()
                            {
                                // SAFETY: Caller guarantees `radio.src_match_short` and `ctx` are valid.
                                unsafe { f(ctx, new, true) };
                            }
                        }
                    }
                    core::mem::swap(
                        &mut radio_state.last_src_match_short,
                        &mut radio_state.scratch_src_match_short,
                    );
                }
                if radio_state.scratch_src_match_ext != radio_state.last_src_match_ext {
                    if let Some(f) = vtable.src_match_ext {
                        for &old in &radio_state.last_src_match_ext {
                            if radio_state
                                .scratch_src_match_ext
                                .binary_search(&old)
                                .is_err()
                            {
                                // SAFETY: Caller guarantees `radio.src_match_ext` and `ctx` are valid.
                                unsafe { f(ctx, old, false) };
                            }
                        }
                        for &new in &radio_state.scratch_src_match_ext {
                            if radio_state.last_src_match_ext.binary_search(&new).is_err() {
                                // SAFETY: Caller guarantees `radio.src_match_ext` and `ctx` are valid.
                                unsafe { f(ctx, new, true) };
                            }
                        }
                    }
                    core::mem::swap(
                        &mut radio_state.last_src_match_ext,
                        &mut radio_state.scratch_src_match_ext,
                    );
                }
            }
        }

        // Sync Energy Detection scan start/stop transitions.
        let prev_scan = prev.and_then(|p| p.energy_scan_mask.map(|m| (m, p.energy_scan_period_ms)));
        let next_scan = cfg.energy_scan_mask.map(|m| (m, cfg.energy_scan_period_ms));
        if prev_scan != next_scan {
            match (prev_scan, next_scan) {
                (None, Some((mask, period_ms))) => {
                    if let Some(f) = vtable.start_energy_scan {
                        let eff_period = if period_ms != 0 {
                            period_ms
                        } else {
                            DEFAULT_ED_SCAN_PERIOD_MS
                        };
                        // SAFETY: Caller guarantees `radio.start_energy_scan` and `ctx` are valid.
                        unsafe { f(ctx, mask, eff_period) };
                    }
                }
                (Some(_), Some((mask, period_ms))) => {
                    if let Some(f) = vtable.stop_energy_scan {
                        // SAFETY: Caller guarantees `radio.stop_energy_scan` and `ctx` are valid.
                        unsafe { f(ctx) };
                    }
                    if let Some(f) = vtable.start_energy_scan {
                        let eff_period = if period_ms != 0 {
                            period_ms
                        } else {
                            DEFAULT_ED_SCAN_PERIOD_MS
                        };
                        // SAFETY: Caller guarantees `radio.start_energy_scan` and `ctx` are valid.
                        unsafe { f(ctx, mask, eff_period) };
                    }
                }
                (Some(_), None) => {
                    // Only call stop if we didn't already call it above during disable.
                    if !(prev.is_some_and(|p| p.enabled) && !cfg.enabled) {
                        if let Some(f) = vtable.stop_energy_scan {
                            // SAFETY: Caller guarantees `radio.stop_energy_scan` and `ctx` are valid.
                            unsafe { f(ctx) };
                        }
                    }
                }
                (None, None) => {}
            }
        }

        radio_state.last_config = Some(cfg);
    }

    fn flush_outputs(&mut self) {
        self.flush_znp_tx();

        #[cfg(feature = "radio-direct")]
        if self.radio.is_some() {
            self.sync_direct_radio_config();
            let now_us = self.last_now_us;
            let Some(vtable) = self.radio.as_ref().map(|r| r.vtable) else {
                return;
            };
            if let Some(tx_fn) = vtable.tx_psdu {
                let ctx = vtable.ctx;
                // Drain newly queued raw MAC frames into our bounded O(1) cursor queue.
                let mut dropped_tokens: [u8; 16] = [0; 16];
                let mut dropped_count: usize = 0;
                if let Some(ref mut radio_state) = self.radio {
                    self.ncp
                        .drain_raw_mac_tx_with(|psdu, channel, ack_req, tx_token| {
                            if !radio_state.tx_queue.push(psdu, channel, ack_req, tx_token)
                                && tx_token != 0
                                && dropped_count < dropped_tokens.len()
                            {
                                dropped_tokens[dropped_count] = tx_token;
                                dropped_count += 1;
                            }
                        });
                }
                if dropped_count > 0 {
                    for &tok in &dropped_tokens[..dropped_count] {
                        self.ncp
                            .on_radio_tx_done(tok, SPINEL_STATUS_DROPPED_U8, now_us);
                    }
                    self.flush_znp_tx();
                }

                // Safety watchdog: release the in-flight gate if a `zigbee_ncp_on_radio_tx_done`
                // callback was lost so outbound TX can never deadlock, and notify `ZigbeeNcp`.
                let mut watchdog_dropped_token: Option<u8> = None;
                if let Some(ref mut radio_state) = self.radio {
                    if let Some(tok) = radio_state.in_flight_tx_token {
                        if now_us.saturating_sub(radio_state.direct_tx_started_us)
                            >= DIRECT_TX_IN_FLIGHT_WATCHDOG_US
                        {
                            radio_state.in_flight_tx_token = None;
                            if tok != 0 {
                                watchdog_dropped_token = Some(tok);
                            }
                        }
                    }
                }
                if let Some(tok) = watchdog_dropped_token {
                    self.ncp
                        .on_radio_tx_done(tok, SPINEL_STATUS_DROPPED_U8, now_us);
                    self.flush_znp_tx();
                }

                let mut failed_token: Option<u8> = None;
                if let Some(radio_state) = self.radio.as_mut() {
                    if radio_state.in_flight_tx_token.is_none() {
                        let attempt = if let Some((psdu, channel, ack_req, tx_token)) =
                            radio_state.tx_queue.peek()
                        {
                            // SAFETY: `psdu` is valid for `psdu.len()` bytes during callback;
                            // caller guarantees `tx_psdu` and `ctx` are valid.
                            let rc = unsafe {
                                tx_fn(ctx, psdu.as_ptr(), psdu.len(), channel, ack_req, tx_token)
                            };
                            Some((rc, tx_token))
                        } else {
                            None
                        };

                        match attempt {
                            None => {
                                radio_state.direct_tx_busy_since_us = None;
                            }
                            Some((0, tx_token)) => {
                                radio_state.tx_queue.pop_front();
                                radio_state.direct_tx_busy_since_us = None;
                                radio_state.in_flight_tx_token = Some(tx_token);
                                radio_state.direct_tx_started_us = now_us;
                            }
                            Some((_, tx_token)) => {
                                // Single-in-flight radio driver returned BUSY: keep frame at front of
                                // queue and retry on next `on_radio_tx_done` or `zigbee_ncp_tick`,
                                // dropping as CCA_FAIL only if busy persists past 500 ms.
                                let since =
                                    *radio_state.direct_tx_busy_since_us.get_or_insert(now_us);
                                if now_us.saturating_sub(since) >= DIRECT_TX_BUSY_TIMEOUT_US {
                                    radio_state.tx_queue.pop_front();
                                    radio_state.direct_tx_busy_since_us = None;
                                    if tx_token != 0 {
                                        failed_token = Some(tx_token);
                                    }
                                }
                            }
                        }
                    }
                }

                if let Some(tok) = failed_token {
                    self.ncp
                        .on_radio_tx_done(tok, SPINEL_STATUS_CCA_FAILURE_U8, now_us);
                    let mut dropped_retry_tokens: [u8; 16] = [0; 16];
                    let mut dropped_retry_count: usize = 0;
                    if let Some(ref mut radio_state) = self.radio {
                        self.ncp
                            .drain_raw_mac_tx_with(|psdu, channel, ack_req, tx_token| {
                                if !radio_state.tx_queue.push(psdu, channel, ack_req, tx_token)
                                    && tx_token != 0
                                    && dropped_retry_count < dropped_retry_tokens.len()
                                {
                                    dropped_retry_tokens[dropped_retry_count] = tx_token;
                                    dropped_retry_count += 1;
                                }
                            });
                    }
                    for &dropped_tok in &dropped_retry_tokens[..dropped_retry_count] {
                        self.ncp
                            .on_radio_tx_done(dropped_tok, SPINEL_STATUS_DROPPED_U8, now_us);
                    }
                    self.flush_znp_tx();
                }
            } else {
                self.ncp.clear_spinel_tx();
                if let Some(ref mut radio_state) = self.radio {
                    radio_state.tx_queue.clear();
                }
            }
            return;
        }

        if let Some(cb) = self.spinel_tx_cb {
            let ctx = self.spinel_tx_ctx;
            self.ncp.drain_spinel_tx_with(|frame| {
                // SAFETY: `frame` is valid for `frame.len()` bytes during callback.
                unsafe { cb(frame.as_ptr(), frame.len(), ctx) };
            });
        } else {
            self.ncp.clear_spinel_tx();
        }
    }
}

/// Create a new Zigbee 3.0 NCP instance.
///
/// # Safety
/// - If `tclk_seed_32` is non-null, it must point to 32 readable, initialized
///   bytes valid for the duration of this call (`slice::from_raw_parts`).
/// - Any non-null function pointers and context pointers in `nv`, `znp_tx_cb`,
///   and `spinel_tx_cb` must remain valid until `zigbee_ncp_destroy` is called.
/// - Callbacks invoked by the NCP (`nv.*`, `znp_tx_cb`, `spinel_tx_cb`) must
///   **not** re-enter any `zigbee_ncp_*` function on the same handle.
#[cold]
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_create(
    coordinator_ieee: u64,
    tclk_seed_32: *const u8,
    nv: ZigbeeNcpNvVtable,
    znp_tx_cb: ZigbeeNcpTxFn,
    znp_tx_ctx: *mut c_void,
    spinel_tx_cb: ZigbeeNcpTxFn,
    spinel_tx_ctx: *mut c_void,
) -> *mut ZigbeeNcpHandle {
    #[cfg(not(feature = "nv-ffi-fallback"))]
    if nv.get.is_none() || nv.set.is_none() {
        return core::ptr::null_mut();
    }

    let seed: Option<Zeroizing<[u8; 32]>> = if tclk_seed_32.is_null() {
        None
    } else {
        // SAFETY: Caller guarantees `tclk_seed_32` points to 32 readable bytes.
        let s = unsafe { slice::from_raw_parts(tclk_seed_32, 32) };
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(s);
        Some(arr)
    };

    // SAFETY: Caller guarantees `nv` vtable pointers and context remain valid
    // until `zigbee_ncp_destroy` is called.
    let store = unsafe { FfiNvStore::new(nv) };
    let ncp = ZigbeeNcp::new_boxed_zeroizing(store, coordinator_ieee, seed);
    let handle = Box::new(ZigbeeNcpHandle {
        ncp,
        znp_tx_cb,
        znp_tx_ctx,
        spinel_tx_cb,
        spinel_tx_ctx,
        znp_tx_batching: false,
        #[cfg(feature = "radio-direct")]
        radio: None,
        #[cfg(feature = "radio-direct")]
        last_now_us: 0,
    });
    Box::into_raw(handle)
}

/// Create a new Zigbee 3.0 NCP instance wired directly to an onboard IEEE 802.15.4
/// radio driver (e.g. Silicon Labs RAIL on EFR32MG21/MG24) without Spinel framing.
///
/// # Safety
/// - If `tclk_seed_32` is non-null, it must point to 32 readable, initialized
///   bytes valid for the duration of this call (`slice::from_raw_parts`).
/// - Any non-null function pointers and context pointers in `nv`, `znp_tx_cb`,
///   and `radio` must remain valid until `zigbee_ncp_destroy` is called.
/// - Callbacks invoked by the NCP (`nv.*`, `znp_tx_cb`, `radio.*`) must
///   **not** re-enter any `zigbee_ncp_*` function on the same handle.
#[cfg(feature = "radio-direct")]
#[cold]
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_create_direct_radio(
    coordinator_ieee: u64,
    tclk_seed_32: *const u8,
    nv: ZigbeeNcpNvVtable,
    znp_tx_cb: ZigbeeNcpTxFn,
    znp_tx_ctx: *mut c_void,
    radio: ZigbeeNcpRadioVtable,
) -> *mut ZigbeeNcpHandle {
    #[cfg(not(feature = "nv-ffi-fallback"))]
    if nv.get.is_none() || nv.set.is_none() {
        return core::ptr::null_mut();
    }

    let seed: Option<Zeroizing<[u8; 32]>> = if tclk_seed_32.is_null() {
        None
    } else {
        // SAFETY: Caller guarantees `tclk_seed_32` points to 32 readable bytes.
        let s = unsafe { slice::from_raw_parts(tclk_seed_32, 32) };
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(s);
        Some(arr)
    };

    // SAFETY: Caller guarantees `nv` vtable pointers and context remain valid
    // until `zigbee_ncp_destroy` is called.
    let store = unsafe { FfiNvStore::new(nv) };
    let mut ncp = ZigbeeNcp::new_boxed_zeroizing(store, coordinator_ieee, seed);
    ncp.set_radio_supports_energy_scan(radio.start_energy_scan.is_some());
    ncp.set_direct_radio_tx_tracking(true);
    let handle = Box::new(ZigbeeNcpHandle {
        ncp,
        znp_tx_cb,
        znp_tx_ctx,
        spinel_tx_cb: None,
        spinel_tx_ctx: core::ptr::null_mut(),
        znp_tx_batching: false,
        radio: Some(DirectRadioState {
            vtable: radio,
            last_config: None,
            hw_reset_pending: false,
            src_match_enabled: false,
            last_src_match_short: Vec::new(),
            last_src_match_ext: Vec::new(),
            scratch_src_match_short: Vec::new(),
            scratch_src_match_ext: Vec::new(),
            in_flight_tx_token: None,
            direct_tx_started_us: 0,
            direct_tx_busy_since_us: None,
            tx_queue: DirectTxQueue::new(),
        }),
        last_now_us: 0,
    });
    Box::into_raw(handle)
}

/// Destroy a Zigbee 3.0 NCP instance created by [`zigbee_ncp_create`].
///
/// # Safety
/// - `handle` must be either `NULL` or a pointer returned by [`zigbee_ncp_create`]
///   that has not already been destroyed.
/// - Caller must have exclusive access to `handle` (no concurrent calls on the
///   same handle, and no re-entrant calls from callbacks).
#[cold]
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_destroy(handle: *mut ZigbeeNcpHandle) {
    if !handle.is_null() {
        // SAFETY: `handle` was created via `Box::into_raw` in `zigbee_ncp_create`.
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Feed raw serial bytes from the ZNP host into the NCP.
///
/// # Safety
/// - `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create`] with
///   exclusive access (not accessed concurrently or re-entrantly from callbacks).
/// - If `len > 0`, `data` must be non-null, point to `len` readable initialized
///   bytes within a single allocated object (`len <= isize::MAX`), and not be
///   mutated for the duration of this call (`slice::from_raw_parts`).
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_feed_znp_bytes(
    handle: *mut ZigbeeNcpHandle,
    data: *const u8,
    len: usize,
    now_us: u64,
) {
    if handle.is_null() || (len > 0 && data.is_null()) {
        return;
    }
    // SAFETY: Non-null handle with exclusive access guaranteed by caller.
    let h = unsafe { &mut *handle };
    #[cfg(feature = "radio-direct")]
    {
        h.last_now_us = h.last_now_us.max(now_us);
    }
    let bytes = if len == 0 {
        &[]
    } else {
        // SAFETY: `len > 0` and `data` is non-null; caller guarantees `data`
        // points to `len` readable initialized bytes for the call duration.
        unsafe { slice::from_raw_parts(data, len) }
    };
    h.ncp.feed_znp_bytes(bytes, now_us);
    h.flush_outputs();
}

/// Feed one decoded Spinel `IID 1` frame from the MG24 RCP into the NCP.
///
/// # Safety
/// - `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create`] with
///   exclusive access (not accessed concurrently or re-entrantly from callbacks).
/// - If `len > 0`, `frame` must be non-null, point to `len` readable initialized
///   bytes within a single allocated object (`len <= isize::MAX`), and not be
///   mutated for the duration of this call (`slice::from_raw_parts`).
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_feed_spinel_frame(
    handle: *mut ZigbeeNcpHandle,
    frame: *const u8,
    len: usize,
    now_us: u64,
) {
    if handle.is_null() || (len > 0 && frame.is_null()) {
        return;
    }
    // SAFETY: Non-null handle with exclusive access guaranteed by caller.
    let h = unsafe { &mut *handle };
    let bytes = if len == 0 {
        &[]
    } else {
        // SAFETY: `len > 0` and `frame` is non-null; caller guarantees `frame`
        // points to `len` readable initialized bytes for the call duration.
        unsafe { slice::from_raw_parts(frame, len) }
    };
    let _ = h.ncp.feed_spinel_frame(bytes, now_us);
    h.flush_outputs();
}

/// Advance periodic NCP timers to `now_us`.
///
/// # Safety
/// - `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create`] with
///   exclusive access (not accessed concurrently or re-entrantly from callbacks).
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_tick(handle: *mut ZigbeeNcpHandle, now_us: u64) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Non-null handle from `zigbee_ncp_create` with exclusive access.
    let h = unsafe { &mut *handle };
    #[cfg(feature = "radio-direct")]
    {
        h.last_now_us = h.last_now_us.max(now_us);
    }
    h.ncp.tick(now_us);
    h.flush_outputs();
}

/// Return the earliest timestamp (in microseconds, `>= 1`) when [`zigbee_ncp_tick`]
/// has scheduled work to emit or expire, or `0` if `handle` is `NULL` or idle.
///
/// # Safety
/// - `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create`] with
///   exclusive access (not accessed concurrently or re-entrantly from callbacks).
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_next_wakeup_us(
    handle: *mut ZigbeeNcpHandle,
    now_us: u64,
) -> u64 {
    if handle.is_null() {
        return 0;
    }
    // SAFETY: Non-null handle from `zigbee_ncp_create` with exclusive access.
    let h = unsafe { &*handle };
    #[cfg_attr(not(feature = "radio-direct"), allow(unused_mut))]
    let mut earliest = h.ncp.next_wakeup_us(now_us);
    #[cfg(feature = "radio-direct")]
    if let Some(ref radio) = h.radio {
        let mut consider = |ts: u64| {
            let clamped = ts.max(now_us);
            earliest = Some(earliest.map_or(clamped, |e| e.min(clamped)));
        };
        if radio.in_flight_tx_token.is_some() {
            consider(
                radio
                    .direct_tx_started_us
                    .saturating_add(DIRECT_TX_IN_FLIGHT_WATCHDOG_US),
            );
        }
        if radio.in_flight_tx_token.is_none() && radio.tx_queue.peek().is_some() {
            if let Some(since) = radio.direct_tx_busy_since_us {
                let cap = since.saturating_add(DIRECT_TX_BUSY_TIMEOUT_US);
                consider(now_us.saturating_add(1_000).min(cap));
            } else {
                consider(now_us);
            }
        }
    }
    earliest.map_or(0, |ts| ts.max(1))
}

/// Feed one raw IEEE 802.15.4 MAC PSDU received directly from an onboard radio
/// driver (e.g. Silicon Labs RAIL) into a radio-direct NCP handle.
///
/// # Safety
/// - `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create_direct_radio`]
///   with exclusive access (not accessed concurrently or re-entrantly from callbacks).
/// - If `psdu_len > 0`, `psdu` must be non-null, point to `psdu_len` readable
///   initialized bytes within a single allocated object (`psdu_len <= isize::MAX`),
///   and not be mutated for the duration of this call.
#[cfg(feature = "radio-direct")]
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_feed_raw_frame(
    handle: *mut ZigbeeNcpHandle,
    psdu: *const u8,
    psdu_len: usize,
    rssi_dbm: i8,
    lqi: u8,
    now_us: u64,
) {
    if handle.is_null() || (psdu_len > 0 && psdu.is_null()) {
        return;
    }
    // SAFETY: Non-null handle with exclusive access guaranteed by caller.
    let h = unsafe { &mut *handle };
    h.last_now_us = h.last_now_us.max(now_us);
    let bytes = if psdu_len == 0 {
        &[]
    } else {
        // SAFETY: `psdu_len > 0` and `psdu` is non-null; caller guarantees `psdu`
        // points to `psdu_len` readable initialized bytes for the call duration.
        unsafe { slice::from_raw_parts(psdu, psdu_len) }
    };
    let _ = h.ncp.feed_raw_mac_frame(bytes, rssi_dbm, lqi, now_us);
    h.flush_outputs();
}

/// Notify a radio-direct NCP handle that an outbound MAC PSDU transmission
/// identified by `tx_token` completed with `status` (`zigbee_ncp_tx_status_t`).
///
/// # Safety
/// - `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create_direct_radio`]
///   with exclusive access (not accessed concurrently or re-entrantly from callbacks).
#[cfg(feature = "radio-direct")]
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_on_radio_tx_done(
    handle: *mut ZigbeeNcpHandle,
    tx_token: u8,
    status: ZigbeeNcpTxStatus,
    now_us: u64,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Non-null handle with exclusive access guaranteed by caller.
    let h = unsafe { &mut *handle };
    h.last_now_us = h.last_now_us.max(now_us);
    let matched_in_flight = if let Some(ref mut radio_state) = h.radio {
        match radio_state.in_flight_tx_token {
            Some(active) if active == tx_token => {
                radio_state.in_flight_tx_token = None;
                true
            }
            Some(_) => return,
            None => false,
        }
    } else {
        true
    };
    if matched_in_flight {
        h.ncp
            .on_radio_tx_done(tx_token, map_tx_status_to_spinel(status), now_us);
    }
    h.flush_outputs();
}

/// Deliver one hardware Energy Detection scan channel sample (and optional scan
/// completion) from an onboard radio driver into a radio-direct NCP handle.
///
/// # Safety
/// - `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create_direct_radio`]
///   with exclusive access (not accessed concurrently or re-entrantly from callbacks).
#[cfg(feature = "radio-direct")]
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_on_energy_scan_result(
    handle: *mut ZigbeeNcpHandle,
    channel: u8,
    rssi_dbm: i8,
    scan_complete: bool,
    now_us: u64,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Non-null handle with exclusive access guaranteed by caller.
    let h = unsafe { &mut *handle };
    h.last_now_us = h.last_now_us.max(now_us);
    h.ncp
        .on_energy_scan_result(channel, rssi_dbm, scan_complete, now_us);
    h.flush_outputs();
}

/// Notify the NCP that the USB/serial host disconnected.
///
/// # Safety
/// - `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create`] with
///   exclusive access (not accessed concurrently or re-entrantly from callbacks).
#[cold]
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_on_host_disconnect(handle: *mut ZigbeeNcpHandle) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Non-null handle from `zigbee_ncp_create` with exclusive access.
    let h = unsafe { &mut *handle };
    h.ncp.on_host_disconnect();
    h.flush_outputs();
}

/// Enable or disable OpenThread `StreamRaw` TX metadata framing on outbound
/// Spinel `IID 1` `PROP_STREAM_RAW` frames.
///
/// # Safety
/// - `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create`] with
///   exclusive access (not accessed concurrently or re-entrantly from callbacks).
#[cold]
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_set_ot_stream_raw_meta(
    handle: *mut ZigbeeNcpHandle,
    enabled: bool,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Non-null handle from `zigbee_ncp_create` with exclusive access.
    let h = unsafe { &mut *handle };
    #[cfg(feature = "radio-direct")]
    if h.radio.is_some() {
        return;
    }
    h.ncp.set_ot_stream_raw_meta(enabled);
}

/// Enable or disable contiguous ZNP TX batching in `znp_tx_cb`.
///
/// When `enabled` is `false` (default), `znp_tx_cb` is invoked once per queued ZNP MT frame.
/// When `enabled` is `true`, all ZNP MT frames queued during a single `zigbee_ncp_*` call
/// are delivered as one contiguous byte slice in a single `znp_tx_cb` invocation.
///
/// # Safety
/// - `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create`] with
///   exclusive access (not accessed concurrently or re-entrantly from callbacks).
#[cold]
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_set_znp_tx_batching(
    handle: *mut ZigbeeNcpHandle,
    enabled: bool,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Non-null handle from `zigbee_ncp_create` with exclusive access.
    let h = unsafe { &mut *handle };
    h.znp_tx_batching = enabled;
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicUsize, Ordering};

    struct TestNvCtx {
        data: Vec<u8>,
        len_calls: AtomicUsize,
        get_calls: AtomicUsize,
    }

    unsafe extern "C" fn test_get(
        ctx: *mut c_void,
        _sys_id: u8,
        _item_id: u16,
        _sub_id: u16,
        buf: *mut u8,
        buf_cap: usize,
    ) -> i32 {
        let state = unsafe { &*(ctx as *const TestNvCtx) };
        state.get_calls.fetch_add(1, Ordering::Relaxed);
        if buf_cap < state.data.len() {
            return -2; // buffer too small
        }
        unsafe {
            core::ptr::copy_nonoverlapping(state.data.as_ptr(), buf, state.data.len());
        }
        state.data.len() as i32
    }

    unsafe extern "C" fn test_len(
        ctx: *mut c_void,
        _sys_id: u8,
        _item_id: u16,
        _sub_id: u16,
    ) -> i32 {
        let state = unsafe { &*(ctx as *const TestNvCtx) };
        state.len_calls.fetch_add(1, Ordering::Relaxed);
        state.data.len() as i32
    }

    #[test]
    fn ffi_nv_store_get_into_falls_back_when_vtable_len_is_none() {
        let payload: Vec<u8> = (0u8..40).collect();
        let mut ctx = TestNvCtx {
            data: payload.clone(),
            len_calls: AtomicUsize::new(0),
            get_calls: AtomicUsize::new(0),
        };
        let store = unsafe {
            FfiNvStore::new(ZigbeeNcpNvVtable {
                ctx: (&mut ctx as *mut TestNvCtx).cast(),
                get: Some(test_get),
                set: None,
                del: None,
                len: None,
            })
        };

        let mut small = [0u8; 16];
        let full_len = store.get_into(0x01, 0x004C, 0, &mut small);
        assert_eq!(full_len, Some(40));
        assert_eq!(&small[..], &payload[..16]);
        assert_eq!(ctx.len_calls.load(Ordering::Relaxed), 0);
        // 1st call fails with -2 on 16-byte buffer, 2nd call via self.get succeeds with DEFAULT_NV_READ_CAP.
        assert_eq!(ctx.get_calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn ffi_nv_store_get_into_with_len_fn_avoids_duplicate_len_call() {
        let payload: Vec<u8> = (0u8..64).collect();
        let mut ctx = TestNvCtx {
            data: payload.clone(),
            len_calls: AtomicUsize::new(0),
            get_calls: AtomicUsize::new(0),
        };
        let store = unsafe {
            FfiNvStore::new(ZigbeeNcpNvVtable {
                ctx: (&mut ctx as *mut TestNvCtx).cast(),
                get: Some(test_get),
                set: None,
                del: None,
                len: Some(test_len),
            })
        };

        let mut small = [0u8; 16];
        let full_len = store.get_into(0x01, 0x004C, 0, &mut small);
        assert_eq!(full_len, Some(64));
        assert_eq!(&small[..], &payload[..16]);
        // Only a single `len_fn` call (no duplicate call via `self.get`).
        assert_eq!(ctx.len_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn ffi_nv_store_try_set_returns_false_on_readonly_vtable_even_on_cache_hit() {
        let payload: Vec<u8> = vec![0x11, 0x22, 0x33, 0x44];
        let mut ctx = TestNvCtx {
            data: payload.clone(),
            len_calls: AtomicUsize::new(0),
            get_calls: AtomicUsize::new(0),
        };
        let mut store = unsafe {
            FfiNvStore::new(ZigbeeNcpNvVtable {
                ctx: (&mut ctx as *mut TestNvCtx).cast(),
                get: Some(test_get),
                set: None,
                del: None,
                len: Some(test_len),
            })
        };

        // Prime the read cache with `payload`.
        assert_eq!(store.get(0x01, 0x004C, 0), Some(payload.clone()));
        // Writing the exact same cached bytes on a read-only vtable (`set: None`) MUST fail.
        assert!(!store.try_set(0x01, 0x004C, 0, &payload));
    }

    #[test]
    fn ffi_nv_store_try_len_returns_err_on_io_failure() {
        unsafe extern "C" fn io_err_len(
            _ctx: *mut c_void,
            _sys_id: u8,
            _item_id: u16,
            _sub_id: u16,
        ) -> i32 {
            -2
        }
        unsafe extern "C" fn io_err_get(
            _ctx: *mut c_void,
            _sys_id: u8,
            _item_id: u16,
            _sub_id: u16,
            _out_buf: *mut u8,
            _buf_cap: usize,
        ) -> i32 {
            -3
        }

        let store_len = unsafe {
            FfiNvStore::new(ZigbeeNcpNvVtable {
                ctx: core::ptr::null_mut(),
                get: Some(io_err_get),
                set: None,
                del: None,
                len: Some(io_err_len),
            })
        };
        assert_eq!(store_len.try_len(0x00, 0x0090, 0), Err(()));

        let store_get = unsafe {
            FfiNvStore::new(ZigbeeNcpNvVtable {
                ctx: core::ptr::null_mut(),
                get: Some(io_err_get),
                set: None,
                del: None,
                len: None,
            })
        };
        assert_eq!(store_get.try_len(0x00, 0x0090, 0), Err(()));

        // Both `len` and `get` absent (with non-fallback vtable) must fail closed with `Err()`, not `Ok(None)`.
        unsafe extern "C" fn noop_set(
            _ctx: *mut c_void,
            _sys_id: u8,
            _item_id: u16,
            _sub_id: u16,
            _data: *const u8,
            _len: usize,
        ) -> i32 {
            0
        }
        let store_none = unsafe {
            FfiNvStore::new(ZigbeeNcpNvVtable {
                ctx: core::ptr::null_mut(),
                get: None,
                set: Some(noop_set),
                del: None,
                len: None,
            })
        };
        assert_eq!(store_none.try_len(0x00, 0x0090, 0), Err(()));
    }

    #[test]
    fn ffi_znp_tx_batching_combines_multiple_frames_into_one_callback() {
        struct TxCapture {
            calls: Vec<Vec<u8>>,
        }
        unsafe extern "C" fn capture_tx(data: *const u8, len: usize, ctx: *mut c_void) {
            let cap = unsafe { &mut *(ctx as *mut TxCapture) };
            let slice = unsafe { slice::from_raw_parts(data, len) };
            cap.calls.push(slice.to_vec());
        }

        unsafe extern "C" fn nop_get(
            _: *mut c_void,
            _: u8,
            _: u16,
            _: u16,
            _: *mut u8,
            _: usize,
        ) -> i32 {
            -1
        }
        unsafe extern "C" fn nop_set(
            _: *mut c_void,
            _: u8,
            _: u16,
            _: u16,
            _: *const u8,
            _: usize,
        ) -> i32 {
            0
        }
        unsafe extern "C" fn nop_del(_: *mut c_void, _: u8, _: u16, _: u16) -> i32 {
            0
        }

        // Null handle is a safe no-op.
        unsafe { zigbee_ncp_set_znp_tx_batching(core::ptr::null_mut(), true) };
        assert_eq!(
            unsafe { zigbee_ncp_next_wakeup_us(core::ptr::null_mut(), 1_000) },
            0
        );

        let mut cap = TxCapture { calls: Vec::new() };
        let nv = ZigbeeNcpNvVtable {
            ctx: core::ptr::null_mut(),
            get: Some(nop_get),
            set: Some(nop_set),
            del: Some(nop_del),
            len: None,
        };
        let handle = unsafe {
            zigbee_ncp_create(
                0x0012_4B00_0000_0001,
                core::ptr::null(),
                nv,
                Some(capture_tx),
                (&mut cap as *mut TxCapture).cast(),
                None,
                core::ptr::null_mut(),
            )
        };
        assert!(!handle.is_null());

        // Default (`znp_tx_batching == false`): 2 frames -> 2 callbacks.
        let f1 = zigbee_znp::MtFrameRef::new(
            zigbee_znp::MtCmdType::Srsp,
            zigbee_znp::MtSubsys::Af,
            0x01,
            &[0x00],
        );
        let f2 = zigbee_znp::MtFrameRef::new(
            zigbee_znp::MtCmdType::Areq,
            zigbee_znp::MtSubsys::Af,
            0x80,
            &[0x00, 0x01, 0x07],
        );
        unsafe {
            let h = &mut *handle;
            h.ncp.push_znp_frame_ref(f1);
            h.ncp.push_znp_frame_ref(f2);
            h.flush_outputs();
        }
        assert_eq!(cap.calls.len(), 2);
        let expected_concat: Vec<u8> = cap.calls.concat();

        // Enabled (`znp_tx_batching == true`): 2 frames -> 1 contiguous callback.
        cap.calls.clear();
        unsafe {
            zigbee_ncp_set_znp_tx_batching(handle, true);
            let h = &mut *handle;
            h.ncp.push_znp_frame_ref(f1);
            h.ncp.push_znp_frame_ref(f2);
            h.flush_outputs();
        }
        assert_eq!(cap.calls.len(), 1);
        assert_eq!(cap.calls[0], expected_concat);

        unsafe { zigbee_ncp_destroy(handle) };
    }

    #[cfg(feature = "radio-direct")]
    #[test]
    fn direct_tx_queue_compacts_bounded_under_continuous_churn_and_enforces_limits() {
        let mut q = DirectTxQueue::new();
        let payload = [0x5Au8; 64];

        // Prime 2 frames so the queue never empties to 0 during the 300-frame churn.
        assert!(q.push(&payload, 15, true, 1));
        assert!(q.push(&payload, 15, true, 2));

        for i in 0u32..300 {
            let mut frame = [0u8; 64];
            frame[0..4].copy_from_slice(&i.to_le_bytes());
            assert!(q.push(&frame, 15, true, ((i % 15) + 1) as u8));
            assert!(q.pop_front());
            assert!(
                q.buf.len() <= MAX_DIRECT_TX_BYTES,
                "DirectTxQueue buf.len() {} exceeded bound during churn step {i}",
                q.buf.len()
            );
            assert!(
                q.buf.capacity() <= MAX_DIRECT_TX_BYTES,
                "DirectTxQueue buf.capacity() {} grew unbounded during churn step {i}",
                q.buf.capacity()
            );
            assert!(
                q.entries.len() <= MAX_DIRECT_TX_FRAMES,
                "DirectTxQueue entries.len() {} exceeded bound during churn step {i}",
                q.entries.len()
            );
        }

        // Fill up to MAX_DIRECT_TX_FRAMES (currently 2 live frames remain).
        let remaining_slots = MAX_DIRECT_TX_FRAMES - q.live_frames();
        for _ in 0..remaining_slots {
            assert!(q.push(&[0xAAu8; 32], 15, false, 0));
        }
        assert_eq!(q.live_frames(), MAX_DIRECT_TX_FRAMES);
        // 25th frame must be rejected cleanly.
        assert!(!q.push(&[0xBBu8; 32], 15, true, 7));

        // Drain all frames and verify byte-budget limit independently.
        q.clear();
        let big = [0xCCu8; 128];
        let mut accepted = 0usize;
        for _ in 0..30 {
            if q.push(&big, 15, false, 0) {
                accepted += 1;
            }
        }
        assert_eq!(accepted, MAX_DIRECT_TX_BYTES / 128);
        assert_eq!(q.live_bytes(), MAX_DIRECT_TX_BYTES);
    }
}
