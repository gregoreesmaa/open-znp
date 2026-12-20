//! C FFI (`extern "C"`) bindings for `zigbee-ncp`.
//!
//! Matches `include/zigbee_ncp_ffi.h` exactly. This is the ONLY module in
//! `zigbee-ncp` that uses `unsafe`.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::ffi::c_void;
use core::slice;

use zeroize::{Zeroize, Zeroizing};
use zigbee_znp::nv::pack_key;
#[cfg(feature = "ffi-nv-fallback")]
use zigbee_znp::InMemoryNvStore;
use zigbee_znp::NvStore;

use crate::ncp::ZigbeeNcp;

/// Maximum buffer size when reading an NV item whose `len` callback is not supplied.
const DEFAULT_NV_READ_CAP: usize = 512;

/// Maximum NV item byte length cached in RAM by [`FfiNvStore`].
const MAX_CACHED_ITEM_BYTES: usize = 256;

/// Maximum number of NV keys cached in RAM by [`FfiNvStore`].
const MAX_CACHE_ENTRIES: usize = 128;

/// Sentinel return code from C `get`/`len` callbacks indicating `NOT_FOUND`
/// (eligible for negative caching; codes `< -1` represent transient I/O errors
/// and are never negative-cached).
const NV_NOT_FOUND: i32 = -1;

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

enum CacheEntry {
    Present(Box<[u8]>),
    Missing,
}

impl Drop for CacheEntry {
    fn drop(&mut self) {
        if let Self::Present(ref mut v) = self {
            v.zeroize();
        }
    }
}

struct FfiNvCache {
    /// Sorted by packed `u64` key; bounded by [`MAX_CACHE_ENTRIES`] (128).
    /// Eliminates `BTreeMap<u64, CacheEntry>` codegen/node overhead and packs
    /// each entry to 16 B on 32-bit targets (24 B on 64-bit) via `Box<[u8]>`.
    entries: Vec<(u64, CacheEntry)>,
}

impl FfiNvCache {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    #[inline]
    fn get(&self, key: u64) -> Option<&CacheEntry> {
        let idx = self.entries.binary_search_by_key(&key, |&(k, _)| k).ok()?;
        Some(&self.entries[idx].1)
    }

    fn remove(&mut self, key: u64) {
        if let Ok(idx) = self.entries.binary_search_by_key(&key, |&(k, _)| k) {
            self.entries.remove(idx);
        }
    }

    fn insert(&mut self, key: u64, entry: CacheEntry) {
        match self.entries.binary_search_by_key(&key, |&(k, _)| k) {
            Ok(idx) => {
                self.entries[idx].1 = entry;
            }
            Err(mut idx) => {
                if self.entries.len() >= MAX_CACHE_ENTRIES {
                    if let Some(removed) = self.evict_one() {
                        if removed < idx {
                            idx -= 1;
                        }
                    }
                }
                self.entries.insert(idx, (key, entry));
            }
        }
    }

    fn insert_slice(&mut self, key: u64, value: &[u8]) {
        match self.entries.binary_search_by_key(&key, |&(k, _)| k) {
            Ok(idx) => match &mut self.entries[idx].1 {
                CacheEntry::Present(existing) if existing.len() == value.len() => {
                    existing.copy_from_slice(value);
                }
                slot => {
                    *slot = CacheEntry::Present(value.into());
                }
            },
            Err(mut idx) => {
                if self.entries.len() >= MAX_CACHE_ENTRIES {
                    if let Some(removed) = self.evict_one() {
                        if removed < idx {
                            idx -= 1;
                        }
                    }
                }
                self.entries
                    .insert(idx, (key, CacheEntry::Present(value.into())));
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
            self.entries.pop();
            Some(last)
        }
    }
}

/// [`NvStore`] adapter backed by a C vtable, with a compact RAM read-through /
/// write-through / negative cache and optional fallback to [`InMemoryNvStore`]
/// (when feature `ffi-nv-fallback` is enabled) if both `get` and `set` function
/// pointers are `NULL`.
pub struct FfiNvStore {
    vtable: ZigbeeNcpNvVtable,
    cache: RefCell<FfiNvCache>,
    #[cfg(feature = "ffi-nv-fallback")]
    fallback: Option<InMemoryNvStore>,
}

impl FfiNvStore {
    /// Construct a new [`FfiNvStore`] backed by a C vtable.
    ///
    /// # Safety
    /// Any non-null function pointers and `vtable.ctx` must remain valid for
    /// the lifetime of this [`FfiNvStore`], and `get` must respect `buf_cap`.
    pub unsafe fn new(vtable: ZigbeeNcpNvVtable) -> Self {
        #[cfg(feature = "ffi-nv-fallback")]
        let fallback = if vtable.get.is_none() && vtable.set.is_none() {
            Some(InMemoryNvStore::new())
        } else {
            None
        };
        Self {
            vtable,
            cache: RefCell::new(FfiNvCache::new()),
            #[cfg(feature = "ffi-nv-fallback")]
            fallback,
        }
    }
}

impl NvStore for FfiNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        #[cfg(feature = "ffi-nv-fallback")]
        if let Some(ref mem) = self.fallback {
            return mem.get(sys_id, item_id, sub_id);
        }
        let key = pack_key(sys_id, item_id, sub_id);
        match self.cache.borrow().get(key) {
            Some(CacheEntry::Present(v)) => return Some(v.to_vec()),
            Some(CacheEntry::Missing) => return None,
            None => {}
        }

        let get_fn = self.vtable.get?;
        let has_len_fn = self.vtable.len.is_some();
        let cap = if let Some(len_fn) = self.vtable.len {
            // SAFETY: Caller guarantees `vtable.len` and `vtable.ctx` are valid.
            let n = unsafe { len_fn(self.vtable.ctx, sys_id, item_id, sub_id) };
            if n == NV_NOT_FOUND {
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
            self.cache.borrow_mut().insert(key, CacheEntry::Missing);
            return None;
        }
        if n < 0 {
            buf.zeroize();
            return None;
        }
        let written = (n as usize).min(buf.len());
        let complete = has_len_fn || (n as usize) < buf.len();
        buf.truncate(written);
        if complete && written <= MAX_CACHED_ITEM_BYTES {
            self.cache.borrow_mut().insert_slice(key, &buf);
        }
        Some(buf)
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        #[cfg(feature = "ffi-nv-fallback")]
        if let Some(ref mem) = self.fallback {
            return mem.get_into(sys_id, item_id, sub_id, out);
        }
        let key = pack_key(sys_id, item_id, sub_id);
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
            self.cache.borrow_mut().insert(key, CacheEntry::Missing);
            return None;
        }
        if n < 0 {
            return self.get_into_oversized_fallback(key, sys_id, item_id, sub_id, out, get_fn);
        }
        let n_usize = n as usize;
        if n_usize < out.len() {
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
        #[cfg(feature = "ffi-nv-fallback")]
        if let Some(ref mut mem) = self.fallback {
            return mem.try_set(sys_id, item_id, sub_id, value);
        }
        let Some(set_fn) = self.vtable.set else {
            return false;
        };
        let key = pack_key(sys_id, item_id, sub_id);
        let cache = self.cache.get_mut();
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
        if rc == 0 {
            if value.len() <= MAX_CACHED_ITEM_BYTES {
                cache.insert_slice(key, value);
            } else {
                cache.remove(key);
            }
            true
        } else {
            cache.remove(key);
            false
        }
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        #[cfg(feature = "ffi-nv-fallback")]
        if let Some(ref mut mem) = self.fallback {
            return mem.delete(sys_id, item_id, sub_id);
        }
        let key = pack_key(sys_id, item_id, sub_id);
        let cache = self.cache.get_mut();
        if matches!(cache.get(key), Some(CacheEntry::Missing)) {
            return false;
        }
        if let Some(del_fn) = self.vtable.del {
            // SAFETY: Caller guarantees `vtable.del` and `vtable.ctx` are valid.
            let rc = unsafe { del_fn(self.vtable.ctx, sys_id, item_id, sub_id) };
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
        #[cfg(feature = "ffi-nv-fallback")]
        if let Some(ref mem) = self.fallback {
            return mem.try_len(sys_id, item_id, sub_id);
        }
        let key = pack_key(sys_id, item_id, sub_id);
        match self.cache.borrow().get(key) {
            Some(CacheEntry::Present(v)) => return Ok(Some(v.len())),
            Some(CacheEntry::Missing) => return Ok(None),
            None => {}
        }

        if let Some(len_fn) = self.vtable.len {
            // SAFETY: Caller guarantees `vtable.len` and `vtable.ctx` are valid.
            let n = unsafe { len_fn(self.vtable.ctx, sys_id, item_id, sub_id) };
            if n == NV_NOT_FOUND {
                self.cache.borrow_mut().insert(key, CacheEntry::Missing);
                Ok(None)
            } else if n >= 0 {
                Ok(Some(n as usize))
            } else {
                Err(())
            }
        } else {
            self.try_len_via_get(key, sys_id, item_id, sub_id)
        }
    }
}

impl FfiNvStore {
    #[cold]
    #[inline(never)]
    fn get_into_oversized_fallback(
        &self,
        key: u64,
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
        key: u64,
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
            self.cache.borrow_mut().insert(key, CacheEntry::Missing);
            Ok(None)
        } else if n >= 0 {
            let n_usize = n as usize;
            let written = n_usize.min(buf.len());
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

/// Opaque handle exposed to C callers as `ZigbeeNcpHandle*`.
pub struct ZigbeeNcpHandle {
    ncp: Box<ZigbeeNcp<FfiNvStore>>,
    znp_tx_cb: ZigbeeNcpTxFn,
    znp_tx_ctx: *mut c_void,
    spinel_tx_cb: ZigbeeNcpTxFn,
    spinel_tx_ctx: *mut c_void,
    znp_tx_batching: bool,
}

impl ZigbeeNcpHandle {
    fn flush_outputs(&mut self) {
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
    #[cfg(not(feature = "ffi-nv-fallback"))]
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
    h.ncp.tick(now_us);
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

        // EE8-4: Both `len` and `get` absent (with non-fallback vtable) must fail closed with `Err(())`, not `Ok(None)`.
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
}
