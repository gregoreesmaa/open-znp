// SPDX-License-Identifier: MIT OR Apache-2.0

//! `#![no_std]` EFR32 Cortex-M33 staticlib shim for `zigbee-ncp`.
//!
//! Produces `libzigbee_ncp.a` for linking into bare-metal Silicon Labs EFR32
//! firmware (EFR32MG21 on ZBT-1 and EFR32MG24 on ZBT-2), providing:
//!
//! 1. A bounded, zero-external-crate static `.bss` coalescing free-list
//!    allocator (`#[global_allocator]`) with zero dependency on newlib
//!    `malloc`/`_sbrk` so `arm-none-eabi-size` proves total RAM usage at link
//!    time.
//! 2. Live heap watermark telemetry via `zigbee_ncp_heap_stats()`.
//! 3. A `#[panic_handler]` forwarding to the C firmware's
//!    `zigbee_efr32_panic_trap()` so the firmware can record the crash counter
//!    in retained RAM and trigger Gecko Bootloader recovery.
//! 4. Full re-export of `zigbee_ncp::ffi::*` so the staticlib exposes all
//!    `zigbee_ncp_*` C ABI symbols.
//!
//! # Heap Sizing
//!
//! Default static arena capacity:
//! - `zbt1` (`EFR32MG21`, 64 KB SRAM): `40 KiB` (`40960` bytes)
//! - `mg24` (`EFR32MG24`, 256 KB SRAM): `96 KiB` (`98304` bytes)
//!
//! Override at compile time with `ZIGBEE_NCP_HEAP_BYTES=<bytes>` (must be a
//! multiple of 8 and at least 1024 bytes).
//!
//! # Required C Symbols Provided by EFR32 Firmware
//!
//! ```c
//! // Called on Rust panic; must never return (increment retained crash counter
//! // and reboot into Gecko Bootloader recovery).
//! __attribute__((noreturn)) void zigbee_efr32_panic_trap(void);
//! ```
//!
//! Hardware AES-128 / PSA Crypto / Direct-RAIL FFI callbacks required by
//! `zigbee-ncp` (`hw-aes-ffi`, `direct-radio`) are declared by `zigbee-ncp`
//! and `ieee802154-core`.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{Ordering, compiler_fence};

/// Parse a decimal `usize` at compile time for `ZIGBEE_NCP_HEAP_BYTES`.
const fn parse_usize(s: &str) -> usize {
    let bytes = s.as_bytes();
    assert!(!bytes.is_empty(), "ZIGBEE_NCP_HEAP_BYTES must not be empty");
    let mut val: usize = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        assert!(
            b >= b'0' && b <= b'9',
            "ZIGBEE_NCP_HEAP_BYTES must be an unsigned decimal integer"
        );
        val = match val.checked_mul(10) {
            Some(v) => match v.checked_add((b - b'0') as usize) {
                Some(v2) => v2,
                None => panic!("ZIGBEE_NCP_HEAP_BYTES overflow"),
            },
            None => panic!("ZIGBEE_NCP_HEAP_BYTES overflow"),
        };
        i += 1;
    }
    val
}

#[cfg(feature = "mg24")]
const DEFAULT_HEAP_BYTES: usize = 96 * 1024;

#[cfg(not(feature = "mg24"))]
const DEFAULT_HEAP_BYTES: usize = 40 * 1024;

/// Static heap arena capacity in bytes (lives in `.bss`).
pub const HEAP_BYTES: usize = match option_env!("ZIGBEE_NCP_HEAP_BYTES") {
    Some(s) => parse_usize(s),
    None => DEFAULT_HEAP_BYTES,
};

const _: () = {
    assert!(
        HEAP_BYTES >= 1024,
        "ZIGBEE_NCP_HEAP_BYTES must be at least 1024"
    );
    assert!(
        HEAP_BYTES % 8 == 0,
        "ZIGBEE_NCP_HEAP_BYTES must be a multiple of 8"
    );
    assert!(
        HEAP_BYTES <= (u32::MAX as usize) - 1,
        "ZIGBEE_NCP_HEAP_BYTES must fit in u32"
    );
};

const ALIGN: usize = 8;
const HEADER_SIZE: usize = 8; // size_and_flags: u32 + prev_size: u32
const MIN_BLOCK_SIZE: usize = 16; // 8-byte header + 8-byte intrusive free links
const USED_FLAG: u32 = 1;
const SIZE_MASK: u32 = !USED_FLAG;
const NONE: u32 = u32::MAX;

#[inline]
const fn align_up(val: usize, align: usize) -> Option<usize> {
    let mask = align - 1;
    match val.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// 8-byte block header stored immediately before every allocated or free payload.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct BlockHeader {
    /// Total block size in bytes (multiple of 8) in bits `31:1`; bit `0` = `USED_FLAG`.
    size_and_flags: u32,
    /// Total size in bytes of the immediately preceding physical block (`0` for the first block).
    prev_size: u32,
}

impl BlockHeader {
    #[inline]
    const fn size(self) -> u32 {
        self.size_and_flags & SIZE_MASK
    }

    #[inline]
    const fn is_used(self) -> bool {
        (self.size_and_flags & USED_FLAG) != 0
    }
}

/// 8-byte intrusive doubly-linked free-list pointers stored in the payload of a free block.
#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct FreeLinks {
    prev: u32,
    next: u32,
}

#[repr(C, align(8))]
struct AlignedArena<const N: usize>([u8; N]);

/// Coalescing first-fit free-list arena allocator.
///
/// All fields initialize to zero so the entire static instance resides in `.bss`
/// (zero flash cost) and is accounted for statically by `arm-none-eabi-size`.
struct ArenaInner<const N: usize> {
    arena: AlignedArena<N>,
    /// 1-based offset of the free-list head (`0` means empty / `NONE`).
    free_head_plus_one: u32,
    /// Currently allocated bytes (including per-block 8-byte headers).
    used_bytes: u32,
    /// Peak `used_bytes` observed since boot.
    peak_bytes: u32,
    /// Lazily initializes the single spanning free block on first allocation.
    initialized: bool,
}

impl<const N: usize> ArenaInner<N> {
    const fn new() -> Self {
        Self {
            arena: AlignedArena([0u8; N]),
            free_head_plus_one: 0,
            used_bytes: 0,
            peak_bytes: 0,
            initialized: false,
        }
    }

    #[inline]
    const fn capacity_u32() -> u32 {
        (N & !(ALIGN - 1)) as u32
    }

    #[inline]
    fn base_ptr(&mut self) -> *mut u8 {
        self.arena.0.as_mut_ptr()
    }

    #[inline]
    fn free_head(&self) -> Option<u32> {
        if self.free_head_plus_one == 0 {
            None
        } else {
            Some(self.free_head_plus_one - 1)
        }
    }

    #[inline]
    fn set_free_head(&mut self, head: Option<u32>) {
        self.free_head_plus_one = match head {
            Some(off) => off + 1,
            None => 0,
        };
    }

    #[inline]
    unsafe fn header_ptr(&mut self, off: u32) -> *mut BlockHeader {
        // SAFETY: `off` is 8-byte aligned and within `0..N - HEADER_SIZE`.
        unsafe { self.base_ptr().add(off as usize) as *mut BlockHeader }
    }

    #[inline]
    unsafe fn links_ptr(&mut self, off: u32) -> *mut FreeLinks {
        // SAFETY: `off + HEADER_SIZE` is 8-byte aligned and within `0..N - 8`.
        unsafe { self.base_ptr().add(off as usize + HEADER_SIZE) as *mut FreeLinks }
    }

    #[inline]
    unsafe fn read_header(&mut self, off: u32) -> BlockHeader {
        // SAFETY: Caller guarantees `off` is a valid block offset.
        unsafe { ptr::read(self.header_ptr(off)) }
    }

    #[inline]
    unsafe fn write_header(&mut self, off: u32, hdr: BlockHeader) {
        // SAFETY: Caller guarantees `off` is a valid block offset.
        unsafe { ptr::write(self.header_ptr(off), hdr) }
    }

    #[inline]
    unsafe fn read_links(&mut self, off: u32) -> FreeLinks {
        // SAFETY: Caller guarantees `off` is a valid free block offset.
        unsafe { ptr::read(self.links_ptr(off)) }
    }

    #[inline]
    unsafe fn write_links(&mut self, off: u32, links: FreeLinks) {
        // SAFETY: Caller guarantees `off` is a valid free block offset.
        unsafe { ptr::write(self.links_ptr(off), links) }
    }

    #[inline]
    unsafe fn set_next_prev_size(&mut self, next_off: u32, prev_size: u32) {
        if next_off < Self::capacity_u32() {
            // SAFETY: `next_off` is a valid block boundary inside the arena.
            unsafe {
                let mut hdr = self.read_header(next_off);
                hdr.prev_size = prev_size;
                self.write_header(next_off, hdr);
            }
        }
    }

    fn ensure_init(&mut self) {
        if !self.initialized {
            self.initialized = true;
            let cap = Self::capacity_u32();
            // SAFETY: Offset 0 is 8-byte aligned and `cap >= MIN_BLOCK_SIZE`.
            unsafe {
                self.write_header(
                    0,
                    BlockHeader {
                        size_and_flags: cap,
                        prev_size: 0,
                    },
                );
                self.write_links(
                    0,
                    FreeLinks {
                        prev: NONE,
                        next: NONE,
                    },
                );
            }
            self.set_free_head(Some(0));
        }
    }

    unsafe fn free_list_push(&mut self, off: u32) {
        let old_head = self.free_head();
        let next = old_head.unwrap_or(NONE);
        // SAFETY: `off` is a valid free block offset.
        unsafe {
            self.write_links(off, FreeLinks { prev: NONE, next });
            if let Some(h) = old_head {
                let mut h_links = self.read_links(h);
                h_links.prev = off;
                self.write_links(h, h_links);
            }
        }
        self.set_free_head(Some(off));
    }

    unsafe fn free_list_remove(&mut self, off: u32) {
        // SAFETY: `off` is currently linked in the free list.
        unsafe {
            let links = self.read_links(off);
            if links.prev != NONE {
                let mut prev_links = self.read_links(links.prev);
                prev_links.next = links.next;
                self.write_links(links.prev, prev_links);
            } else {
                self.set_free_head(if links.next == NONE {
                    None
                } else {
                    Some(links.next)
                });
            }
            if links.next != NONE {
                let mut next_links = self.read_links(links.next);
                next_links.prev = links.prev;
                self.write_links(links.next, next_links);
            }
        }
    }

    fn alloc(&mut self, layout: Layout) -> *mut u8 {
        self.ensure_init();

        let cap = Self::capacity_u32() as usize;
        let align = layout.align().max(ALIGN);
        if align > cap {
            return ptr::null_mut();
        }

        let Some(req_payload) = align_up(layout.size().max(1), ALIGN) else {
            return ptr::null_mut();
        };
        let Some(req_block_raw) = req_payload.checked_add(HEADER_SIZE) else {
            return ptr::null_mut();
        };
        let req_block = req_block_raw.max(MIN_BLOCK_SIZE);
        if req_block > cap {
            return ptr::null_mut();
        }

        let base_addr = self.base_ptr() as usize;
        let mut cur_opt = self.free_head();

        while let Some(cur) = cur_opt {
            // SAFETY: `cur` is a valid free block in the free list.
            let (cur_hdr, cur_links) = unsafe { (self.read_header(cur), self.read_links(cur)) };
            let block_size = cur_hdr.size() as usize;

            let payload_addr = base_addr + cur as usize + HEADER_SIZE;
            let Some(mut aligned_addr) = align_up(payload_addr, align) else {
                return ptr::null_mut();
            };
            let mut front_gap = aligned_addr - payload_addr;
            if front_gap > 0 && front_gap < MIN_BLOCK_SIZE {
                // `front_gap > 0` implies `align >= 16`, so advancing by `align`
                // guarantees `front_gap >= MIN_BLOCK_SIZE`.
                let Some(next_aligned) = aligned_addr.checked_add(align) else {
                    return ptr::null_mut();
                };
                aligned_addr = next_aligned;
                front_gap = aligned_addr - payload_addr;
            }

            if let Some(total_needed) = front_gap.checked_add(req_block)
                && total_needed <= block_size
            {
                // SAFETY: `cur` is in the free list and all split offsets remain
                // 8-byte aligned and strictly within `cur..cur + block_size`.
                unsafe {
                    self.free_list_remove(cur);

                    let alloc_off: u32;
                    let mut alloc_size: u32;
                    let alloc_prev_size: u32;

                    if front_gap > 0 {
                        let fg = front_gap as u32;
                        self.write_header(
                            cur,
                            BlockHeader {
                                size_and_flags: fg,
                                prev_size: cur_hdr.prev_size,
                            },
                        );
                        self.free_list_push(cur);

                        alloc_off = cur + fg;
                        alloc_size = (block_size - front_gap) as u32;
                        alloc_prev_size = fg;
                    } else {
                        alloc_off = cur;
                        alloc_size = block_size as u32;
                        alloc_prev_size = cur_hdr.prev_size;
                    }

                    let req_u32 = req_block as u32;
                    let excess = alloc_size - req_u32;
                    if excess >= MIN_BLOCK_SIZE as u32 {
                        let rem_off = alloc_off + req_u32;
                        alloc_size = req_u32;
                        self.write_header(
                            rem_off,
                            BlockHeader {
                                size_and_flags: excess,
                                prev_size: alloc_size,
                            },
                        );
                        self.set_next_prev_size(rem_off + excess, excess);
                        self.free_list_push(rem_off);
                    } else if front_gap > 0 {
                        self.set_next_prev_size(alloc_off + alloc_size, alloc_size);
                    }

                    self.write_header(
                        alloc_off,
                        BlockHeader {
                            size_and_flags: alloc_size | USED_FLAG,
                            prev_size: alloc_prev_size,
                        },
                    );

                    self.used_bytes += alloc_size;
                    if self.used_bytes > self.peak_bytes {
                        self.peak_bytes = self.used_bytes;
                    }

                    return self.base_ptr().add(alloc_off as usize + HEADER_SIZE);
                }
            }

            cur_opt = if cur_links.next == NONE {
                None
            } else {
                Some(cur_links.next)
            };
        }

        ptr::null_mut()
    }

    unsafe fn dealloc(&mut self, ptr: *mut u8) {
        if ptr.is_null() {
            return;
        }
        let base_addr = self.base_ptr() as usize;
        let cap = Self::capacity_u32();
        let mut off = ((ptr as usize) - base_addr - HEADER_SIZE) as u32;

        // SAFETY: `ptr` was returned by `self.alloc` or `self.realloc`.
        unsafe {
            let hdr = self.read_header(off);
            let orig_size = hdr.size();
            let mut size = orig_size;
            let mut prev_size = hdr.prev_size;

            self.used_bytes -= orig_size;

            // Coalesce with physically next free block.
            let next_off = off + size;
            if next_off < cap {
                let next_hdr = self.read_header(next_off);
                if !next_hdr.is_used() {
                    self.free_list_remove(next_off);
                    size += next_hdr.size();
                }
            }

            // Coalesce with physically previous free block.
            if prev_size != 0 {
                let prev_off = off - prev_size;
                let prev_hdr = self.read_header(prev_off);
                if !prev_hdr.is_used() {
                    self.free_list_remove(prev_off);
                    size += prev_size;
                    off = prev_off;
                    prev_size = prev_hdr.prev_size;
                }
            }

            self.write_header(
                off,
                BlockHeader {
                    size_and_flags: size,
                    prev_size,
                },
            );
            self.set_next_prev_size(off + size, size);
            self.free_list_push(off);
        }
    }

    unsafe fn realloc(&mut self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if ptr.is_null() {
            return ptr::null_mut();
        }
        let cap = Self::capacity_u32();
        let Some(req_payload) = align_up(new_size.max(1), ALIGN) else {
            return ptr::null_mut();
        };
        let Some(req_block_raw) = req_payload.checked_add(HEADER_SIZE) else {
            return ptr::null_mut();
        };
        let req_block_usize = req_block_raw.max(MIN_BLOCK_SIZE);
        if req_block_usize > cap as usize {
            return ptr::null_mut();
        }
        let req_block = req_block_usize as u32;

        let base_addr = self.base_ptr() as usize;
        let off = ((ptr as usize) - base_addr - HEADER_SIZE) as u32;

        // SAFETY: `ptr` was returned by `self.alloc` or `self.realloc`.
        unsafe {
            let hdr = self.read_header(off);
            let cur_size = hdr.size();

            // Case 1: In-place shrink (or same size).
            if req_block <= cur_size {
                let excess = cur_size - req_block;
                if excess >= MIN_BLOCK_SIZE as u32 {
                    self.write_header(
                        off,
                        BlockHeader {
                            size_and_flags: req_block | USED_FLAG,
                            prev_size: hdr.prev_size,
                        },
                    );
                    let rem_off = off + req_block;
                    let mut rem_size = excess;

                    let next_off = rem_off + rem_size;
                    if next_off < cap {
                        let next_hdr = self.read_header(next_off);
                        if !next_hdr.is_used() {
                            self.free_list_remove(next_off);
                            rem_size += next_hdr.size();
                        }
                    }

                    self.write_header(
                        rem_off,
                        BlockHeader {
                            size_and_flags: rem_size,
                            prev_size: req_block,
                        },
                    );
                    self.set_next_prev_size(rem_off + rem_size, rem_size);
                    self.free_list_push(rem_off);
                    self.used_bytes -= excess;
                }
                return ptr;
            }

            // Case 2: In-place grow into immediately adjacent free block.
            let next_off = off + cur_size;
            if next_off < cap {
                let next_hdr = self.read_header(next_off);
                if !next_hdr.is_used() {
                    let next_size = next_hdr.size();
                    let combined = cur_size + next_size;
                    if combined >= req_block {
                        self.free_list_remove(next_off);
                        let excess = combined - req_block;
                        if excess >= MIN_BLOCK_SIZE as u32 {
                            self.write_header(
                                off,
                                BlockHeader {
                                    size_and_flags: req_block | USED_FLAG,
                                    prev_size: hdr.prev_size,
                                },
                            );
                            let rem_off = off + req_block;
                            self.write_header(
                                rem_off,
                                BlockHeader {
                                    size_and_flags: excess,
                                    prev_size: req_block,
                                },
                            );
                            self.set_next_prev_size(rem_off + excess, excess);
                            self.free_list_push(rem_off);
                            self.used_bytes += req_block - cur_size;
                        } else {
                            self.write_header(
                                off,
                                BlockHeader {
                                    size_and_flags: combined | USED_FLAG,
                                    prev_size: hdr.prev_size,
                                },
                            );
                            self.set_next_prev_size(off + combined, combined);
                            self.used_bytes += next_size;
                        }
                        if self.used_bytes > self.peak_bytes {
                            self.peak_bytes = self.used_bytes;
                        }
                        return ptr;
                    }
                }
            }
        }

        // Case 3: Allocate-copy-free fallback.
        let Ok(new_layout) = Layout::from_size_align(new_size.max(1), layout.align()) else {
            return ptr::null_mut();
        };
        let new_ptr = self.alloc(new_layout);
        if !new_ptr.is_null() {
            let copy_len = layout.size().min(new_size);
            // SAFETY: `ptr` and `new_ptr` are distinct valid allocations of at least `copy_len` bytes.
            unsafe {
                ptr::copy_nonoverlapping(ptr, new_ptr, copy_len);
                self.dealloc(ptr);
            }
        }
        new_ptr
    }

    #[inline]
    fn stats(&self) -> (u32, u32, u32) {
        (self.used_bytes, self.peak_bytes, Self::capacity_u32())
    }
}

/// Interrupt-safe (Cortex-M `PRIMASK`) / atomic-spinlock-guarded static arena allocator.
pub struct Efr32ArenaAllocator<const N: usize> {
    inner: UnsafeCell<ArenaInner<N>>,
    #[cfg(not(all(target_arch = "arm", target_os = "none")))]
    lock: core::sync::atomic::AtomicBool,
}

// SAFETY: All access to `inner` is serialized by `with_lock` (disabling Cortex-M
// interrupts via `PRIMASK` on bare-metal ARM, or an atomic spinlock on host).
unsafe impl<const N: usize> Sync for Efr32ArenaAllocator<N> {}

impl<const N: usize> Efr32ArenaAllocator<N> {
    pub const fn new() -> Self {
        const {
            assert!(
                N >= MIN_BLOCK_SIZE && N <= (u32::MAX as usize) - 1,
                "Efr32ArenaAllocator capacity N must be in MIN_BLOCK_SIZE..=u32::MAX - 1"
            );
        }
        Self {
            inner: UnsafeCell::new(ArenaInner::new()),
            #[cfg(not(all(target_arch = "arm", target_os = "none")))]
            lock: core::sync::atomic::AtomicBool::new(false),
        }
    }

    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut ArenaInner<N>) -> R) -> R {
        #[cfg(all(target_arch = "arm", target_os = "none"))]
        {
            let primask: u32;
            // SAFETY: Reading `PRIMASK` and masking interrupts via `cpsid i` is
            // valid in privileged Cortex-M33 thread/handler mode.
            unsafe {
                core::arch::asm!(
                    "mrs {0}, PRIMASK",
                    "cpsid i",
                    out(reg) primask,
                    options(nomem, nostack, preserves_flags)
                );
            }
            compiler_fence(Ordering::SeqCst);

            // SAFETY: Interrupts are masked on this single-core Cortex-M33, so
            // we hold exclusive access to `self.inner`.
            let result = f(unsafe { &mut *self.inner.get() });

            compiler_fence(Ordering::SeqCst);
            if (primask & 1) == 0 {
                // SAFETY: Restoring interrupt state to what it was on entry.
                unsafe {
                    core::arch::asm!("cpsie i", options(nomem, nostack, preserves_flags));
                }
            }
            result
        }

        #[cfg(not(all(target_arch = "arm", target_os = "none")))]
        {
            while self
                .lock
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                core::hint::spin_loop();
            }
            compiler_fence(Ordering::SeqCst);
            // SAFETY: Spinlock acquired; exclusive access to `self.inner`.
            let result = f(unsafe { &mut *self.inner.get() });
            compiler_fence(Ordering::SeqCst);
            self.lock.store(false, Ordering::Release);
            result
        }
    }

    #[inline]
    pub fn stats(&self) -> (u32, u32, u32) {
        self.with_lock(|inner| inner.stats())
    }
}

// SAFETY: `Efr32ArenaAllocator` honors `Layout` size and arbitrary power-of-two
// alignment, returns null on OOM, preserves the original allocation on `realloc`
// OOM, and serializes concurrent access via `with_lock`.
unsafe impl<const N: usize> GlobalAlloc for Efr32ArenaAllocator<N> {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.with_lock(|inner| inner.alloc(layout))
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        // SAFETY: Caller guarantees `ptr` was allocated by this allocator.
        self.with_lock(|inner| unsafe { inner.dealloc(ptr) })
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Caller guarantees `ptr` and `layout` match a live allocation.
        self.with_lock(|inner| unsafe { inner.realloc(ptr, layout, new_size) })
    }
}

#[cfg_attr(not(test), global_allocator)]
static ALLOCATOR: Efr32ArenaAllocator<HEAP_BYTES> = Efr32ArenaAllocator::new();

/// Query live static-heap usage, peak watermark, and total arena capacity (in bytes).
///
/// Any output pointer may be `NULL` if that metric is not needed.
///
/// # Safety
/// Each non-null pointer must be valid for a single aligned `u32` write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zigbee_ncp_heap_stats(
    used_out: *mut u32,
    peak_out: *mut u32,
    capacity_out: *mut u32,
) {
    let (used, peak, capacity) = ALLOCATOR.stats();
    if !used_out.is_null() {
        // SAFETY: Caller guarantees `used_out` is valid for a `u32` write.
        unsafe { *used_out = used };
    }
    if !peak_out.is_null() {
        // SAFETY: Caller guarantees `peak_out` is valid for a `u32` write.
        unsafe { *peak_out = peak };
    }
    if !capacity_out.is_null() {
        // SAFETY: Caller guarantees `capacity_out` is valid for a `u32` write.
        unsafe { *capacity_out = capacity };
    }
}

#[cfg(not(test))]
unsafe extern "C" {
    fn zigbee_efr32_panic_trap() -> !;
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: `zigbee_efr32_panic_trap()` never returns; the C firmware
    // increments the retained crash counter and reboots into Gecko Bootloader.
    unsafe { zigbee_efr32_panic_trap() }
}

pub use zigbee_ncp::ffi::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_dealloc_coalesce_and_watermark() {
        let alloc = Efr32ArenaAllocator::<1024>::new();
        assert_eq!(alloc.stats(), (0, 0, 1024));

        let l1 = Layout::from_size_align(64, 8).unwrap();
        let l2 = Layout::from_size_align(128, 8).unwrap();
        let l3 = Layout::from_size_align(64, 8).unwrap();

        unsafe {
            let p1 = alloc.alloc(l1);
            let p2 = alloc.alloc(l2);
            let p3 = alloc.alloc(l3);
            assert!(!p1.is_null() && !p2.is_null() && !p3.is_null());

            // Write distinct patterns and verify non-overlap.
            ptr::write_bytes(p1, 0x11, 64);
            ptr::write_bytes(p2, 0x22, 128);
            ptr::write_bytes(p3, 0x33, 64);
            assert_eq!(*p1, 0x11);
            assert_eq!(*p2, 0x22);
            assert_eq!(*p3, 0x33);

            let (used, peak, cap) = alloc.stats();
            assert_eq!(cap, 1024);
            assert!(used >= 64 + 128 + 64 + 3 * 8);
            assert_eq!(peak, used);

            // Free middle, then left, then right — must coalesce back to full 1024 B.
            alloc.dealloc(p2, l2);
            alloc.dealloc(p1, l1);
            alloc.dealloc(p3, l3);
            assert_eq!(alloc.stats().0, 0);
            assert_eq!(alloc.stats().1, peak);

            // Full arena (minus 8-byte header) must now be allocatable again.
            let full = Layout::from_size_align(1016, 8).unwrap();
            let p_full = alloc.alloc(full);
            assert!(!p_full.is_null());
            alloc.dealloc(p_full, full);
            assert_eq!(alloc.stats().0, 0);
        }
    }

    #[test]
    fn over_aligned_allocations() {
        let alloc = Efr32ArenaAllocator::<2048>::new();
        unsafe {
            let l_small = Layout::from_size_align(16, 8).unwrap();
            let p_small = alloc.alloc(l_small);
            assert!(!p_small.is_null());

            for align in [16usize, 32, 64, 128, 256] {
                let l = Layout::from_size_align(40, align).unwrap();
                let p = alloc.alloc(l);
                assert!(!p.is_null(), "failed align={align}");
                assert_eq!((p as usize) % align, 0, "misaligned for align={align}");
                ptr::write_bytes(p, 0xAB, 40);
                alloc.dealloc(p, l);
            }

            alloc.dealloc(p_small, l_small);
            assert_eq!(alloc.stats().0, 0);
        }
    }

    #[test]
    fn realloc_shrink_grow_and_oom() {
        let alloc = Efr32ArenaAllocator::<1024>::new();
        unsafe {
            let l = Layout::from_size_align(128, 8).unwrap();
            let p = alloc.alloc(l);
            assert!(!p.is_null());
            for i in 0..128u8 {
                *p.add(i as usize) = i;
            }

            // In-place shrink.
            let p_shrunk = alloc.realloc(p, l, 32);
            assert_eq!(p_shrunk, p);
            for i in 0..32u8 {
                assert_eq!(*p_shrunk.add(i as usize), i);
            }

            // In-place grow back into freed tail.
            let l_shrunk = Layout::from_size_align(32, 8).unwrap();
            let p_grown = alloc.realloc(p_shrunk, l_shrunk, 256);
            assert_eq!(p_grown, p);
            for i in 0..32u8 {
                assert_eq!(*p_grown.add(i as usize), i);
            }

            // OOM must return null and leave original block intact.
            let l_grown = Layout::from_size_align(256, 8).unwrap();
            let p_oom = alloc.realloc(p_grown, l_grown, 4096);
            assert!(p_oom.is_null());
            for i in 0..32u8 {
                assert_eq!(*p_grown.add(i as usize), i);
            }

            alloc.dealloc(p_grown, l_grown);
            assert_eq!(alloc.stats().0, 0);
        }
    }
}
