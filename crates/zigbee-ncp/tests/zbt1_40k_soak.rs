// SPDX-License-Identifier: MIT OR Apache-2.0

//! ZBT-1 `40 KiB` (`40,960 B`) Static Heap Arena Soak Test (128 Devices + 32 Sleepy End Devices).
//!
//! Proves empirically that `zigbee-ncp` under the exact ZBT-1 feature profile
//! (`--no-default-features --features "ffi,small-crc,direct-radio,compact-tables,green-power,touchlink"`)
//! runs a full-capacity lifecycle cleanly inside ZBT-1's `40 KiB` static heap with:
//! - ZERO OOM (strict `< 40,960 B` peak heap assertion even on 64-bit host, a conservative upper
//!   bound over 32-bit ARM Cortex-M33 EFR32MG21)
//! - Bounded fragmentation across 500 mixed TX/RX soak cycles
//! - Chunked `ZBC1` snapshot persistence under a strict `2048 B` NVM3 object-size ceiling
//! - Zero leaked bytes after `zigbee_ncp_destroy`

#![cfg(all(feature = "ffi", feature = "direct-radio", feature = "compact-tables"))]

use core::alloc::{GlobalAlloc, Layout};
use core::cell::Cell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::alloc::System;
use std::collections::BTreeMap;

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use zigbee_host::aps_zcl::{build_zcl_on_off, ApsDeliveryMode, ApsFrameType, ApsHeader};
use zigbee_host::{
    build_link_status_cmd, decrypt_nwk_frame, encode_gp_frame_into, encrypt_nwk_frame, GpAppId,
    GpDirection, GpFrame, GpFrameType, GpSecurityLevel, LinkStatusEntry, NwkAuxSecHeader,
    NwkFrameControl, NwkFrameType, NwkHeader, OnOffCmd, CLUSTER_GREEN_POWER, CLUSTER_ON_OFF,
    ENDPOINT_GREEN_POWER, NWK_CMD_ROUTE_RECORD, PROFILE_HA,
};
use zigbee_ncp::ffi::{
    zigbee_ncp_create_direct_radio, zigbee_ncp_destroy, zigbee_ncp_feed_raw_frame,
    zigbee_ncp_feed_znp_bytes, zigbee_ncp_on_radio_tx_done, zigbee_ncp_tick, ZigbeeNcpHandle,
    ZigbeeNcpNvVtable, ZigbeeNcpRadioVtable, ZIGBEE_NCP_TX_OK,
};
use zigbee_znp::{
    af_cmd, bdb_mode, zdo_cmd, AfDataConfirm, AfDataRequestExt, AfIncomingMsg, AfRegisterReq,
    AppCnfBdbSetTcRequireKeyExchangeReq, AppCnfBdbStartCommissioningReq, MtCmdType, MtFrame,
    MtFrameDecoder, MtSubsys, ZdoStartupFromAppReq, ZnpStatus, EX_ADDRMGR, EX_APS_KEY_DATA_TABLE,
    EX_TCLK_TABLE, NV_APS_LINK_KEY_TABLE, NV_CHANLIST, NV_EXTENDED_PAN_ID, NV_OSAL_SUB_ID,
    NV_PANID, NV_PRECFGKEY, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK, NV_TCLK_SEED,
};

// ===========================================================================
// Global Tracking Allocator (scoped strictly to ZigbeeNcp FFI calls)
// ===========================================================================

/// ZBT-1 (EFR32MG21) static heap ceiling: 40 KiB.
const ZBT1_HEAP_LIMIT_BYTES: usize = 40_960;

/// NVM3 hard per-object write ceiling on EFR32MG21.
const NVM3_MAX_OBJECT_BYTES: usize = 2048;

const NV_SYS_ID_INTERNAL: u8 = 0xFE;
const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;
const NV_SUB_HOST_SNAPSHOT: u16 = 0x0000;

struct TrackingAllocator;

static CURRENT_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE_ALLOCS: AtomicUsize = AtomicUsize::new(0);
static TOTAL_ALLOCS: AtomicUsize = AtomicUsize::new(0);
static TOTAL_REALLOCS: AtomicUsize = AtomicUsize::new(0);
static LARGEST_ALLOC: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static TRACK_NCP_HEAP: Cell<bool> = const { Cell::new(false) };
}

#[inline]
fn is_tracking() -> bool {
    TRACK_NCP_HEAP.try_with(|c| c.get()).unwrap_or(false)
}

#[inline]
fn update_peak(now: usize) {
    let mut prev = PEAK_BYTES.load(Ordering::Relaxed);
    while now > prev {
        match PEAK_BYTES.compare_exchange_weak(prev, now, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => prev = actual,
        }
    }
}

#[inline]
fn update_largest(size: usize) {
    let mut prev = LARGEST_ALLOC.load(Ordering::Relaxed);
    while size > prev {
        match LARGEST_ALLOC.compare_exchange_weak(
            prev,
            size,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => prev = actual,
        }
    }
}

unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && is_tracking() {
            let size = layout.size();
            let now = CURRENT_BYTES.fetch_add(size, Ordering::Relaxed) + size;
            update_peak(now);
            update_largest(size);
            LIVE_ALLOCS.fetch_add(1, Ordering::Relaxed);
            TOTAL_ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() && is_tracking() {
            let size = layout.size();
            let now = CURRENT_BYTES.fetch_add(size, Ordering::Relaxed) + size;
            update_peak(now);
            update_largest(size);
            LIVE_ALLOCS.fetch_add(1, Ordering::Relaxed);
            TOTAL_ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if is_tracking() {
            CURRENT_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
            LIVE_ALLOCS.fetch_sub(1, Ordering::Relaxed);
        }
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() && is_tracking() {
            let old_size = layout.size();
            let now = if new_size >= old_size {
                let delta = new_size - old_size;
                CURRENT_BYTES.fetch_add(delta, Ordering::Relaxed) + delta
            } else {
                let delta = old_size - new_size;
                CURRENT_BYTES.fetch_sub(delta, Ordering::Relaxed) - delta
            };
            update_peak(now);
            update_largest(new_size);
            TOTAL_REALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL_ALLOC: TrackingAllocator = TrackingAllocator;

struct TrackGuard(bool);

impl Drop for TrackGuard {
    fn drop(&mut self) {
        let _ = TRACK_NCP_HEAP.try_with(|c| c.set(self.0));
    }
}

#[inline]
fn track_ncp<F: FnOnce() -> R, R>(f: F) -> R {
    let prev = TRACK_NCP_HEAP.with(|c| {
        let p = c.get();
        c.set(true);
        p
    });
    let _guard = TrackGuard(prev);
    f()
}

#[inline]
fn pause_tracking<F: FnOnce() -> R, R>(f: F) -> R {
    let prev = TRACK_NCP_HEAP.with(|c| {
        let p = c.get();
        c.set(false);
        p
    });
    let _guard = TrackGuard(prev);
    f()
}

#[derive(Clone, Copy, Debug)]
struct HeapStats {
    current_bytes: usize,
    peak_bytes: usize,
    live_allocs: usize,
    total_allocs: usize,
    total_reallocs: usize,
    largest_alloc: usize,
}

fn heap_stats() -> HeapStats {
    HeapStats {
        current_bytes: CURRENT_BYTES.load(Ordering::Relaxed),
        peak_bytes: PEAK_BYTES.load(Ordering::Relaxed),
        live_allocs: LIVE_ALLOCS.load(Ordering::Relaxed),
        total_allocs: TOTAL_ALLOCS.load(Ordering::Relaxed),
        total_reallocs: TOTAL_REALLOCS.load(Ordering::Relaxed),
        largest_alloc: LARGEST_ALLOC.load(Ordering::Relaxed),
    }
}

fn reset_heap_stats() {
    CURRENT_BYTES.store(0, Ordering::Relaxed);
    PEAK_BYTES.store(0, Ordering::Relaxed);
    LIVE_ALLOCS.store(0, Ordering::Relaxed);
    TOTAL_ALLOCS.store(0, Ordering::Relaxed);
    TOTAL_REALLOCS.store(0, Ordering::Relaxed);
    LARGEST_ALLOC.store(0, Ordering::Relaxed);
}

// ===========================================================================
// Strict 2048-Byte-Capped NVM3 Mock Vtable
// ===========================================================================

#[derive(Default)]
struct CappedNvCtx {
    items: BTreeMap<(u8, u16, u16), Vec<u8>>,
    max_write_len: usize,
    write_count: usize,
}

unsafe extern "C" fn capped_nv_get(
    ctx: *mut c_void,
    sys_id: u8,
    item_id: u16,
    sub_id: u16,
    out_buf: *mut u8,
    buf_cap: usize,
) -> i32 {
    pause_tracking(|| {
        let nv = unsafe { &*(ctx as *const CappedNvCtx) };
        match nv.items.get(&(sys_id, item_id, sub_id)) {
            None => -1,
            Some(v) if v.len() > buf_cap => -2,
            Some(v) => {
                unsafe { core::ptr::copy_nonoverlapping(v.as_ptr(), out_buf, v.len()) };
                v.len() as i32
            }
        }
    })
}

unsafe extern "C" fn capped_nv_set(
    ctx: *mut c_void,
    sys_id: u8,
    item_id: u16,
    sub_id: u16,
    data: *const u8,
    len: usize,
) -> i32 {
    pause_tracking(|| {
        assert!(
            len <= NVM3_MAX_OBJECT_BYTES,
            "NVM3 object-size cap exceeded: sys=0x{sys_id:02X} item=0x{item_id:04X} sub=0x{sub_id:04X} len={len} > {NVM3_MAX_OBJECT_BYTES}"
        );
        let nv = unsafe { &mut *(ctx as *mut CappedNvCtx) };
        nv.write_count += 1;
        nv.max_write_len = nv.max_write_len.max(len);
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(data, len) }
        };
        nv.items.insert((sys_id, item_id, sub_id), slice.to_vec());
        0
    })
}

unsafe extern "C" fn capped_nv_del(
    ctx: *mut c_void,
    sys_id: u8,
    item_id: u16,
    sub_id: u16,
) -> i32 {
    pause_tracking(|| {
        let nv = unsafe { &mut *(ctx as *mut CappedNvCtx) };
        i32::from(nv.items.remove(&(sys_id, item_id, sub_id)).is_some())
    })
}

unsafe extern "C" fn capped_nv_len(
    ctx: *mut c_void,
    sys_id: u8,
    item_id: u16,
    sub_id: u16,
) -> i32 {
    pause_tracking(|| {
        let nv = unsafe { &*(ctx as *const CappedNvCtx) };
        match nv.items.get(&(sys_id, item_id, sub_id)) {
            None => -1,
            Some(v) => v.len() as i32,
        }
    })
}

// ===========================================================================
// Mock Direct-Radio & ZNP Capture Callbacks (allocations excluded from NCP)
// ===========================================================================

#[derive(Default)]
struct ZnpCapture {
    frames: Vec<Vec<u8>>,
}

impl ZnpCapture {
    fn decode_and_clear(&mut self) -> Vec<MtFrame> {
        let mut dec = MtFrameDecoder::new();
        let mut out = Vec::new();
        for raw in self.frames.drain(..) {
            out.extend(dec.feed(&raw));
        }
        out
    }
}

unsafe extern "C" fn capture_znp_tx(data: *const u8, len: usize, ctx: *mut c_void) {
    pause_tracking(|| {
        let cap = unsafe { &mut *(ctx as *mut ZnpCapture) };
        let slice = unsafe { core::slice::from_raw_parts(data, len) };
        cap.frames.push(slice.to_vec());
    });
}

#[derive(Debug, Clone)]
struct RecordedTx {
    psdu: Vec<u8>,
    tx_token: u8,
}

#[derive(Default)]
struct MockRadioCtx {
    pan_id: u16,
    channel: u8,
    enabled: bool,
    src_match_enabled: bool,
    src_match_short_calls: Vec<(u16, bool)>,
    src_match_ext_calls: Vec<(u64, bool)>,
    tx_frames: Vec<RecordedTx>,
    total_tx_count: usize,
}

unsafe extern "C" fn radio_tx_psdu(
    ctx: *mut c_void,
    psdu: *const u8,
    psdu_len: usize,
    _channel: u8,
    _ack_req: bool,
    tx_token: u8,
) -> i32 {
    pause_tracking(|| {
        let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
        let bytes = if psdu_len == 0 {
            Vec::new()
        } else {
            unsafe { core::slice::from_raw_parts(psdu, psdu_len) }.to_vec()
        };
        r.tx_frames.push(RecordedTx {
            psdu: bytes,
            tx_token,
        });
        r.total_tx_count += 1;
        0
    })
}

unsafe extern "C" fn radio_set_enabled(ctx: *mut c_void, enabled: bool) {
    pause_tracking(|| {
        let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
        r.enabled = enabled;
    });
}

unsafe extern "C" fn radio_set_channel(ctx: *mut c_void, channel: u8) {
    pause_tracking(|| {
        let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
        r.channel = channel;
    });
}

unsafe extern "C" fn radio_set_tx_power(_ctx: *mut c_void, power_dbm: i8) -> i8 {
    power_dbm
}

unsafe extern "C" fn radio_set_pan_id(ctx: *mut c_void, pan_id: u16) {
    pause_tracking(|| {
        let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
        r.pan_id = pan_id;
    });
}

unsafe extern "C" fn radio_set_short_addr(_ctx: *mut c_void, _short_addr: u16) {}

unsafe extern "C" fn radio_set_ext_addr(_ctx: *mut c_void, _ext_addr: u64) {}

unsafe extern "C" fn radio_src_match_enable(ctx: *mut c_void, enabled: bool) {
    pause_tracking(|| {
        let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
        r.src_match_enabled = enabled;
    });
}

unsafe extern "C" fn radio_src_match_short(ctx: *mut c_void, short_addr: u16, add: bool) {
    pause_tracking(|| {
        let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
        r.src_match_short_calls.push((short_addr, add));
    });
}

unsafe extern "C" fn radio_src_match_ext(ctx: *mut c_void, ext_addr: u64, add: bool) {
    pause_tracking(|| {
        let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
        r.src_match_ext_calls.push((ext_addr, add));
    });
}

unsafe extern "C" fn radio_src_match_clear(_ctx: *mut c_void) {}

// ===========================================================================
// Protocol Frame Builders & FFI Helpers
// ===========================================================================

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0099;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED_32: [u8; 32] = [0xA5; 32];
const TEST_TCLK_SEED_16: [u8; 16] = [0xA5; 16];

const MAC_CMD_ASSOCIATION_REQUEST: u8 = 0x01;
const MAC_CMD_DATA_REQUEST: u8 = 0x04;

fn ncp_send_znp(handle: *mut ZigbeeNcpHandle, frame: &MtFrame, now_us: u64) {
    let wire = frame.encode();
    track_ncp(|| unsafe {
        zigbee_ncp_feed_znp_bytes(handle, wire.as_ptr(), wire.len(), now_us);
    });
}

fn ncp_feed_raw(handle: *mut ZigbeeNcpHandle, psdu: &[u8], now_us: u64) {
    track_ncp(|| unsafe {
        zigbee_ncp_feed_raw_frame(handle, psdu.as_ptr(), psdu.len(), -50, 220, now_us);
    });
}

fn ncp_tick(handle: *mut ZigbeeNcpHandle, now_us: u64) {
    track_ncp(|| unsafe {
        zigbee_ncp_tick(handle, now_us);
    });
}

fn complete_all_pending_tx(
    handle: *mut ZigbeeNcpHandle,
    radio_ctx: &mut MockRadioCtx,
    now_us: u64,
) -> Vec<RecordedTx> {
    let mut completed = Vec::new();
    let mut t = now_us;
    loop {
        if radio_ctx.tx_frames.is_empty() {
            break;
        }
        let batch: Vec<RecordedTx> = core::mem::take(&mut radio_ctx.tx_frames);
        for tx in batch {
            let tok = tx.tx_token;
            completed.push(tx);
            if tok != 0 {
                t += 500;
                track_ncp(|| unsafe {
                    zigbee_ncp_on_radio_tx_done(handle, tok, ZIGBEE_NCP_TX_OK, t);
                });
            }
        }
    }
    completed
}

#[allow(clippy::too_many_arguments)]
fn build_encrypted_nwk_psdu_via(
    pan_id: u16,
    mac_src_short: u16,
    nwk_src_short: u16,
    aux_src_ieee: u64,
    dst_short: u16,
    mac_seq: u8,
    nwk_seq: u8,
    frame_counter: u32,
    nwk_frame_type: NwkFrameType,
    payload: &[u8],
) -> Vec<u8> {
    let nwk_fcf = if nwk_frame_type == NwkFrameType::Command {
        NwkFrameControl::command_secured()
    } else {
        NwkFrameControl::data_secured()
    };
    let nwk_hdr = NwkHeader {
        frame_ctrl: nwk_fcf,
        dst_addr: dst_short,
        src_addr: nwk_src_short,
        radius: 10,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, aux_src_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, payload, &TEST_NWK_KEY).unwrap();

    let mac_dst = if dst_short >= 0xFFF8 {
        0xFFFF
    } else {
        dst_short
    };
    let mac_builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: mac_dst != 0xFFFF,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Short,
        },
        seq_num: Some(mac_seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(mac_dst),
        src_pan_id: None,
        src_addr: Addr::Short(mac_src_short),
        aux_security: None,
        header_ies: &[],
        payload: &enc_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&mac_builder, &mut psdu).unwrap();
    psdu[..len].to_vec()
}

#[allow(clippy::too_many_arguments)]
fn build_encrypted_nwk_psdu(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    dst_short: u16,
    mac_seq: u8,
    nwk_seq: u8,
    frame_counter: u32,
    nwk_frame_type: NwkFrameType,
    payload: &[u8],
) -> Vec<u8> {
    build_encrypted_nwk_psdu_via(
        pan_id,
        src_short,
        src_short,
        src_ieee,
        dst_short,
        mac_seq,
        nwk_seq,
        frame_counter,
        nwk_frame_type,
        payload,
    )
}

fn build_assoc_request_psdu(pan_id: u16, device_ieee: u64, seq: u8, capability: u8) -> Vec<u8> {
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::MacCommand,
            security_enabled: false,
            frame_pending: false,
            ack_request: true,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Extended,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: Some(0xFFFF),
        src_addr: Addr::Extended(device_ieee),
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_ASSOCIATION_REQUEST, capability],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    psdu[..len].to_vec()
}

fn build_data_request_ext_psdu(pan_id: u16, device_ieee: u64, seq: u8) -> Vec<u8> {
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::MacCommand,
            security_enabled: false,
            frame_pending: false,
            ack_request: true,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Extended,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Extended(device_ieee),
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_DATA_REQUEST],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    psdu[..len].to_vec()
}

fn build_data_request_short_psdu(pan_id: u16, short_addr: u16, seq: u8) -> Vec<u8> {
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::MacCommand,
            security_enabled: false,
            frame_pending: false,
            ack_request: true,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Short,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(short_addr),
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_DATA_REQUEST],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    psdu[..len].to_vec()
}

fn build_gp_toggle_psdu(src_id: u32, mac_seq: u8) -> Vec<u8> {
    let gp = GpFrame {
        nwk_fcf: 0x0C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::NoSecurity,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        command_id: 0x22, // Toggle
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut gpdf = [0u8; 32];
    let gpdf_len = encode_gp_frame_into(&gp, &mut gpdf).unwrap();
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::None,
        },
        seq_num: Some(mac_seq),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: &gpdf[..gpdf_len],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    psdu[..len].to_vec()
}

/// Pre-populate Z-Stack 3.x NV items with 96 router devices + APS link keys
/// (leaving 32 device slots for the 32 direct sleepy end-device children associated in Phase 3,
/// bringing the live `ZigbeeHost` device table to full 128/128 `MAX_DEVICES` capacity):
/// - 64 routers via Path A (`EX_ADDRMGR[0..64]` + `EX_TCLK_TABLE[0..64]` + `NV_TCLK_SEED`)
/// - 32 routers via Path B (`EX_ADDRMGR[64..96]` + `NV_APS_LINK_KEY_TABLE` + `EX_APS_KEY_DATA_TABLE[0..32]`)
fn prepopulate_96_router_backup_nv(nv: &mut CappedNvCtx) -> Vec<(u16, u64)> {
    nv.items.insert(
        (NV_SYS_ID_OSAL, NV_PANID, NV_OSAL_SUB_ID),
        TEST_PAN_ID.to_le_bytes().to_vec(),
    );
    nv.items.insert(
        (NV_SYS_ID_OSAL, NV_EXTENDED_PAN_ID, NV_OSAL_SUB_ID),
        COORD_IEEE.to_le_bytes().to_vec(),
    );
    nv.items.insert(
        (NV_SYS_ID_OSAL, NV_CHANLIST, NV_OSAL_SUB_ID),
        (1u32 << TEST_CHANNEL).to_le_bytes().to_vec(),
    );
    nv.items.insert(
        (NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID),
        TEST_NWK_KEY.to_vec(),
    );
    nv.items.insert(
        (NV_SYS_ID_OSAL, NV_TCLK_SEED, NV_OSAL_SUB_ID),
        TEST_TCLK_SEED_16.to_vec(),
    );

    let mut routers = Vec::with_capacity(96);
    // Path A: 64 routers with seed-derived TCLK in EX_TCLK_TABLE.
    for i in 0u16..64 {
        let short_addr = 0x1001 + i;
        let ext_addr = 0x0015_8D00_0001_0001u64 + u64::from(i);
        routers.push((short_addr, ext_addr));

        // EX_ADDRMGR: [user(1), short(2 LE), ext(8 LE)] = 11 bytes.
        let mut am = [0u8; 11];
        am[0] = 0x05; // Assoc + Security
        am[1..3].copy_from_slice(&short_addr.to_le_bytes());
        am[3..11].copy_from_slice(&ext_addr.to_le_bytes());
        nv.items
            .insert((NV_SYS_ID_ZSTACK, EX_ADDRMGR, i), am.to_vec());

        // Path A: EX_TCLK_TABLE: [txFrmCntr(4), rxFrmCntr(4), extAddr(8), keyAttr(1), keyType(1), seedShift(1)] = 19 bytes.
        let mut tclk = [0u8; 19];
        let tx_fc: u32 = 100 + u32::from(i);
        let rx_fc: u32 = 50 + u32::from(i);
        tclk[0..4].copy_from_slice(&tx_fc.to_le_bytes());
        tclk[4..8].copy_from_slice(&rx_fc.to_le_bytes());
        tclk[8..16].copy_from_slice(&ext_addr.to_le_bytes());
        tclk[16] = 0x02; // ZDSecMgr verified TCLK
        tclk[17] = 0x00; // unique seed-derived key
        tclk[18] = (i % 16) as u8;
        nv.items
            .insert((NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, i), tclk.to_vec());
    }

    // Path B: 32 routers with explicit APS link keys in NV_APS_LINK_KEY_TABLE + EX_APS_KEY_DATA_TABLE.
    let mut aps_link_table = Vec::with_capacity(2 + 32 * 5);
    aps_link_table.extend_from_slice(&32u16.to_le_bytes());
    for j in 0u16..32 {
        let ami = 64 + j;
        let short_addr = 0x1041 + j;
        let ext_addr = 0x0015_8D00_0002_0001u64 + u64::from(j);
        routers.push((short_addr, ext_addr));

        let mut am = [0u8; 11];
        am[0] = 0x05;
        am[1..3].copy_from_slice(&short_addr.to_le_bytes());
        am[3..11].copy_from_slice(&ext_addr.to_le_bytes());
        nv.items
            .insert((NV_SYS_ID_ZSTACK, EX_ADDRMGR, ami), am.to_vec());

        // NV_APS_LINK_KEY_TABLE 5-byte entry: [ami(2 LE), keyNvId(2 LE), authOpt(1)]
        aps_link_table.extend_from_slice(&ami.to_le_bytes());
        aps_link_table.extend_from_slice(&j.to_le_bytes());
        aps_link_table.push(0x01);

        // EX_APS_KEY_DATA_TABLE: [key(16), txFrmCntr(4 LE), rxFrmCntr(4 LE)] = 24 bytes.
        let mut kd = [0u8; 24];
        for (idx, b) in kd[0..16].iter_mut().enumerate() {
            *b = 0xC0u8.wrapping_add(j as u8).wrapping_add(idx as u8);
        }
        let tx_fc: u32 = 200 + u32::from(j);
        let rx_fc: u32 = 80 + u32::from(j);
        kd[16..20].copy_from_slice(&tx_fc.to_le_bytes());
        kd[20..24].copy_from_slice(&rx_fc.to_le_bytes());
        nv.items
            .insert((NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, j), kd.to_vec());
    }
    nv.items.insert(
        (NV_SYS_ID_OSAL, NV_APS_LINK_KEY_TABLE, NV_OSAL_SUB_ID),
        aps_link_table,
    );

    routers
}

// ===========================================================================
// Main ZBT-1 40 KiB Arena Full-Capacity Soak Test
// ===========================================================================

#[test]
fn zbt1_40k_arena_128_device_32_sed_soak() {
    reset_heap_stats();

    let mut nv_ctx = CappedNvCtx::default();
    let routers = prepopulate_96_router_backup_nv(&mut nv_ctx);
    assert_eq!(routers.len(), 96);

    let mut znp_cap = ZnpCapture::default();
    let mut radio_ctx = MockRadioCtx::default();

    let nv = ZigbeeNcpNvVtable {
        ctx: (&mut nv_ctx as *mut CappedNvCtx).cast(),
        get: Some(capped_nv_get),
        set: Some(capped_nv_set),
        del: Some(capped_nv_del),
        len: Some(capped_nv_len),
    };
    let radio = ZigbeeNcpRadioVtable {
        ctx: (&mut radio_ctx as *mut MockRadioCtx).cast(),
        tx_psdu: Some(radio_tx_psdu),
        set_enabled: Some(radio_set_enabled),
        set_channel: Some(radio_set_channel),
        set_tx_power: Some(radio_set_tx_power),
        set_pan_id: Some(radio_set_pan_id),
        set_short_addr: Some(radio_set_short_addr),
        set_ext_addr: Some(radio_set_ext_addr),
        src_match_enable: Some(radio_src_match_enable),
        src_match_short: Some(radio_src_match_short),
        src_match_ext: Some(radio_src_match_ext),
        src_match_clear: Some(radio_src_match_clear),
        start_energy_scan: None,
        stop_energy_scan: None,
        reset: None,
    };

    // -----------------------------------------------------------------------
    // Phase 1: Create handle, STARTUP_FROM_APP (restores 128 devices + keys),
    //          and register AF endpoints.
    // -----------------------------------------------------------------------
    let handle = track_ncp(|| unsafe {
        zigbee_ncp_create_direct_radio(
            COORD_IEEE,
            TEST_TCLK_SEED_32.as_ptr(),
            nv,
            Some(capture_znp_tx),
            (&mut znp_cap as *mut ZnpCapture).cast(),
            radio,
        )
    });
    assert!(!handle.is_null());
    let stats_after_create = heap_stats();

    let mut now_us: u64 = 10_000;
    // Standard ZHA/Z2M coordinator policy: allow HA 1.2 / sleepy end devices to stay joined
    // without mandatory BDB TCLK exchange timeout kick.
    ncp_send_znp(
        handle,
        &AppCnfBdbSetTcRequireKeyExchangeReq {
            require_key_exchange: false,
        }
        .to_frame(),
        now_us,
    );
    now_us += 5_000;
    ncp_send_znp(
        handle,
        &ZdoStartupFromAppReq { start_delay: 0 }.to_frame(),
        now_us,
    );
    let startup_frames = znp_cap.decode_and_clear();
    assert!(
        startup_frames.iter().any(|f| f.subsys == MtSubsys::Zdo
            && f.cmd1 == zdo_cmd::STATE_CHANGE_IND
            && f.payload.first() == Some(&0x09)),
        "STARTUP_FROM_APP must reach DEV_ZB_COORD (0x09)"
    );
    assert_eq!(radio_ctx.pan_id, TEST_PAN_ID);
    assert_eq!(radio_ctx.channel, TEST_CHANNEL);
    assert!(radio_ctx.enabled);
    assert!(radio_ctx.src_match_enabled);

    // Register AF endpoints 1 (HA), 2 (HA), and 242 (Green Power).
    for (ep, prof, in_c, out_c) in [
        (1u8, PROFILE_HA, vec![0x0000, CLUSTER_ON_OFF], vec![0x0019]),
        (2u8, PROFILE_HA, vec![0x0006, 0x0008], vec![0x0006]),
        (
            ENDPOINT_GREEN_POWER,
            0xA1E0,
            vec![CLUSTER_GREEN_POWER],
            vec![CLUSTER_GREEN_POWER],
        ),
    ] {
        now_us += 5_000;
        ncp_send_znp(
            handle,
            &AfRegisterReq {
                endpoint: ep,
                app_prof_id: prof,
                app_device_id: 0x0005,
                app_dev_ver: 0,
                latency_req: 0,
                in_clusters: in_c,
                out_clusters: out_c,
            }
            .to_frame(),
            now_us,
        );
    }
    let _ = znp_cap.decode_and_clear();
    let _ = complete_all_pending_tx(handle, &mut radio_ctx, now_us);
    let stats_after_startup = heap_stats();

    // -----------------------------------------------------------------------
    // Phase 2: Populate 128 source routes via NWK Route Record commands.
    // -----------------------------------------------------------------------
    let mut dev_rx_fc: BTreeMap<u64, u32> = BTreeMap::new();
    let mut src_rtg_ind_count = 0usize;
    let mut route_dests: Vec<u16> = routers.iter().map(|&(s, _)| s).collect();
    for j in 0u16..32 {
        route_dests.push(0x3001 + j);
    }
    assert_eq!(route_dests.len(), 128);

    for (idx, &short_addr) in route_dests.iter().enumerate() {
        now_us += 2_000;
        // 3-hop relay chain strictly distinct from `short_addr` (within compact-tables MAX_SOURCE_ROUTE_HOPS = 6).
        // Last hop `r3` forwards the Route Record to the coordinator (MAC src = r3, NWK aux = r3_ieee).
        let r1 = routers[(idx + 1) % 96].0;
        let r2 = routers[(idx + 2) % 96].0;
        let (r3, r3_ieee) = routers[(idx + 3) % 96];
        let fc_entry = dev_rx_fc.entry(r3_ieee).or_insert(1000);
        *fc_entry += 1;
        let fc = *fc_entry;

        let mut rr = Vec::with_capacity(8);
        rr.push(NWK_CMD_ROUTE_RECORD);
        rr.push(3);
        rr.extend_from_slice(&r1.to_le_bytes());
        rr.extend_from_slice(&r2.to_le_bytes());
        rr.extend_from_slice(&r3.to_le_bytes());

        let psdu = build_encrypted_nwk_psdu_via(
            TEST_PAN_ID,
            r3,
            short_addr,
            r3_ieee,
            0x0000,
            (idx & 0xFF) as u8,
            (idx & 0xFF) as u8,
            fc,
            NwkFrameType::Command,
            &rr,
        );
        ncp_feed_raw(handle, &psdu, now_us);
        let frames = znp_cap.decode_and_clear();
        src_rtg_ind_count += frames
            .iter()
            .filter(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::SRC_RTG_IND)
            .count();
    }
    assert_eq!(
        src_rtg_ind_count, 128,
        "all 128 Route Records must populate SourceRouteCache and emit ZDO_SRC_RTG_IND"
    );
    let _ = complete_all_pending_tx(handle, &mut radio_ctx, now_us);
    let stats_after_routes = heap_stats();

    // -----------------------------------------------------------------------
    // Phase 3: Associate 32 direct sleepy end-device children, verify
    //          src_match_* callbacks, queue 16 simultaneous indirect TX
    //          frames, and drain via MAC Data Request polls.
    // -----------------------------------------------------------------------
    now_us += 10_000;
    ncp_send_znp(
        handle,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_STEERING,
        }
        .to_frame(),
        now_us,
    );
    let _ = complete_all_pending_tx(handle, &mut radio_ctx, now_us);
    let _ = znp_cap.decode_and_clear();

    let mut sed_shorts: Vec<(u16, u64)> = Vec::with_capacity(32);
    let mut mac_seq: u8 = 1;

    // Associate 32 fresh direct sleepy end-device children in 4 batches of 8
    // (respecting MAX_DIRECT_MAC_PENDING_JOINS = 8 and OPEN_ASSOC_GLOBAL_MAX_PER_SEC = 16).
    for batch in 0..4usize {
        now_us += 600_000;
        radio_ctx.src_match_short_calls.clear();
        radio_ctx.src_match_ext_calls.clear();
        let mut batch_assigned: Vec<(u16, u64)> = Vec::with_capacity(8);

        for slot in 0..8usize {
            let sed_idx = batch * 8 + slot;
            let sed_ieee = 0x0015_8D00_0003_0001u64 + sed_idx as u64;
            now_us += 5_000;
            mac_seq = mac_seq.wrapping_add(1);
            // capability 0x80 = allocate_address=true, rx_on_when_idle=false (sleepy end device).
            let assoc = build_assoc_request_psdu(TEST_PAN_ID, sed_ieee, mac_seq, 0x80);
            ncp_feed_raw(handle, &assoc, now_us);

            assert!(
                radio_ctx.src_match_ext_calls.contains(&(sed_ieee, true)),
                "SED #{sed_idx} association must trigger src_match_ext(true)"
            );
            let assigned_short = radio_ctx
                .src_match_short_calls
                .iter()
                .rev()
                .find_map(|&(addr, add)| add.then_some(addr))
                .expect("SED association must trigger src_match_short(child_short, true)");
            assert_ne!(assigned_short, 0x0000);
            assert_ne!(assigned_short, 0xFFFF);
            batch_assigned.push((assigned_short, sed_ieee));
        }

        // Poll each SED in the batch via MAC Data Request (ext + short) to drain AssocRsp + TransportKey.
        for &(child_short, sed_ieee) in &batch_assigned {
            now_us += 5_000;
            mac_seq = mac_seq.wrapping_add(1);
            let poll_ext = build_data_request_ext_psdu(TEST_PAN_ID, sed_ieee, mac_seq);
            ncp_feed_raw(handle, &poll_ext, now_us);
            let _ = complete_all_pending_tx(handle, &mut radio_ctx, now_us);

            for _ in 0..3 {
                now_us += 5_000;
                mac_seq = mac_seq.wrapping_add(1);
                let poll_short = build_data_request_short_psdu(TEST_PAN_ID, child_short, mac_seq);
                ncp_feed_raw(handle, &poll_short, now_us);
                let _ = complete_all_pending_tx(handle, &mut radio_ctx, now_us);
            }

            assert!(
                radio_ctx.src_match_ext_calls.contains(&(sed_ieee, false)),
                "SED 0x{child_short:04X} must clear src_match_ext(false) after poll drain"
            );
            assert!(
                radio_ctx
                    .src_match_short_calls
                    .contains(&(child_short, false)),
                "SED 0x{child_short:04X} must clear src_match_short(false) after poll drain"
            );
            sed_shorts.push((child_short, sed_ieee));
        }
        // Advance past BDB_TC_NODE_JOIN_TIMEOUT_US (15 s) so `pending_join_timeouts` drains
        // between batches of 8 direct-associated SEDs while Permit-Join (180 s) remains open.
        now_us += 16_000_000;
        ncp_tick(handle, now_us);
        let _ = complete_all_pending_tx(handle, &mut radio_ctx, now_us);
        let _ = znp_cap.decode_and_clear();
    }
    assert_eq!(sed_shorts.len(), 32, "all 32 direct SEDs must be associated");

    // Queue 16 simultaneous indirect AF unicast TX frames (fills compact-tables MAX_INDIRECT_TX_DEVICES = 16)
    // spaced by 25 ms (> 20 ms unicast pacer, total 400 ms << 7.68 s persistence timeout)
    // and verify src_match_short(true) -> MAC Data Request poll drain -> src_match_short(false).
    radio_ctx.src_match_short_calls.clear();
    for (idx, &(child_short, _)) in sed_shorts.iter().take(16).enumerate() {
        now_us += 25_000;
        let mut dst_addr = [0u8; 8];
        dst_addr[0..2].copy_from_slice(&child_short.to_le_bytes());
        let zcl = build_zcl_on_off((idx as u8) + 1, OnOffCmd::Toggle);
        ncp_send_znp(
            handle,
            &AfDataRequestExt {
                dst_addr_mode: 0x02,
                dst_addr,
                dst_endpoint: 1,
                dst_pan_id: 0x0000,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: (idx as u8) + 1,
                options: 0x00,
                radius: 30,
                data: zcl,
            }
            .to_frame(),
            now_us,
        );
        assert!(
            radio_ctx
                .src_match_short_calls
                .contains(&(child_short, true)),
            "indirect AF TX to SED 0x{child_short:04X} must assert src_match_short(true); tx_frames={}, src_match={:?}, znp={:?}",
            radio_ctx.tx_frames.len(),
            radio_ctx.src_match_short_calls,
            znp_cap.decode_and_clear(),
        );
    }
    let stats_at_16_indirect_peak = heap_stats();

    let mut indirect_drained = 0usize;
    for &(child_short, _) in sed_shorts.iter().take(16) {
        now_us += 2_000;
        mac_seq = mac_seq.wrapping_add(1);
        let poll = build_data_request_short_psdu(TEST_PAN_ID, child_short, mac_seq);
        ncp_feed_raw(handle, &poll, now_us);
        let sent = complete_all_pending_tx(handle, &mut radio_ctx, now_us);
        if !sent.is_empty() {
            indirect_drained += 1;
        }
        assert!(
            radio_ctx
                .src_match_short_calls
                .contains(&(child_short, false)),
            "SED 0x{child_short:04X} poll drain must clear src_match_short(false)"
        );
    }
    assert_eq!(
        indirect_drained, 16,
        "all 16 queued indirect AF frames must be delivered on MAC Data Request polls"
    );
    let _ = znp_cap.decode_and_clear();
    let stats_after_seds = heap_stats();

    // -----------------------------------------------------------------------
    // Phase 4: Trigger chunked ZBC2 snapshot save through 2048 B-capped NV.
    // -----------------------------------------------------------------------
    now_us += 65_000_000; // > SNAPSHOT_FLUSH_INTERVAL_US (60 s)
    ncp_tick(handle, now_us);
    let _ = complete_all_pending_tx(handle, &mut radio_ctx, now_us);
    let _ = znp_cap.decode_and_clear();

    let manifest = nv_ctx
        .items
        .get(&(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
        ))
        .expect("chunked ZBC2 snapshot manifest must be persisted at sub_id = 0");
    assert!(
        manifest.starts_with(b"ZBC2") && manifest.len() == 12,
        "128-device + 128-route snapshot must use chunked ZBC2 manifest, got len={}",
        manifest.len()
    );
    let snap_total_len =
        u32::from_le_bytes([manifest[4], manifest[5], manifest[6], manifest[7]]) as usize;
    let snap_chunk_count = u16::from_le_bytes([manifest[8], manifest[9]]) as usize;
    let snap_base_sub_id = u16::from_le_bytes([manifest[10], manifest[11]]);
    assert!(
        snap_base_sub_id == 1 || snap_base_sub_id == 65,
        "expected ZBC2 bank A (1) or bank B (65), got base_sub_id={snap_base_sub_id}"
    );
    assert!(
        snap_chunk_count >= 2,
        "expected multi-chunk ZBC2 snapshot, got chunk_count={snap_chunk_count}"
    );
    let mut sum_chunk_bytes = 0usize;
    for idx in 0..(snap_chunk_count as u16) {
        let sub_id = snap_base_sub_id + idx;
        let chunk = nv_ctx
            .items
            .get(&(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, sub_id))
            .expect("missing ZBC2 snapshot chunk");
        assert!(
            !chunk.is_empty() && chunk.len() <= 1536,
            "ZBC2 chunk {sub_id} length {} must be in 1..=1536",
            chunk.len()
        );
        sum_chunk_bytes += chunk.len();
    }
    assert_eq!(sum_chunk_bytes, snap_total_len);
    assert!(nv_ctx.max_write_len <= NVM3_MAX_OBJECT_BYTES);
    let stats_after_snapshot = heap_stats();

    // -----------------------------------------------------------------------
    // Phase 5: 500-cycle mixed TX/RX churn soak (unicasts, broadcasts,
    //          APS ACKs, Green Power notifications, Link Status, SED polls,
    //          and periodic zigbee_ncp_tick).
    // -----------------------------------------------------------------------
    let mut aps_ack_confirms = 0usize;
    let mut non_ack_confirms = 0usize;
    let mut gp_notifs_received = 0usize;
    let mut steady_samples: Vec<(usize, usize)> = Vec::new();
    let mut nwk_seq_counter: u8 = 1;
    let mut gp_mac_seq: u8 = 1;

    for cycle in 0..500usize {
        now_us += 250_000; // 250 ms per cycle -> 125 s total soak

        // (a) Unicast AF TX to rotating router (source-routed), alternating APS ACK vs non-ACK.
        let (r_short, r_ieee) = routers[cycle % routers.len()];
        let use_aps_ack = cycle.is_multiple_of(2);
        let trans_id = ((cycle % 250) + 1) as u8;
        let mut dst_addr = [0u8; 8];
        dst_addr[0..2].copy_from_slice(&r_short.to_le_bytes());
        let cmd = if use_aps_ack {
            OnOffCmd::On
        } else {
            OnOffCmd::Off
        };
        let zcl = build_zcl_on_off(trans_id, cmd);
        ncp_send_znp(
            handle,
            &AfDataRequestExt {
                dst_addr_mode: 0x02,
                dst_addr,
                dst_endpoint: 1,
                dst_pan_id: 0x0000,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id,
                options: if use_aps_ack { 0x10 } else { 0x00 }, // AF_ACK_REQUEST
                radius: 30,
                data: zcl,
            }
            .to_frame(),
            now_us,
        );
        let tx_emitted = complete_all_pending_tx(handle, &mut radio_ctx, now_us);

        // If APS ACK was requested, decrypt the outbound NWK frame to read aps_counter and feed
        // back a real NWK-encrypted APS ACK PSDU.
        if use_aps_ack {
            let mut acked = false;
            for tx in &tx_emitted {
                if let Ok(mac) = parse_frame(&tx.psdu) {
                    if mac.prefix.fcf.frame_type == FrameType::Data {
                        if let Ok(dec) =
                            decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
                        {
                            if dec.header.frame_ctrl.frame_type == NwkFrameType::Data
                                && dec.header.dst_addr == r_short
                            {
                                if let Ok((aps_hdr, _)) = ApsHeader::parse(&dec.payload) {
                                    let ack_hdr = ApsHeader {
                                        frame_type: ApsFrameType::Ack,
                                        delivery_mode: ApsDeliveryMode::Unicast,
                                        ack_format: false,
                                        security: false,
                                        ack_request: false,
                                        extended_header: false,
                                        dst_endpoint: Some(1),
                                        group_id: None,
                                        cluster_id: Some(CLUSTER_ON_OFF),
                                        profile_id: Some(PROFILE_HA),
                                        src_endpoint: Some(1),
                                        aps_counter: aps_hdr.aps_counter,
                                        ext_hdr: None,
                                    };
                                    let fc = dev_rx_fc.entry(r_ieee).or_insert(5000);
                                    *fc += 1;
                                    mac_seq = mac_seq.wrapping_add(1);
                                    nwk_seq_counter = nwk_seq_counter.wrapping_add(1);
                                    let ack_psdu = build_encrypted_nwk_psdu(
                                        TEST_PAN_ID,
                                        r_short,
                                        r_ieee,
                                        0x0000,
                                        mac_seq,
                                        nwk_seq_counter,
                                        *fc,
                                        NwkFrameType::Data,
                                        &ack_hdr.encode(),
                                    );
                                    ncp_feed_raw(handle, &ack_psdu, now_us + 4_000);
                                    acked = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            assert!(
                acked,
                "cycle {cycle}: expected outbound NWK data frame for APS ACK"
            );
        }

        // (b) Broadcast AF TX every 10th cycle.
        if cycle.is_multiple_of(10) {
            let mut bcast_addr = [0u8; 8];
            bcast_addr[0..2].copy_from_slice(&0xFFFCu16.to_le_bytes());
            ncp_send_znp(
                handle,
                &AfDataRequestExt {
                    dst_addr_mode: 0x02,
                    dst_addr: bcast_addr,
                    dst_endpoint: 0xFF,
                    dst_pan_id: 0x0000,
                    src_endpoint: 1,
                    cluster_id: CLUSTER_ON_OFF,
                    trans_id: 0xFE,
                    options: 0x00,
                    radius: 10,
                    data: build_zcl_on_off(0xFE, OnOffCmd::Toggle),
                }
                .to_frame(),
                now_us + 8_000,
            );
            let _ = complete_all_pending_tx(handle, &mut radio_ctx, now_us + 8_000);
        }

        // (c) Incoming NWK Link Status every 5th cycle.
        if cycle.is_multiple_of(5) {
            let (ls_short, ls_ieee) = routers[(cycle / 5) % routers.len()];
            let fc = dev_rx_fc.entry(ls_ieee).or_insert(5000);
            *fc += 1;
            mac_seq = mac_seq.wrapping_add(1);
            nwk_seq_counter = nwk_seq_counter.wrapping_add(1);
            let entries = [
                LinkStatusEntry {
                    neighbor_addr: 0x0000,
                    incoming_cost: 1,
                    outgoing_cost: 1,
                },
                LinkStatusEntry {
                    neighbor_addr: routers[(cycle + 3) % routers.len()].0,
                    incoming_cost: 2,
                    outgoing_cost: 2,
                },
            ];
            let ls_cmd = build_link_status_cmd(&entries, true, true);
            let ls_psdu = build_encrypted_nwk_psdu(
                TEST_PAN_ID,
                ls_short,
                ls_ieee,
                0xFFFC,
                mac_seq,
                nwk_seq_counter,
                *fc,
                NwkFrameType::Command,
                &ls_cmd,
            );
            ncp_feed_raw(handle, &ls_psdu, now_us + 12_000);
        }

        // (d) Incoming Green Power Data Frame every 5th cycle.
        if cycle.is_multiple_of(5) {
            gp_mac_seq = gp_mac_seq.wrapping_add(1);
            let gpd_src_id = 0x0102_0000u32 + ((cycle / 5) as u32 % 8);
            let gp_psdu = build_gp_toggle_psdu(gpd_src_id, gp_mac_seq);
            ncp_feed_raw(handle, &gp_psdu, now_us + 16_000);
        }

        // (e) Indirect AF unicast to one of the 32 SEDs + MAC Data Request poll every 10th cycle.
        if cycle.is_multiple_of(10) {
            let (child_short, _) = sed_shorts[(cycle / 10) % sed_shorts.len()];
            let mut sed_dst = [0u8; 8];
            sed_dst[0..2].copy_from_slice(&child_short.to_le_bytes());
            ncp_send_znp(
                handle,
                &AfDataRequestExt {
                    dst_addr_mode: 0x02,
                    dst_addr: sed_dst,
                    dst_endpoint: 1,
                    dst_pan_id: 0x0000,
                    src_endpoint: 1,
                    cluster_id: CLUSTER_ON_OFF,
                    trans_id: 0xFD,
                    options: 0x00,
                    radius: 30,
                    data: build_zcl_on_off(0xFD, OnOffCmd::Toggle),
                }
                .to_frame(),
                now_us + 20_000,
            );
            mac_seq = mac_seq.wrapping_add(1);
            let poll = build_data_request_short_psdu(TEST_PAN_ID, child_short, mac_seq);
            ncp_feed_raw(handle, &poll, now_us + 24_000);
            let _ = complete_all_pending_tx(handle, &mut radio_ctx, now_us + 24_000);
        }

        // (f) Advance periodic NCP timers & drain any periodic TX (Link Status / MTORR / snapshot).
        ncp_tick(handle, now_us + 30_000);
        let _ = complete_all_pending_tx(handle, &mut radio_ctx, now_us + 30_000);

        // Drain ZNP frames and tally confirms & GP notifications.
        let znp_out = znp_cap.decode_and_clear();
        for f in &znp_out {
            if f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
            {
                if let Ok(cfm) = AfDataConfirm::decode(&f.payload) {
                    if cfm.status == ZnpStatus::Success.as_u8() && cfm.trans_id == trans_id {
                        if use_aps_ack {
                            aps_ack_confirms += 1;
                        } else {
                            non_ack_confirms += 1;
                        }
                    }
                }
            } else if f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG
            {
                if let Ok(msg) = AfIncomingMsg::decode(&f.payload) {
                    if msg.dst_endpoint == ENDPOINT_GREEN_POWER
                        && msg.cluster_id == CLUSTER_GREEN_POWER
                    {
                        gp_notifs_received += 1;
                    }
                }
            }
        }

        if matches!(cycle, 50 | 150 | 300 | 499) {
            steady_samples.push((cycle, heap_stats().current_bytes));
        }
    }

    assert_eq!(
        aps_ack_confirms, 250,
        "all 250 APS-ACK unicast cycles must receive AF_DATA_CONFIRM(Success)"
    );
    assert_eq!(
        non_ack_confirms, 250,
        "all 250 non-ACK unicast cycles must receive AF_DATA_CONFIRM(Success)"
    );
    assert_eq!(
        gp_notifs_received, 100,
        "all 100 Green Power Data Frames must produce GP Notifications"
    );

    let stats_steady = heap_stats();

    // Check bounded fragmentation: steady-state heap at cycle 499 must not drift unboundedly
    // above cycle 50 (allow <= 1024 B transient variance for dynamic ring/table sizing).
    let cycle_50_bytes = steady_samples[0].1;
    let cycle_499_bytes = steady_samples.last().unwrap().1;
    assert!(
        cycle_499_bytes <= cycle_50_bytes + 1024,
        "heap grew from {cycle_50_bytes} B at cycle 50 to {cycle_499_bytes} B at cycle 499 (possible leak/fragmentation)"
    );

    // -----------------------------------------------------------------------
    // Phase 6: Destroy handle & verify ZERO leaked bytes and < 40 KiB peak.
    // -----------------------------------------------------------------------
    track_ncp(|| unsafe { zigbee_ncp_destroy(handle) });
    let stats_after_destroy = heap_stats();

    let headroom = ZBT1_HEAP_LIMIT_BYTES.saturating_sub(stats_after_destroy.peak_bytes);
    println!("\n=== ZBT-1 40 KiB Arena Soak Report (128 Devices + 32 SEDs + 128 Routes + 500 Cycles) ===");
    println!("  Target static heap ceiling : {ZBT1_HEAP_LIMIT_BYTES} B (40 KiB)");
    println!(
        "  Phase 1a (after create)    : current = {:6} B | peak = {:6} B",
        stats_after_create.current_bytes, stats_after_create.peak_bytes
    );
    println!(
        "  Phase 1b (96-rtr restore)  : current = {:6} B | peak = {:6} B",
        stats_after_startup.current_bytes, stats_after_startup.peak_bytes
    );
    println!(
        "  Phase 2  (128 src routes)  : current = {:6} B | peak = {:6} B",
        stats_after_routes.current_bytes, stats_after_routes.peak_bytes
    );
    println!(
        "  Phase 3a (128d+32SED+16iq) : current = {:6} B | peak = {:6} B",
        stats_at_16_indirect_peak.current_bytes, stats_at_16_indirect_peak.peak_bytes
    );
    println!(
        "  Phase 3b (32 SEDs drained) : current = {:6} B | peak = {:6} B",
        stats_after_seds.current_bytes, stats_after_seds.peak_bytes
    );
    println!(
        "  Phase 4  (ZBC1 snapshot)   : current = {:6} B | peak = {:6} B (snap={snap_total_len} B, {snap_chunk_count} chunks, max_nv_write={} B)",
        stats_after_snapshot.current_bytes, stats_after_snapshot.peak_bytes, nv_ctx.max_write_len
    );
    println!(
        "  Phase 5  (500-cycle soak)  : steady  = {:6} B | peak = {:6} B (samples: {steady_samples:?})",
        stats_steady.current_bytes, stats_steady.peak_bytes
    );
    println!(
        "  Phase 6  (post-destroy)    : leaked  = {:6} B | live_allocs = {}",
        stats_after_destroy.current_bytes, stats_after_destroy.live_allocs
    );
    println!(
        "  Totals                     : allocs = {} | reallocs = {} | largest_alloc = {} B | radio_tx = {}",
        stats_after_destroy.total_allocs,
        stats_after_destroy.total_reallocs,
        stats_after_destroy.largest_alloc,
        radio_ctx.total_tx_count
    );
    println!(
        "  HEADROOM inside 40 KiB     : {} B ({:.1}% free)\n",
        headroom,
        (headroom as f64 / ZBT1_HEAP_LIMIT_BYTES as f64) * 100.0
    );

    assert!(
        stats_after_destroy.peak_bytes < ZBT1_HEAP_LIMIT_BYTES,
        "PEAK HEAP EXCEEDED ZBT-1 40 KiB CEILING: {} B >= {} B",
        stats_after_destroy.peak_bytes,
        ZBT1_HEAP_LIMIT_BYTES
    );
    assert_eq!(
        stats_after_destroy.current_bytes, 0,
        "zigbee_ncp_destroy leaked {} bytes",
        stats_after_destroy.current_bytes
    );
    assert_eq!(
        stats_after_destroy.live_allocs, 0,
        "zigbee_ncp_destroy leaked {} live allocations",
        stats_after_destroy.live_allocs
    );
}
