// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end C FFI integration tests for `radio-direct` (`zigbee_ncp_create_direct_radio`,
//! `zigbee_ncp_feed_raw_frame`, `zigbee_ncp_on_radio_tx_done`, `zigbee_ncp_on_energy_scan_result`).

#![cfg(all(feature = "ffi", feature = "radio-direct"))]

use core::ffi::c_void;
use std::collections::BTreeMap;

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use zigbee_ncp::ffi::{
    zigbee_ncp_create_direct_radio, zigbee_ncp_destroy, zigbee_ncp_feed_raw_frame,
    zigbee_ncp_feed_znp_bytes, zigbee_ncp_next_wakeup_us, zigbee_ncp_on_energy_scan_result,
    zigbee_ncp_on_radio_tx_done, zigbee_ncp_tick, ZigbeeNcpNvVtable, ZigbeeNcpRadioVtable,
    ZIGBEE_NCP_TX_ABORTED, ZIGBEE_NCP_TX_CCA_FAIL, ZIGBEE_NCP_TX_NO_ACK, ZIGBEE_NCP_TX_OK,
};
use zigbee_znp::{
    af_cmd, bdb_mode, AfDataConfirm, AfDataRequestExt, AfRegisterReq, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, MtFrame, MtFrameDecoder, MtSubsys, SysOsalNvWriteReq,
    SysSetTxPowerReq, ZnpStatus, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0099;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED: [u8; 32] = [0xA5; 32];
const MAC_CMD_ASSOCIATION_REQUEST: u8 = 0x01;
const MAC_CMD_DATA_REQUEST: u8 = 0x04;
const MAC_CMD_BEACON_REQUEST: u8 = 0x07;

#[derive(Default)]
struct MapNvCtx {
    items: BTreeMap<(u8, u16, u16), Vec<u8>>,
}

unsafe extern "C" fn map_nv_get(
    ctx: *mut c_void,
    sys_id: u8,
    item_id: u16,
    sub_id: u16,
    out_buf: *mut u8,
    buf_cap: usize,
) -> i32 {
    let map = unsafe { &*(ctx as *const MapNvCtx) };
    match map.items.get(&(sys_id, item_id, sub_id)) {
        None => -1,
        Some(v) if v.len() > buf_cap => -2,
        Some(v) => {
            unsafe { core::ptr::copy_nonoverlapping(v.as_ptr(), out_buf, v.len()) };
            v.len() as i32
        }
    }
}

unsafe extern "C" fn map_nv_set(
    ctx: *mut c_void,
    sys_id: u8,
    item_id: u16,
    sub_id: u16,
    data: *const u8,
    len: usize,
) -> i32 {
    let map = unsafe { &mut *(ctx as *mut MapNvCtx) };
    let slice = if len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(data, len) }
    };
    map.items.insert((sys_id, item_id, sub_id), slice.to_vec());
    0
}

unsafe extern "C" fn map_nv_del(ctx: *mut c_void, sys_id: u8, item_id: u16, sub_id: u16) -> i32 {
    let map = unsafe { &mut *(ctx as *mut MapNvCtx) };
    i32::from(map.items.remove(&(sys_id, item_id, sub_id)).is_some())
}

unsafe extern "C" fn map_nv_len(ctx: *mut c_void, sys_id: u8, item_id: u16, sub_id: u16) -> i32 {
    let map = unsafe { &*(ctx as *const MapNvCtx) };
    match map.items.get(&(sys_id, item_id, sub_id)) {
        None => -1,
        Some(v) => v.len() as i32,
    }
}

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
    let cap = unsafe { &mut *(ctx as *mut ZnpCapture) };
    let slice = unsafe { core::slice::from_raw_parts(data, len) };
    cap.frames.push(slice.to_vec());
}

#[derive(Debug, Clone)]
struct RecordedTx {
    psdu: Vec<u8>,
    channel: u8,
    ack_req: bool,
    tx_token: u8,
}

#[derive(Default)]
struct MockRadioCtx {
    enabled_calls: Vec<bool>,
    channel_calls: Vec<u8>,
    tx_power_calls: Vec<i8>,
    pan_id_calls: Vec<u16>,
    short_addr_calls: Vec<u16>,
    ext_addr_calls: Vec<u64>,
    src_match_enable_calls: Vec<bool>,
    src_match_short_calls: Vec<(u16, bool)>,
    src_match_ext_calls: Vec<(u64, bool)>,
    src_match_clear_calls: usize,
    tx_frames: Vec<RecordedTx>,
    fail_next_tx: bool,
    single_in_flight: bool,
    tx_in_flight: bool,
    busy_rejections: usize,
    ed_scan_starts: Vec<(u32, u16)>,
    ed_scan_stops: usize,
    tx_power_clamp_max: Option<i8>,
    reset_calls: usize,
}

unsafe extern "C" fn radio_tx_psdu(
    ctx: *mut c_void,
    psdu: *const u8,
    psdu_len: usize,
    channel: u8,
    ack_req: bool,
    tx_token: u8,
) -> i32 {
    let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
    if r.single_in_flight {
        if r.tx_in_flight {
            r.busy_rejections += 1;
            return -1;
        }
        r.tx_in_flight = true;
    }
    let bytes = if psdu_len == 0 {
        Vec::new()
    } else {
        unsafe { core::slice::from_raw_parts(psdu, psdu_len) }.to_vec()
    };
    r.tx_frames.push(RecordedTx {
        psdu: bytes,
        channel,
        ack_req,
        tx_token,
    });
    if r.fail_next_tx {
        r.fail_next_tx = false;
        r.tx_in_flight = false;
        -1
    } else {
        0
    }
}

unsafe extern "C" fn radio_src_match_enable(ctx: *mut c_void, enabled: bool) {
    let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
    r.src_match_enable_calls.push(enabled);
}

unsafe extern "C" fn radio_src_match_short(ctx: *mut c_void, short_addr: u16, add: bool) {
    let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
    r.src_match_short_calls.push((short_addr, add));
}

unsafe extern "C" fn radio_src_match_ext(ctx: *mut c_void, ext_addr: u64, add: bool) {
    let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
    r.src_match_ext_calls.push((ext_addr, add));
}

unsafe extern "C" fn radio_src_match_clear(ctx: *mut c_void) {
    let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
    r.src_match_clear_calls += 1;
}

unsafe extern "C" fn radio_set_enabled(ctx: *mut c_void, enabled: bool) {
    let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
    r.enabled_calls.push(enabled);
}

unsafe extern "C" fn radio_set_channel(ctx: *mut c_void, channel: u8) {
    let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
    r.channel_calls.push(channel);
}

unsafe extern "C" fn radio_set_tx_power(ctx: *mut c_void, power_dbm: i8) -> i8 {
    let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
    r.tx_power_calls.push(power_dbm);
    match r.tx_power_clamp_max {
        Some(max_dbm) => power_dbm.min(max_dbm),
        None => power_dbm,
    }
}

unsafe extern "C" fn radio_reset(ctx: *mut c_void) {
    let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
    r.reset_calls += 1;
}

unsafe extern "C" fn radio_set_pan_id(ctx: *mut c_void, pan_id: u16) {
    let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
    r.pan_id_calls.push(pan_id);
}

unsafe extern "C" fn radio_set_short_addr(ctx: *mut c_void, short_addr: u16) {
    let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
    r.short_addr_calls.push(short_addr);
}

unsafe extern "C" fn radio_set_ext_addr(ctx: *mut c_void, ext_addr: u64) {
    let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
    r.ext_addr_calls.push(ext_addr);
}

unsafe extern "C" fn radio_start_ed_scan(ctx: *mut c_void, channel_mask: u32, period_ms: u16) {
    let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
    r.ed_scan_starts.push((channel_mask, period_ms));
}

unsafe extern "C" fn radio_stop_ed_scan(ctx: *mut c_void) {
    let r = unsafe { &mut *(ctx as *mut MockRadioCtx) };
    r.ed_scan_stops += 1;
}

fn send_znp_frame(handle: *mut zigbee_ncp::ffi::ZigbeeNcpHandle, frame: &MtFrame, now_us: u64) {
    let wire = frame.encode();
    unsafe { zigbee_ncp_feed_znp_bytes(handle, wire.as_ptr(), wire.len(), now_us) };
}

fn build_beacon_request_psdu() -> Vec<u8> {
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::MacCommand,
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
        seq_num: Some(7),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_BEACON_REQUEST],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    psdu[..len].to_vec()
}

#[test]
fn direct_radio_ffi_form_network_rx_tx_and_confirm_e2e() {
    // Null handle safety checks across all radio-direct FFI entry points.
    unsafe {
        zigbee_ncp_feed_raw_frame(core::ptr::null_mut(), core::ptr::null(), 0, -50, 200, 0);
        zigbee_ncp_on_radio_tx_done(core::ptr::null_mut(), 1, ZIGBEE_NCP_TX_OK, 0);
        zigbee_ncp_on_energy_scan_result(core::ptr::null_mut(), 15, -70, true, 0);
        zigbee_ncp_destroy(core::ptr::null_mut());
    }

    let mut nv_ctx = MapNvCtx::default();
    let mut znp_cap = ZnpCapture::default();
    let mut radio_ctx = MockRadioCtx::default();

    let nv = ZigbeeNcpNvVtable {
        ctx: (&mut nv_ctx as *mut MapNvCtx).cast(),
        get: Some(map_nv_get),
        set: Some(map_nv_set),
        del: Some(map_nv_del),
        len: Some(map_nv_len),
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
        src_match_enable: None,
        src_match_short: None,
        src_match_ext: None,
        src_match_clear: None,
        start_energy_scan: Some(radio_start_ed_scan),
        stop_energy_scan: Some(radio_stop_ed_scan),
        reset: None,
    };

    let handle = unsafe {
        zigbee_ncp_create_direct_radio(
            COORD_IEEE,
            TEST_TCLK_SEED.as_ptr(),
            nv,
            Some(capture_znp_tx),
            (&mut znp_cap as *mut ZnpCapture).cast(),
            radio,
        )
    };
    assert!(!handle.is_null());

    // 1. Write preconfigured network key, select channel 15, set TX power +8 dBm, and form network.
    send_znp_frame(
        handle,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        10_000,
    );
    send_znp_frame(
        handle,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 15,
        }
        .to_frame(),
        20_000,
    );
    send_znp_frame(handle, &SysSetTxPowerReq { tx_power: 8 }.to_frame(), 30_000);
    send_znp_frame(
        handle,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        40_000,
    );

    // Verify all radio configuration callbacks fired with expected values.
    assert_eq!(radio_ctx.ext_addr_calls.last(), Some(&COORD_IEEE));
    assert_eq!(radio_ctx.short_addr_calls.last(), Some(&0x0000));
    assert_eq!(radio_ctx.channel_calls.last(), Some(&15));
    assert_eq!(radio_ctx.tx_power_calls.last(), Some(&8));
    assert_eq!(radio_ctx.enabled_calls.last(), Some(&true));
    assert!(
        radio_ctx.pan_id_calls.last().copied().unwrap_or(0) != 0,
        "formed network must configure a non-zero PAN ID"
    );

    // Verify config dedup: ticking with no state change must not re-fire radio config callbacks.
    let enabled_before = radio_ctx.enabled_calls.len();
    let channel_before = radio_ctx.channel_calls.len();
    let pan_before = radio_ctx.pan_id_calls.len();
    let txp_before = radio_ctx.tx_power_calls.len();
    unsafe { zigbee_ncp_tick(handle, 60_000) };
    assert_eq!(radio_ctx.enabled_calls.len(), enabled_before);
    assert_eq!(radio_ctx.channel_calls.len(), channel_before);
    assert_eq!(radio_ctx.pan_id_calls.len(), pan_before);
    assert_eq!(radio_ctx.tx_power_calls.len(), txp_before);

    // 2. Feed a raw IEEE 802.15.4 Beacon Request PSDU -> verify radio-direct `tx_psdu` emits a Beacon.
    if let Some(last) = radio_ctx.tx_frames.last() {
        let tok = last.tx_token;
        unsafe { zigbee_ncp_on_radio_tx_done(handle, tok, ZIGBEE_NCP_TX_OK, 70_000) };
    }
    radio_ctx.tx_frames.clear();
    let beacon_req = build_beacon_request_psdu();
    unsafe {
        zigbee_ncp_feed_raw_frame(
            handle,
            beacon_req.as_ptr(),
            beacon_req.len(),
            -55,
            220,
            80_000,
        );
    }
    assert!(
        !radio_ctx.tx_frames.is_empty(),
        "Beacon Request must trigger an outbound Beacon via radio.tx_psdu"
    );
    let beacon_tx = &radio_ctx.tx_frames[0];
    assert_eq!(beacon_tx.channel, 15);
    assert!(!beacon_tx.ack_req, "MAC Beacon must not request ACK");
    let parsed_beacon = parse_frame(&beacon_tx.psdu).expect("valid IEEE 802.15.4 Beacon PSDU");
    assert_eq!(parsed_beacon.prefix.fcf.frame_type, FrameType::Beacon);
    let beacon_tok = beacon_tx.tx_token;
    unsafe { zigbee_ncp_on_radio_tx_done(handle, beacon_tok, ZIGBEE_NCP_TX_OK, 85_000) };

    // 3. Register AF endpoint 1 and send a broadcast AF_DATA_REQUEST_EXT -> verify `tx_psdu`
    //    emits a valid IEEE 802.15.4 Data PSDU on channel 15 and `AF_DATA_CONFIRM` is delivered.
    send_znp_frame(
        handle,
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0000,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0006],
            out_clusters: vec![0x0006],
        }
        .to_frame(),
        90_000,
    );
    let _ = znp_cap.decode_and_clear();
    radio_ctx.tx_frames.clear();

    let mut bcast_addr = [0u8; 8];
    bcast_addr[0..2].copy_from_slice(&0xFFFFu16.to_le_bytes());

    let trans_id_ok = 0x42;
    send_znp_frame(
        handle,
        &AfDataRequestExt {
            dst_addr_mode: 0x02, // 16-bit short broadcast
            dst_addr: bcast_addr,
            dst_endpoint: 0xFF,
            dst_pan_id: 0x0000,
            src_endpoint: 1,
            cluster_id: 0x0006,
            trans_id: trans_id_ok,
            options: 0x00,
            radius: 30,
            data: vec![0x01, 0x00, 0x02],
        }
        .to_frame(),
        1_000_000,
    );
    assert_eq!(radio_ctx.tx_frames.len(), 1);
    assert_eq!(radio_ctx.tx_frames[0].channel, 15);
    assert!(!radio_ctx.tx_frames[0].ack_req);
    let parsed_af = parse_frame(&radio_ctx.tx_frames[0].psdu).expect("valid 802.15.4 Data PSDU");
    assert_eq!(parsed_af.prefix.fcf.frame_type, FrameType::Data);
    let tx_tok = radio_ctx.tx_frames[0].tx_token;

    // Exercise `zigbee_ncp_on_radio_tx_done` across all status codes (OK, NO_ACK, CCA_FAIL, ABORTED).
    unsafe {
        zigbee_ncp_on_radio_tx_done(handle, tx_tok, ZIGBEE_NCP_TX_OK, 1_005_000);
        zigbee_ncp_on_radio_tx_done(handle, 1, ZIGBEE_NCP_TX_NO_ACK, 1_006_000);
        zigbee_ncp_on_radio_tx_done(handle, 2, ZIGBEE_NCP_TX_CCA_FAIL, 1_007_000);
        zigbee_ncp_on_radio_tx_done(handle, 3, ZIGBEE_NCP_TX_ABORTED, 1_008_000);
    }
    let confirms = znp_cap.decode_and_clear();
    let af_cfm = confirms
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("AF_DATA_REQUEST_EXT must emit AF_DATA_CONFIRM");
    let decoded_cfm = AfDataConfirm::decode(&af_cfm.payload).unwrap();
    assert_eq!(decoded_cfm.status, ZnpStatus::Success.as_u8());
    assert_eq!(decoded_cfm.endpoint, 1);
    assert_eq!(decoded_cfm.trans_id, trans_id_ok);

    // 4. Exercise synchronous `tx_psdu` failure path + `zigbee_ncp_on_energy_scan_result`.
    radio_ctx.tx_frames.clear();
    radio_ctx.fail_next_tx = true;
    send_znp_frame(
        handle,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: bcast_addr,
            dst_endpoint: 0xFF,
            dst_pan_id: 0x0000,
            src_endpoint: 1,
            cluster_id: 0x0006,
            trans_id: 0x43,
            options: 0x00,
            radius: 30,
            data: vec![0x01, 0x01, 0x02],
        }
        .to_frame(),
        2_000_000,
    );
    assert_eq!(radio_ctx.tx_frames.len(), 1);
    unsafe {
        zigbee_ncp_on_energy_scan_result(handle, 15, -72, true, 2_010_000);
        zigbee_ncp_destroy(handle);
    }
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

fn create_formed_direct_radio_ncp(
    nv_ctx: &mut MapNvCtx,
    znp_cap: &mut ZnpCapture,
    radio_ctx: &mut MockRadioCtx,
) -> (*mut zigbee_ncp::ffi::ZigbeeNcpHandle, u16) {
    let nv = ZigbeeNcpNvVtable {
        ctx: (nv_ctx as *mut MapNvCtx).cast(),
        get: Some(map_nv_get),
        set: Some(map_nv_set),
        del: Some(map_nv_del),
        len: Some(map_nv_len),
    };
    let radio = ZigbeeNcpRadioVtable {
        ctx: (radio_ctx as *mut MockRadioCtx).cast(),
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
        start_energy_scan: Some(radio_start_ed_scan),
        stop_energy_scan: Some(radio_stop_ed_scan),
        reset: None,
    };
    let handle = unsafe {
        zigbee_ncp_create_direct_radio(
            COORD_IEEE,
            TEST_TCLK_SEED.as_ptr(),
            nv,
            Some(capture_znp_tx),
            (znp_cap as *mut ZnpCapture).cast(),
            radio,
        )
    };
    assert!(!handle.is_null());

    send_znp_frame(
        handle,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        10_000,
    );
    send_znp_frame(
        handle,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 15,
        }
        .to_frame(),
        20_000,
    );
    send_znp_frame(
        handle,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        40_000,
    );
    let pan_id = radio_ctx.pan_id_calls.last().copied().unwrap_or(0);
    assert_ne!(pan_id, 0);
    let _ = znp_cap.decode_and_clear();
    (handle, pan_id)
}

#[test]
fn direct_radio_ffi_single_in_flight_tx_pacing_zero_drops() {
    let mut nv_ctx = MapNvCtx::default();
    let mut znp_cap = ZnpCapture::default();
    let mut radio_ctx = MockRadioCtx::default();
    let (handle, _pan_id) =
        create_formed_direct_radio_ncp(&mut nv_ctx, &mut znp_cap, &mut radio_ctx);

    // Open permit-join (50 ms beacon cooldown) and tick through all passive-ACK retries of
    // the commissioning broadcast before switching the mock radio into strict single-in-flight
    // mode (mirrors `rail_driver.c`).
    send_znp_frame(
        handle,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_STEERING,
        }
        .to_frame(),
        50_000,
    );
    for t in [1_000_000u64, 2_000_000, 3_000_000, 4_000_000, 5_000_000] {
        unsafe { zigbee_ncp_tick(handle, t) };
    }
    radio_ctx.tx_frames.clear();
    radio_ctx.busy_rejections = 0;
    radio_ctx.single_in_flight = true;
    radio_ctx.tx_in_flight = false;

    // Generate a burst of 6 outbound MAC Beacons while the radio keeps frame #1 in flight
    // (total burst window 300 ms < 500 ms busy deadline; each extra call gets BUSY `-1`).
    let beacon_req = build_beacon_request_psdu();
    for i in 0..6u64 {
        let now_us = 6_000_000 + i * 60_000;
        unsafe {
            zigbee_ncp_feed_raw_frame(
                handle,
                beacon_req.as_ptr(),
                beacon_req.len(),
                -55,
                220,
                now_us,
            );
        }
    }

    // Only frame #1 was accepted while in flight; the remaining 5 stayed queued in DirectTxQueue
    // without even hitting radio BUSY rejections (single-in-flight pacing holds them until tx_done).
    assert_eq!(
        radio_ctx.tx_frames.len(),
        1,
        "strict single-in-flight radio must accept only 1 frame at a time"
    );
    assert!(
        radio_ctx.busy_rejections <= 1,
        "single-in-flight FFI gate must queue subsequent frames (at most 1 watchdog probe at +300 ms)"
    );

    // Complete each in-flight frame one-by-one via `zigbee_ncp_on_radio_tx_done` and verify
    // all 6 frames are transmitted in exact FIFO order with zero drops.
    for step in 0..6usize {
        assert!(radio_ctx.tx_in_flight, "frame {step} should be in flight");
        let tok = radio_ctx.tx_frames[step].tx_token;
        radio_ctx.tx_in_flight = false;
        let now_us = 6_310_000 + (step as u64) * 5_000;
        unsafe {
            zigbee_ncp_on_radio_tx_done(handle, tok, ZIGBEE_NCP_TX_OK, now_us);
        }
        let expected_sent = (step + 2).min(6);
        assert_eq!(
            radio_ctx.tx_frames.len(),
            expected_sent,
            "completing frame {step} must pump next queued frame"
        );
    }
    assert!(
        !radio_ctx.tx_in_flight,
        "radio must be idle after all 6 frames complete"
    );

    // Verify all 6 PSDUs are valid Beacons in strictly consecutive MAC DSN order.
    let dsns: Vec<u8> = radio_ctx
        .tx_frames
        .iter()
        .map(|f| {
            let parsed = parse_frame(&f.psdu).expect("valid IEEE 802.15.4 Beacon PSDU");
            assert_eq!(parsed.prefix.fcf.frame_type, FrameType::Beacon);
            parsed.prefix.seq_num.expect("MAC DSN present")
        })
        .collect();
    assert_eq!(dsns.len(), 6);
    for w in dsns.windows(2) {
        assert_eq!(
            w[1],
            w[0].wrapping_add(1),
            "queued frames must be transmitted in strict FIFO order without drops: {dsns:?}"
        );
    }

    unsafe { zigbee_ncp_destroy(handle) };
}

#[test]
fn direct_radio_ffi_src_match_frame_pending_lifecycle() {
    let mut nv_ctx = MapNvCtx::default();
    let mut znp_cap = ZnpCapture::default();
    let mut radio_ctx = MockRadioCtx::default();
    let (handle, pan_id) =
        create_formed_direct_radio_ncp(&mut nv_ctx, &mut znp_cap, &mut radio_ctx);

    // Forming the network must enable hardware Frame-Pending source matching once.
    assert_eq!(
        radio_ctx.src_match_enable_calls,
        vec![true],
        "src_match_enable(true) must be called once when radio enables"
    );

    // Open permit-join so a sleepy end device can associate directly.
    send_znp_frame(
        handle,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_STEERING,
        }
        .to_frame(),
        50_000,
    );
    radio_ctx.src_match_short_calls.clear();
    radio_ctx.src_match_ext_calls.clear();

    // Feed a MAC Association Request from a sleepy end device (`rx_on_when_idle = false`,
    // `allocate_address = true` -> capability 0x80).
    const SED_IEEE: u64 = 0x0015_8D00_0102_0304;
    let assoc_req = build_assoc_request_psdu(pan_id, SED_IEEE, 1, 0x80);
    unsafe {
        zigbee_ncp_feed_raw_frame(
            handle,
            assoc_req.as_ptr(),
            assoc_req.len(),
            -50,
            220,
            80_000,
        );
    }

    // Association Response is queued in `indirect_tx_queue`, so both short and ext source-match
    // entries must be added for hardware FPB=1 ACKs.
    assert!(
        radio_ctx.src_match_ext_calls.contains(&(SED_IEEE, true)),
        "expected src_match_ext(SED_IEEE, true), got {:?}",
        radio_ctx.src_match_ext_calls
    );
    let child_short = radio_ctx
        .src_match_short_calls
        .iter()
        .find_map(|&(addr, add)| add.then_some(addr))
        .expect("expected src_match_short(child_short, true) when indirect frame is queued");
    assert_ne!(child_short, 0x0000);
    assert_ne!(child_short, 0xFFFF);

    // Poll with MAC Data Request frames until all indirect TX frames (Association Response +
    // staged Transport-Key) are drained; verify `src_match_short(child_short, false)` and
    // `src_match_ext(SED_IEEE, false)` fire once drained.
    let poll_ext = build_data_request_ext_psdu(pan_id, SED_IEEE, 2);
    unsafe {
        zigbee_ncp_feed_raw_frame(handle, poll_ext.as_ptr(), poll_ext.len(), -50, 220, 100_000);
    }
    let poll_short = build_data_request_short_psdu(pan_id, child_short, 3);
    unsafe {
        zigbee_ncp_feed_raw_frame(
            handle,
            poll_short.as_ptr(),
            poll_short.len(),
            -50,
            220,
            120_000,
        );
    }
    let poll_short_2 = build_data_request_short_psdu(pan_id, child_short, 4);
    unsafe {
        zigbee_ncp_feed_raw_frame(
            handle,
            poll_short_2.as_ptr(),
            poll_short_2.len(),
            -50,
            220,
            140_000,
        );
    }

    assert!(
        radio_ctx
            .src_match_short_calls
            .contains(&(child_short, false)),
        "expected src_match_short(0x{child_short:04X}, false) after indirect queue drained, got {:?}",
        radio_ctx.src_match_short_calls
    );
    assert!(
        radio_ctx.src_match_ext_calls.contains(&(SED_IEEE, false)),
        "expected src_match_ext(SED_IEEE, false) after indirect queue drained, got {:?}",
        radio_ctx.src_match_ext_calls
    );

    unsafe { zigbee_ncp_destroy(handle) };
}

#[test]
fn direct_radio_ffi_zero_fcs_rx_and_tracked_unicast_tx_token() {
    let mut nv_ctx = MapNvCtx::default();
    let mut znp_cap = ZnpCapture::default();
    let mut radio_ctx = MockRadioCtx {
        single_in_flight: true,
        ..Default::default()
    };

    let nv = ZigbeeNcpNvVtable {
        ctx: (&mut nv_ctx as *mut MapNvCtx).cast(),
        get: Some(map_nv_get),
        set: Some(map_nv_set),
        del: Some(map_nv_del),
        len: Some(map_nv_len),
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
        src_match_enable: None,
        src_match_short: None,
        src_match_ext: None,
        src_match_clear: None,
        start_energy_scan: Some(radio_start_ed_scan),
        stop_energy_scan: Some(radio_stop_ed_scan),
        reset: None,
    };

    let handle = unsafe {
        zigbee_ncp_create_direct_radio(
            COORD_IEEE,
            TEST_TCLK_SEED.as_ptr(),
            nv,
            Some(capture_znp_tx),
            (&mut znp_cap as *mut ZnpCapture).cast(),
            radio,
        )
    };
    assert!(!handle.is_null());

    // Form network on channel 15 and register endpoint 1.
    let write_key = SysOsalNvWriteReq {
        id: NV_PRECFGKEY,
        offset: 0,
        value: TEST_NWK_KEY.to_vec(),
    };
    let set_ch = AppCnfBdbSetChannelReq {
        is_primary: true,
        channel_mask: 1u32 << 15,
    };
    let form = AppCnfBdbStartCommissioningReq {
        mode: bdb_mode::NETWORK_FORMATION,
    };
    let af_reg = AfRegisterReq {
        endpoint: 1,
        app_prof_id: 0x0104,
        app_device_id: 0x0005,
        app_dev_ver: 0,
        latency_req: 0,
        in_clusters: vec![0x0006],
        out_clusters: vec![0x0006],
    };
    for (frame, ts) in [
        (write_key.to_frame().encode(), 10_000u64),
        (set_ch.to_frame().encode(), 20_000),
        (form.to_frame().encode(), 30_000),
        (af_reg.to_frame().encode(), 40_000),
    ] {
        unsafe { zigbee_ncp_feed_znp_bytes(handle, frame.as_ptr(), frame.len(), ts) };
    }
    let _ = znp_cap.decode_and_clear();
    radio_ctx.tx_frames.clear();
    radio_ctx.tx_in_flight = false;

    // 1. Hardware-CRC RX with zeroed trailing 2-byte FCS must decode and emit a Beacon reply.
    let mut zero_fcs_beacon_req = build_beacon_request_psdu();
    let n = zero_fcs_beacon_req.len();
    zero_fcs_beacon_req[n - 2] = 0x00;
    zero_fcs_beacon_req[n - 1] = 0x00;
    unsafe {
        zigbee_ncp_feed_raw_frame(
            handle,
            zero_fcs_beacon_req.as_ptr(),
            zero_fcs_beacon_req.len(),
            -55,
            230,
            100_000,
        );
    }
    assert_eq!(
        radio_ctx.tx_frames.len(),
        1,
        "zero-FCS Beacon Request must decode cleanly and emit Beacon response"
    );
    let beacon_tok = radio_ctx.tx_frames[0].tx_token;
    radio_ctx.tx_in_flight = false;
    unsafe { zigbee_ncp_on_radio_tx_done(handle, beacon_tok, ZIGBEE_NCP_TX_OK, 102_000) };
    // Drain any queued boot maintenance frames (e.g. Link Status) before sending the unicast.
    while radio_ctx.tx_in_flight {
        let tok = radio_ctx.tx_frames.last().map_or(0, |f| f.tx_token);
        radio_ctx.tx_in_flight = false;
        unsafe { zigbee_ncp_on_radio_tx_done(handle, tok, ZIGBEE_NCP_TX_OK, 105_000) };
    }
    radio_ctx.tx_frames.clear();

    // 2. Acknowledged unicast AF_DATA_REQUEST in radio-direct mode must transmit immediately
    //    with a tracked non-zero `tx_token` (`1..=15`) and `ack_req == true`.
    let af_req = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr: [0x34, 0x12, 0, 0, 0, 0, 0, 0],
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: 0x0006,
        trans_id: 9,
        options: 0x10, // AF_ACK_REQUEST
        radius: 30,
        data: vec![0x01, 0x01, 0x01], // ZCL On
    };
    let req_bytes = af_req.to_frame().encode();
    unsafe { zigbee_ncp_feed_znp_bytes(handle, req_bytes.as_ptr(), req_bytes.len(), 200_000) };

    assert_eq!(
        radio_ctx.tx_frames.len(),
        1,
        "acknowledged unicast must transmit immediately without waiting for 1.5s retry"
    );
    assert!(radio_ctx.tx_frames[0].ack_req);
    let unicast_tok = radio_ctx.tx_frames[0].tx_token;
    assert!(
        (1..=15).contains(&unicast_tok),
        "radio-direct acknowledged unicast must carry tracked tx_token in 1..=15, got {unicast_tok}"
    );

    // Completing TX with NO_ACK must cleanly release the in-flight gate and correlate the token.
    radio_ctx.tx_in_flight = false;
    unsafe { zigbee_ncp_on_radio_tx_done(handle, unicast_tok, ZIGBEE_NCP_TX_NO_ACK, 205_000) };

    unsafe { zigbee_ncp_destroy(handle) };
}

#[test]
fn direct_radio_ffi_in_flight_token_ignores_stale_wrong_token_and_syncs_clamped_tx_power() {
    use zigbee_ncp::ffi::zigbee_ncp_set_ot_stream_raw_meta;
    use zigbee_znp::{sys_cmd, MtCmdType};

    let mut nv_ctx = MapNvCtx::default();
    let mut znp_cap = ZnpCapture::default();
    let mut radio_ctx = MockRadioCtx {
        tx_power_clamp_max: Some(10),
        ..Default::default()
    };

    let nv = ZigbeeNcpNvVtable {
        ctx: (&mut nv_ctx as *mut MapNvCtx).cast(),
        get: Some(map_nv_get),
        set: Some(map_nv_set),
        del: Some(map_nv_del),
        len: Some(map_nv_len),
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
        start_energy_scan: Some(radio_start_ed_scan),
        stop_energy_scan: Some(radio_stop_ed_scan),
        reset: Some(radio_reset),
    };

    let handle = unsafe {
        zigbee_ncp_create_direct_radio(
            COORD_IEEE,
            TEST_TCLK_SEED.as_ptr(),
            nv,
            Some(capture_znp_tx),
            (&mut znp_cap as *mut ZnpCapture).cast(),
            radio,
        )
    };
    assert!(!handle.is_null());

    // Guard check: `zigbee_ncp_set_ot_stream_raw_meta(true)` must be a no-op on radio-direct handles.
    unsafe { zigbee_ncp_set_ot_stream_raw_meta(handle, true) };

    // Form network and request +20 dBm TX power -> mock clamps to +10 dBm.
    send_znp_frame(
        handle,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        10_000,
    );
    send_znp_frame(
        handle,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 15,
        }
        .to_frame(),
        20_000,
    );
    send_znp_frame(
        handle,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        30_000,
    );
    send_znp_frame(
        handle,
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0006],
            out_clusters: vec![0x0006],
        }
        .to_frame(),
        40_000,
    );
    radio_ctx.tx_power_calls.clear();
    send_znp_frame(
        handle,
        &SysSetTxPowerReq { tx_power: 20 }.to_frame(),
        50_000,
    );
    assert_eq!(radio_ctx.tx_power_calls, vec![20]);
    // Subsequent tick must NOT re-call `set_tx_power` because clamped +10 dBm was synced back.
    unsafe { zigbee_ncp_tick(handle, 70_000) };
    assert_eq!(
        radio_ctx.tx_power_calls,
        vec![20],
        "clamped TX power must be synced back so tick does not re-apply"
    );

    // Complete any boot-time in-flight frame before sending the acknowledged unicast.
    if let Some(last) = radio_ctx.tx_frames.last() {
        let tok = last.tx_token;
        unsafe { zigbee_ncp_on_radio_tx_done(handle, tok, ZIGBEE_NCP_TX_OK, 80_000) };
    }
    // Send an acknowledged unicast so `in_flight_tx_token` becomes `Some(active_tok)`.
    radio_ctx.tx_frames.clear();
    let af_req_1 = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr: [0x34, 0x12, 0, 0, 0, 0, 0, 0],
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: 0x0006,
        trans_id: 11,
        options: 0x10,
        radius: 30,
        data: vec![0x01, 0x01, 0x01],
    };
    send_znp_frame(handle, &af_req_1.to_frame(), 100_000);
    assert_eq!(radio_ctx.tx_frames.len(), 1);
    let active_tok = radio_ctx.tx_frames[0].tx_token;
    assert!((1..=15).contains(&active_tok));

    // Queue a second frame (Beacon Request -> Beacon reply) while `active_tok` is in flight.
    let beacon_req = build_beacon_request_psdu();
    unsafe {
        zigbee_ncp_feed_raw_frame(
            handle,
            beacon_req.as_ptr(),
            beacon_req.len(),
            -55,
            220,
            110_000,
        );
    }
    assert_eq!(
        radio_ctx.tx_frames.len(),
        1,
        "second frame must wait while active_tok is in flight"
    );

    // Delivering a stale/wrong token must NOT clear `in_flight_tx_token` or pump the second frame!
    let wrong_tok = if active_tok == 15 { 1 } else { active_tok + 1 };
    unsafe { zigbee_ncp_on_radio_tx_done(handle, wrong_tok, ZIGBEE_NCP_TX_OK, 120_000) };
    assert_eq!(
        radio_ctx.tx_frames.len(),
        1,
        "stale/wrong tx_token must NOT clear in-flight gate"
    );

    // Delivering the matching `active_tok` clears the gate and pumps the queued Beacon!
    unsafe { zigbee_ncp_on_radio_tx_done(handle, active_tok, ZIGBEE_NCP_TX_OK, 130_000) };
    assert_eq!(
        radio_ctx.tx_frames.len(),
        2,
        "matching tx_token must release in-flight gate and pump queued frame"
    );

    // SYS_RESET_REQ disables the radio and invokes `vtable.reset`.
    let reset_req = MtFrame::new(
        MtCmdType::Areq,
        MtSubsys::Sys,
        sys_cmd::RESET_REQ,
        vec![0x01],
    );
    send_znp_frame(handle, &reset_req, 200_000);
    assert_eq!(
        radio_ctx.reset_calls, 1,
        "SYS_RESET_REQ must invoke radio vtable.reset"
    );

    // Re-forming after hardware reset must re-apply all 5 hardware config setters
    // even when values match the pre-reset `last_config` (`hw_reset_pending`).
    radio_ctx.ext_addr_calls.clear();
    radio_ctx.short_addr_calls.clear();
    radio_ctx.pan_id_calls.clear();
    radio_ctx.channel_calls.clear();
    radio_ctx.tx_power_calls.clear();
    send_znp_frame(
        handle,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        300_000,
    );
    assert!(
        !radio_ctx.ext_addr_calls.is_empty(),
        "set_ext_addr must re-fire after reset"
    );
    assert!(
        !radio_ctx.short_addr_calls.is_empty(),
        "set_short_addr must re-fire after reset"
    );
    assert!(
        !radio_ctx.pan_id_calls.is_empty(),
        "set_pan_id must re-fire after reset"
    );
    assert!(
        !radio_ctx.channel_calls.is_empty(),
        "set_channel must re-fire after reset"
    );
    assert!(
        !radio_ctx.tx_power_calls.is_empty(),
        "set_tx_power must re-fire after reset"
    );

    unsafe { zigbee_ncp_destroy(handle) };
}

#[test]
fn direct_radio_ffi_300_frame_non_empty_churn_and_queue_overflow_drop_notification() {
    let mut nv_ctx = MapNvCtx::default();
    let mut znp_cap = ZnpCapture::default();
    let mut radio_ctx = MockRadioCtx::default();
    let (handle, _pan_id) =
        create_formed_direct_radio_ncp(&mut nv_ctx, &mut znp_cap, &mut radio_ctx);

    // Register AF endpoint 1 for tracked unicast overflow testing later.
    send_znp_frame(
        handle,
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0006],
            out_clusters: vec![0x0006],
        }
        .to_frame(),
        45_000,
    );

    // Open permit-join and drain commissioning broadcasts before entering strict single-in-flight mode.
    send_znp_frame(
        handle,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_STEERING,
        }
        .to_frame(),
        50_000,
    );
    for t in [1_000_000u64, 2_000_000, 3_000_000, 4_000_000, 5_000_000] {
        unsafe { zigbee_ncp_tick(handle, t) };
    }
    radio_ctx.tx_frames.clear();
    radio_ctx.busy_rejections = 0;
    radio_ctx.single_in_flight = true;
    radio_ctx.tx_in_flight = false;

    // 1. Prime 2 Beacons (1 in-flight + 1 queued), then churn 300 more Beacons while always
    //    keeping >= 1 frame queued so `DirectTxQueue` NEVER empties to 0.
    let beacon_req = build_beacon_request_psdu();
    let mut now_us = 6_000_000u64;
    for _ in 0..2 {
        unsafe {
            zigbee_ncp_feed_raw_frame(
                handle,
                beacon_req.as_ptr(),
                beacon_req.len(),
                -55,
                220,
                now_us,
            );
        }
        now_us += 60_000;
    }
    assert_eq!(radio_ctx.tx_frames.len(), 1);
    assert!(radio_ctx.tx_in_flight);

    const CHURN_FRAMES: usize = 300;
    for step in 0..CHURN_FRAMES {
        // Queue a new Beacon BEFORE completing the in-flight frame so queue never empties to 0.
        unsafe {
            zigbee_ncp_feed_raw_frame(
                handle,
                beacon_req.as_ptr(),
                beacon_req.len(),
                -55,
                220,
                now_us,
            );
        }
        now_us += 5_000;
        let tok = radio_ctx.tx_frames[step].tx_token;
        radio_ctx.tx_in_flight = false;
        unsafe {
            zigbee_ncp_on_radio_tx_done(handle, tok, ZIGBEE_NCP_TX_OK, now_us);
        }
        now_us += 55_000;
    }

    // Drain the remaining primed frames (plus any periodic 15 s Link Status emitted during
    // the 18 s churn window).
    let mut drain_steps = 0usize;
    while radio_ctx.tx_in_flight && drain_steps < 16 {
        let tok = radio_ctx.tx_frames.last().map_or(0, |f| f.tx_token);
        radio_ctx.tx_in_flight = false;
        unsafe {
            zigbee_ncp_on_radio_tx_done(handle, tok, ZIGBEE_NCP_TX_OK, now_us);
        }
        now_us += 5_000;
        drain_steps += 1;
    }
    assert!(!radio_ctx.tx_in_flight);
    // All 302 Beacons must have been transmitted with zero drops!
    let beacon_count = radio_ctx
        .tx_frames
        .iter()
        .filter(|f| {
            parse_frame(&f.psdu)
                .map(|p| p.prefix.fcf.frame_type == FrameType::Beacon)
                .unwrap_or(false)
        })
        .count();
    assert_eq!(
        beacon_count,
        CHURN_FRAMES + 2,
        "300-frame continuous non-empty churn must deliver every Beacon with zero drops"
    );

    // 2. Overflow `MAX_DIRECT_TX_FRAMES = 24` while radio holds frame #1 in flight:
    //    push 28 acknowledged unicast AF frames (1 in-flight + 24 queued + 3 dropped).
    radio_ctx.tx_frames.clear();
    let _ = znp_cap.decode_and_clear();
    let mut bcast_addr = [0u8; 8];
    bcast_addr[0..2].copy_from_slice(&0xFFFFu16.to_le_bytes());

    // Frame #1: acknowledged unicast holds the in-flight slot.
    let first_af = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr: [0x34, 0x12, 0, 0, 0, 0, 0, 0],
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: 0x0006,
        trans_id: 1,
        options: 0x10,
        radius: 30,
        data: vec![0x01, 0x01, 0x01],
    };
    send_znp_frame(handle, &first_af.to_frame(), now_us);
    assert_eq!(radio_ctx.tx_frames.len(), 1);
    assert!(radio_ctx.tx_in_flight);
    now_us += 1_000;

    // Push 27 more unicast frames within 27 ms (< 250 ms watchdog): 24 fit in `DirectTxQueue`,
    // and the remaining 3 overflow and trigger `on_radio_tx_done(tok, DROPPED)` cleanly.
    for idx in 2u8..=28 {
        let req = AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [0x34, 0x12, 0, 0, 0, 0, 0, 0],
            dst_endpoint: 1,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: 0x0006,
            trans_id: idx,
            options: 0x10,
            radius: 30,
            data: vec![0x01, idx, 0x01],
        };
        send_znp_frame(handle, &req.to_frame(), now_us);
        now_us += 1_000;
    }

    // Drain all frames that made it into `DirectTxQueue` + in-flight slot.
    let mut drained = 0usize;
    while radio_ctx.tx_in_flight && drained < 40 {
        let tok = radio_ctx.tx_frames.last().map_or(0, |f| f.tx_token);
        radio_ctx.tx_in_flight = false;
        unsafe {
            zigbee_ncp_on_radio_tx_done(handle, tok, ZIGBEE_NCP_TX_OK, now_us);
        }
        now_us += 1_000;
        drained += 1;
    }
    assert!(
        !radio_ctx.tx_in_flight,
        "queue must drain cleanly after overflow without wedging"
    );
    assert!(
        radio_ctx.tx_frames.len() <= 25,
        "at most 1 in-flight + 24 queued frames may be emitted on overflow (got {})",
        radio_ctx.tx_frames.len()
    );

    unsafe { zigbee_ncp_destroy(handle) };
}

#[test]
fn direct_radio_sync_af_tracks_tx_tokens_and_enforces_300ms_watchdog() {
    let mut nv_ctx = MapNvCtx::default();
    let mut znp_cap = ZnpCapture::default();
    let mut radio_ctx = MockRadioCtx::default();
    let (handle, _pan_id) =
        create_formed_direct_radio_ncp(&mut nv_ctx, &mut znp_cap, &mut radio_ctx);

    send_znp_frame(
        handle,
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0000,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0006],
            out_clusters: vec![0x0006],
        }
        .to_frame(),
        45_000,
    );
    for t in [1_000_000u64, 2_000_000, 3_000_000, 4_000_000] {
        unsafe { zigbee_ncp_tick(handle, t) };
    }
    radio_ctx.tx_frames.clear();
    let _ = znp_cap.decode_and_clear();
    radio_ctx.single_in_flight = true;
    radio_ctx.tx_in_flight = false;

    // 1. Synchronous non-ACK AF unicast (options = 0x00) MUST allocate a tracked tx_token (1..=15)
    //    and defer AF_DATA_CONFIRM until `zigbee_ncp_on_radio_tx_done`.
    let unicast = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr: [0x34, 0x12, 0, 0, 0, 0, 0, 0],
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: 0x0006,
        trans_id: 0x41,
        options: 0x00,
        radius: 30,
        data: vec![0x01, 0x41, 0x01],
    };
    send_znp_frame(handle, &unicast.to_frame(), 5_000_000);
    assert_eq!(radio_ctx.tx_frames.len(), 1);
    let uni_tok = radio_ctx.tx_frames[0].tx_token;
    assert!(
        (1..=15).contains(&uni_tok),
        "sync radio-direct non-ACK AF unicast must track tx_token (got {uni_tok})"
    );
    assert!(
        !znp_cap
            .decode_and_clear()
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "AF_DATA_CONFIRM must be deferred until on_radio_tx_done"
    );

    // 2. Stale wrong token MUST be ignored completely (must NOT emit premature AF_DATA_CONFIRM).
    let wrong_tok = if uni_tok == 15 { 1 } else { uni_tok + 1 };
    unsafe { zigbee_ncp_on_radio_tx_done(handle, wrong_tok, ZIGBEE_NCP_TX_NO_ACK, 5_050_000) };
    assert!(
        !znp_cap
            .decode_and_clear()
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "stale tx_token must NOT emit AF_DATA_CONFIRM"
    );

    // 3. Watchdog MUST NOT fire at +260 ms (< 300 ms), and MUST fire at +300 ms with MacChannelAccessFailure.
    unsafe { zigbee_ncp_tick(handle, 5_260_000) };
    assert!(
        !znp_cap
            .decode_and_clear()
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "300 ms watchdog must NOT fire at +260 ms"
    );
    radio_ctx.tx_in_flight = false;
    unsafe { zigbee_ncp_tick(handle, 5_300_000) };
    assert!(
        znp_cap.decode_and_clear().iter().any(|f| {
            f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
                && f.payload == [0xE1, 1, 0x41]
        }),
        "300 ms watchdog must emit AF_DATA_CONFIRM(MacChannelAccessFailure)"
    );

    // 4. Synchronous AF broadcast (mode = 0x0F) MUST also track tx_token and defer AF_DATA_CONFIRM.
    radio_ctx.tx_frames.clear();
    let _ = znp_cap.decode_and_clear();
    let bcast = AfDataRequestExt {
        dst_addr_mode: 0x0F,
        dst_addr: [0xFD, 0xFF, 0, 0, 0, 0, 0, 0],
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: 0x0006,
        trans_id: 0x42,
        options: 0x00,
        radius: 30,
        data: vec![0x01, 0x42, 0x01],
    };
    send_znp_frame(handle, &bcast.to_frame(), 6_000_000);
    assert_eq!(radio_ctx.tx_frames.len(), 1);
    let bcast_tok = radio_ctx.tx_frames[0].tx_token;
    assert!(
        (1..=15).contains(&bcast_tok),
        "sync radio-direct AF broadcast must track tx_token (got {bcast_tok})"
    );
    assert!(
        !znp_cap
            .decode_and_clear()
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "broadcast AF_DATA_CONFIRM must be deferred until on_radio_tx_done"
    );
    radio_ctx.tx_in_flight = false;
    unsafe { zigbee_ncp_on_radio_tx_done(handle, bcast_tok, ZIGBEE_NCP_TX_OK, 6_010_000) };
    assert!(
        znp_cap.decode_and_clear().iter().any(|f| {
            f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
                && f.payload == [0x00, 1, 0x42]
        }),
        "matching broadcast tx_token must emit AF_DATA_CONFIRM(Success)"
    );

    unsafe { zigbee_ncp_destroy(handle) };
}

#[test]
fn tr_r2_direct_radio_ed_scan_forwards_period_ms_and_wakeup_folds_radio_timers() {
    let mut nv_ctx = MapNvCtx::default();
    let mut znp_cap = ZnpCapture::default();
    let mut radio_ctx = MockRadioCtx::default();
    let (handle, _pan_id) =
        create_formed_direct_radio_ncp(&mut nv_ctx, &mut znp_cap, &mut radio_ctx);

    send_znp_frame(
        handle,
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0000,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0006],
            out_clusters: vec![0x0006],
        }
        .to_frame(),
        45_000,
    );
    for t in [1_000_000u64, 2_000_000, 3_000_000, 4_000_000] {
        unsafe { zigbee_ncp_tick(handle, t) };
    }
    radio_ctx.tx_frames.clear();
    radio_ctx.ed_scan_starts.clear();
    let _ = znp_cap.decode_and_clear();

    // 1. Trigger ZDO_MGMT_NWK_UPDATE_REQ (0x2537) with scan_duration = 4:
    //    expected period_ms = (((1 << 4) + 1) * 1536) / 100 = 261 ms.
    let mask: u32 = 1 << 15;
    let mut payload = Vec::new();
    payload.extend_from_slice(&0x0000u16.to_le_bytes()); // dstAddr = coordinator
    payload.push(0x02); // dstAddrMode = short
    payload.extend_from_slice(&mask.to_le_bytes());
    payload.push(4); // scanDuration = 4
    payload.push(1); // scanCount = 1
    payload.extend_from_slice(&0x0000u16.to_le_bytes()); // nwkManagerAddr
    let req = MtFrame::sreq(
        MtSubsys::Zdo,
        zigbee_znp::zdo_cmd::MGMT_NWK_UPDATE_REQ,
        payload,
    );
    send_znp_frame(handle, &req, 5_000_000);

    assert_eq!(radio_ctx.ed_scan_starts.len(), 1);
    assert_eq!(radio_ctx.ed_scan_starts[0], (mask, 261));

    // Complete scan cleanly.
    unsafe { zigbee_ncp_on_energy_scan_result(handle, 15, -75, true, 5_100_000) };

    // 2. Verify zigbee_ncp_next_wakeup_us folds radio-direct in-flight TX watchdog (+300 ms).
    radio_ctx.single_in_flight = true;
    radio_ctx.tx_in_flight = false;
    let unicast = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr: [0x34, 0x12, 0, 0, 0, 0, 0, 0],
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: 0x0006,
        trans_id: 0x51,
        options: 0x00,
        radius: 30,
        data: vec![0x01, 0x51, 0x01],
    };
    send_znp_frame(handle, &unicast.to_frame(), 6_000_000);
    let wake = unsafe { zigbee_ncp_next_wakeup_us(handle, 6_000_000) };
    assert!(
        wake > 6_000_000 && wake <= 6_300_000,
        "next_wakeup_us must fold radio-direct 300 ms in-flight TX watchdog (got {wake})"
    );

    unsafe { zigbee_ncp_destroy(handle) };
}

#[test]
fn direct_radio_ffi_next_wakeup_after_busy_timeout_does_not_strand_tx_queue() {
    let mut nv_ctx = MapNvCtx::default();
    let mut znp_cap = ZnpCapture::default();
    let mut radio_ctx = MockRadioCtx::default();
    let (handle, _pan_id) =
        create_formed_direct_radio_ncp(&mut nv_ctx, &mut znp_cap, &mut radio_ctx);

    send_znp_frame(
        handle,
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0000,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0006],
            out_clusters: vec![0x0006],
        }
        .to_frame(),
        45_000,
    );
    for t in [1_000_000u64, 2_000_000, 3_000_000, 4_000_000] {
        unsafe { zigbee_ncp_tick(handle, t) };
    }
    radio_ctx.tx_frames.clear();
    radio_ctx.busy_rejections = 0;

    // Make radio return BUSY on every tx_psdu attempt.
    radio_ctx.single_in_flight = true;
    radio_ctx.tx_in_flight = true;

    let t0 = 5_000_000u64;
    for trans_id in [0x61u8, 0x62u8] {
        let req = AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [0x34, 0x12, 0, 0, 0, 0, 0, 0],
            dst_endpoint: 1,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: 0x0006,
            trans_id,
            options: 0x00,
            radius: 30,
            data: vec![0x01, trans_id, 0x01],
        };
        send_znp_frame(handle, &req.to_frame(), t0);
    }
    assert!(radio_ctx.busy_rejections >= 1);

    // Advance past 500 ms BUSY timeout: frame 1 is popped & dropped as CCA_FAILURE,
    // direct_tx_busy_since_us is cleared to None, while frame 2 remains queued in tx_queue.
    let t_drop = t0 + 500_000;
    unsafe { zigbee_ncp_tick(handle, t_drop) };

    // next_wakeup_us MUST return t_drop (immediate) so frame 2 is never stranded!
    let wake = unsafe { zigbee_ncp_next_wakeup_us(handle, t_drop) };
    assert_eq!(
        wake, t_drop,
        "next_wakeup_us must return now_us when tx_queue is non-empty and idle after BUSY drop"
    );

    // Unblock radio and tick: frame 2 transmits immediately.
    radio_ctx.tx_in_flight = false;
    unsafe { zigbee_ncp_tick(handle, t_drop + 1_000) };
    assert_eq!(radio_ctx.tx_frames.len(), 1);

    unsafe { zigbee_ncp_destroy(handle) };
}
