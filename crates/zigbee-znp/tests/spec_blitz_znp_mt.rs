// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spec-derived conformance & edge-case test suite for `zigbee-znp`
//! derived from TI Z-Stack Monitor and Test API (`SWRA198`, Rev 1.19 / 1.178).
//!
//! Coverage:
//! 1. MT Frame Codec & `MtFrameDecoder` (`SWRA198` §2.1–2.2)
//! 2. `MT_SYS` (`SWRA198` §3.8)
//! 3. `MT_AF` (`SWRA198` §3.2)
//! 4. `MT_ZDO` (`SWRA198` §3.12)
//! 5. `MT_UTIL`, `MT_APP_CNF`, `MT_SAPI`, `MT_GP` (`SWRA198` §3.10, §3.13, §3.14, SAPI)

use std::collections::BTreeMap;

use zigbee_znp::*;

// ===========================================================================
// Shared test helpers & fault-injecting NV backend
// ===========================================================================

const COORD_IEEE: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
const DEV1_IEEE: [u8; 8] = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18];
const DEV2_IEEE: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];

fn new_server() -> ZnpServer<InMemoryNvStore> {
    ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE)
}

fn wire_dispatch<N: NvStore>(server: &mut ZnpServer<N>, req: MtFrame) -> ZnpOutput {
    let encoded = req.try_encode().expect("request frame must encode");
    let mut dec = MtFrameDecoder::new();
    let decoded = dec.feed(&encoded);
    assert_eq!(decoded.len(), 1, "wire roundtrip must decode 1 frame");
    server.handle_frame(&decoded[0])
}

fn register_ep<N: NvStore>(server: &mut ZnpServer<N>, endpoint: u8) -> u8 {
    let out = wire_dispatch(
        server,
        AfRegisterReq {
            endpoint,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0000, 0x0006],
            out_clusters: vec![0x0019],
        }
        .to_frame(),
    );
    assert_eq!(out.responses.len(), 1);
    assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
    assert_eq!(out.responses[0].subsys, MtSubsys::Af);
    assert_eq!(out.responses[0].cmd1, af_cmd::REGISTER);
    out.responses[0].payload[0]
}

fn build_raw_frame(len: u8, cmd0: u8, cmd1: u8, payload: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(5 + payload.len());
    raw.push(SOF);
    raw.push(len);
    raw.push(cmd0);
    raw.push(cmd1);
    raw.extend_from_slice(payload);
    raw.push(compute_fcs(len, cmd0, cmd1, payload));
    raw
}

/// Fault-injecting `NvStore` for testing fail-closed behavior on transient NVS I/O errors.
#[derive(Debug, Default, Clone)]
struct FaultyNvStore {
    inner: BTreeMap<u64, Vec<u8>>,
    fail_try_len: bool,
    fail_try_set: bool,
    fail_get: bool,
}

impl FaultyNvStore {
    fn new() -> Self {
        Self::default()
    }

    fn seed(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        self.inner
            .insert(pack_key(sys_id, item_id, sub_id), value.to_vec());
    }
}

impl NvStore for FaultyNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        if self.fail_get {
            return None;
        }
        self.inner.get(&pack_key(sys_id, item_id, sub_id)).cloned()
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        if !self.fail_try_set {
            self.inner
                .insert(pack_key(sys_id, item_id, sub_id), value.to_vec());
        }
    }

    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        if self.fail_try_set {
            return false;
        }
        self.inner
            .insert(pack_key(sys_id, item_id, sub_id), value.to_vec());
        true
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.inner
            .remove(&pack_key(sys_id, item_id, sub_id))
            .is_some()
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        if self.fail_try_len {
            return None;
        }
        self.inner
            .get(&pack_key(sys_id, item_id, sub_id))
            .map(Vec::len)
    }

    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        if self.fail_try_len {
            return Err(());
        }
        Ok(self
            .inner
            .get(&pack_key(sys_id, item_id, sub_id))
            .map(Vec::len))
    }
}

// ===========================================================================
// SECTION 1: MT Frame Codec & MtFrameDecoder (SWRA198 §2.1–2.2)
// ===========================================================================

#[test]
fn mt_frame_spec_example_sys_ping_req_and_rsp() {
    // SWRA198 §2.2 exact wire examples:
    // SYS_PING SREQ: 0xFE 0x00 0x21 0x01 0x20
    let ping_req = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]);
    let encoded_req = ping_req.try_encode().unwrap();
    assert_eq!(encoded_req, vec![0xFE, 0x00, 0x21, 0x01, 0x20]);

    // SYS_PING SRSP: 0xFE 0x02 0x61 0x01 0x11 0x00 0x73
    let ping_rsp = MtFrame::srsp(MtSubsys::Sys, sys_cmd::PING, vec![0x11, 0x00]);
    let encoded_rsp = ping_rsp.try_encode().unwrap();
    assert_eq!(encoded_rsp, vec![0xFE, 0x02, 0x61, 0x01, 0x11, 0x00, 0x73]);

    let mut dec = MtFrameDecoder::new();
    let mut stream = encoded_req;
    stream.extend_from_slice(&encoded_rsp);
    let frames = dec.feed(&stream);
    assert_eq!(frames, vec![ping_req, ping_rsp]);
    assert_eq!(dec.bad_fcs_count(), 0);
    assert_eq!(dec.resync_count(), 0);
}

#[test]
fn mt_frame_payload_length_boundaries_0_to_250() {
    let boundary_lens = [0usize, 1, 2, 16, 127, 128, 249, 250];
    let mut dec = MtFrameDecoder::new();

    for &len in &boundary_lens {
        let payload: Vec<u8> = (0..len).map(|i| ((i * 37) ^ 0xA5) as u8).collect();
        let frame = MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, payload.clone());
        assert_eq!(frame.encoded_len(), MIN_FRAME_LEN + len);

        let encoded = frame.try_encode().expect("len <= 250 must succeed");
        assert_eq!(encoded.len(), MIN_FRAME_LEN + len);
        assert_eq!(encoded[0], SOF);
        assert_eq!(encoded[1], len as u8);
        assert_eq!(encoded[2], frame.cmd0());
        assert_eq!(encoded[3], af_cmd::DATA_REQUEST);

        // Verify FCS is XOR of LEN..=last payload byte
        let expected_fcs = encoded[1..encoded.len() - 1]
            .iter()
            .fold(0u8, |acc, &b| acc ^ b);
        assert_eq!(*encoded.last().unwrap(), expected_fcs);

        // Verify encode_into matches try_encode
        let mut buf = [0u8; MAX_FRAME_LEN];
        let written = frame.encode_into(&mut buf).unwrap();
        assert_eq!(&buf[..written], encoded.as_slice());

        // Verify decode roundtrip
        let decoded = dec.feed(&encoded);
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0], frame);
    }
    assert_eq!(dec.bad_fcs_count(), 0);
}

#[test]
fn mt_frame_payload_length_invalid_251_to_255() {
    for len in 251usize..=255 {
        let frame = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![0xAA; len]);
        assert_eq!(
            frame.try_encode(),
            Err(FrameError::PayloadTooLong(len)),
            "len {len} must fail try_encode"
        );
        let mut buf = [0u8; 300];
        assert_eq!(
            frame.encode_into(&mut buf),
            Err(FrameError::PayloadTooLong(len)),
            "len {len} must fail encode_into"
        );

        // Also test decoder rejecting raw wire frame with LEN = 251..=255
        let mut dec = MtFrameDecoder::new();
        let invalid_wire = build_raw_frame(len as u8, 0x21, 0x01, &vec![0x11; len]);
        let valid_after = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]).encode();
        let mut stream = invalid_wire;
        stream.extend_from_slice(&valid_after);

        let decoded = dec.feed(&stream);
        assert_eq!(
            decoded.len(),
            1,
            "decoder must drop invalid len={len} and resync to next valid frame"
        );
        assert_eq!(decoded[0].subsys, MtSubsys::Sys);
        assert_eq!(decoded[0].cmd1, sys_cmd::PING);
        assert!(dec.resync_count() >= 1);
    }
}

#[test]
fn mt_frame_encode_into_buffer_too_small_boundaries() {
    for len in [0usize, 1, 50, 250] {
        let frame = MtFrame::areq(MtSubsys::Zdo, zdo_cmd::STATE_CHANGE_IND, vec![0x09; len]);
        let required = MIN_FRAME_LEN + len;
        let mut too_small = vec![0u8; required - 1];
        assert_eq!(
            frame.encode_into(&mut too_small),
            Err(FrameError::BufferTooSmall {
                required,
                available: required - 1,
            })
        );
        let mut exact = vec![0u8; required];
        assert_eq!(frame.encode_into(&mut exact), Ok(required));
    }
}

#[test]
fn mt_frame_cmd0_types_and_subsystems_matrix() {
    // Valid command types
    let valid_types = [
        (0x00, MtCmdType::Poll),
        (0x20, MtCmdType::Sreq),
        (0x40, MtCmdType::Areq),
        (0x60, MtCmdType::Srsp),
    ];
    for (raw, expected) in valid_types {
        assert_eq!(MtCmdType::from_cmd0(raw), Some(expected));
        assert_eq!(expected.as_u8(), raw);
    }
    // Reserved command types (bits 7:5 = 4..=7 -> 0x80, 0xA0, 0xC0, 0xE0)
    for reserved in [0x80u8, 0xA0, 0xC0, 0xE0] {
        assert_eq!(MtCmdType::from_cmd0(reserved | 0x01), None);

        // Decoder must reject frames with reserved CMD0 type bits
        let mut dec = MtFrameDecoder::new();
        let bad = build_raw_frame(0, reserved | 0x01, 0x01, &[]);
        let decoded = dec.feed(&bad);
        assert!(
            decoded.is_empty(),
            "reserved cmd0 type {reserved:#04X} must not decode"
        );
    }

    // All 32 subsystem values roundtrip
    for sub in 0u8..=0x1F {
        let s = MtSubsys::from_u8(sub);
        assert_eq!(s.as_u8(), sub);
        assert_eq!(MtSubsys::from_cmd0(0x20 | sub), s);
    }
}

#[test]
fn mt_frame_fcs_single_bit_flip_matrix() {
    let orig = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::EXT_ADD_GROUP,
        vec![1, 0x34, 0x12, 0],
    );
    let wire = orig.try_encode().unwrap();

    // Flip every single bit from LEN (index 1) through FCS (last index)
    for byte_idx in 1..wire.len() {
        for bit in 0..8 {
            let mut corrupted = wire.clone();
            corrupted[byte_idx] ^= 1 << bit;
            // Skip if flipping LEN produced >250 (that's a length-reject, tested separately)
            if byte_idx == 1 && corrupted[1] > MAX_PAYLOAD_LEN as u8 {
                continue;
            }
            // Skip if flipping CMD0 produced a reserved cmd type
            if byte_idx == 2 && MtCmdType::from_cmd0(corrupted[2]).is_none() {
                continue;
            }
            // If LEN was flipped to a smaller length, the remaining bytes after the shortened
            // frame are just trailing noise, still FCS will mismatch.
            let mut dec = MtFrameDecoder::new();
            let decoded = dec.feed(&corrupted);
            assert!(
                decoded.is_empty(),
                "bit flip at byte {byte_idx} bit {bit} must fail FCS"
            );
            assert!(
                dec.bad_fcs_count() >= 1 || corrupted[1] as usize > orig.payload.len(),
                "bit flip at byte {byte_idx} bit {bit} must be rejected"
            );
        }
    }
}

#[test]
fn mt_frame_garbage_prefix_resync_and_back_to_back() {
    let f1 = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]);
    let f2 = MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![]);
    let f3 = MtFrame::areq(MtSubsys::Zdo, zdo_cmd::STATE_CHANGE_IND, vec![0x09]);

    let mut stream = vec![0x00, 0x55, 0xAA, 0xFF, 0x12, 0x34]; // garbage without 0xFE
    stream.extend_from_slice(&f1.encode());
    stream.extend_from_slice(&[0xDE, 0xAD]); // inter-frame noise
    stream.extend_from_slice(&f2.encode());
    stream.extend_from_slice(&f3.encode()); // immediately back-to-back

    let mut dec = MtFrameDecoder::new();
    let decoded = dec.feed(&stream);
    assert_eq!(decoded, vec![f1, f2, f3]);
    assert_eq!(dec.bad_fcs_count(), 0);
}

#[test]
fn mt_frame_embedded_sof_0xfe_inside_corrupted_payload_resync() {
    // Outer frame claims LEN=10, CMD0=0x21, CMD1=0x01, but its payload contains
    // a complete valid SYS_VERSION frame starting with 0xFE and outer FCS is bad.
    let inner = MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![]);
    let inner_wire = inner.encode(); // 5 bytes: FE 00 21 02 23

    let mut outer_payload = vec![0x11, 0x22];
    outer_payload.extend_from_slice(&inner_wire);
    outer_payload.extend_from_slice(&[0x33, 0x44, 0x55]); // total 10 bytes

    let mut stream = vec![SOF, outer_payload.len() as u8, 0x21, 0x01];
    stream.extend_from_slice(&outer_payload);
    // Deliberately corrupt FCS of outer frame
    let bad_fcs = compute_fcs(outer_payload.len() as u8, 0x21, 0x01, &outer_payload) ^ 0xFF;
    stream.push(bad_fcs);

    let mut dec = MtFrameDecoder::new();
    let decoded = dec.feed(&stream);
    assert_eq!(dec.bad_fcs_count(), 1);
    assert_eq!(
        decoded,
        vec![inner],
        "decoder must replay buffered bytes after bad FCS and recover embedded 0xFE frame"
    );
}

#[test]
fn mt_frame_embedded_sof_0xfe_inside_invalid_len_frame_resync() {
    // 0xFE followed by LEN=0xFE (which is >250, AND itself is SOF!) followed by valid frame header
    let inner = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]);
    let mut stream = vec![SOF]; // bogus SOF
    stream.extend_from_slice(&inner.encode()); // starts with 0xFE -> treated as LEN=254 (>250) -> must resync on this 0xFE!

    let mut dec = MtFrameDecoder::new();
    let decoded = dec.feed(&stream);
    assert_eq!(
        decoded,
        vec![inner],
        "0xFE followed immediately by 0xFE valid frame must resync to the second 0xFE"
    );
}

#[test]
fn mt_frame_split_byte_by_byte_and_chunked_feeding() {
    let frames = vec![
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]),
        MtFrame::sreq(MtSubsys::Af, af_cmd::DELETE, vec![1]),
        MtFrame::areq(MtSubsys::Af, af_cmd::INCOMING_MSG, vec![0x5A; 200]),
        MtFrame::srsp(MtSubsys::Zdo, zdo_cmd::EXT_NWK_INFO, vec![0xCC; 24]),
    ];
    let mut stream = Vec::new();
    for f in &frames {
        stream.extend_from_slice(&f.encode());
    }

    // 1. Byte-by-byte via push_byte
    let mut dec1 = MtFrameDecoder::new();
    let mut out1 = Vec::new();
    for &b in &stream {
        if let Some(f) = dec1.push_byte(b) {
            out1.push(f);
        }
    }
    assert_eq!(out1, frames);

    // 2. Various chunk sizes via feed_with
    for chunk_size in [1usize, 2, 3, 5, 7, 64, 512] {
        let mut dec = MtFrameDecoder::new();
        let mut out = Vec::new();
        for chunk in stream.chunks(chunk_size) {
            dec.feed_with(chunk, |fref| out.push(fref.to_owned()));
        }
        assert_eq!(out, frames, "mismatch at chunk_size={chunk_size}");
    }
}

#[test]
fn mt_frame_decoder_reset_clears_partial_state() {
    let f = MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![]);
    let wire = f.encode();

    let mut dec = MtFrameDecoder::new();
    // Feed partial frame (SOF, LEN, CMD0)
    assert!(dec.feed(&wire[..3]).is_empty());
    dec.reset();
    // Now feed a full fresh frame - must decode cleanly
    let decoded = dec.feed(&wire);
    assert_eq!(decoded, vec![f]);
    assert_eq!(dec.bad_fcs_count(), 0);
}

// ===========================================================================
// SECTION 2: MT_SYS (SWRA198 §3.8)
// ===========================================================================

#[test]
fn sys_ping_returns_srsp_with_capabilities() {
    let mut server = new_server();
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]),
    );
    assert_eq!(out.responses.len(), 1);
    assert!(out.actions.is_empty());
    let rsp = &out.responses[0];
    assert_eq!(rsp.cmd_type, MtCmdType::Srsp);
    assert_eq!(rsp.subsys, MtSubsys::Sys);
    assert_eq!(rsp.cmd1, sys_cmd::PING);
    assert_eq!(rsp.payload.len(), 2);
    let ping = SysPingRsp::decode(&rsp.payload).unwrap();
    assert_ne!(ping.capabilities & mt_cap::SYS, 0);
    assert_ne!(ping.capabilities & mt_cap::AF, 0);
    assert_ne!(ping.capabilities & mt_cap::ZDO, 0);
    assert_ne!(ping.capabilities & mt_cap::UTIL, 0);
    assert_ne!(ping.capabilities & mt_cap::APP_CNF, 0);
}

#[test]
fn sys_version_returns_srsp_zstack3_profile_and_custom_override() {
    let mut server = new_server();
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![]),
    );
    assert_eq!(out.responses.len(), 1);
    let rsp = &out.responses[0];
    assert_eq!(rsp.cmd_type, MtCmdType::Srsp);
    assert_eq!(rsp.subsys, MtSubsys::Sys);
    assert_eq!(rsp.cmd1, sys_cmd::VERSION);
    let ver = SysVersionRsp::decode(&rsp.payload).unwrap();
    assert_eq!(ver.transportrev, 2);
    assert_eq!(ver.product, 1);
    assert_eq!(ver.majorrel, 2);
    assert_eq!(ver.minorrel, 7);
    assert_eq!(ver.maintrel, 1);

    // Custom version override
    let custom = SysVersionRsp {
        transportrev: 2,
        product: 1,
        majorrel: 2,
        minorrel: 7,
        maintrel: 2,
        revision: Some(20261213),
    };
    server.set_version(custom);
    let out2 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![]),
    );
    assert_eq!(
        SysVersionRsp::decode(&out2.responses[0].payload).unwrap(),
        custom
    );
}

#[test]
fn sys_get_and_set_extaddr_roundtrip_and_truncated() {
    let mut server = new_server();

    // GET_EXTADDR returns initial coordinator IEEE
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::GET_EXTADDR, vec![]),
    );
    let rsp = SysGetExtAddrRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.ext_addr, COORD_IEEE);

    // SET_EXTADDR updates IEEE and NV_EXTADDR
    let new_ieee = [0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10];
    let out = wire_dispatch(
        &mut server,
        SysSetExtAddrReq { ext_addr: new_ieee }.to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.ieee_addr(), new_ieee);

    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::GET_EXTADDR, vec![]),
    );
    assert_eq!(
        SysGetExtAddrRsp::decode(&out.responses[0].payload)
            .unwrap()
            .ext_addr,
        new_ieee
    );

    // Truncated SET_EXTADDR (7 bytes) must not succeed
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::SET_EXTADDR, vec![0x01; 7]),
    );
    assert_ne!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.ieee_addr(), new_ieee);
}

#[test]
fn sys_reset_req_hard_and_soft_with_startup_options_matrix() {
    // SWRA198 §3.8.1.1: Type 0 = hard reset, Type != 0 (e.g. 1) = soft reset.
    // NV_STARTUP_OPTION: bit 0 = STARTOPT_CLEAR_CONFIG (0x01), bit 1 = STARTOPT_CLEAR_STATE (0x02).
    let matrix = [
        (0u8, 0x00u8, false, false),
        (1u8, 0x00u8, false, false),
        (0u8, 0x01u8, true, false),
        (1u8, 0x02u8, false, true),
        (1u8, 0x03u8, true, true),
    ];

    for (reset_type, startup_opt, expect_clear_cfg, expect_clear_state) in matrix {
        let mut server = new_server();
        assert_eq!(register_ep(&mut server, 1), ZnpStatus::Success.as_u8());
        let _ = server.set_network_formed(0x2345, COORD_IEEE, 20);
        assert_eq!(server.device_state(), ZdoDeviceState::ZbCoord);

        // Write NV_STARTUP_OPTION
        let w = wire_dispatch(
            &mut server,
            SysOsalNvWriteReq {
                id: NV_STARTUP_OPTION,
                offset: 0,
                value: vec![startup_opt],
            }
            .to_frame(),
        );
        assert_eq!(w.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

        // Send SYS_RESET_REQ (AREQ 0x41 0x00)
        let out = wire_dispatch(&mut server, SysResetReq { reset_type }.to_frame());
        assert_eq!(
            out.responses.len(),
            1,
            "SYS_RESET_REQ must emit SYS_RESET_IND"
        );
        assert_eq!(out.responses[0].cmd_type, MtCmdType::Areq);
        assert_eq!(out.responses[0].subsys, MtSubsys::Sys);
        assert_eq!(out.responses[0].cmd1, sys_cmd::RESET_IND);
        let ind = SysResetInd::decode(&out.responses[0].payload).unwrap();
        assert_eq!(ind.transportrev, 2);
        assert_eq!(ind.product, 1);

        assert_eq!(
            out.actions,
            vec![ZnpAction::SoftReset {
                reset_type,
                clear_config: expect_clear_cfg,
                clear_state: expect_clear_state,
            }],
            "mismatch for reset_type={reset_type} startup_opt={startup_opt:#04X}"
        );

        // Runtime state must be cleared back to Hold and endpoints empty
        assert_eq!(server.device_state(), ZdoDeviceState::Hold);
        assert!(server.endpoints().is_empty());
    }
}

#[test]
fn sys_set_tx_power_valid_and_boundary_dbm() {
    let mut server = new_server();
    for dbm in [-22i8, -10, -1, 0, 5, 10, 20] {
        let clamped = dbm.clamp(-20, 20);
        let out = wire_dispatch(&mut server, SysSetTxPowerReq { tx_power: dbm }.to_frame());
        assert_eq!(out.responses.len(), 1);
        assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
        assert_eq!(out.responses[0].subsys, MtSubsys::Sys);
        assert_eq!(out.responses[0].cmd1, sys_cmd::SET_TX_POWER);
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(server.tx_power(), clamped);
        assert_eq!(out.actions, vec![ZnpAction::SetTxPower { dbm: clamped }]);
    }

    // Truncated payload (0 bytes) must not emit SetTxPower
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::SET_TX_POWER, vec![]),
    );
    assert!(out.actions.is_empty());
}

#[test]
fn sys_stack_tune_op00_op01_and_unknown() {
    let mut server = new_server();

    // Op 0x00: Set TX power (SWRA198 §3.8.1.18)
    let out = wire_dispatch(
        &mut server,
        SysStackTuneReq {
            operation: 0x00,
            value: 9,
        }
        .to_frame(),
    );
    assert_eq!(out.responses.len(), 1);
    assert_eq!(out.responses[0].cmd1, sys_cmd::STACK_TUNE);
    assert_eq!(server.tx_power(), 9);
    assert_eq!(out.actions, vec![ZnpAction::SetTxPower { dbm: 9 }]);

    // Op 0x01: Set RxOnWhenIdle (0 = off, 1 = on, >1 = query)
    for val in [0i8, 1, 2] {
        let out = wire_dispatch(
            &mut server,
            SysStackTuneReq {
                operation: 0x01,
                value: val,
            }
            .to_frame(),
        );
        assert_eq!(out.responses.len(), 1);
        assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
        assert_eq!(out.responses[0].cmd1, sys_cmd::STACK_TUNE);
        assert_eq!(out.responses[0].payload.len(), 1);
    }

    // Unknown operation (0x02, 0xFF) must return error status (not Success) and no SetTxPower
    let prev_pwr = server.tx_power();
    for unknown_op in [0x02u8, 0x7F, 0xFF] {
        let out = wire_dispatch(
            &mut server,
            SysStackTuneReq {
                operation: unknown_op,
                value: 15,
            }
            .to_frame(),
        );
        assert_eq!(out.responses.len(), 1);
        assert_ne!(
            out.responses[0].payload,
            vec![ZnpStatus::Success.as_u8()],
            "unknown STACK_TUNE op {unknown_op:#04X} must not return Success"
        );
        assert!(out.actions.is_empty());
        assert_eq!(server.tx_power(), prev_pwr);
    }
}

#[test]
fn sys_osal_nv_item_init_lifecycle_and_boundary_lengths() {
    let mut server = new_server();

    // Boundary lengths: 0, 1, 240, 250, 4096 (all valid)
    for (idx, &item_len) in [0u16, 1, 240, 250, 4096].iter().enumerate() {
        let id = 0x0400 + idx as u16;
        let init_data = if item_len == 0 {
            vec![]
        } else if item_len <= 240 {
            vec![0xA5; item_len as usize]
        } else {
            vec![0x5A; 16] // partial init data for large item
        };

        // First init -> NvItemUninit (0x09)
        let out1 = wire_dispatch(
            &mut server,
            SysOsalNvItemInitReq {
                id,
                item_len,
                init_data: init_data.clone(),
            }
            .to_frame(),
        );
        assert_eq!(
            out1.responses[0].payload,
            vec![ZnpStatus::NvItemUninit.as_u8()],
            "first init of len={item_len} must return NvItemUninit (0x09)"
        );

        // Verify length via SYS_OSAL_NV_LENGTH
        let len_out = wire_dispatch(&mut server, SysOsalNvLengthReq { id }.to_frame());
        let reported_len = u16::from_le_bytes([
            len_out.responses[0].payload[0],
            len_out.responses[0].payload[1],
        ]);
        assert_eq!(reported_len, item_len);

        // Second init on existing item -> Success (0x00)
        let out2 = wire_dispatch(
            &mut server,
            SysOsalNvItemInitReq {
                id,
                item_len,
                init_data: vec![],
            }
            .to_frame(),
        );
        assert_eq!(
            out2.responses[0].payload,
            vec![ZnpStatus::Success.as_u8()],
            "re-init of existing len={item_len} must return Success (0x00)"
        );
    }

    // Boundary 4097 exceeds MAX_NV_ITEM_LEN (4096) -> must be rejected!
    let out_4097 = wire_dispatch(
        &mut server,
        SysOsalNvItemInitReq {
            id: 0x0499,
            item_len: 4097,
            init_data: vec![],
        }
        .to_frame(),
    );
    assert_ne!(
        out_4097.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_ne!(
        out_4097.responses[0].payload,
        vec![ZnpStatus::NvItemUninit.as_u8()]
    );
}

#[test]
fn sys_osal_nv_read_and_write_boundaries_and_offset_gt_len() {
    let mut server = new_server();
    let id = 0x0410u16;

    // Reading non-existent item fails
    let out = wire_dispatch(&mut server, SysOsalNvReadReq { id, offset: 0 }.to_frame());
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_ne!(rd.status, ZnpStatus::Success.as_u8());

    // Init 32-byte item
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvItemInitReq {
            id,
            item_len: 32,
            init_data: (0u8..32).collect(),
        }
        .to_frame(),
    );

    // Read at offset 0 -> all 32 bytes
    let out = wire_dispatch(&mut server, SysOsalNvReadReq { id, offset: 0 }.to_frame());
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd.value, (0u8..32).collect::<Vec<_>>());

    // Read at offset 16 -> last 16 bytes
    let out = wire_dispatch(&mut server, SysOsalNvReadReq { id, offset: 16 }.to_frame());
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd.value, (16u8..32).collect::<Vec<_>>());

    // Read at offset > len (offset = 33) -> must fail or return empty with error status
    let out = wire_dispatch(&mut server, SysOsalNvReadReq { id, offset: 33 }.to_frame());
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_ne!(
        rd.status,
        ZnpStatus::Success.as_u8(),
        "SYS_OSAL_NV_READ with offset > len must not return Success"
    );

    // Partial write at offset 8
    let patch = vec![0xDE, 0xAD, 0xBE, 0xEF];
    let w = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id,
            offset: 8,
            value: patch.clone(),
        }
        .to_frame(),
    );
    assert_eq!(w.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let out = wire_dispatch(&mut server, SysOsalNvReadReq { id, offset: 8 }.to_frame());
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(&rd.value[..4], patch.as_slice());
}

#[test]
fn sys_osal_nv_read_ext_and_write_ext_large_4096_and_4097() {
    let mut server = new_server();
    let id = 0x0420u16;

    // Create 4096-byte item
    let init = wire_dispatch(
        &mut server,
        SysOsalNvItemInitReq {
            id,
            item_len: 4096,
            init_data: vec![],
        }
        .to_frame(),
    );
    assert_eq!(
        init.responses[0].payload,
        vec![ZnpStatus::NvItemUninit.as_u8()]
    );

    // Write across high offsets > 255 using SYS_OSAL_NV_WRITE_EXT
    let marker_256 = vec![0x12, 0x34, 0x56, 0x78];
    let w1 = wire_dispatch(
        &mut server,
        SysOsalNvWriteExtReq {
            id,
            offset: 256,
            value: marker_256.clone(),
        }
        .to_frame(),
    );
    assert_eq!(w1.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // Write at very end of 4096-byte item (offset 4092..4096)
    let marker_end = vec![0xCA, 0xFE, 0xBA, 0xBE];
    let w2 = wire_dispatch(
        &mut server,
        SysOsalNvWriteExtReq {
            id,
            offset: 4092,
            value: marker_end.clone(),
        }
        .to_frame(),
    );
    assert_eq!(w2.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // Read back at offset 256
    let r1 = wire_dispatch(
        &mut server,
        SysOsalNvReadExtReq { id, offset: 256 }.to_frame(),
    );
    let rd1 = SysNvReadRsp::decode(&r1.responses[0].payload).unwrap();
    assert_eq!(rd1.status, ZnpStatus::Success.as_u8());
    assert_eq!(&rd1.value[..4], marker_256.as_slice());

    // Read back at offset 4092
    let r2 = wire_dispatch(
        &mut server,
        SysOsalNvReadExtReq { id, offset: 4092 }.to_frame(),
    );
    let rd2 = SysNvReadRsp::decode(&r2.responses[0].payload).unwrap();
    assert_eq!(rd2.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd2.value, marker_end);

    // Read at offset 4097 (> len 4096) -> must fail
    let r_oob = wire_dispatch(
        &mut server,
        SysOsalNvReadExtReq { id, offset: 4097 }.to_frame(),
    );
    let rd_oob = SysNvReadRsp::decode(&r_oob.responses[0].payload).unwrap();
    assert_ne!(rd_oob.status, ZnpStatus::Success.as_u8());

    // Write extending past 4096 (offset 4096, len 1 -> total 4097) -> must fail
    let w_oob = wire_dispatch(
        &mut server,
        SysOsalNvWriteExtReq {
            id,
            offset: 4096,
            value: vec![0xFF],
        }
        .to_frame(),
    );
    assert_ne!(w_oob.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
}

#[test]
fn sys_osal_nv_delete_and_length_semantics() {
    let mut server = new_server();
    let id = 0x0430u16;

    // Missing item length is 0
    let len0 = wire_dispatch(&mut server, SysOsalNvLengthReq { id }.to_frame());
    assert_eq!(len0.responses[0].payload, 0u16.to_le_bytes());

    // Init 10-byte item
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvItemInitReq {
            id,
            item_len: 10,
            init_data: vec![0x77; 10],
        }
        .to_frame(),
    );

    // Delete with wrong item_len returns NvBadItemLen (0x0C) and does NOT delete
    let del_bad = wire_dispatch(
        &mut server,
        SysOsalNvDeleteReq { id, item_len: 9 }.to_frame(),
    );
    assert_eq!(
        del_bad.responses[0].payload,
        vec![ZnpStatus::NvBadItemLen.as_u8()]
    );
    let len_still = wire_dispatch(&mut server, SysOsalNvLengthReq { id }.to_frame());
    assert_eq!(len_still.responses[0].payload, 10u16.to_le_bytes());

    // Delete with matching item_len succeeds
    let del_ok = wire_dispatch(
        &mut server,
        SysOsalNvDeleteReq { id, item_len: 10 }.to_frame(),
    );
    assert_eq!(
        del_ok.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    let len_after = wire_dispatch(&mut server, SysOsalNvLengthReq { id }.to_frame());
    assert_eq!(len_after.responses[0].payload, 0u16.to_le_bytes());

    // Deleting already-deleted item returns NvItemUninit (0x09)
    let del_again = wire_dispatch(
        &mut server,
        SysOsalNvDeleteReq { id, item_len: 10 }.to_frame(),
    );
    assert_eq!(
        del_again.responses[0].payload,
        vec![ZnpStatus::NvItemUninit.as_u8()]
    );
}

#[test]
fn sys_nv_extended_crud_boundary_lengths_0_1_240_250_4096_4097() {
    let mut server = new_server();

    // Length 0 must be rejected with NvBadItemLen.
    let c0 = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 0x0080,
            length: 0,
        }
        .to_frame(),
    );
    assert_eq!(
        c0.responses[0].payload,
        vec![ZnpStatus::NvBadItemLen.as_u8()],
        "SYS_NV_CREATE len=0 must fail with NvBadItemLen"
    );

    // Valid lengths: 1, 240, 250, 4096 (sub_id >= 64 has no virtual default)
    for (idx, &length) in [1u32, 240, 250, 4096].iter().enumerate() {
        let sub_id = 0x0081 + idx as u16;
        let c = wire_dispatch(
            &mut server,
            SysNvCreateReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_TCLK_TABLE,
                sub_id,
                length,
            }
            .to_frame(),
        );
        assert_eq!(
            c.responses[0].payload,
            vec![ZnpStatus::Success.as_u8()],
            "SYS_NV_CREATE len={length} must succeed"
        );

        let l = wire_dispatch(
            &mut server,
            SysNvKeyReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_TCLK_TABLE,
                sub_id,
            }
            .to_frame(sys_cmd::NV_LENGTH),
        );
        assert_eq!(l.responses[0].payload, length.to_le_bytes());

        // Write & read back at boundary
        if length >= 1 {
            let write_len = (length as usize).min(240);
            let pattern: Vec<u8> = (0..write_len).map(|i| (i as u8) ^ 0x55).collect();
            let w = wire_dispatch(
                &mut server,
                SysNvWriteReq {
                    sys_id: NV_SYS_ID_ZSTACK,
                    item_id: EX_TCLK_TABLE,
                    sub_id,
                    offset: 0,
                    value: pattern.clone(),
                }
                .to_frame(),
            );
            assert_eq!(w.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

            let r = wire_dispatch(
                &mut server,
                SysNvReadReq {
                    sys_id: NV_SYS_ID_ZSTACK,
                    item_id: EX_TCLK_TABLE,
                    sub_id,
                    offset: 0,
                    len: write_len as u8,
                }
                .to_frame(),
            );
            let rd = SysNvReadRsp::decode(&r.responses[0].payload).unwrap();
            assert_eq!(rd.status, ZnpStatus::Success.as_u8());
            assert_eq!(rd.value, pattern);
        }

        // Offset > len read must fail
        let r_oob = wire_dispatch(
            &mut server,
            SysNvReadReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_TCLK_TABLE,
                sub_id,
                offset: (length as u16).saturating_add(1),
                len: 1,
            }
            .to_frame(),
        );
        let rd_oob = SysNvReadRsp::decode(&r_oob.responses[0].payload).unwrap();
        assert_ne!(
            rd_oob.status,
            ZnpStatus::Success.as_u8(),
            "SYS_NV_READ offset > len for length={length} must fail"
        );
    }

    // Length 4097 exceeds MAX_NV_ITEM_LEN (4096) -> must fail
    let c_4097 = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 99,
            length: 4097,
        }
        .to_frame(),
    );
    assert_ne!(
        c_4097.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );

    // SYS_NV_UPDATE replaces item contents and length
    let upd = wire_dispatch(
        &mut server,
        SysNvUpdateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 1,
            value: vec![0xAA, 0xBB, 0xCC],
        }
        .to_frame(),
    );
    assert_eq!(upd.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let r = wire_dispatch(
        &mut server,
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 1,
            offset: 0,
            len: 3,
        }
        .to_frame(),
    );
    let rd = SysNvReadRsp::decode(&r.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd.value, vec![0xAA, 0xBB, 0xCC]);

    // SYS_NV_DELETE removes item
    let del = wire_dispatch(
        &mut server,
        SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 1,
        }
        .to_frame(sys_cmd::NV_DELETE),
    );
    assert_eq!(del.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let l_after = wire_dispatch(
        &mut server,
        SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 1,
        }
        .to_frame(sys_cmd::NV_LENGTH),
    );
    assert_eq!(l_after.responses[0].payload, 0u32.to_le_bytes());
}

#[test]
fn sys_nv_transient_io_fault_injection_and_reconcile() {
    // 1. Boot with transient NVS I/O error -> reconcile recovers persisted IEEE & PAN ID
    let mut store = FaultyNvStore::new();
    let persisted_ieee = [0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22];
    store.seed(NV_SYS_ID_OSAL, NV_EXTADDR, NV_OSAL_SUB_ID, &persisted_ieee);
    store.seed(
        NV_SYS_ID_OSAL,
        NV_PANID,
        NV_OSAL_SUB_ID,
        &0x4242u16.to_le_bytes(),
    );
    store.fail_try_len = true;
    store.fail_get = true;

    let mut server = ZnpServer::new(store, COORD_IEEE);
    // While faulty, reconcile returns false
    assert!(!server.reconcile_extaddr());
    assert!(!server.reconcile_nwk_cfg());

    // Clear I/O fault -> reconcile loads persisted values without overwriting them
    server.nv_mut().fail_try_len = false;
    server.nv_mut().fail_get = false;
    assert!(server.reconcile_extaddr());
    assert!(server.reconcile_nwk_cfg());
    assert_eq!(server.ieee_addr(), persisted_ieee);
    assert_eq!(server.pan_id(), 0x4242);

    // 2. Transient write/len faults on SYS_OSAL_NV_* and SYS_NV_* must return NvOperFailed
    server.nv_mut().fail_try_set = true;
    let w_osal = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: 0x9999u16.to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(
        w_osal.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );
    assert_eq!(
        server.pan_id(),
        0x4242,
        "failed NV write must not mutate PAN ID"
    );

    let init_fail = wire_dispatch(
        &mut server,
        SysOsalNvItemInitReq {
            id: 0x0501,
            item_len: 4,
            init_data: vec![1, 2, 3, 4],
        }
        .to_frame(),
    );
    assert_eq!(
        init_fail.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );

    let create_fail = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 5,
            length: 16,
        }
        .to_frame(),
    );
    assert_eq!(
        create_fail.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );

    server.nv_mut().fail_try_set = false;
    server.nv_mut().fail_try_len = true;
    let init_len_err = wire_dispatch(
        &mut server,
        SysOsalNvItemInitReq {
            id: NV_PANID,
            item_len: 2,
            init_data: vec![0, 0],
        }
        .to_frame(),
    );
    assert_eq!(
        init_len_err.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );
}

#[test]
fn sys_unknown_command_and_unknown_subsystem_return_rpc_error() {
    let mut server = new_server();

    // Unknown command ID on SYS
    let out = wire_dispatch(&mut server, MtFrame::sreq(MtSubsys::Sys, 0xEE, vec![]));
    assert_eq!(out.responses.len(), 1);
    assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
    assert_eq!(out.responses[0].subsys, MtSubsys::RpcError);
    assert_eq!(
        out.responses[0].payload,
        vec![rpc_err::COMMAND_ID_NOT_SUPPORTED, 0x21, 0xEE]
    );

    // Unknown subsystem (0x1E)
    let out2 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Unknown(0x1E), 0x01, vec![]),
    );
    assert_eq!(out2.responses.len(), 1);
    assert_eq!(out2.responses[0].subsys, MtSubsys::RpcError);
    assert_eq!(
        out2.responses[0].payload,
        vec![rpc_err::SUBSYSTEM_NOT_SUPPORTED, 0x20 | 0x1E, 0x01]
    );
}

// ===========================================================================
// SECTION 3: MT_AF (SWRA198 §3.2)
// ===========================================================================

#[test]
fn af_register_valid_and_duplicate_endpoint() {
    let mut server = new_server();
    assert_eq!(register_ep(&mut server, 1), ZnpStatus::Success.as_u8());
    assert!(server.endpoints().contains_key(&1));

    // Duplicate registration of EP 1 -> DuplicateEntry (0xB8)
    assert_eq!(
        register_ep(&mut server, 1),
        ZnpStatus::DuplicateEntry.as_u8()
    );
}

#[test]
fn af_register_boundary_endpoints_0_242_255() {
    let mut server = new_server();

    // EP 242 (Green Power) is valid per Zigbee & Z2M
    assert_eq!(register_ep(&mut server, 242), ZnpStatus::Success.as_u8());
    assert!(server.endpoints().contains_key(&242));

    // EP 0 (ZDO) and EP 255 (Broadcast) are reserved endpoints per Zigbee/Z-Stack AF_REGISTER
    assert_ne!(
        register_ep(&mut server, 0),
        ZnpStatus::Success.as_u8(),
        "AF_REGISTER for reserved ZDO endpoint 0 must be rejected"
    );
    assert_ne!(
        register_ep(&mut server, 255),
        ZnpStatus::Success.as_u8(),
        "AF_REGISTER for broadcast endpoint 255 must be rejected"
    );
}

#[test]
fn af_register_max_clusters_and_truncated_payload() {
    let mut server = new_server();

    // 16 in + 16 out clusters (max 32 bytes each per SWRA198 §3.2.1.1)
    let in_clusters: Vec<u16> = (0..16).collect();
    let out_clusters: Vec<u16> = (0x0100..0x0110).collect();
    let out = wire_dispatch(
        &mut server,
        AfRegisterReq {
            endpoint: 10,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 1,
            latency_req: 0,
            in_clusters: in_clusters.clone(),
            out_clusters: out_clusters.clone(),
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let ep = server.endpoints().get(&10).unwrap();
    assert_eq!(ep.in_clusters, in_clusters);
    assert_eq!(ep.out_clusters, out_clusters);

    // Truncated AF_REGISTER payload
    let trunc = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Af, af_cmd::REGISTER, vec![11, 0x04, 0x01]),
    );
    assert_ne!(trunc.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(!server.endpoints().contains_key(&11));
}

#[test]
fn af_delete_existing_missing_and_prunes_groups() {
    let mut server = new_server();
    assert_eq!(register_ep(&mut server, 1), ZnpStatus::Success.as_u8());
    assert_eq!(register_ep(&mut server, 2), ZnpStatus::Success.as_u8());

    // Add groups on EP 1 and EP 2
    for (ep, gid) in [(1u8, 0x0001u16), (1, 0x0002), (2, 0x0001)] {
        let out = wire_dispatch(
            &mut server,
            ZdoExtAddGroupReq {
                endpoint: ep,
                group_id: gid,
                group_name: b"grp".to_vec(),
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    }
    assert_eq!(server.groups().len(), 3);

    // Delete EP 1 -> succeeds and prunes EP 1's groups, leaving EP 2's group intact
    let del = wire_dispatch(&mut server, AfDeleteReq { endpoint: 1 }.to_frame());
    assert_eq!(del.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(!server.endpoints().contains_key(&1));
    assert!(server.endpoints().contains_key(&2));
    assert_eq!(server.groups().len(), 1);
    assert_eq!(server.groups()[0].0, 2);
    assert_eq!(server.groups()[0].1, 0x0001);

    // Deleting non-existent EP 1 again must not return Success
    let del_missing = wire_dispatch(&mut server, AfDeleteReq { endpoint: 1 }.to_frame());
    assert_ne!(
        del_missing.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
}

#[test]
fn af_data_request_basic_and_payload_boundaries() {
    let mut server = new_server();
    assert_eq!(register_ep(&mut server, 1), ZnpStatus::Success.as_u8());

    for data_len in [0usize, 1, 64, 128] {
        let data = vec![0x42; data_len];
        let out = wire_dispatch(
            &mut server,
            AfDataRequest {
                dst_addr: 0x1234,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: 0x0006,
                trans_id: data_len as u8,
                options: 0x30,
                radius: 30,
                data: data.clone(),
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(out.actions.len(), 1);
        match &out.actions[0] {
            ZnpAction::SendAfData(req) => {
                assert_eq!(req.dst_addr_mode, 0x02);
                assert_eq!(req.dst_short_addr(), 0x1234);
                assert_eq!(req.dst_endpoint, 1);
                assert_eq!(req.src_endpoint, 1);
                assert_eq!(req.cluster_id, 0x0006);
                assert_eq!(req.trans_id, data_len as u8);
                assert_eq!(req.options, 0x30);
                assert_eq!(req.radius, 30);
                assert_eq!(req.data, data);
            }
            other => panic!("expected SendAfData, got {other:?}"),
        }
    }
}

#[test]
fn af_data_request_ext_all_addr_modes_0x00_to_0x0f() {
    let mut server = new_server();
    assert_eq!(register_ep(&mut server, 1), ZnpStatus::Success.as_u8());

    // Valid afAddrMode_t values in Z-Stack:
    // 0x00 (NotPresent), 0x01 (Group), 0x02 (16Bit), 0x03 (64Bit), 0x0F (Broadcast)
    let valid_modes = [0x00u8, 0x01, 0x02, 0x03, 0x0F];
    for mode in 0x00u8..=0x0F {
        let mut dst_addr = [0u8; 8];
        if mode == 0x03 {
            dst_addr = DEV1_IEEE;
        } else {
            dst_addr[0..2].copy_from_slice(&0x5678u16.to_le_bytes());
        }
        let out = wire_dispatch(
            &mut server,
            AfDataRequestExt {
                dst_addr_mode: mode,
                dst_addr,
                dst_endpoint: 1,
                dst_pan_id: 0x0000,
                src_endpoint: 1,
                cluster_id: 0x0008,
                trans_id: mode,
                options: 0x30,
                radius: 30,
                data: vec![0x01, 0x02, 0x03],
            }
            .to_frame(),
        );
        if mode == 0x00 {
            assert_eq!(
                out.responses[0].payload,
                vec![ZnpStatus::UnsupportedMode.as_u8()],
                "addr_mode 0x00 must return UnsupportedMode"
            );
            assert!(out.actions.is_empty());
        } else if valid_modes.contains(&mode) {
            assert_eq!(
                out.responses[0].payload,
                vec![ZnpStatus::Success.as_u8()],
                "valid addr_mode {mode:#04X} must succeed"
            );
            assert_eq!(out.actions.len(), 1);
            match &out.actions[0] {
                ZnpAction::SendAfData(req) => {
                    assert_eq!(req.dst_addr_mode, mode);
                    assert_eq!(req.dst_addr, dst_addr);
                }
                other => panic!("unexpected action for mode {mode:#04X}: {other:?}"),
            }
        } else {
            assert_ne!(
                out.responses[0].payload,
                vec![ZnpStatus::Success.as_u8()],
                "reserved addr_mode {mode:#04X} must be rejected"
            );
            assert!(
                out.actions.is_empty(),
                "reserved addr_mode {mode:#04X} must not emit SendAfData"
            );
        }
    }
}

#[test]
fn af_data_request_src_rtg_relay_counts_0_to_12_and_invalid() {
    let mut server = new_server();
    assert_eq!(register_ep(&mut server, 1), ZnpStatus::Success.as_u8());

    // Valid relay counts 0..=12
    for count in [0usize, 1, 2, 6, 11, 12] {
        let relays: Vec<u16> = (0..count).map(|i| 0x1000 + i as u16).collect();
        let out = wire_dispatch(
            &mut server,
            AfDataRequestSrcRtg {
                dst_addr: 0x2222,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: 0x0006,
                trans_id: count as u8,
                options: 0x30,
                radius: 30,
                relay_list: relays.clone(),
                data: vec![0x01, 0x02],
            }
            .to_frame(),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::Success.as_u8()],
            "relay_count={count} must succeed"
        );
        assert_eq!(out.actions.len(), 1);
        match &out.actions[0] {
            ZnpAction::SendAfData(req) => assert_eq!(req.relay_list, relays),
            other => panic!("unexpected action: {other:?}"),
        }
    }

    // Invalid relay count > 12 (e.g. 13)
    let relays_13: Vec<u16> = (0..13).map(|i| 0x2000 + i).collect();
    let out_13 = wire_dispatch(
        &mut server,
        AfDataRequestSrcRtg {
            dst_addr: 0x2222,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: 0x0006,
            trans_id: 13,
            options: 0x30,
            radius: 30,
            relay_list: relays_13,
            data: vec![0x01],
        }
        .to_frame(),
    );
    assert_ne!(
        out_13.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()],
        "relay_count=13 (>12) must be rejected"
    );
    assert!(out_13.actions.is_empty());

    // Truncated relay list (claims 2 relays, provides only 1)
    let mut bad_payload = vec![0x22, 0x22, 1, 1, 0x06, 0x00, 1, 0x30, 30, 2];
    bad_payload.extend_from_slice(&0x1111u16.to_le_bytes());
    let out_trunc = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST_SRC_RTG, bad_payload),
    );
    assert_ne!(
        out_trunc.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert!(out_trunc.actions.is_empty());
}

#[test]
fn af_inter_pan_ctl_clr_set_reg_chk_and_invalid() {
    let mut server = new_server();
    assert_eq!(register_ep(&mut server, 1), ZnpStatus::Success.as_u8());

    // Set valid channels 11 and 26
    for ch in [11u8, 15, 26] {
        let out = wire_dispatch(
            &mut server,
            AfInterPanCtlReq {
                cmd: InterPanCtlCmd::Set.as_u8(),
                data: [ch, 0, 0, 0],
                data_len: 1,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(server.interpan_channel(), Some(ch));
        assert_eq!(
            out.actions,
            vec![ZnpAction::InterPanCtl(zigbee_znp::InterPanCtlAction::Set {
                channel: ch
            },)]
        );
    }

    // Set invalid channels (0, 10, 27, 255) must fail
    for bad_ch in [0u8, 10, 27, 255] {
        let out = wire_dispatch(
            &mut server,
            AfInterPanCtlReq {
                cmd: InterPanCtlCmd::Set.as_u8(),
                data: [bad_ch, 0, 0, 0],
                data_len: 1,
            }
            .to_frame(),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()],
            "InterPanSet channel {bad_ch} must return InvalidParam"
        );
        assert!(out.actions.is_empty());
    }

    // Clr clears interpan channel
    let out_clr = wire_dispatch(
        &mut server,
        AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Clr.as_u8(),
            data: [0; 4],
            data_len: 0,
        }
        .to_frame(),
    );
    assert_eq!(
        out_clr.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(server.interpan_channel(), None);
    assert_eq!(
        out_clr.actions,
        vec![ZnpAction::InterPanCtl(zigbee_znp::InterPanCtlAction::Clr)]
    );

    // Reg with registered endpoint 1 succeeds
    let out_reg_ok = wire_dispatch(
        &mut server,
        AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Reg.as_u8(),
            data: [1, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
    );
    assert_eq!(
        out_reg_ok.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(server.interpan_endpoint(), Some(1));

    // Reg with unregistered endpoint 99 fails (SWRA198 §3.2.1.5: Endpoint must already be registered)
    let out_reg_bad = wire_dispatch(
        &mut server,
        AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Reg.as_u8(),
            data: [99, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
    );
    assert_ne!(
        out_reg_bad.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );

    // Chk with 3 bytes (PanId LE + EndPoint)
    let pan = 0x1234u16.to_le_bytes();
    let out_chk = wire_dispatch(
        &mut server,
        AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Chk.as_u8(),
            data: [pan[0], pan[1], 1, 0],
            data_len: 3,
        }
        .to_frame(),
    );
    assert_eq!(
        out_chk.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );

    // Chk with truncated data (<3 bytes) -> InvalidParam
    let out_chk_trunc = wire_dispatch(
        &mut server,
        AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Chk.as_u8(),
            data: [pan[0], pan[1], 0, 0],
            data_len: 2,
        }
        .to_frame(),
    );
    assert_eq!(
        out_chk_trunc.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    // Invalid subcommand (4, 0xFF)
    for bad_cmd in [4u8, 0xFF] {
        let out_bad = wire_dispatch(
            &mut server,
            AfInterPanCtlReq {
                cmd: bad_cmd,
                data: [0; 4],
                data_len: 0,
            }
            .to_frame(),
        );
        assert_eq!(
            out_bad.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }
}

#[test]
fn af_incoming_msg_ext_wire_roundtrip_and_borrowed_parity() {
    let server = new_server();
    let msg = AfIncomingMsgExt {
        group_id: 0x0000,
        cluster_id: 0x1000,
        src_addr_mode: 0x03,
        src_addr: DEV1_IEEE,
        src_endpoint: 1,
        src_pan_id: 0xBEEF,
        dst_endpoint: 1,
        was_broadcast: 0,
        link_quality: 210,
        security_use: 0,
        timestamp: 0x0102_0304,
        trans_seq_num: 9,
        data: vec![0x11, 0x09, 0x01, 0xAA, 0xBB],
        mac_src_addr: Some(0x1234),
        msg_result_radius: Some(0),
    };
    let frame = server.build_af_incoming_msg_ext(&msg);
    assert_eq!(frame.cmd_type, MtCmdType::Areq);
    assert_eq!(frame.subsys, MtSubsys::Af);
    assert_eq!(frame.cmd1, af_cmd::INCOMING_MSG_EXT);
    let decoded = AfIncomingMsgExt::decode(&frame.payload).unwrap();
    assert_eq!(decoded, msg);

    let mut stack = [0u8; MAX_PAYLOAD_LEN];
    let n = msg.as_ref().encode_payload_into(&mut stack).unwrap();
    assert_eq!(&stack[..n], frame.payload.as_slice());
}

// ===========================================================================
// SECTION 4: MT_ZDO (SWRA198 §3.12)
// ===========================================================================

#[test]
fn zdo_startup_from_app_and_ext_nwk_info() {
    let mut server = new_server();

    // Before forming: EXT_NWK_INFO reports Hold
    let info0 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_NWK_INFO, vec![]),
    );
    let nwk0 = ZdoExtNwkInfoRsp::decode(&info0.responses[0].payload).unwrap();
    assert_eq!(nwk0.dev_state, ZdoDeviceState::Hold.as_u8());

    // ZDO_STARTUP_FROM_APP emits FormNetwork action
    let out = wire_dispatch(
        &mut server,
        ZdoStartupFromAppReq { start_delay: 100 }.to_frame(),
    );
    assert_eq!(out.responses.len(), 1);
    assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
    assert_eq!(out.responses[0].subsys, MtSubsys::Zdo);
    assert_eq!(out.responses[0].cmd1, zdo_cmd::STARTUP_FROM_APP);
    assert!(
        matches!(out.actions.as_slice(), [ZnpAction::FormNetwork { .. }]),
        "ZDO_STARTUP_FROM_APP must emit FormNetwork action, got {:?}",
        out.actions
    );

    // After host forms network
    let epid = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11];
    let _ = server.set_network_formed(0x2B3C, epid, 20);

    let info1 = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_NWK_INFO, vec![]),
    );
    assert_eq!(info1.responses[0].payload.len(), 24);
    let nwk1 = ZdoExtNwkInfoRsp::decode(&info1.responses[0].payload).unwrap();
    assert_eq!(nwk1.short_addr, 0x0000);
    assert_eq!(nwk1.dev_state, ZdoDeviceState::ZbCoord.as_u8());
    assert_eq!(nwk1.pan_id, 0x2B3C);
    assert_eq!(nwk1.extended_pan_id, epid);
    assert_eq!(nwk1.channel, 20);
}

#[test]
fn zdo_ext_groups_add_find_remove_lifecycle() {
    let mut server = new_server();
    assert_eq!(register_ep(&mut server, 1), ZnpStatus::Success.as_u8());

    // Add group 0x1234 on EP 1
    let add = wire_dispatch(
        &mut server,
        ZdoExtAddGroupReq {
            endpoint: 1,
            group_id: 0x1234,
            group_name: b"living".to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(add.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // Find existing group
    let find = wire_dispatch(
        &mut server,
        ZdoExtFindGroupReq {
            endpoint: 1,
            group_id: 0x1234,
        }
        .to_frame(),
    );
    let frsp = ZdoExtFindGroupRsp::decode(&find.responses[0].payload).unwrap();
    assert_eq!(frsp.status, ZnpStatus::Success.as_u8());
    assert_eq!(frsp.group_id, 0x1234);
    assert_eq!(frsp.group_name, b"living");

    // Find missing group -> non-zero status
    let find_miss = wire_dispatch(
        &mut server,
        ZdoExtFindGroupReq {
            endpoint: 1,
            group_id: 0x9999,
        }
        .to_frame(),
    );
    assert_ne!(
        find_miss.responses[0].payload[0],
        ZnpStatus::Success.as_u8()
    );

    // Remove existing group
    let rem = wire_dispatch(
        &mut server,
        ZdoExtRemoveGroupReq {
            endpoint: 1,
            group_id: 0x1234,
        }
        .to_frame(),
    );
    assert_eq!(rem.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // Remove again -> fails
    let rem_miss = wire_dispatch(
        &mut server,
        ZdoExtRemoveGroupReq {
            endpoint: 1,
            group_id: 0x1234,
        }
        .to_frame(),
    );
    assert_ne!(
        rem_miss.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
}

#[test]
fn zdo_ext_add_group_capacity_64_and_65th_mem_error() {
    let mut server = new_server();
    assert_eq!(register_ep(&mut server, 1), ZnpStatus::Success.as_u8());
    let max_groups = zigbee_znp::server::MAX_GROUPS;

    for i in 0u16..(max_groups as u16) {
        let out = wire_dispatch(
            &mut server,
            ZdoExtAddGroupReq {
                endpoint: 1,
                group_id: 0x0001 + i,
                group_name: vec![],
            }
            .to_frame(),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::Success.as_u8()],
            "group #{i} must succeed"
        );
    }
    assert_eq!(server.groups().len(), max_groups);

    // Next distinct group must return MemError (0x10)
    let out_65 = wire_dispatch(
        &mut server,
        ZdoExtAddGroupReq {
            endpoint: 1,
            group_id: 0x1000,
            group_name: vec![],
        }
        .to_frame(),
    );
    assert_eq!(
        out_65.responses[0].payload,
        vec![ZnpStatus::MemError.as_u8()]
    );
    assert_eq!(server.groups().len(), max_groups);

    // Removing one frees a slot so next group now succeeds
    let rem = wire_dispatch(
        &mut server,
        ZdoExtRemoveGroupReq {
            endpoint: 1,
            group_id: 0x0001,
        }
        .to_frame(),
    );
    assert_eq!(rem.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let out_65_retry = wire_dispatch(
        &mut server,
        ZdoExtAddGroupReq {
            endpoint: 1,
            group_id: 0x1000,
            group_name: vec![],
        }
        .to_frame(),
    );
    assert_eq!(
        out_65_retry.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(server.groups().len(), max_groups);
}

#[test]
fn zdo_msg_cb_register_and_remove_capacity_64_and_65th_mem_error() {
    let mut server = new_server();
    let max_cbs = zigbee_znp::server::MAX_ZDO_CALLBACKS;

    for i in 0u16..(max_cbs as u16) {
        let out = wire_dispatch(
            &mut server,
            ZdoMsgCbRegisterReq {
                cluster_id: 0x8000 + i,
            }
            .to_frame(),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::Success.as_u8()],
            "ZDO CB #{i} must succeed"
        );
    }
    assert_eq!(server.zdo_callbacks().len(), max_cbs);

    // Re-registering an existing cluster ID must succeed (idempotent, no extra slot)
    let dup = wire_dispatch(
        &mut server,
        ZdoMsgCbRegisterReq { cluster_id: 0x8000 }.to_frame(),
    );
    assert_eq!(dup.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.zdo_callbacks().len(), max_cbs);

    // Next distinct cluster ID must return MemError (0x10)
    let out_65 = wire_dispatch(
        &mut server,
        ZdoMsgCbRegisterReq { cluster_id: 0x8100 }.to_frame(),
    );
    assert_eq!(
        out_65.responses[0].payload,
        vec![ZnpStatus::MemError.as_u8()]
    );
    assert_eq!(server.zdo_callbacks().len(), max_cbs);

    // Remove 0x8000 -> frees a slot
    let rem = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MSG_CB_REMOVE,
            0x8000u16.to_le_bytes().to_vec(),
        ),
    );
    assert_eq!(rem.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(!server.has_zdo_callback(0x8000));

    // Now 0x8100 fits
    let retry = wire_dispatch(
        &mut server,
        ZdoMsgCbRegisterReq { cluster_id: 0x8100 }.to_frame(),
    );
    assert_eq!(retry.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(server.has_zdo_callback(0x8100));
}

#[test]
fn zdo_bind_req_mode_0x01_16b_mode_0x03_23b_and_reserved_modes() {
    let mut server = new_server();

    // Helper to build ZDO_BIND_REQ / ZDO_UNBIND_REQ payload:
    // DstAddr(2) + SrcAddress(8) + SrcEndpoint(1) + ClusterId(2) + DstAddrMode(1) + tail
    let build_bind = |mode: u8, tail: &[u8]| -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&0x1234u16.to_le_bytes()); // DstAddr
        p.extend_from_slice(&DEV1_IEEE); // SrcAddress
        p.push(1); // SrcEndpoint
        p.extend_from_slice(&0x0006u16.to_le_bytes()); // ClusterId
        p.push(mode);
        p.extend_from_slice(tail);
        p
    };

    // Mode 0x01 (Group, 16 bytes total: 2-byte group addr, no dst_endpoint)
    let p_group = build_bind(0x01, &0x4001u16.to_le_bytes());
    assert_eq!(p_group.len(), 16);
    let out_grp = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::BIND_REQ, p_group),
    );
    assert_eq!(
        out_grp.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert!(matches!(
        out_grp.actions.as_slice(),
        [ZnpAction::SendZdo {
            cluster_id: 0x0021,
            ..
        }]
    ));

    // Mode 0x03 (64-bit IEEE, 23 bytes total: 8-byte IEEE + 1-byte DstEndpoint)
    let mut tail_64 = Vec::with_capacity(9);
    tail_64.extend_from_slice(&DEV2_IEEE);
    tail_64.push(2);
    let p_ieee = build_bind(0x03, &tail_64);
    assert_eq!(p_ieee.len(), 23);
    let out_ieee = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::BIND_REQ, p_ieee),
    );
    assert_eq!(
        out_ieee.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert!(matches!(
        out_ieee.actions.as_slice(),
        [ZnpAction::SendZdo {
            cluster_id: 0x0021,
            ..
        }]
    ));

    // Truncated mode 0x01 (15 bytes) and truncated mode 0x03 (22 bytes) -> must fail
    let p_grp_trunc = build_bind(0x01, &[0x01]);
    let out_gt = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::BIND_REQ, p_grp_trunc),
    );
    assert_ne!(
        out_gt.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert!(out_gt.actions.is_empty());

    let p_ieee_trunc = build_bind(0x03, &DEV2_IEEE); // missing DstEndpoint (22B)
    let out_it = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::BIND_REQ, p_ieee_trunc),
    );
    assert_ne!(
        out_it.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert!(out_it.actions.is_empty());

    // Reserved / invalid DstAddrMode values for ZDO Bind_req (Zigbee spec only allows 0x01 and 0x03)
    for bad_mode in [0x00u8, 0x02, 0x04, 0x05, 0x0F, 0xFE, 0xFF] {
        let p_bad = build_bind(bad_mode, &tail_64);
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::BIND_REQ, p_bad),
        );
        assert_ne!(
            out.responses[0].payload,
            vec![ZnpStatus::Success.as_u8()],
            "ZDO_BIND_REQ with reserved DstAddrMode {bad_mode:#04X} must be rejected"
        );
        assert!(
            out.actions.is_empty(),
            "ZDO_BIND_REQ with reserved DstAddrMode {bad_mode:#04X} must not emit SendZdo"
        );
    }
}

#[test]
fn zdo_unbind_req_mode_0x01_16b_mode_0x03_23b_and_reserved_modes() {
    let mut server = new_server();

    let build_unbind = |mode: u8, tail: &[u8]| -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&0x1234u16.to_le_bytes());
        p.extend_from_slice(&DEV1_IEEE);
        p.push(1);
        p.extend_from_slice(&0x0006u16.to_le_bytes());
        p.push(mode);
        p.extend_from_slice(tail);
        p
    };

    // Mode 0x01 (Group, 16B)
    let out_grp = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::UNBIND_REQ,
            build_unbind(0x01, &0x4001u16.to_le_bytes()),
        ),
    );
    assert_eq!(
        out_grp.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert!(matches!(
        out_grp.actions.as_slice(),
        [ZnpAction::SendZdo {
            cluster_id: 0x0022,
            ..
        }]
    ));

    // Mode 0x03 (IEEE 64-bit, 23B)
    let mut tail_64 = Vec::with_capacity(9);
    tail_64.extend_from_slice(&DEV2_IEEE);
    tail_64.push(2);
    let out_ieee = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::UNBIND_REQ,
            build_unbind(0x03, &tail_64),
        ),
    );
    assert_eq!(
        out_ieee.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert!(matches!(
        out_ieee.actions.as_slice(),
        [ZnpAction::SendZdo {
            cluster_id: 0x0022,
            ..
        }]
    ));

    // Reserved / invalid modes
    for bad_mode in [0x00u8, 0x02, 0x04, 0x0F, 0xFE, 0xFF] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(
                MtSubsys::Zdo,
                zdo_cmd::UNBIND_REQ,
                build_unbind(bad_mode, &tail_64),
            ),
        );
        assert_ne!(
            out.responses[0].payload,
            vec![ZnpStatus::Success.as_u8()],
            "ZDO_UNBIND_REQ with reserved DstAddrMode {bad_mode:#04X} must be rejected"
        );
        assert!(out.actions.is_empty());
    }
}

#[test]
fn zdo_mgmt_permit_join_req_durations_0_254_255_and_addr_modes() {
    let mut server = new_server();
    let cases = [
        (0x02u8, 0x0000u16, 0u8, 0x00u8),
        (0x02, 0x1234, 254, 0x01),
        (0x0F, 0xFFFC, 255, 0x01),
        (0x0F, 0xFFFC, 0, 0x01),
    ];

    for (addr_mode, dst_addr, duration, tc_significance) in cases {
        let out = wire_dispatch(
            &mut server,
            ZdoMgmtPermitJoinReq {
                addr_mode,
                dst_addr,
                duration,
                tc_significance,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        // Zigbee 3.0 R23.1 §2.4.3.3.7.2: 0xFF ("forever") is intentionally clamped to 254 s.
        assert_eq!(
            out.actions,
            vec![ZnpAction::PermitJoin {
                addr_mode,
                dst_addr,
                duration: duration.min(254),
                tc_significance,
            }]
        );
    }

    // Truncated payload (<5 bytes) must fail
    let trunc = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MGMT_PERMIT_JOIN_REQ,
            vec![0x0F, 0xFC, 0xFF],
        ),
    );
    assert_ne!(trunc.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(trunc.actions.is_empty());
}

#[test]
fn zdo_mgmt_leave_req_flags_and_targets() {
    let mut server = new_server();

    // SWRA198 §3.12.1.20: DstAddr(2) + DeviceAddr(8) + RemoveChildren_Rejoin(1) = 11 bytes
    for flags in [0x00u8, 0x01, 0x02, 0x03] {
        let mut p = Vec::with_capacity(11);
        p.extend_from_slice(&0x3333u16.to_le_bytes());
        p.extend_from_slice(&DEV1_IEEE);
        p.push(flags);

        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LEAVE_REQ, p),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(matches!(
            out.actions.as_slice(),
            [ZnpAction::SendZdo {
                cluster_id: 0x0034,
                ..
            }]
        ));
    }

    // Truncated payload (10 bytes) must fail
    let trunc = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LEAVE_REQ, vec![0u8; 10]),
    );
    assert_ne!(trunc.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(trunc.actions.is_empty());
}

#[test]
fn zdo_mgmt_nwk_update_req_scan_and_channel_change() {
    let mut server = new_server();

    // SWRA198 §3.12.1.23: DstAddr(2) + DstAddrMode(1) + ChannelMask(4) + ScanDuration(1) + ScanCount(1) + NwkManagerAddr(2) = 11 bytes
    for (scan_dur, scan_cnt) in [(0x03u8, 1u8), (0xFE, 0), (0xFF, 0)] {
        let mut p = Vec::with_capacity(11);
        p.extend_from_slice(&0xFFFDu16.to_le_bytes());
        p.push(0x0F); // broadcast
        p.extend_from_slice(&(1u32 << 20).to_le_bytes());
        p.push(scan_dur);
        p.push(scan_cnt);
        p.extend_from_slice(&0x0000u16.to_le_bytes());

        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, p),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(matches!(
            out.actions.as_slice(),
            [ZnpAction::SendZdo {
                cluster_id: 0x0038,
                ..
            }]
        ));
    }

    // Truncated payload must fail
    let trunc = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, vec![0u8; 8]),
    );
    assert_ne!(trunc.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(trunc.actions.is_empty());
}

#[test]
fn zdo_local_coordinator_queries_node_active_simple_nwk_ieee() {
    let mut server = new_server();
    assert_eq!(register_ep(&mut server, 1), ZnpStatus::Success.as_u8());
    assert_eq!(register_ep(&mut server, 242), ZnpStatus::Success.as_u8());
    let _ = server.set_network_formed(0x1A62, COORD_IEEE, 15);

    // 1. ZDO_NODE_DESC_REQ for local coordinator 0x0000
    let mut p_node = Vec::new();
    p_node.extend_from_slice(&0x0000u16.to_le_bytes());
    p_node.extend_from_slice(&0x0000u16.to_le_bytes());
    let out_node = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::NODE_DESC_REQ, p_node),
    );
    assert_eq!(
        out_node.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert!(
        out_node
            .responses
            .iter()
            .any(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::NODE_DESC_RSP),
        "local NODE_DESC_REQ must produce local ZDO_NODE_DESC_RSP AREQ"
    );

    // 2. ZDO_ACTIVE_EP_REQ for local coordinator 0x0000
    let mut p_ep = Vec::new();
    p_ep.extend_from_slice(&0x0000u16.to_le_bytes());
    p_ep.extend_from_slice(&0x0000u16.to_le_bytes());
    let out_ep = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::ACTIVE_EP_REQ, p_ep),
    );
    assert_eq!(
        out_ep.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    let ep_rsp = out_ep
        .responses
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::ACTIVE_EP_RSP)
        .expect("local ACTIVE_EP_REQ must produce ZDO_ACTIVE_EP_RSP AREQ");
    // SrcAddr(2) + Status(1) + NwkAddr(2) + ActiveEPCount(1) + ActiveEPList(N)
    assert_eq!(ep_rsp.payload[2], ZnpStatus::Success.as_u8());
    let count = ep_rsp.payload[5] as usize;
    assert_eq!(count, 2);
    let eps = &ep_rsp.payload[6..6 + count];
    assert!(eps.contains(&1) && eps.contains(&242));

    // 3. ZDO_SIMPLE_DESC_REQ for local coordinator EP 1
    let mut p_sd = Vec::new();
    p_sd.extend_from_slice(&0x0000u16.to_le_bytes());
    p_sd.extend_from_slice(&0x0000u16.to_le_bytes());
    p_sd.push(1);
    let out_sd = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::SIMPLE_DESC_REQ, p_sd),
    );
    assert_eq!(
        out_sd.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    let sd_rsp = out_sd
        .responses
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::SIMPLE_DESC_RSP)
        .expect("local SIMPLE_DESC_REQ must produce ZDO_SIMPLE_DESC_RSP AREQ");
    assert_eq!(sd_rsp.payload[2], ZnpStatus::Success.as_u8());

    // 4. ZDO_NWK_ADDR_REQ for local coordinator IEEE -> ZnpServer defers to ZigbeeNcp via SendZdo
    let mut p_nwk = Vec::new();
    p_nwk.extend_from_slice(&COORD_IEEE);
    p_nwk.push(0x00); // single device response
    p_nwk.push(0x00); // start index
    let out_nwk = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::NWK_ADDR_REQ, p_nwk.clone()),
    );
    assert_eq!(
        out_nwk.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(
        out_nwk.actions,
        vec![ZnpAction::SendZdo {
            cluster_id: u16::from(zdo_cmd::NWK_ADDR_REQ),
            payload: p_nwk,
        }],
        "ZnpServer delegates NWK_ADDR_REQ to ZigbeeNcp via SendZdo"
    );

    // 5. ZDO_IEEE_ADDR_REQ for local coordinator 0x0000 -> ZnpServer defers to ZigbeeNcp via SendZdo
    let mut p_ieee = Vec::new();
    p_ieee.extend_from_slice(&0x0000u16.to_le_bytes());
    p_ieee.push(0x00);
    p_ieee.push(0x00);
    let out_ieee = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::IEEE_ADDR_REQ, p_ieee.clone()),
    );
    assert_eq!(
        out_ieee.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(
        out_ieee.actions,
        vec![ZnpAction::SendZdo {
            cluster_id: u16::from(zdo_cmd::IEEE_ADDR_REQ),
            payload: p_ieee,
        }],
        "ZnpServer delegates IEEE_ADDR_REQ to ZigbeeNcp via SendZdo"
    );
}

#[test]
fn zdo_remote_queries_emit_send_zdo_actions() {
    let mut server = new_server();
    let _ = server.set_network_formed(0x1A62, COORD_IEEE, 15);

    // Remote NODE_DESC_REQ (0x1234)
    let mut p = Vec::new();
    p.extend_from_slice(&0x1234u16.to_le_bytes());
    p.extend_from_slice(&0x1234u16.to_le_bytes());
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::NODE_DESC_REQ, p.clone()),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(matches!(
        out.actions.as_slice(),
        [ZnpAction::SendZdo {
            cluster_id: 0x0002,
            ..
        }]
    ));

    // Remote ACTIVE_EP_REQ (0x1234)
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::ACTIVE_EP_REQ, p.clone()),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(matches!(
        out.actions.as_slice(),
        [ZnpAction::SendZdo {
            cluster_id: 0x0005,
            ..
        }]
    ));

    // Remote SIMPLE_DESC_REQ (0x1234, EP 1)
    let mut p_sd = p.clone();
    p_sd.push(1);
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::SIMPLE_DESC_REQ, p_sd),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(matches!(
        out.actions.as_slice(),
        [ZnpAction::SendZdo {
            cluster_id: 0x0004,
            ..
        }]
    ));

    // Remote NWK_ADDR_REQ (unknown remote IEEE)
    let mut p_nwk = Vec::new();
    p_nwk.extend_from_slice(&DEV1_IEEE);
    p_nwk.push(0x00);
    p_nwk.push(0x00);
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::NWK_ADDR_REQ, p_nwk),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(matches!(
        out.actions.as_slice(),
        [ZnpAction::SendZdo {
            cluster_id: 0x0000,
            ..
        }]
    ));

    // Remote IEEE_ADDR_REQ (0x1234)
    let mut p_ieee = Vec::new();
    p_ieee.extend_from_slice(&0x1234u16.to_le_bytes());
    p_ieee.push(0x00);
    p_ieee.push(0x00);
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::IEEE_ADDR_REQ, p_ieee),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(matches!(
        out.actions.as_slice(),
        [ZnpAction::SendZdo {
            cluster_id: 0x0001,
            ..
        }]
    ));
}

#[test]
fn zdo_indications_update_assoc_and_leave_rejoin_semantics() {
    let mut server = new_server();

    let _ = server.build_zdo_tc_dev_ind(&ZdoTcDevInd {
        src_nwk_addr: 0x1111,
        ext_addr: DEV1_IEEE,
        parent_addr: 0x0000,
    });
    assert!(server.assoc_devices().contains(&0x1111));

    // Leave with rejoin=1 keeps device in assoc list or doesn't permanently purge
    let leave_rejoin = server.build_zdo_leave_ind(&ZdoLeaveInd {
        src_addr: 0x1111,
        ext_addr: DEV1_IEEE,
        request: 0,
        remove: 0,
        rejoin: 1,
    });
    assert_eq!(leave_rejoin.cmd1, zdo_cmd::LEAVE_IND);
    assert!(server.assoc_devices().contains(&0x1111));

    // Leave with rejoin=0 removes device from assoc list
    let leave_perm = server.build_zdo_leave_ind(&ZdoLeaveInd {
        src_addr: 0x1111,
        ext_addr: DEV1_IEEE,
        request: 0,
        remove: 0,
        rejoin: 0,
    });
    assert_eq!(leave_perm.cmd1, zdo_cmd::LEAVE_IND);
    assert!(!server.assoc_devices().contains(&0x1111));
}

// ===========================================================================
// SECTION 5: MT_UTIL, MT_APP_CNF, MT_SAPI, MT_GP (SWRA198 §3.10, §3.13, §3.14)
// ===========================================================================

#[test]
fn util_get_device_info_fields_and_assoc_list() {
    let mut server = new_server();
    let _ = server.set_network_formed(0x1A62, COORD_IEEE, 15);
    server.register_device_addr(DEV1_IEEE, 0x2001);
    server.register_device_addr(DEV2_IEEE, 0x2002);

    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::GET_DEVICE_INFO, vec![]),
    );
    assert_eq!(out.responses.len(), 1);
    let info = UtilGetDeviceInfoRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(info.status, ZnpStatus::Success.as_u8());
    assert_eq!(info.ieee_addr, COORD_IEEE);
    assert_eq!(info.short_addr, 0x0000);
    assert_eq!(info.device_state, ZdoDeviceState::ZbCoord.as_u8());
    assert_eq!(info.assoc_devices, vec![0x2001, 0x2002]);
}

#[test]
fn util_get_nv_info_reflects_nv_settings() {
    let mut server = new_server();
    let key = [0x42u8; 16];
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: key.to_vec(),
        }
        .to_frame(),
    );
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: 0x3456u16.to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    let _ = wire_dispatch(
        &mut server,
        AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 25,
        }
        .to_frame(),
    );

    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::GET_NV_INFO, vec![]),
    );
    assert_eq!(out.responses[0].payload.len(), 32);
    let nv_info = UtilGetNvInfoRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(nv_info.status, ZnpStatus::Success.as_u8());
    assert_eq!(nv_info.ieee_addr, COORD_IEEE);
    assert_eq!(nv_info.scan_channels, 1u32 << 25);
    assert_eq!(nv_info.pan_id, 0x3456);
    assert_eq!(nv_info.preconfig_key, key);
}

#[test]
fn util_addrmgr_ext_addr_lookup_found_missing_and_coord() {
    let mut server = new_server();
    server.register_device_addr(DEV1_IEEE, 0x7777);

    // Known device
    let out1 = wire_dispatch(
        &mut server,
        UtilAddrMgrExtAddrLookupReq {
            ext_addr: DEV1_IEEE,
        }
        .to_frame(),
    );
    assert_eq!(out1.responses[0].payload, 0x7777u16.to_le_bytes());

    // Coordinator IEEE -> 0x0000
    let out_coord = wire_dispatch(
        &mut server,
        UtilAddrMgrExtAddrLookupReq {
            ext_addr: COORD_IEEE,
        }
        .to_frame(),
    );
    assert_eq!(out_coord.responses[0].payload, 0x0000u16.to_le_bytes());

    // Unknown device -> 0xFFFE (INVALID_NODE_ADDR)
    let out_miss = wire_dispatch(
        &mut server,
        UtilAddrMgrExtAddrLookupReq {
            ext_addr: [0x99; 8],
        }
        .to_frame(),
    );
    assert_eq!(out_miss.responses[0].payload, 0xFFFEu16.to_le_bytes());
}

#[test]
fn util_assoc_find_device_indices_and_telemetry() {
    let mut server = new_server();
    server.register_device_addr(DEV1_IEEE, 0x3001);
    server.register_device_addr(DEV2_IEEE, 0x3002);
    server.set_assoc_node_relation(0x3001, 0x01); // Child RFD
    server.set_assoc_node_relation(0x3002, 0x04); // Sibling

    let telemetry = |short: u16| -> Option<AssocDeviceTelemetry> {
        if short == 0x3001 {
            Some(AssocDeviceTelemetry {
                rx_lqi: 185,
                tx_cost: 2,
                age: 3,
                in_key_seq_num: 1,
                in_frm_cntr: 12345,
                device_timeout: 256,
                timeout_counter: 128,
                keepalive_rcv: 1,
            })
        } else {
            None
        }
    };

    // Index 0 -> 0x3001 with telemetry
    let req0 = UtilAssocFindDeviceReq { number: 0 }.to_frame();
    let mut rsp0 = None;
    server.handle_frame_ref_with_lookups(
        req0.as_ref(),
        |r| rsp0 = Some(UtilAssocFindDeviceRsp::decode(r.payload).unwrap()),
        |_| panic!("unexpected action"),
        |_| None,
        telemetry,
    );
    let rsp0 = rsp0.unwrap();
    assert_eq!(rsp0.short_addr, 0x3001);
    assert_eq!(rsp0.node_relation, 0x01);
    assert_eq!(rsp0.rx_lqi, 185);
    assert_eq!(rsp0.tx_cost, 2);
    assert_eq!(rsp0.age, 3);
    assert_eq!(rsp0.in_frm_cntr, 12345);
    assert_eq!(rsp0.device_timeout, 256);
    assert_eq!(rsp0.timeout_counter, 128);
    assert_eq!(rsp0.keepalive_rcv, 1);

    // Index 1 -> 0x3002
    let out1 = wire_dispatch(&mut server, UtilAssocFindDeviceReq { number: 1 }.to_frame());
    let rsp1 = UtilAssocFindDeviceRsp::decode(&out1.responses[0].payload).unwrap();
    assert_eq!(rsp1.short_addr, 0x3002);
    assert_eq!(rsp1.node_relation, 0x04);

    // Index 2 (out of bounds) -> not_found sentinel (0xFFFF)
    let out2 = wire_dispatch(&mut server, UtilAssocFindDeviceReq { number: 2 }.to_frame());
    let rsp2 = UtilAssocFindDeviceRsp::decode(&out2.responses[0].payload).unwrap();
    assert_eq!(rsp2, UtilAssocFindDeviceRsp::not_found());
}

#[test]
fn util_assoc_get_with_address_ext_hit_ext_miss_nwk_fallback_and_both_miss() {
    let mut server = new_server();
    server.register_device_addr(DEV1_IEEE, 0x4001);

    let make_req = |ext: [u8; 8], nwk: u16| -> MtFrame {
        let mut p = Vec::with_capacity(10);
        p.extend_from_slice(&ext);
        p.extend_from_slice(&nwk.to_le_bytes());
        MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_GET_WITH_ADDRESS, p)
    };

    // 1. ExtAddr hit (with dummy nwkAddr = 0xFFFE)
    let out1 = wire_dispatch(&mut server, make_req(DEV1_IEEE, 0xFFFE));
    let rsp1 = UtilAssocFindDeviceRsp::decode(&out1.responses[0].payload).unwrap();
    assert_eq!(rsp1.short_addr, 0x4001);

    // 2. All-zero ExtAddr -> lookup by NwkAddr
    let out2 = wire_dispatch(&mut server, make_req([0u8; 8], 0x4001));
    let rsp2 = UtilAssocFindDeviceRsp::decode(&out2.responses[0].payload).unwrap();
    assert_eq!(rsp2.short_addr, 0x4001);

    // 3. Unknown non-zero ExtAddr -> strict IEEE lookup returns not_found (no nwkAddr fallback)
    let out3 = wire_dispatch(&mut server, make_req([0xEE; 8], 0x4001));
    let rsp3 = UtilAssocFindDeviceRsp::decode(&out3.responses[0].payload).unwrap();
    assert_eq!(
        rsp3,
        UtilAssocFindDeviceRsp::not_found(),
        "unknown non-zero extAddr must not fall back to nwkAddr lookup"
    );

    // 4. Both ExtAddr and NwkAddr unknown -> not_found sentinel
    let out4 = wire_dispatch(&mut server, make_req([0xEE; 8], 0x9999));
    let rsp4 = UtilAssocFindDeviceRsp::decode(&out4.responses[0].payload).unwrap();
    assert_eq!(rsp4, UtilAssocFindDeviceRsp::not_found());
}

#[test]
fn app_cnf_bdb_set_channel_primary_secondary_and_nv_failure() {
    // Normal primary & secondary channel updates
    let mut server = new_server();
    let out_pri = wire_dispatch(
        &mut server,
        AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 20,
        }
        .to_frame(),
    );
    assert_eq!(
        out_pri.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(server.channel(), 20);
    assert_eq!(server.primary_channel_mask(), 1u32 << 20);

    // Secondary channel does not overwrite primary channel
    let out_sec = wire_dispatch(
        &mut server,
        AppCnfBdbSetChannelReq {
            is_primary: false,
            channel_mask: 1u32 << 25,
        }
        .to_frame(),
    );
    assert_eq!(
        out_sec.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(server.channel(), 20);
    assert_eq!(server.primary_channel_mask(), 1u32 << 20);

    // NV write failure -> MUST return NvOperFailed (0x0A) and preserve old primary channel
    let mut faulty_server = ZnpServer::new(FaultyNvStore::new(), COORD_IEEE);
    let initial_ch = faulty_server.channel();
    let initial_mask = faulty_server.primary_channel_mask();
    faulty_server.nv_mut().fail_try_set = true;

    let out_fail = wire_dispatch(
        &mut faulty_server,
        AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 26,
        }
        .to_frame(),
    );
    assert_eq!(
        out_fail.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()],
        "APP_CNF_BDB_SET_CHANNEL must return NvOperFailed on NV write failure"
    );
    assert_eq!(faulty_server.channel(), initial_ch);
    assert_eq!(faulty_server.primary_channel_mask(), initial_mask);
}

#[test]
fn app_cnf_bdb_set_tc_require_key_exchange_default_and_toggle() {
    let mut server = new_server();

    // Secure-by-default (S2 HIGH-2): default must be true
    assert!(server.tc_require_key_exchange());

    // Enable -> true
    let out_on = wire_dispatch(
        &mut server,
        AppCnfBdbSetTcRequireKeyExchangeReq {
            require_key_exchange: true,
        }
        .to_frame(),
    );
    assert_eq!(
        out_on.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert!(server.tc_require_key_exchange());
    assert_eq!(
        out_on.actions,
        vec![ZnpAction::SetTcRequireKeyExchange(true)]
    );

    // Disable -> false
    let out_off = wire_dispatch(
        &mut server,
        AppCnfBdbSetTcRequireKeyExchangeReq {
            require_key_exchange: false,
        }
        .to_frame(),
    );
    assert_eq!(
        out_off.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert!(!server.tc_require_key_exchange());
    assert_eq!(
        out_off.actions,
        vec![ZnpAction::SetTcRequireKeyExchange(false)]
    );

    // Truncated payload (empty) must not return Success or emit action
    let out_trunc = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE,
            vec![],
        ),
    );
    assert_ne!(
        out_trunc.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert!(out_trunc.actions.is_empty());
}

fn zigbee_crc16(data: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0x8408;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[test]
fn app_cnf_bdb_add_installcode_formats_and_validation() {
    let mut server = new_server();

    // Format 0x01: 16-byte install code + 2-byte Zigbee CRC-16/X-25 (18 bytes)
    let raw_ic = [0x11u8; 16];
    let crc = zigbee_crc16(&raw_ic);
    let mut ic_18 = raw_ic.to_vec();
    ic_18.extend_from_slice(&crc.to_le_bytes());
    let out1 = wire_dispatch(
        &mut server,
        AppCnfBdbAddInstallCodeReq {
            install_code_format: 0x01,
            ieee_addr: DEV1_IEEE,
            install_code: ic_18.clone(),
        }
        .to_frame(),
    );
    assert_eq!(out1.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        out1.actions,
        vec![ZnpAction::AddInstallCode {
            format: 0x01,
            ieee_addr: DEV1_IEEE,
            code: ic_18.clone(),
        }]
    );

    // Format 0x01 with corrupted CRC -> InvalidParam (0x02) per SWRA198 §3.13.1.7
    let mut bad_crc_ic = ic_18;
    bad_crc_ic[17] ^= 0xFF;
    let out_bad_crc = wire_dispatch(
        &mut server,
        AppCnfBdbAddInstallCodeReq {
            install_code_format: 0x01,
            ieee_addr: DEV1_IEEE,
            install_code: bad_crc_ic,
        }
        .to_frame(),
    );
    assert_eq!(
        out_bad_crc.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()],
        "format 0x01 with bad CRC must return InvalidParam (0x02)"
    );
    assert!(out_bad_crc.actions.is_empty());

    // Format 0x02: 16-byte derived key
    let key_16 = vec![0x22u8; 16];
    let out2 = wire_dispatch(
        &mut server,
        AppCnfBdbAddInstallCodeReq {
            install_code_format: 0x02,
            ieee_addr: DEV2_IEEE,
            install_code: key_16.clone(),
        }
        .to_frame(),
    );
    assert_eq!(out2.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        out2.actions,
        vec![ZnpAction::AddInstallCode {
            format: 0x02,
            ieee_addr: DEV2_IEEE,
            code: key_16,
        }]
    );

    // Invalid format (0x00, 0x03) -> rejected per SWRA198 §3.13.1.7
    for bad_fmt in [0x00u8, 0x03, 0xFF] {
        let out_bad = wire_dispatch(
            &mut server,
            AppCnfBdbAddInstallCodeReq {
                install_code_format: bad_fmt,
                ieee_addr: DEV1_IEEE,
                install_code: vec![0x33; 16],
            }
            .to_frame(),
        );
        assert_ne!(
            out_bad.responses[0].payload,
            vec![ZnpStatus::Success.as_u8()],
            "unsupported install_code_format {bad_fmt:#04X} must be rejected"
        );
        assert!(out_bad.actions.is_empty());
    }

    // Wrong length for format 0x02 (15 bytes instead of 16) -> rejected
    let out_short = wire_dispatch(
        &mut server,
        AppCnfBdbAddInstallCodeReq {
            install_code_format: 0x02,
            ieee_addr: DEV1_IEEE,
            install_code: vec![0x44; 15],
        }
        .to_frame(),
    );
    assert_ne!(
        out_short.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()],
        "format 0x02 with 15 bytes must be rejected"
    );
    assert!(out_short.actions.is_empty());
}

#[test]
fn app_cnf_bdb_join_uses_install_code_key_and_start_commissioning() {
    let mut server = new_server();
    assert!(!server.join_uses_install_code_key());

    let out = wire_dispatch(
        &mut server,
        AppCnfBdbSetJoinUsesInstallCodeKeyReq {
            join_uses_install_code_key: true,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(server.join_uses_install_code_key());
    assert_eq!(
        out.actions,
        vec![ZnpAction::SetJoinUsesInstallCodeKey(true)]
    );

    // NETWORK_STEERING emits StartNetworkSteering
    let out_steer = wire_dispatch(
        &mut server,
        AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_STEERING,
        }
        .to_frame(),
    );
    assert_eq!(
        out_steer.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(out_steer.actions, vec![ZnpAction::StartNetworkSteering]);
}

#[test]
fn gp_data_req_returns_buffer_full_and_gp_data_ind_roundtrip() {
    let mut server = new_server();

    // Minimal valid GP_DATA_REQ (SWRA198 §3.14.1.1: 23-byte header + 0-byte ASDU)
    let mut gp_payload = vec![0u8; 23];
    gp_payload[0] = 0x01; // Action = TRUE (add GPDF to tx queue)
    gp_payload[1] = 0x05; // TxOptions
    gp_payload[2] = 0x00; // ApplicationID = SrcID
    gp_payload[3..7].copy_from_slice(&0x1234_5678u32.to_le_bytes());

    let req = MtFrame::sreq(MtSubsys::Gp, gp_cmd::DATA_REQ, gp_payload);
    let out = wire_dispatch(&mut server, req.clone());
    assert_eq!(out.responses.len(), 1);
    assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
    #[cfg(feature = "green-power")]
    {
        assert_eq!(out.responses[0].subsys, MtSubsys::Gp);
        assert_eq!(out.responses[0].cmd1, gp_cmd::DATA_REQ);
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::BufferFull.as_u8()],
            "MT_GP_DATA_REQ must return BufferFull (0x11)"
        );
    }
    #[cfg(not(feature = "green-power"))]
    {
        assert_eq!(out.responses[0].subsys, MtSubsys::RpcError);
        assert_eq!(
            out.responses[0].payload,
            vec![
                rpc_err::SUBSYSTEM_NOT_SUPPORTED,
                req.cmd0(),
                gp_cmd::DATA_REQ
            ]
        );
    }

    // GpDataIndRef encode/decode roundtrip
    let gpd_asdu = [0x01u8, 0x02, 0x03, 0x04];
    let ind = GpDataIndRef {
        status: 0x00,
        rssi: -45,
        link_quality: 220,
        seq_num: 7,
        src_addr_mode: 0x02,
        src_pan_id: 0xFFFF,
        src_addr: [0x34, 0x12, 0, 0, 0, 0, 0, 0],
        frame_type: 0x00,
        app_id: 0x00,
        gpdf_sec_lvl: 0x02,
        gpdf_key_type: 0x04,
        auto_commissioning: 0,
        rx_after_tx: 0,
        src_id: 0x1122_3344,
        endpoint: 0x00,
        gpd_sec_frame_counter: 0x0000_0042,
        gpd_cmd_id: 0x20,
        gpd_asdu: &gpd_asdu,
        mic: 0xDEAD_BEEF,
    };
    let frame = ind.to_frame();
    assert_eq!(frame.cmd_type, MtCmdType::Areq);
    assert_eq!(frame.subsys, MtSubsys::Gp);
    assert_eq!(frame.cmd1, gp_cmd::DATA_IND);
    let decoded = GpDataIndRef::decode(&frame.payload).unwrap();
    assert_eq!(decoded, ind);
}

#[test]
fn sapi_read_and_write_configuration_lifecycle_and_errors() {
    let mut server = new_server();

    // Write NV_PANID via ZB_WRITE_CONFIGURATION
    let w_pan = wire_dispatch(
        &mut server,
        SapiWriteConfigurationReq {
            config_id: NV_PANID as u8,
            value: 0xCAFEu16.to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(w_pan.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.pan_id(), 0xCAFE);

    // Read NV_PANID back via ZB_READ_CONFIGURATION
    let r_pan = wire_dispatch(
        &mut server,
        SapiReadConfigurationReq {
            config_id: NV_PANID as u8,
        }
        .to_frame(),
    );
    let rsp = SapiReadConfigurationRsp::decode(&r_pan.responses[0].payload).unwrap();
    assert_eq!(rsp.status, ZnpStatus::Success.as_u8());
    assert_eq!(rsp.config_id, NV_PANID as u8);
    assert_eq!(rsp.value, 0xCAFEu16.to_le_bytes());

    // Write NV_CHANLIST via ZB_WRITE_CONFIGURATION syncs channel
    let w_ch = wire_dispatch(
        &mut server,
        SapiWriteConfigurationReq {
            config_id: NV_CHANLIST as u8,
            value: (1u32 << 11).to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(w_ch.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.channel(), 11);

    // Reading uninitialized config ID returns non-zero status
    let r_miss = wire_dispatch(
        &mut server,
        SapiReadConfigurationReq { config_id: 0xFE }.to_frame(),
    );
    let rsp_miss = SapiReadConfigurationRsp::decode(&r_miss.responses[0].payload).unwrap();
    assert_ne!(rsp_miss.status, ZnpStatus::Success.as_u8());

    // Truncated ZB_READ_CONFIGURATION / ZB_WRITE_CONFIGURATION rejected
    let r_trunc = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sapi, sapi_cmd::READ_CONFIGURATION, vec![]),
    );
    assert_ne!(r_trunc.responses[0].payload[0], ZnpStatus::Success.as_u8());

    let w_trunc = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sapi, sapi_cmd::WRITE_CONFIGURATION, vec![0x83]),
    );
    assert_ne!(
        w_trunc.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
}

// ===========================================================================
// ADDITIONAL EDGE-OF-EDGE-CASE MATRIX TESTS
// ===========================================================================

#[test]
fn mt_frame_payload_all_0xfe_bytes_does_not_false_resync() {
    let payload = vec![SOF; 64];
    let frame = MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, payload);
    let wire = frame.try_encode().unwrap();
    let mut dec = MtFrameDecoder::new();
    let decoded = dec.feed(&wire);
    assert_eq!(decoded, vec![frame]);
    assert_eq!(dec.bad_fcs_count(), 0);
    assert_eq!(dec.resync_count(), 0);
}

#[test]
fn mt_frame_zero_len_all_valid_cmd_types_and_known_subsystems() {
    let subsys_list = [
        MtSubsys::RpcError,
        MtSubsys::Sys,
        MtSubsys::Mac,
        MtSubsys::Nwk,
        MtSubsys::Af,
        MtSubsys::Zdo,
        MtSubsys::Sapi,
        MtSubsys::Util,
        MtSubsys::AppCnf,
        MtSubsys::Gp,
    ];
    let types = [
        MtCmdType::Poll,
        MtCmdType::Sreq,
        MtCmdType::Areq,
        MtCmdType::Srsp,
    ];
    let mut dec = MtFrameDecoder::new();
    for &t in &types {
        for &s in &subsys_list {
            let f = MtFrame::new(t, s, 0x42, vec![]);
            let wire = f.try_encode().unwrap();
            assert_eq!(wire.len(), MIN_FRAME_LEN);
            let out = dec.feed(&wire);
            assert_eq!(out, vec![f]);
        }
    }
    assert_eq!(dec.bad_fcs_count(), 0);
}

#[test]
fn sys_nv_duplicate_create_returns_error_and_preserves_existing_data() {
    let mut server = new_server();
    let c1 = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 0x0080,
            length: 4,
        }
        .to_frame(),
    );
    assert_eq!(c1.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let w = wire_dispatch(
        &mut server,
        SysNvWriteReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 0x0080,
            offset: 0,
            value: vec![0xDE, 0xAD, 0xBE, 0xEF],
        }
        .to_frame(),
    );
    assert_eq!(w.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // Duplicate create on existing key must fail and NOT zero out existing data
    let c2 = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 0x0080,
            length: 4,
        }
        .to_frame(),
    );
    assert_ne!(
        c2.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()],
        "duplicate SYS_NV_CREATE on existing item must not return Success"
    );

    let r = wire_dispatch(
        &mut server,
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 0x0080,
            offset: 0,
            len: 4,
        }
        .to_frame(),
    );
    let rd = SysNvReadRsp::decode(&r.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd.value, vec![0xDE, 0xAD, 0xBE, 0xEF]);
}

#[test]
fn sys_nv_read_and_write_missing_item_fail() {
    let mut server = new_server();

    let r = wire_dispatch(
        &mut server,
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 0x9999,
            offset: 0,
            len: 4,
        }
        .to_frame(),
    );
    let rd = SysNvReadRsp::decode(&r.responses[0].payload).unwrap();
    assert_ne!(rd.status, ZnpStatus::Success.as_u8());

    let w = wire_dispatch(
        &mut server,
        SysNvWriteReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 0x9999,
            offset: 0,
            value: vec![1, 2, 3, 4],
        }
        .to_frame(),
    );
    assert_ne!(w.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
}

#[test]
fn af_data_request_ext_interpan_nonzero_pan_id_preserved() {
    let mut server = new_server();
    assert_eq!(register_ep(&mut server, 1), ZnpStatus::Success.as_u8());

    let out = wire_dispatch(
        &mut server,
        AfDataRequestExt {
            dst_addr_mode: 0x03,
            dst_addr: DEV1_IEEE,
            dst_endpoint: 0xFE,
            dst_pan_id: 0xFFFF, // Inter-PAN broadcast PAN ID
            src_endpoint: 1,
            cluster_id: 0x1000, // Touchlink
            trans_id: 5,
            options: 0x00,
            radius: 1,
            data: vec![0x11, 0x05, 0x00],
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    match &out.actions[0] {
        ZnpAction::SendAfData(req) => {
            assert_eq!(req.dst_pan_id, 0xFFFF);
            assert_eq!(req.dst_addr_mode, 0x03);
            assert_eq!(req.dst_addr, DEV1_IEEE);
            assert_eq!(req.cluster_id, 0x1000);
        }
        other => panic!("unexpected action: {other:?}"),
    }
}

#[test]
fn af_data_request_truncated_and_len_mismatch_rejected() {
    let mut server = new_server();
    assert_eq!(register_ep(&mut server, 1), ZnpStatus::Success.as_u8());

    // Truncated AF_DATA_REQUEST (only 5 bytes, min header is 10)
    let out_trunc = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Af,
            af_cmd::DATA_REQUEST,
            vec![0x34, 0x12, 1, 1, 6],
        ),
    );
    assert_ne!(
        out_trunc.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert!(out_trunc.actions.is_empty());

    // Length field claims 10 bytes, only 2 bytes provided
    let mut bad_len = vec![0x34, 0x12, 1, 1, 0x06, 0x00, 1, 0x30, 30, 10];
    bad_len.extend_from_slice(&[0xAA, 0xBB]);
    let out_bad = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, bad_len),
    );
    assert_ne!(
        out_bad.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert!(out_bad.actions.is_empty());
}

#[test]
fn zdo_ext_add_group_duplicate_returns_duplicate_entry_without_extra_slot() {
    let mut server = new_server();
    assert_eq!(register_ep(&mut server, 1), ZnpStatus::Success.as_u8());

    let out1 = wire_dispatch(
        &mut server,
        ZdoExtAddGroupReq {
            endpoint: 1,
            group_id: 0x0100,
            group_name: b"old".to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(out1.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // Per Z-Stack aps_AddGroup(), adding an existing (endpoint, group_id) returns ZApsDuplicateEntry (0xB8)
    let out2 = wire_dispatch(
        &mut server,
        ZdoExtAddGroupReq {
            endpoint: 1,
            group_id: 0x0100,
            group_name: b"new".to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(
        out2.responses[0].payload,
        vec![ZnpStatus::DuplicateEntry.as_u8()]
    );
    assert_eq!(server.groups().len(), 1);
}

#[test]
fn zdo_msg_cb_wildcard_0xffff_matches_any_cluster() {
    let mut server = new_server();
    let msg = ZdoMsgCbIncoming {
        src_addr: 0x1234,
        was_broadcast: 0,
        cluster_id: 0x8031,
        security_use: 0,
        seq_num: 1,
        mac_dst_addr: 0x0000,
        data: vec![0x00],
    };
    assert!(server.build_zdo_msg_cb_incoming(&msg).is_none());

    let reg = wire_dispatch(
        &mut server,
        ZdoMsgCbRegisterReq { cluster_id: 0xFFFF }.to_frame(),
    );
    assert_eq!(reg.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(server.has_zdo_callback(0x8031));
    assert!(server.has_zdo_callback(0x8005));
    assert!(server.build_zdo_msg_cb_incoming(&msg).is_some());
}

#[test]
fn zdo_local_simple_desc_req_unregistered_endpoint_returns_error_status() {
    let mut server = new_server();
    let _ = server.set_network_formed(0x1A62, COORD_IEEE, 15);

    let mut p = Vec::new();
    p.extend_from_slice(&0x0000u16.to_le_bytes());
    p.extend_from_slice(&0x0000u16.to_le_bytes());
    p.push(77); // unregistered EP
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::SIMPLE_DESC_REQ, p),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let sd_rsp = out
        .responses
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == zdo_cmd::SIMPLE_DESC_RSP)
        .expect("local SIMPLE_DESC_REQ for unregistered EP must emit ZDO_SIMPLE_DESC_RSP AREQ");
    assert_ne!(
        sd_rsp.payload[2],
        ZnpStatus::Success.as_u8(),
        "unregistered EP SimpleDescRsp must carry non-zero ZDO error status"
    );
}

#[test]
fn zdo_local_ieee_addr_req_extended_includes_assoc_devices() {
    let mut server = new_server();
    let _ = server.set_network_formed(0x1A62, COORD_IEEE, 15);
    server.register_device_addr(DEV1_IEEE, 0x2001);
    server.register_device_addr(DEV2_IEEE, 0x2002);

    // ReqType = 0x01 (Extended, include associated devices), StartIndex = 0
    // ZnpServer validates length and emits ZnpAction::SendZdo so ZigbeeNcp can answer using
    // the authoritative ZigbeeHost neighbor/child tables.
    let mut p = Vec::new();
    p.extend_from_slice(&0x0000u16.to_le_bytes());
    p.push(0x01);
    p.push(0x00);
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::IEEE_ADDR_REQ, p.clone()),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        out.actions,
        vec![ZnpAction::SendZdo {
            cluster_id: u16::from(zdo_cmd::IEEE_ADDR_REQ),
            payload: p,
        }]
    );
}

#[test]
fn util_get_device_info_max_assoc_capacity_118() {
    let mut server = new_server();
    // Register 125 devices; UTIL_GET_DEVICE_INFO payload max is 250B -> 118 devices max
    for i in 0u16..125 {
        let mut ieee = [0u8; 8];
        ieee[0..2].copy_from_slice(&(i + 1).to_le_bytes());
        server.register_device_addr(ieee, 0x1000 + i);
    }

    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::GET_DEVICE_INFO, vec![]),
    );
    assert!(
        out.responses[0].payload.len() <= MAX_PAYLOAD_LEN,
        "UTIL_GET_DEVICE_INFO must never exceed MAX_PAYLOAD_LEN (250)"
    );
    let info = UtilGetDeviceInfoRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(info.status, ZnpStatus::Success.as_u8());
    assert_eq!(
        info.assoc_devices.len(),
        zigbee_znp::server::MAX_ASSOC_DEVICES
    );
}

#[test]
fn util_led_control_valid_and_truncated() {
    let mut server = new_server();
    let out = wire_dispatch(
        &mut server,
        UtilLedControlReq { led_id: 1, mode: 1 }.to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let trunc = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::LED_CONTROL, vec![1]),
    );
    assert_ne!(trunc.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
}

#[test]
fn app_cnf_bdb_start_commissioning_modes_matrix() {
    let mut server = new_server();
    let _ = server.set_network_formed(0x1A62, COORD_IEEE, 15);

    for mode in [
        bdb_mode::INITIALIZATION,
        bdb_mode::TOUCHLINK,
        bdb_mode::NETWORK_STEERING,
        bdb_mode::NETWORK_FORMATION,
        bdb_mode::FINDING_AND_BINDING,
    ] {
        let out = wire_dispatch(
            &mut server,
            AppCnfBdbStartCommissioningReq { mode }.to_frame(),
        );
        assert_eq!(
            out.responses[0].cmd_type,
            MtCmdType::Srsp,
            "mode={mode:#04X} must emit SRSP"
        );
        assert_eq!(out.responses[0].subsys, MtSubsys::AppCnf);
        assert_eq!(out.responses[0].cmd1, app_cnf_cmd::BDB_START_COMMISSIONING);
    }
}

#[test]
fn gp_sec_rsp_and_gp_data_ind_truncated_decode() {
    let mut server = new_server();

    // GP_SEC_RSP SREQ returns SRSP
    let req = MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, vec![0u8; 32]);
    let out = wire_dispatch(&mut server, req.clone());
    assert_eq!(out.responses.len(), 1);
    assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
    #[cfg(feature = "green-power")]
    {
        assert_eq!(out.responses[0].subsys, MtSubsys::Gp);
        assert_eq!(out.responses[0].cmd1, gp_cmd::SEC_RSP);
    }
    #[cfg(not(feature = "green-power"))]
    {
        assert_eq!(out.responses[0].subsys, MtSubsys::RpcError);
        assert_eq!(
            out.responses[0].payload,
            vec![
                rpc_err::SUBSYSTEM_NOT_SUPPORTED,
                req.cmd0(),
                gp_cmd::SEC_RSP
            ]
        );
    }

    // Truncated GP_DATA_IND decode fails cleanly with CodecError::Truncated
    assert_eq!(GpDataIndRef::decode(&[0u8; 10]), Err(CodecError::Truncated));
}
