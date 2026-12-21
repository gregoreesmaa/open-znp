// SPDX-License-Identifier: MIT OR Apache-2.0

//! Round 10 regression tests for `zigbee-ncp` (Round 30 consolidated audit fixes `II7-1`, `II7-3`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    encrypt_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType, GpSecurityLevel,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, SysOsalNvWriteReq, NV_PANID, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_3000_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const TEST_NWK_KEY: [u8; 16] = [
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40,
];
const INDIV_GP_KEY: [u8; 16] = [
    0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0,
];

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_znp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp(&ncp.drain_znp_tx())
}

fn wrap_spinel_rx_psdu(psdu: &[u8]) -> Vec<u8> {
    let mut out = [0u8; MAX_PSDU_LEN + 16];
    let n = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        },
        &mut out,
    )
    .unwrap();
    out[..n].to_vec()
}

fn wrap_gp_mac_spinel(gp_nwk: &[u8], seq: u8) -> Vec<u8> {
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
        seq_num: Some(seq),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: gp_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    wrap_spinel_rx_psdu(&psdu[..len])
}

fn form_test_network() -> ZigbeeNcp<InMemoryNvStore> {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x30; 32]));
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame(),
        1_000,
    );
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        2_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame(),
        3_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        4_000,
    );
    ncp.tick(5_000);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    ncp
}

fn build_gp_sec_rsp_frame(
    src_id: u32,
    sec_level: u8,
    sec_key_type: u8,
    key: &[u8; 16],
    gpd_sec_fc: u32,
) -> MtFrame {
    let mut payload = Vec::with_capacity(38);
    payload.push(0x00); // status = SUCCESS
    payload.push(0x01); // dGPStubHandle
    payload.push(0x00); // app_id = SrcId
    payload.extend_from_slice(&src_id.to_le_bytes());
    payload.extend_from_slice(&[0u8; 8]); // ieee
    payload.push(0x00); // ep
    payload.push(sec_level);
    payload.push(sec_key_type);
    payload.extend_from_slice(key);
    payload.extend_from_slice(&gpd_sec_fc.to_le_bytes());
    MtFrame {
        cmd_type: MtCmdType::Sreq,
        subsys: MtSubsys::Gp,
        cmd1: 0x02, // GP_SEC_RSP
        payload,
    }
}

fn build_gp_pairing_af_data_req(
    src_id: u32,
    sec_level: u8,
    sec_key_type: u8,
    fc: Option<u32>,
    key: Option<&[u8; 16]>,
) -> MtFrame {
    // ZCL GP Pairing (cmd 0x01) on EP 242 / cluster 0x0021.
    let mut opts: u32 = 0;
    opts |= 1 << 3; // AddSink = 1
    opts |= u32::from(sec_level & 0x03) << 9;
    opts |= u32::from(sec_key_type & 0x07) << 11;
    if fc.is_some() {
        opts |= 1 << 14;
    }
    if key.is_some() {
        opts |= 1 << 15;
    }
    let mut zcl = Vec::new();
    zcl.push(0x09); // cluster-specific, server-to-client
    zcl.push(0x01); // TSN
    zcl.push(0x01); // GP Pairing cmd_id
    zcl.extend_from_slice(&opts.to_le_bytes()[..3]);
    zcl.extend_from_slice(&src_id.to_le_bytes());
    // comm_mode = 0 -> SinkIEEE(8) + SinkNwkAddress(2)
    zcl.extend_from_slice(&COORD_IEEE.to_le_bytes());
    zcl.extend_from_slice(&0x0000u16.to_le_bytes());
    zcl.push(0x02); // DeviceID
    if let Some(fc_val) = fc {
        zcl.extend_from_slice(&fc_val.to_le_bytes());
    }
    if let Some(k) = key {
        zcl.extend_from_slice(k);
    }

    // AF_DATA_REQUEST: DstAddr(2) DstEp(1) SrcEp(1) ClusterId(2) TransId(1) Options(1) Radius(1) Len(1) Data(N)
    let mut payload = Vec::with_capacity(10 + zcl.len());
    payload.extend_from_slice(&0xFFFDu16.to_le_bytes());
    payload.push(242);
    payload.push(242);
    payload.extend_from_slice(&0x0021u16.to_le_bytes());
    payload.push(1);
    payload.push(0);
    payload.push(30);
    payload.push(zcl.len() as u8);
    payload.extend_from_slice(&zcl);
    MtFrame {
        cmd_type: MtCmdType::Sreq,
        subsys: MtSubsys::Af,
        cmd1: af_cmd::DATA_REQUEST,
        payload,
    }
}

fn send_encrypted_gpdf(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    src_id: u32,
    security_key_bit: bool,
    fc: u32,
    key: &[u8; 16],
    seq: u8,
    now_us: u64,
) -> bool {
    let gp = GpFrame {
        frame_type: GpFrameType::Data,
        ext_nwk_fcf_present: true,
        nwk_fcf: 0,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: security_key_bit,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        auto_commissioning: false,
        src_id: Some(src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(fc),
        command_id: 0x20, // Toggle
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_buf = [0u8; 64];
    let gp_len = encrypt_gp_frame_into(&gp, key, &mut gp_buf).unwrap();
    let spinel = wrap_gp_mac_spinel(&gp_buf[..gp_len], seq);
    let _ = ncp.feed_spinel_frame(&spinel, now_us);
    let znp_out = decode_znp(&ncp.drain_znp_tx());
    znp_out.iter().any(|f| {
        f.cmd_type == MtCmdType::Areq && f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG
    })
}

// =========================================================================
// II7-1: Individual -> Shared NWK-key reconfiguration without explicit key bytes
// clears stale individual key & pinned replay entry (both GP Pairing & GP_SEC_RSP).
// =========================================================================

#[test]
fn ii7_1_gp_individual_to_shared_nwk_reconfig_clears_key_and_pinned_replay() {
    let mut ncp = form_test_network();
    let src_id_a = 0x0102_0304u32;
    let src_id_b = 0x0506_0708u32;

    // 1. Provision individual key (sec_key_type = 4) for both GPDs and accept FC = 50 (pins replay).
    let _ = send_znp(
        &mut ncp,
        &build_gp_sec_rsp_frame(src_id_a, 3, 4, &INDIV_GP_KEY, u32::MAX),
        10_000,
    );
    let _ = send_znp(
        &mut ncp,
        &build_gp_sec_rsp_frame(src_id_b, 3, 4, &INDIV_GP_KEY, u32::MAX),
        11_000,
    );
    assert!(send_encrypted_gpdf(
        &mut ncp,
        src_id_a,
        true,
        50,
        &INDIV_GP_KEY,
        1,
        20_000
    ));
    assert!(send_encrypted_gpdf(
        &mut ncp,
        src_id_b,
        true,
        50,
        &INDIV_GP_KEY,
        2,
        21_000
    ));

    // 2a. Reconfigure `src_id_a` to Shared NWK key (sec_key_type = 1) via GP Pairing with
    // `key_present = false` AND `fc_present = false`.
    let _ = send_znp(
        &mut ncp,
        &build_gp_pairing_af_data_req(src_id_a, 3, 1, None, None),
        30_000,
    );
    // 2b. Reconfigure `src_id_b` to Shared NWK key (sec_key_type = 1) via GP_SEC_RSP with
    // all-zero key bytes (`!has_key`).
    let _ = send_znp(
        &mut ncp,
        &build_gp_sec_rsp_frame(src_id_b, 3, 1, &[0u8; 16], u32::MAX),
        31_000,
    );

    // 3. Both GPDs now transmit with the shared Zigbee NWK key (`security_key = false`) at FC = 10 (< old 50).
    // Both MUST decrypt and be delivered as AF_INCOMING_MSG!
    assert!(
        send_encrypted_gpdf(&mut ncp, src_id_a, false, 10, &TEST_NWK_KEY, 3, 40_000),
        "II7-1: GP Pairing shared-NWK reconfig without key/fc bytes must clear stale individual key & pinned replay"
    );
    assert!(
        send_encrypted_gpdf(&mut ncp, src_id_b, false, 10, &TEST_NWK_KEY, 4, 41_000),
        "II7-1: GP_SEC_RSP shared-NWK reconfig without key bytes must clear stale individual key & pinned replay"
    );
}

// =========================================================================
// II7-3: Legacy `sec_key_type == 0` must derive `is_individual` from key bytes
// vs `network_key`, NOT from the untrusted wire bit `gp.security_key`.
// =========================================================================

#[test]
fn ii7_3_gp_rx_legacy_key_type_zero_uses_key_not_wire_security_key_bit() {
    let mut ncp = form_test_network();
    let src_id_indiv = 0x0A0B_0C0Du32;

    // Provision an individual key stored with legacy `sec_key_type = 0` (distinct from TEST_NWK_KEY).
    let _ = send_znp(
        &mut ncp,
        &build_gp_sec_rsp_frame(src_id_indiv, 3, 0, &INDIV_GP_KEY, u32::MAX),
        10_000,
    );

    // Receive a valid GPDF encrypted with INDIV_GP_KEY at FC = 100, but with wire bit
    // `security_key = false`! Before II7-3, `verified_for_replay` was `Some(false)`, failing to
    // pin the replay entry as individual!
    assert!(send_encrypted_gpdf(
        &mut ncp,
        src_id_indiv,
        false,
        100,
        &INDIV_GP_KEY,
        1,
        20_000
    ));

    // Now try to overwrite/advance the replay counter via a shared-key GP Pairing seed
    // (`sec_key_type = 2` shared/group key, `fc = 5000`, no key bytes).
    // Because the replay entry MUST be pinned as `is_individual = true` (II7-3) and shared-key
    // seeds cannot mutate pinned individual entries (II7-2), FC = 101 with INDIV_GP_KEY MUST still succeed!
    let _ = send_znp(
        &mut ncp,
        &build_gp_pairing_af_data_req(src_id_indiv, 3, 2, Some(5000), None),
        30_000,
    );
    assert!(
        send_encrypted_gpdf(
            &mut ncp,
            src_id_indiv,
            false,
            101,
            &INDIV_GP_KEY,
            2,
            40_000
        ),
        "II7-3: legacy sec_key_type=0 individual key must pin replay entry even when wire gp.security_key==false"
    );
}
