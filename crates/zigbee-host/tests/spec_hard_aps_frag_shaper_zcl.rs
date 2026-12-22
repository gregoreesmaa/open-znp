// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hard Specification Compliance & Differential Fuzzing Suite 5:
//! 1. APS Fragmentation + APS Security + Replay FC Interleaving Matrix
//!    (`05-3474-23` §2.2.8.4.5.4, §2.2.8.4.2, §4.4.1.2)
//! 2. Two-Gear 9 s BTT ↔ `StormShaper` Differential `SimulatedBulbBank` Equivalence Oracle
//!    (`05-3474-23` §3.6.6, `07-5123-08` §2.4.1.1 / §3.6 / §3.8 / §3.10 / §5.2)
//! 3. ZCL Foundation Differential Fuzzer
//!    (`07-5123-08` §2.4–§2.6 Table 2-11)

#![cfg(all(
    feature = "radio-spinel",
    feature = "multipan-shaper",
    feature = "green-power",
    feature = "touchlink",
    feature = "zcl-attr-parse",
    feature = "tables-256"
))]
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps::{ApsExtendedHeader, ZCL_ATTR_ON_OFF};
use zigbee_host::aps_zcl::{
    build_zcl_on_off, parse_zcl_read_attributes_response, parse_zcl_report_attributes,
    scan_zcl_read_attr_rsp_on_off, scan_zcl_report_on_off, ZCL_CMD_COLOR_MOVE_TO_HUE,
    ZCL_CMD_COLOR_MOVE_TO_SATURATION, ZCL_CMD_READ_ATTRIBUTES_RESPONSE, ZCL_CMD_REPORT_ATTRIBUTES,
    ZCL_STATUS_SUCCESS, ZCL_TYPE_BITMAP16, ZCL_TYPE_BITMAP32, ZCL_TYPE_BITMAP8, ZCL_TYPE_BOOL,
    ZCL_TYPE_CHAR_STRING, ZCL_TYPE_DATA16, ZCL_TYPE_DATA32, ZCL_TYPE_DATA8, ZCL_TYPE_ENUM16,
    ZCL_TYPE_ENUM8, ZCL_TYPE_IEEE_ADDR, ZCL_TYPE_INT16, ZCL_TYPE_INT24, ZCL_TYPE_INT32,
    ZCL_TYPE_INT64, ZCL_TYPE_INT8, ZCL_TYPE_OCTET_STRING, ZCL_TYPE_SINGLE_FLOAT, ZCL_TYPE_UINT16,
    ZCL_TYPE_UINT24, ZCL_TYPE_UINT32, ZCL_TYPE_UINT40, ZCL_TYPE_UINT48, ZCL_TYPE_UINT56,
    ZCL_TYPE_UINT64, ZCL_TYPE_UINT8,
};
use zigbee_host::{
    build_link_status_cmd, build_mtorr_cmd, build_zigbee_nonce, decrypt_nwk_frame,
    encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType, ApsHeader, ApsZclError, BroadcastTx,
    CoalescedZclCmd, DeviceSnapshotEntry, HostError, HostEvent, LinkStatusEntry, NwkAuxSecHeader,
    NwkFrameControl, NwkHeader, OnOffCmd, ScheduledTx, StormShaper, StormShaperConfig, UnicastTx,
    ZclDirection, ZclFrameType, ZclHeader, ZclValue, ZigbeeHost, ZigbeeHostConfig, ZigbeeKeyType,
    APS_DUP_TTL_US, BTT_MAX_ACTIVE, BTT_WINDOW_US, CLUSTER_COLOR_CONTROL, CLUSTER_GROUPS,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, MAC_CMD_DATA_REQUEST, NWK_BROADCAST_ROUTERS, PROFILE_HA,
    PROFILE_ZDO, ZCL_CMD_COLOR_MOVE_TO_COLOR, ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
    ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION, ZCL_CMD_LEVEL_MOVE_TO_LEVEL,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, ZDO_ACTIVE_EP_REQ,
};

// ============================================================================
// Shared deterministic PRNG (SplitMix64)
// ============================================================================

#[derive(Clone, Debug)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn next_u16(&mut self) -> u16 {
        self.next_u64() as u16
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }
}

// ============================================================================
// AREA 1: APS Fragmentation + APS Security + Replay FC Interleaving Matrix
// ============================================================================

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const APS_FRAG_TTL_US: u64 = 8_000_000;

#[derive(Clone, Debug)]
struct FragPeer {
    short_addr: u16,
    ieee_addr: u64,
    link_key: Option<[u8; 16]>,
    nwk_fc: u32,
    aps_fc: u32,
    is_sleepy_child: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DecodedFragAck {
    dst_addr: u16,
    aps_counter: u8,
    block_number: u8,
    ack_bitfield: u8,
    cluster_id: Option<u16>,
    src_ep: Option<u8>,
    dst_ep: Option<u8>,
}

struct MultiPeerFragChannel {
    host: ZigbeeHost,
    peers: Vec<FragPeer>,
    mac_seq: u8,
}

impl MultiPeerFragChannel {
    fn new(peers: Vec<FragPeer>, max_ed_children: u8) -> Self {
        let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
        cfg.max_end_device_children = max_ed_children;
        let mut host = ZigbeeHost::new(cfg);

        let mut snap = host.export_snapshot();
        for p in &peers {
            snap.devices.push(DeviceSnapshotEntry {
                ieee_addr: p.ieee_addr,
                short_addr: p.short_addr,
                incoming_nwk_fc: 0,
                incoming_aps_fc: 0,
                link_key: p.link_key,
                has_nwk_fc: false,
                has_aps_fc: false,
                is_end_device: p.is_sleepy_child,
                rx_on_when_idle: !p.is_sleepy_child,
                end_device_timeout_idx: if p.is_sleepy_child { Some(3) } else { None },
            });
        }
        host.restore_snapshot(&snap);

        Self {
            host,
            peers,
            mac_seq: 1,
        }
    }

    fn next_mac_seq(&mut self) -> u8 {
        let s = self.mac_seq;
        self.mac_seq = self.mac_seq.wrapping_add(1);
        s
    }

    fn wrap_psdu_in_spinel(psdu: &[u8]) -> Vec<u8> {
        let mut sp_buf = [0u8; MAX_PSDU_LEN + 32];
        let sp_len = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: psdu,
            },
            &mut sp_buf,
        )
        .expect("Spinel frame encodes");
        sp_buf[..sp_len].to_vec()
    }

    fn build_nwk_spinel(
        &mut self,
        src_short: u16,
        src_ieee: u64,
        dst_short: u16,
        nwk_fc: u32,
        aps_bytes: &[u8],
    ) -> Vec<u8> {
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: dst_short,
            src_addr: src_short,
            radius: 10,
            seq_num: (nwk_fc & 0xFF) as u8,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
        let enc_nwk =
            encrypt_nwk_frame(&nwk_hdr, &aux, aps_bytes, &TEST_NWK_KEY).expect("NWK encrypt");

        let mac_dst = if dst_short >= 0xFFF8 {
            0xFFFF
        } else {
            COORD_SHORT
        };
        let seq = self.next_mac_seq();
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(
            &FrameBuilder {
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
                seq_num: Some(seq),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(mac_dst),
                src_pan_id: None,
                src_addr: Addr::Short(src_short),
                aux_security: None,
                header_ies: &[],
                payload: &enc_nwk,
            },
            &mut psdu,
        )
        .expect("MAC frame builds");
        Self::wrap_psdu_in_spinel(&psdu[..psdu_len])
    }

    #[allow(clippy::too_many_arguments)]
    fn build_frag_aps_bytes(
        &self,
        peer_idx: usize,
        profile_id: u16,
        cluster_id: u16,
        dst_ep: u8,
        src_ep: u8,
        aps_counter: u8,
        delivery_mode: ApsDeliveryMode,
        ack_request: bool,
        encrypted: bool,
        aps_fc: u32,
        fragmentation: u8,
        block_field: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let aps_hdr = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode,
            ack_format: false,
            security: encrypted,
            ack_request,
            extended_header: true,
            dst_endpoint: if delivery_mode == ApsDeliveryMode::Group {
                None
            } else {
                Some(dst_ep)
            },
            group_id: if delivery_mode == ApsDeliveryMode::Group {
                Some(0x1001)
            } else {
                None
            },
            cluster_id: Some(cluster_id),
            profile_id: Some(profile_id),
            src_endpoint: Some(src_ep),
            aps_counter,
            ext_hdr: Some(ApsExtendedHeader {
                fragmentation,
                block_number: Some(block_field),
                ack_bitfield: None,
            }),
        };
        let hdr_bytes = aps_hdr.encode();
        if !encrypted {
            let mut out = hdr_bytes;
            out.extend_from_slice(payload);
            return out;
        }
        let peer = &self.peers[peer_idx];
        let key = peer.link_key.expect("encrypted peer must have link_key");
        let aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::DataKey,
            extended_nonce: true,
            sec_ctrl_upper: 0,
            frame_counter: aps_fc,
            source_ieee: Some(peer.ieee_addr),
            key_seq_num: None,
        };
        let mut aad = Vec::with_capacity(hdr_bytes.len() + aux.encoded_len());
        aad.extend_from_slice(&hdr_bytes);
        aad.extend_from_slice(&aux.encode_crypto());
        let mut ct = payload.to_vec();
        let nonce = build_zigbee_nonce(peer.ieee_addr, aps_fc, aux.sec_ctrl_crypto());
        let mut mic = [0u8; 4];
        ccm_star_encrypt(
            &key,
            &nonce,
            &aad,
            &mut ct,
            SecurityLevel::EncMic32,
            &mut mic,
        )
        .expect("APS CCM* encrypt");
        let mut out = hdr_bytes;
        out.extend_from_slice(&aux.encode_wire());
        out.extend_from_slice(&ct);
        out.extend_from_slice(&mic);
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn send_frag(
        &mut self,
        peer_idx: usize,
        profile_id: u16,
        cluster_id: u16,
        dst_ep: u8,
        src_ep: u8,
        aps_counter: u8,
        encrypted: bool,
        aps_fc_override: Option<u32>,
        fragmentation: u8,
        block_field: u8,
        payload: &[u8],
        now_us: u64,
    ) -> Result<HostEvent, HostError> {
        let aps_fc = if let Some(fc) = aps_fc_override {
            fc
        } else {
            self.peers[peer_idx].aps_fc += 1;
            self.peers[peer_idx].aps_fc
        };
        self.peers[peer_idx].nwk_fc += 1;
        let nwk_fc = self.peers[peer_idx].nwk_fc;
        let src_short = self.peers[peer_idx].short_addr;
        let src_ieee = self.peers[peer_idx].ieee_addr;

        let aps_bytes = self.build_frag_aps_bytes(
            peer_idx,
            profile_id,
            cluster_id,
            dst_ep,
            src_ep,
            aps_counter,
            ApsDeliveryMode::Unicast,
            true,
            encrypted,
            aps_fc,
            fragmentation,
            block_field,
            payload,
        );
        let spinel = self.build_nwk_spinel(src_short, src_ieee, COORD_SHORT, nwk_fc, &aps_bytes);
        self.host.handle_spinel_rx(&spinel, now_us)
    }

    fn send_mac_data_poll(&mut self, peer_idx: usize, now_us: u64) -> Result<HostEvent, HostError> {
        let src_short = self.peers[peer_idx].short_addr;
        let seq = self.next_mac_seq();
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(
            &FrameBuilder {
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
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(COORD_SHORT),
                src_pan_id: None,
                src_addr: Addr::Short(src_short),
                aux_security: None,
                header_ies: &[],
                payload: &[MAC_CMD_DATA_REQUEST],
            },
            &mut psdu,
        )
        .expect("MAC Data Request builds");
        let spinel = Self::wrap_psdu_in_spinel(&psdu[..psdu_len]);
        self.host.handle_spinel_rx(&spinel, now_us)
    }

    fn drain_frag_acks(&mut self, now_us: u64) -> Vec<DecodedFragAck> {
        let frames = self.host.tick(now_us);
        let mut acks = Vec::new();
        for raw in frames {
            let sp = decode_spinel_frame(&raw).expect("valid Spinel TX");
            if sp.prop != Some(SpinelProp::StreamRaw) {
                continue;
            }
            let mac = parse_frame(sp.payload).expect("valid MAC TX");
            if mac.prefix.fcf.frame_type != FrameType::Data {
                continue;
            }
            let Ok(nwk) = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)) else {
                continue;
            };
            let Ok((aps, _)) = ApsHeader::parse(&nwk.payload) else {
                continue;
            };
            if aps.frame_type == ApsFrameType::Ack && aps.extended_header {
                if let Some(eh) = aps.ext_hdr {
                    if let (Some(blk), Some(bf)) = (eh.block_number, eh.ack_bitfield) {
                        acks.push(DecodedFragAck {
                            dst_addr: nwk.header.dst_addr,
                            aps_counter: aps.aps_counter,
                            block_number: blk,
                            ack_bitfield: bf,
                            cluster_id: aps.cluster_id,
                            src_ep: aps.src_endpoint,
                            dst_ep: aps.dst_endpoint,
                        });
                    }
                }
            }
        }
        acks
    }
}

fn make_tclk(seed: u8) -> [u8; 16] {
    let mut k = [0u8; 16];
    for (i, b) in k.iter_mut().enumerate() {
        *b = seed
            .wrapping_mul(17)
            .wrapping_add((i as u8).wrapping_mul(31));
    }
    k
}

#[test]
fn aps_frag_multi_peer_interleaved_encrypted_and_unencrypted_exact_once_with_loss_dup_ooo() {
    let peers = vec![
        FragPeer {
            short_addr: 0x2001,
            ieee_addr: 0x0015_8D00_0001_0001,
            link_key: Some(make_tclk(1)),
            nwk_fc: 10,
            aps_fc: 100,
            is_sleepy_child: false,
        },
        FragPeer {
            short_addr: 0x2002,
            ieee_addr: 0x0015_8D00_0001_0002,
            link_key: Some(make_tclk(2)),
            nwk_fc: 20,
            aps_fc: 200,
            is_sleepy_child: false,
        },
        FragPeer {
            short_addr: 0x2003,
            ieee_addr: 0x0015_8D00_0001_0003,
            link_key: None,
            nwk_fc: 30,
            aps_fc: 0,
            is_sleepy_child: false,
        },
        FragPeer {
            short_addr: 0x2004,
            ieee_addr: 0x0015_8D00_0001_0004,
            link_key: None,
            nwk_fc: 40,
            aps_fc: 0,
            is_sleepy_child: false,
        },
    ];
    let mut ch = MultiPeerFragChannel::new(peers, 0);
    let mut now_us = 1_000_000u64;

    // Construct 4 distinct multi-block payloads:
    // Peer 0 (encrypted, 3 blocks, HA cluster 0xFC01 custom ZCL)
    let p0_b0 = vec![0x11, 0x01, 0xA0, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16];
    let p0_b1 = vec![0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29];
    let p0_b2 = vec![0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36];
    let mut p0_expected = Vec::new();
    p0_expected.extend_from_slice(&p0_b0);
    p0_expected.extend_from_slice(&p0_b1);
    p0_expected.extend_from_slice(&p0_b2);

    // Peer 1 (encrypted, 4 blocks, HA cluster 0xFC02)
    let p1_blocks: [Vec<u8>; 4] = [
        vec![0x11, 0x02, 0xB0, 0x01, 0x02, 0x03, 0x04, 0x05],
        vec![0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D],
        vec![0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15],
        vec![0x16, 0x17, 0x18, 0x19],
    ];
    let p1_expected: Vec<u8> = p1_blocks.iter().flatten().copied().collect();

    // Peer 2 (unencrypted, 3 blocks, HA cluster 0xFC03)
    let p2_blocks: [Vec<u8>; 3] = [
        vec![0x11, 0x03, 0xC0, 0xAA, 0xBB, 0xCC],
        vec![0xDD, 0xEE, 0xFF, 0x11, 0x22, 0x33],
        vec![0x44, 0x55, 0x66, 0x77],
    ];
    let p2_expected: Vec<u8> = p2_blocks.iter().flatten().copied().collect();

    // Peer 3 (unencrypted, 2 blocks, ZDO Active_EP_req to coordinator 0x0000)
    // Active_EP_req payload is [zdo_seq(1), nwk_addr_le(2)] = [0x55, 0x00, 0x00]
    let p3_b0 = vec![0x55, 0x00];
    let p3_b1 = vec![0x00];

    // --- Round 1: All 4 peers send block 0 interleaved ---
    assert_eq!(
        ch.send_frag(0, PROFILE_HA, 0xFC01, 1, 1, 0x10, true, None, 1, 3, &p0_b0, now_us)
            .unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x2001,
            aps_counter: 0x10,
            block_number: 0,
            total_blocks: 3,
        }
    );
    let p0_b0_fc = ch.peers[0].aps_fc;
    now_us += 5_000;

    assert_eq!(
        ch.send_frag(
            2,
            PROFILE_HA,
            0xFC03,
            1,
            1,
            0x30,
            false,
            None,
            1,
            3,
            &p2_blocks[0],
            now_us
        )
        .unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x2003,
            aps_counter: 0x30,
            block_number: 0,
            total_blocks: 3,
        }
    );
    now_us += 5_000;

    assert_eq!(
        ch.send_frag(
            1,
            PROFILE_HA,
            0xFC02,
            1,
            1,
            0x20,
            true,
            None,
            1,
            4,
            &p1_blocks[0],
            now_us
        )
        .unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x2002,
            aps_counter: 0x20,
            block_number: 0,
            total_blocks: 4,
        }
    );
    now_us += 5_000;

    assert_eq!(
        ch.send_frag(
            3,
            PROFILE_ZDO,
            ZDO_ACTIVE_EP_REQ,
            0,
            0,
            0x40,
            false,
            None,
            1,
            2,
            &p3_b0,
            now_us
        )
        .unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x2004,
            aps_counter: 0x40,
            block_number: 0,
            total_blocks: 2,
        }
    );
    let acks = ch.drain_frag_acks(now_us);
    assert_eq!(acks.len(), 4);
    for a in &acks {
        assert_eq!(a.block_number, 0);
        assert_eq!(a.ack_bitfield, 0x01);
    }

    // --- Perturbation A: Out-of-order block 2 for Peer 0 (expecting block 1) ---
    // Per apscWindowSize=1 (§2.2.8.4.5.4): drop WITHOUT ACK!
    now_us += 10_000;
    assert_eq!(
        ch.send_frag(0, PROFILE_HA, 0xFC01, 1, 1, 0x10, true, None, 2, 2, &p0_b2, now_us)
            .unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert!(
        ch.drain_frag_acks(now_us).is_empty(),
        "out-of-window block MUST NOT emit an ACK"
    );

    // --- Perturbation B: Encrypted retry of Peer 0 block 0 with strictly lower FC ---
    // Note: peer 0's incoming_aps_fc was advanced by the OOO block (which decrypted cleanly),
    // so p0_b0_fc < incoming_aps_fc -> MUST be rejected with ReplayDetected!
    now_us += 10_000;
    assert_eq!(
        ch.send_frag(
            0,
            PROFILE_HA,
            0xFC01,
            1,
            1,
            0x10,
            true,
            Some(p0_b0_fc),
            1,
            3,
            &p0_b0,
            now_us
        ),
        Err(HostError::ApsZcl(ApsZclError::ReplayDetected))
    );
    assert!(ch.drain_frag_acks(now_us).is_empty());

    // --- Perturbation C: Peer 1 sends block 1, then ACK is lost -> Peer 1 retries block 1
    //     with EQUAL aps_fc == incoming_aps_fc -> MUST return DuplicateApsFrame + re-ACK 0xFF! ---
    now_us += 10_000;
    assert_eq!(
        ch.send_frag(
            1,
            PROFILE_HA,
            0xFC02,
            1,
            1,
            0x20,
            true,
            None,
            2,
            1,
            &p1_blocks[1],
            now_us
        )
        .unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x2002,
            aps_counter: 0x20,
            block_number: 1,
            total_blocks: 4,
        }
    );
    let p1_b1_fc = ch.peers[1].aps_fc;
    let acks = ch.drain_frag_acks(now_us);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].block_number, 1);
    assert_eq!(acks[0].ack_bitfield, 0x01);

    // Simulated ACK loss -> equal-FC encrypted retry of block 1!
    now_us += 50_000;
    assert_eq!(
        ch.send_frag(
            1,
            PROFILE_HA,
            0xFC02,
            1,
            1,
            0x20,
            true,
            Some(p1_b1_fc),
            2,
            1,
            &p1_blocks[1],
            now_us
        )
        .unwrap(),
        HostEvent::DuplicateApsFrame {
            src_addr: 0x2002,
            aps_counter: 0x20,
        }
    );
    let acks = ch.drain_frag_acks(now_us);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].dst_addr, 0x2002);
    assert_eq!(acks[0].block_number, 1);
    assert_eq!(acks[0].ack_bitfield, 0x01);

    // --- Perturbation D: Unencrypted duplicate retransmit of Peer 2 block 0 ---
    now_us += 10_000;
    assert_eq!(
        ch.send_frag(
            2,
            PROFILE_HA,
            0xFC03,
            1,
            1,
            0x30,
            false,
            None,
            1,
            3,
            &p2_blocks[0],
            now_us
        )
        .unwrap(),
        HostEvent::DuplicateApsFrame {
            src_addr: 0x2003,
            aps_counter: 0x30,
        }
    );
    let acks = ch.drain_frag_acks(now_us);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].dst_addr, 0x2003);
    assert_eq!(acks[0].block_number, 0);
    assert_eq!(acks[0].ack_bitfield, 0x01);

    // --- Complete all 4 transactions interleaved ---
    now_us += 20_000;
    // Peer 0 block 1
    assert_eq!(
        ch.send_frag(0, PROFILE_HA, 0xFC01, 1, 1, 0x10, true, None, 2, 1, &p0_b1, now_us)
            .unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x2001,
            aps_counter: 0x10,
            block_number: 1,
            total_blocks: 3,
        }
    );
    // Peer 3 block 1 -> completes ZDO Active_EP_req!
    let ev3 = ch
        .send_frag(
            3,
            PROFILE_ZDO,
            ZDO_ACTIVE_EP_REQ,
            0,
            0,
            0x40,
            false,
            None,
            2,
            1,
            &p3_b1,
            now_us,
        )
        .unwrap();
    assert!(
        matches!(
            ev3,
            HostEvent::ZdoRequestReplied {
                src_addr: 0x2004,
                cluster_id: ZDO_ACTIVE_EP_REQ,
                tsn: 0x55,
            }
        ),
        "expected ZDO Active_EP_req reply after reassembly, got {ev3:?}"
    );
    let _ = ch.drain_frag_acks(now_us);

    // Peer 2 blocks 1 & 2 -> completes exact reassembled payload!
    now_us += 20_000;
    assert_eq!(
        ch.send_frag(
            2,
            PROFILE_HA,
            0xFC03,
            1,
            1,
            0x30,
            false,
            None,
            2,
            1,
            &p2_blocks[1],
            now_us
        )
        .unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x2003,
            aps_counter: 0x30,
            block_number: 1,
            total_blocks: 3,
        }
    );
    let ev2 = ch
        .send_frag(
            2,
            PROFILE_HA,
            0xFC03,
            1,
            1,
            0x30,
            false,
            None,
            2,
            2,
            &p2_blocks[2],
            now_us,
        )
        .unwrap();
    assert_eq!(
        ev2,
        HostEvent::ZclFrame {
            src_addr: 0x2003,
            src_ep: 1,
            cluster_id: 0xFC03,
            payload: p2_expected.clone(),
        }
    );
    let acks = ch.drain_frag_acks(now_us);
    assert_eq!(acks.len(), 2);
    assert_eq!(acks[1].block_number, 2);
    assert_eq!(acks[1].ack_bitfield, 0x01);

    // Peer 0 block 2 -> completes exact reassembled payload!
    now_us += 20_000;
    let ev0 = ch
        .send_frag(
            0, PROFILE_HA, 0xFC01, 1, 1, 0x10, true, None, 2, 2, &p0_b2, now_us,
        )
        .unwrap();
    let p0_b2_fc = ch.peers[0].aps_fc;
    assert_eq!(
        ev0,
        HostEvent::ZclFrame {
            src_addr: 0x2001,
            src_ep: 1,
            cluster_id: 0xFC01,
            payload: p0_expected.clone(),
        }
    );
    let acks = ch.drain_frag_acks(now_us);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].block_number, 2);
    assert_eq!(acks[0].ack_bitfield, 0x01);

    // Peer 1 blocks 2 & 3 -> completes exact reassembled payload!
    now_us += 20_000;
    assert_eq!(
        ch.send_frag(
            1,
            PROFILE_HA,
            0xFC02,
            1,
            1,
            0x20,
            true,
            None,
            2,
            2,
            &p1_blocks[2],
            now_us
        )
        .unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x2002,
            aps_counter: 0x20,
            block_number: 2,
            total_blocks: 4,
        }
    );
    let ev1 = ch
        .send_frag(
            1,
            PROFILE_HA,
            0xFC02,
            1,
            1,
            0x20,
            true,
            None,
            2,
            3,
            &p1_blocks[3],
            now_us,
        )
        .unwrap();
    assert_eq!(
        ev1,
        HostEvent::ZclFrame {
            src_addr: 0x2002,
            src_ep: 1,
            cluster_id: 0xFC02,
            payload: p1_expected.clone(),
        }
    );
    let acks = ch.drain_frag_acks(now_us);
    assert_eq!(acks.len(), 2);
    assert_eq!(acks[1].block_number, 3);
    assert_eq!(acks[1].ack_bitfield, 0x01);

    // --- Post-completion retransmit of Peer 0 final block with EQUAL aps_fc within 8 s TTL ---
    // MUST suppress second delivery AND re-ACK with 0xFF!
    now_us += 100_000;
    assert_eq!(
        ch.send_frag(
            0,
            PROFILE_HA,
            0xFC01,
            1,
            1,
            0x10,
            true,
            Some(p0_b2_fc),
            2,
            2,
            &p0_b2,
            now_us
        )
        .unwrap(),
        HostEvent::DuplicateApsFrame {
            src_addr: 0x2001,
            aps_counter: 0x10,
        }
    );
    let acks = ch.drain_frag_acks(now_us);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].dst_addr, 0x2001);
    assert_eq!(acks[0].block_number, 2);
    assert_eq!(acks[0].ack_bitfield, 0x01);

    // --- Post-completion retransmit of unencrypted Peer 2 within 8 s TTL ---
    assert_eq!(
        ch.send_frag(
            2,
            PROFILE_HA,
            0xFC03,
            1,
            1,
            0x30,
            false,
            None,
            2,
            2,
            &p2_blocks[2],
            now_us
        )
        .unwrap(),
        HostEvent::DuplicateApsFrame {
            src_addr: 0x2003,
            aps_counter: 0x30,
        }
    );
    let acks = ch.drain_frag_acks(now_us);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].block_number, 2);
    assert_eq!(acks[0].ack_bitfield, 0x01);

    // --- Advance past 8 s APS_DUP_TTL_US -> same aps_counter 0x10 can be reused cleanly ---
    now_us += APS_DUP_TTL_US + 1;
    let fresh_b0 = vec![0x11, 0x09, 0xD0, 0x42];
    let fresh_b1 = vec![0x43, 0x44];
    assert_eq!(
        ch.send_frag(0, PROFILE_HA, 0xFC01, 1, 1, 0x10, true, None, 1, 2, &fresh_b0, now_us)
            .unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x2001,
            aps_counter: 0x10,
            block_number: 0,
            total_blocks: 2,
        }
    );
    let ev_fresh = ch
        .send_frag(
            0, PROFILE_HA, 0xFC01, 1, 1, 0x10, true, None, 2, 1, &fresh_b1, now_us,
        )
        .unwrap();
    assert_eq!(
        ev_fresh,
        HostEvent::ZclFrame {
            src_addr: 0x2001,
            src_ep: 1,
            cluster_id: 0xFC01,
            payload: vec![0x11, 0x09, 0xD0, 0x42, 0x43, 0x44],
        }
    );
}

#[test]
fn aps_frag_unauthenticated_flood_never_evicts_encrypted_frag_slots() {
    let mut peers = Vec::new();
    // 4 encrypted peers occupying all 4 APS_FRAG_MAX_SLOTS
    for i in 0..4u16 {
        peers.push(FragPeer {
            short_addr: 0x3001 + i,
            ieee_addr: 0x0015_8D00_0002_0001 + u64::from(i),
            link_key: Some(make_tclk(10 + i as u8)),
            nwk_fc: 1,
            aps_fc: 10,
            is_sleepy_child: false,
        });
    }
    // 10 unencrypted flood attackers
    for i in 0..10u16 {
        peers.push(FragPeer {
            short_addr: 0x4001 + i,
            ieee_addr: 0x0015_8D00_0003_0001 + u64::from(i),
            link_key: None,
            nwk_fc: 1,
            aps_fc: 0,
            is_sleepy_child: false,
        });
    }
    let mut ch = MultiPeerFragChannel::new(peers, 0);
    let mut now_us = 2_000_000u64;

    // Open all 4 encrypted frag slots (2-block transactions).
    for i in 0..4usize {
        let b0 = vec![0x11, i as u8, 0xE0, 0xA0 + i as u8];
        assert_eq!(
            ch.send_frag(
                i,
                PROFILE_HA,
                0xFC10,
                1,
                1,
                0x50 + i as u8,
                true,
                None,
                1,
                2,
                &b0,
                now_us
            )
            .unwrap(),
            HostEvent::ApsFragmentReceived {
                src_addr: 0x3001 + i as u16,
                aps_counter: 0x50 + i as u8,
                block_number: 0,
                total_blocks: 2,
            }
        );
        now_us += 1_000;
    }
    assert_eq!(ch.drain_frag_acks(now_us).len(), 4);

    // Flood 20 unauthenticated (`!security`) first-fragment frames from 10 unencrypted peers.
    for round in 0..2u8 {
        for attacker in 0..10usize {
            let peer_idx = 4 + attacker;
            let flood_payload = vec![0x11, round, 0xEE, attacker as u8];
            let ev = ch
                .send_frag(
                    peer_idx,
                    PROFILE_HA,
                    0xFC10,
                    1,
                    1,
                    0x80 + round * 16 + attacker as u8,
                    false,
                    None,
                    1,
                    3,
                    &flood_payload,
                    now_us,
                )
                .unwrap();
            assert_eq!(
                ev,
                HostEvent::IgnoredMacFrame(FrameType::Data),
                "unauthenticated frag flood must NEVER evict an encrypted frag slot"
            );
            now_us += 1_000;
        }
    }
    assert!(
        ch.drain_frag_acks(now_us).is_empty(),
        "rejected unauthenticated flood frames must not emit ACKs"
    );

    // Verify ALL 4 encrypted frag slots survived intact and reassemble exact payloads!
    for i in 0..4usize {
        let b1 = vec![0xB0 + i as u8, 0xC0 + i as u8];
        let ev = ch
            .send_frag(
                i,
                PROFILE_HA,
                0xFC10,
                1,
                1,
                0x50 + i as u8,
                true,
                None,
                2,
                1,
                &b1,
                now_us,
            )
            .unwrap();
        assert_eq!(
            ev,
            HostEvent::ZclFrame {
                src_addr: 0x3001 + i as u16,
                src_ep: 1,
                cluster_id: 0xFC10,
                payload: vec![
                    0x11,
                    i as u8,
                    0xE0,
                    0xA0 + i as u8,
                    0xB0 + i as u8,
                    0xC0 + i as u8
                ],
            }
        );
        now_us += 1_000;
    }
    assert_eq!(ch.drain_frag_acks(now_us).len(), 4);
}

#[test]
fn aps_frag_single_block_total_blocks_1_under_aps_security_and_invalid_headers() {
    let peers = vec![FragPeer {
        short_addr: 0x5001,
        ieee_addr: 0x0015_8D00_0004_0001,
        link_key: Some(make_tclk(42)),
        nwk_fc: 1,
        aps_fc: 50,
        is_sleepy_child: false,
    }];
    let mut ch = MultiPeerFragChannel::new(peers, 0);
    let mut now_us = 3_000_000u64;

    let payload = vec![0x11, 0x77, 0x01, 0xDE, 0xAD, 0xBE, 0xEF];
    let ev = ch
        .send_frag(
            0, PROFILE_HA, 0xFC20, 1, 1, 0x61, true, None, 1, 1, // total_blocks == 1
            &payload, now_us,
        )
        .unwrap();
    let fc_used = ch.peers[0].aps_fc;
    assert_eq!(
        ev,
        HostEvent::ZclFrame {
            src_addr: 0x5001,
            src_ep: 1,
            cluster_id: 0xFC20,
            payload: payload.clone(),
        }
    );
    let acks = ch.drain_frag_acks(now_us);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].aps_counter, 0x61);
    assert_eq!(acks[0].block_number, 0);
    assert_eq!(acks[0].ack_bitfield, 0x01);

    // Retransmit with EQUAL aps_fc == incoming_aps_fc -> DuplicateApsFrame + re-ACK (0, 0xFF).
    now_us += 50_000;
    assert_eq!(
        ch.send_frag(
            0,
            PROFILE_HA,
            0xFC20,
            1,
            1,
            0x61,
            true,
            Some(fc_used),
            1,
            1,
            &payload,
            now_us
        )
        .unwrap(),
        HostEvent::DuplicateApsFrame {
            src_addr: 0x5001,
            aps_counter: 0x61,
        }
    );
    let acks = ch.drain_frag_acks(now_us);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].block_number, 0);
    assert_eq!(acks[0].ack_bitfield, 0x01);

    // Invalid fragmented headers MUST be rejected:
    // 1. total_blocks == 0
    now_us += 10_000;
    assert_eq!(
        ch.send_frag(0, PROFILE_HA, 0xFC20, 1, 1, 0x62, true, None, 1, 0, &payload, now_us),
        Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
    );
    // 2. total_blocks == 9 (> APS_FRAG_MAX_BLOCKS = 8)
    assert_eq!(
        ch.send_frag(0, PROFILE_HA, 0xFC20, 1, 1, 0x63, true, None, 1, 9, &payload, now_us),
        Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
    );
    // 3. subsequent fragment with block_idx == 0
    assert_eq!(
        ch.send_frag(0, PROFILE_HA, 0xFC20, 1, 1, 0x64, true, None, 2, 0, &payload, now_us),
        Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
    );
    // 4. ack_request == false on fragmented frame
    ch.peers[0].nwk_fc += 1;
    let nwk_fc = ch.peers[0].nwk_fc;
    let aps_no_ack = ch.build_frag_aps_bytes(
        0,
        PROFILE_HA,
        0xFC20,
        1,
        1,
        0x65,
        ApsDeliveryMode::Unicast,
        false,
        false,
        0,
        1,
        2,
        &payload,
    );
    let sp = ch.build_nwk_spinel(
        ch.peers[0].short_addr,
        ch.peers[0].ieee_addr,
        COORD_SHORT,
        nwk_fc,
        &aps_no_ack,
    );
    assert_eq!(
        ch.host.handle_spinel_rx(&sp, now_us),
        Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
    );
    // 5. broadcast destination on fragmented frame
    ch.peers[0].nwk_fc += 1;
    let nwk_fc = ch.peers[0].nwk_fc;
    let aps_bcast = ch.build_frag_aps_bytes(
        0,
        PROFILE_HA,
        0xFC20,
        1,
        1,
        0x66,
        ApsDeliveryMode::Broadcast,
        true,
        false,
        0,
        1,
        2,
        &payload,
    );
    let sp_bcast = ch.build_nwk_spinel(
        ch.peers[0].short_addr,
        ch.peers[0].ieee_addr,
        0xFFFD,
        nwk_fc,
        &aps_bcast,
    );
    assert_eq!(
        ch.host.handle_spinel_rx(&sp_bcast, now_us),
        Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
    );
}

#[test]
fn aps_frag_sleepy_child_acks_routed_to_indirect_tx_not_immediate_tx() {
    let peers = vec![FragPeer {
        short_addr: 0x6001,
        ieee_addr: 0x0015_8D00_0005_0001,
        link_key: Some(make_tclk(99)),
        nwk_fc: 1,
        aps_fc: 10,
        is_sleepy_child: true,
    }];
    let mut ch = MultiPeerFragChannel::new(peers, 4);
    let mut now_us = 4_000_000u64;

    assert!(
        ch.host.is_sleepy_reply_target(0x6001, now_us),
        "sleepy direct child must be recognized as sleepy reply target"
    );

    let b0 = vec![0x11, 0x01, 0xF0, 0x01, 0x02, 0x03];
    let b1 = vec![0x04, 0x05, 0x06];

    // Block 0 arrives from sleepy child -> ACK MUST go to indirect_tx, NOT immediate_tx!
    assert_eq!(
        ch.send_frag(0, PROFILE_HA, 0xFC30, 1, 1, 0x70, true, None, 1, 2, &b0, now_us)
            .unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x6001,
            aps_counter: 0x70,
            block_number: 0,
            total_blocks: 2,
        }
    );
    assert!(
        ch.drain_frag_acks(now_us).is_empty(),
        "sleepy child frag ACK MUST NOT be emitted immediately before MAC Data Request poll"
    );

    // Child wakes up and polls via MAC Data Request (0x04) -> ACK released!
    now_us += 200_000;
    assert_eq!(
        ch.send_mac_data_poll(0, now_us).unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: 0x0015_8D00_0005_0001,
            frame_sent: true,
        }
    );
    let acks = ch.drain_frag_acks(now_us);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].dst_addr, 0x6001);
    assert_eq!(acks[0].aps_counter, 0x70);
    assert_eq!(acks[0].block_number, 0);
    assert_eq!(acks[0].ack_bitfield, 0x01);

    // Block 1 arrives -> reassembled payload delivered, ACK queued in indirect_tx!
    now_us += 50_000;
    let ev = ch
        .send_frag(
            0, PROFILE_HA, 0xFC30, 1, 1, 0x70, true, None, 2, 1, &b1, now_us,
        )
        .unwrap();
    assert_eq!(
        ev,
        HostEvent::ZclFrame {
            src_addr: 0x6001,
            src_ep: 1,
            cluster_id: 0xFC30,
            payload: vec![0x11, 0x01, 0xF0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
        }
    );
    assert!(
        ch.drain_frag_acks(now_us).is_empty(),
        "final block ACK for sleepy child must wait in indirect_tx"
    );
    now_us += 200_000;
    assert_eq!(
        ch.send_mac_data_poll(0, now_us).unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: 0x0015_8D00_0005_0001,
            frame_sent: true,
        }
    );
    let acks = ch.drain_frag_acks(now_us);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].block_number, 1);
    assert_eq!(acks[0].ack_bitfield, 0x01);
}

#[test]
fn aps_frag_timeout_and_overflow_zero_buffer_leakage_and_clean_reuse() {
    let mut peers = Vec::new();
    for i in 0..4u16 {
        peers.push(FragPeer {
            short_addr: 0x7001 + i,
            ieee_addr: 0x0015_8D00_0006_0001 + u64::from(i),
            link_key: Some(make_tclk(50 + i as u8)),
            nwk_fc: 1,
            aps_fc: 10,
            is_sleepy_child: false,
        });
    }
    let mut ch = MultiPeerFragChannel::new(peers, 0);
    let mut now_us = 5_000_000u64;

    // 1. Overflow test: 4 blocks x 65 B = 260 B > APS_FRAG_MAX_PAYLOAD (230 B).
    // Note: 65 B fits inside a single 802.15.4 PSDU when unencrypted (MAC 11 + NWK 8 + Aux 14 + MIC 4 + APS 10 + 65 = 112 <= 127).
    let chunk65 = vec![0xABu8; 65];
    assert_eq!(
        ch.send_frag(0, PROFILE_HA, 0xFC40, 1, 1, 0x90, false, None, 1, 4, &chunk65, now_us)
            .unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x7001,
            aps_counter: 0x90,
            block_number: 0,
            total_blocks: 4,
        }
    );
    assert_eq!(
        ch.send_frag(0, PROFILE_HA, 0xFC40, 1, 1, 0x90, false, None, 2, 1, &chunk65, now_us)
            .unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x7001,
            aps_counter: 0x90,
            block_number: 1,
            total_blocks: 4,
        }
    );
    assert_eq!(
        ch.send_frag(0, PROFILE_HA, 0xFC40, 1, 1, 0x90, false, None, 2, 2, &chunk65, now_us)
            .unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x7001,
            aps_counter: 0x90,
            block_number: 2,
            total_blocks: 4,
        }
    );
    // 4th block pushes total to 260 > 230 -> BufferTooSmall AND slot cleared!
    assert_eq!(
        ch.send_frag(0, PROFILE_HA, 0xFC40, 1, 1, 0x90, false, None, 2, 3, &chunk65, now_us),
        Err(HostError::ApsZcl(ApsZclError::BufferTooSmall))
    );
    let _ = ch.drain_frag_acks(now_us);

    // 2. Fill all 4 slots with partial encrypted transactions, then expire across APS_FRAG_TTL_US.
    for i in 0..4usize {
        assert_eq!(
            ch.send_frag(
                i,
                PROFILE_HA,
                0xFC41,
                1,
                1,
                0xA0 + i as u8,
                true,
                None,
                1,
                3,
                &[0x11, i as u8, 0x01, 0x99],
                now_us
            )
            .unwrap(),
            HostEvent::ApsFragmentReceived {
                src_addr: 0x7001 + i as u16,
                aps_counter: 0xA0 + i as u8,
                block_number: 0,
                total_blocks: 3,
            }
        );
    }
    let _ = ch.drain_frag_acks(now_us);

    // Advance past APS_FRAG_TTL_US (8 s) -> stale slots expire.
    now_us += APS_FRAG_TTL_US + 1;
    assert_eq!(
        ch.send_frag(
            0,
            PROFILE_HA,
            0xFC41,
            1,
            1,
            0xA0,
            true,
            None,
            2,
            1,
            &[0x22, 0x33],
            now_us
        )
        .unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "expired frag slot must not accept late block 1"
    );

    // Immediately allocate 4 brand-new encrypted 2-block transactions and verify zero leakage!
    for i in 0..4usize {
        let b0 = vec![0x11, 0x50 + i as u8, 0x05, i as u8];
        let b1 = vec![0xD0 + i as u8, 0xE0 + i as u8];
        assert_eq!(
            ch.send_frag(
                i,
                PROFILE_HA,
                0xFC42,
                1,
                1,
                0xB0 + i as u8,
                true,
                None,
                1,
                2,
                &b0,
                now_us
            )
            .unwrap(),
            HostEvent::ApsFragmentReceived {
                src_addr: 0x7001 + i as u16,
                aps_counter: 0xB0 + i as u8,
                block_number: 0,
                total_blocks: 2,
            }
        );
        let ev = ch
            .send_frag(
                i,
                PROFILE_HA,
                0xFC42,
                1,
                1,
                0xB0 + i as u8,
                true,
                None,
                2,
                1,
                &b1,
                now_us,
            )
            .unwrap();
        assert_eq!(
            ev,
            HostEvent::ZclFrame {
                src_addr: 0x7001 + i as u16,
                src_ep: 1,
                cluster_id: 0xFC42,
                payload: vec![
                    0x11,
                    0x50 + i as u8,
                    0x05,
                    i as u8,
                    0xD0 + i as u8,
                    0xE0 + i as u8
                ],
            }
        );
    }
}

// ============================================================================
// AREA 2: Two-Gear 9 s BTT ↔ StormShaper Differential SimulatedBulbBank Oracle
// ============================================================================

const CLUSTER_SCENES: u16 = 0x0005;

#[derive(Clone, Debug, PartialEq, Eq)]
struct BulbState {
    on: bool,
    level: u8,
    hue: u8,
    sat: u8,
    xy: (u16, u16),
    ct: u16,
    color_mode: u8, // 0 = HS, 1 = XY, 2 = CT
    ep11_on: bool,
    ep11_level: u8,
    groups: BTreeSet<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActiveColor {
    Hs { hue: u8, sat: u8 },
    Xy(u16, u16),
    Ct(u16),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VisibleBulbState {
    on: bool,
    level: u8,
    color: ActiveColor,
    ep11_on: bool,
    ep11_level: u8,
    groups: BTreeSet<u16>,
}

impl BulbState {
    /// Physical/ZCL-observable bulb state: active chromaticity is selected by `color_mode`
    /// (`07-5123-08` §5.2.2.2), so superseded inactive-mode color attributes do not cause
    /// false mismatches when `ColorSubKind::Full` supersedes earlier queued color commands.
    fn visible_state(&self) -> VisibleBulbState {
        let color = match self.color_mode {
            0 => ActiveColor::Hs {
                hue: self.hue,
                sat: self.sat,
            },
            1 => ActiveColor::Xy(self.xy.0, self.xy.1),
            _ => ActiveColor::Ct(self.ct),
        };
        VisibleBulbState {
            on: self.on,
            level: self.level,
            color,
            ep11_on: self.ep11_on,
            ep11_level: self.ep11_level,
            groups: self.groups.clone(),
        }
    }
}

impl Default for BulbState {
    fn default() -> Self {
        Self {
            on: false,
            level: 128,
            hue: 0,
            sat: 0,
            xy: (0x5000, 0x5000),
            ct: 370,
            color_mode: 2,
            ep11_on: false,
            ep11_level: 128,
            groups: BTreeSet::new(),
        }
    }
}

/// Tag identifying a non-coalesceable command for exact-delivery & ordering verification.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NonCoalesceRecord {
    target_is_group: bool,
    target_id: u16,
    dst_ep: u8,
    cluster_id: u16,
    fcf: u8,
    tsn: u8,
    cmd_id: u8,
}

#[derive(Clone, Debug)]
struct SimulatedBulbBank {
    bulbs: BTreeMap<u16, BulbState>,
    non_coalesce_log: Vec<NonCoalesceRecord>,
}

impl SimulatedBulbBank {
    fn new(groups: &[(u16, &[u16])]) -> Self {
        let mut bulbs: BTreeMap<u16, BulbState> = BTreeMap::new();
        for &(gid, members) in groups {
            for &m in members {
                bulbs.entry(m).or_default().groups.insert(gid);
            }
        }
        Self {
            bulbs,
            non_coalesce_log: Vec::new(),
        }
    }

    fn apply_zcl_to_bulb(bulb: &mut BulbState, dst_ep: u8, cluster_id: u16, zcl: &[u8]) {
        if zcl.len() < 3 {
            return;
        }
        let fcf = zcl[0];
        let is_mfr = (fcf & 0x04) != 0;
        let is_cluster = (fcf & 0x03) == 0x01;
        if is_mfr || !is_cluster {
            return;
        }
        let cmd_id = zcl[2];
        let body = &zcl[3..];

        if dst_ep == 11 {
            match (cluster_id, cmd_id) {
                (CLUSTER_ON_OFF, 0x00 | 0x40) => bulb.ep11_on = false,
                (CLUSTER_ON_OFF, 0x01 | 0x42) => bulb.ep11_on = true,
                (CLUSTER_ON_OFF, 0x02) => bulb.ep11_on = !bulb.ep11_on,
                (CLUSTER_LEVEL_CONTROL, 0x00) if !body.is_empty() => bulb.ep11_level = body[0],
                (CLUSTER_LEVEL_CONTROL, 0x04) if !body.is_empty() => {
                    bulb.ep11_level = body[0];
                    bulb.ep11_on = body[0] > 0;
                }
                _ => {}
            }
            return;
        }

        match (cluster_id, cmd_id) {
            (CLUSTER_ON_OFF, 0x00 | 0x40) => bulb.on = false,
            (CLUSTER_ON_OFF, 0x01 | 0x41 | 0x42) => bulb.on = true,
            (CLUSTER_ON_OFF, 0x02) => bulb.on = !bulb.on,
            (CLUSTER_LEVEL_CONTROL, 0x00) if !body.is_empty() => {
                bulb.level = body[0];
            }
            (CLUSTER_LEVEL_CONTROL, 0x04) if !body.is_empty() => {
                bulb.level = body[0];
                bulb.on = body[0] > 0;
            }
            (CLUSTER_LEVEL_CONTROL, 0x02) if body.len() >= 2 => {
                if body[0] == 0 {
                    bulb.level = bulb.level.saturating_add(body[1]);
                } else {
                    bulb.level = bulb.level.saturating_sub(body[1]);
                }
            }
            (CLUSTER_LEVEL_CONTROL, 0x06) if body.len() >= 2 => {
                if body[0] == 0 {
                    bulb.level = bulb.level.saturating_add(body[1]);
                } else {
                    bulb.level = bulb.level.saturating_sub(body[1]);
                }
                bulb.on = bulb.level > 0;
            }
            (CLUSTER_COLOR_CONTROL, 0x00) if !body.is_empty() => {
                bulb.hue = body[0];
                bulb.color_mode = 0;
            }
            (CLUSTER_COLOR_CONTROL, 0x03) if !body.is_empty() => {
                bulb.sat = body[0];
                bulb.color_mode = 0;
            }
            (CLUSTER_COLOR_CONTROL, 0x06) if body.len() >= 2 => {
                bulb.hue = body[0];
                bulb.sat = body[1];
                bulb.color_mode = 0;
            }
            (CLUSTER_COLOR_CONTROL, 0x07) if body.len() >= 4 => {
                bulb.xy = (
                    u16::from_le_bytes([body[0], body[1]]),
                    u16::from_le_bytes([body[2], body[3]]),
                );
                bulb.color_mode = 1;
            }
            (CLUSTER_COLOR_CONTROL, 0x0A) if body.len() >= 2 => {
                bulb.ct = u16::from_le_bytes([body[0], body[1]]);
                bulb.color_mode = 2;
            }
            (CLUSTER_GROUPS, 0x00) if body.len() >= 2 => {
                let gid = u16::from_le_bytes([body[0], body[1]]);
                bulb.groups.insert(gid);
            }
            (CLUSTER_GROUPS, 0x03) if body.len() >= 2 => {
                let gid = u16::from_le_bytes([body[0], body[1]]);
                bulb.groups.remove(&gid);
            }
            (CLUSTER_GROUPS, 0x04) => {
                bulb.groups.clear();
            }
            _ => {}
        }
    }

    fn is_non_coalesceable(dst_ep: u8, cluster_id: u16, zcl: &[u8]) -> bool {
        if zcl.len() < 3 {
            return false;
        }
        let fcf = zcl[0];
        let is_mfr = (fcf & 0x04) != 0;
        let ddr = (fcf & 0x10) != 0;
        if is_mfr || !ddr || dst_ep == 11 {
            return true;
        }
        if (fcf & 0x03) != 0x01 {
            return true;
        }
        let cmd_id = zcl[2];
        match cluster_id {
            CLUSTER_GROUPS | CLUSTER_SCENES => true,
            CLUSTER_ON_OFF => matches!(cmd_id, 0x02 | 0x41 | 0x42),
            CLUSTER_LEVEL_CONTROL => matches!(cmd_id, 0x01 | 0x02 | 0x05 | 0x06),
            _ => false,
        }
    }

    fn record_if_non_coalesceable(
        &mut self,
        target_is_group: bool,
        target_id: u16,
        dst_ep: u8,
        cluster_id: u16,
        zcl: &[u8],
    ) {
        if !Self::is_non_coalesceable(dst_ep, cluster_id, zcl) {
            return;
        }
        let fcf = zcl[0];
        let is_mfr = (fcf & 0x04) != 0;
        let (tsn, cmd_id) = if is_mfr && zcl.len() >= 5 {
            (zcl[3], zcl[4])
        } else {
            (zcl[1], zcl[2])
        };
        self.non_coalesce_log.push(NonCoalesceRecord {
            target_is_group,
            target_id,
            dst_ep,
            cluster_id,
            fcf,
            tsn,
            cmd_id,
        });
    }

    fn apply_unicast(&mut self, dst_addr: u16, dst_ep: u8, cluster_id: u16, zcl: &[u8]) {
        self.record_if_non_coalesceable(false, dst_addr, dst_ep, cluster_id, zcl);
        if let Some(bulb) = self.bulbs.get_mut(&dst_addr) {
            Self::apply_zcl_to_bulb(bulb, dst_ep, cluster_id, zcl);
        }
    }

    fn apply_groupcast(&mut self, group_id: u16, cluster_id: u16, zcl: &[u8]) {
        self.record_if_non_coalesceable(true, group_id, 1, cluster_id, zcl);
        for bulb in self.bulbs.values_mut() {
            if bulb.groups.contains(&group_id) {
                Self::apply_zcl_to_bulb(bulb, 1, cluster_id, zcl);
            }
        }
    }

    fn apply_scheduled(&mut self, tx: &ScheduledTx) {
        match tx {
            ScheduledTx::GroupcastOnOff { group_id, on } => {
                let zcl = build_zcl_on_off(0, if *on { OnOffCmd::On } else { OnOffCmd::Off });
                self.apply_groupcast(*group_id, CLUSTER_ON_OFF, &zcl);
            }
            ScheduledTx::GroupcastZcl { group_id, cmd, .. } => {
                let mut zcl = ZclHeader::cluster_cmd(0, cmd.cmd_id).encode();
                zcl.extend_from_slice(cmd.payload_slice());
                self.apply_groupcast(*group_id, cmd.cluster_id, &zcl);
            }
            ScheduledTx::Unicast(u) => {
                self.apply_unicast(u.dst_addr, u.dst_ep, u.cluster_id, &u.payload);
            }
            ScheduledTx::Broadcast(b) => {
                if !b.is_nwk_command {
                    if let Ok((aps, aps_len)) = ApsHeader::parse(&b.payload) {
                        if aps.frame_type == ApsFrameType::Data
                            && aps.delivery_mode == ApsDeliveryMode::Group
                        {
                            if let (Some(gid), Some(cid)) = (aps.group_id, aps.cluster_id) {
                                self.apply_groupcast(gid, cid, &b.payload[aps_len..]);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn build_zcl_cluster_cmd(ddr: bool, tsn: u8, cmd_id: u8, body: &[u8]) -> Vec<u8> {
    let hdr = ZclHeader {
        frame_type: ZclFrameType::ClusterSpecific,
        manufacturer_code: None,
        direction: ZclDirection::ClientToServer,
        disable_default_response: ddr,
        tsn,
        cmd_id,
    };
    let mut out = hdr.encode();
    out.extend_from_slice(body);
    out
}

fn build_zcl_mfr_cmd(mfr_code: u16, ddr: bool, tsn: u8, cmd_id: u8, body: &[u8]) -> Vec<u8> {
    let hdr = ZclHeader {
        frame_type: ZclFrameType::ClusterSpecific,
        manufacturer_code: Some(mfr_code),
        direction: ZclDirection::ClientToServer,
        disable_default_response: ddr,
        tsn,
        cmd_id,
    };
    let mut out = hdr.encode();
    out.extend_from_slice(body);
    out
}

fn build_groupcast_bcast(group_id: u16, cluster_id: u16, aps_cnt: u8, zcl: &[u8]) -> BroadcastTx {
    let mut aps = ApsHeader::groupcast_ha(group_id, 1, cluster_id, aps_cnt).encode();
    aps.extend_from_slice(zcl);
    BroadcastTx {
        dst_addr: 0xFFFD,
        is_nwk_command: false,
        radius: 30,
        payload: aps,
    }
}

fn is_multihop_bcast_tx(tx: &ScheduledTx) -> bool {
    match tx {
        ScheduledTx::GroupcastOnOff { .. } | ScheduledTx::GroupcastZcl { .. } => true,
        ScheduledTx::Broadcast(b) => !(b.is_nwk_command && b.radius == 1),
        ScheduledTx::Unicast(_) => false,
    }
}

/// Step `shaper` strictly via `next_wakeup_us()` up to `until_us`, checking:
/// - `active_btt_count(t) <= 7` and independent 9 s sliding window count `<= 7`,
/// - no busy-spin at identical `now_us`,
/// - ACK all emitted unicasts immediately so retries don't distort state equivalence.
fn step_shaper_until(
    shaper: &mut StormShaper,
    shaper_bank: &mut SimulatedBulbBank,
    now_us: &mut u64,
    until_us: u64,
    btt_log: &mut Vec<u64>,
) {
    let mut same_ts_empty_ticks = 0u32;
    let mut last_tick_ts = u64::MAX;

    while let Some(wakeup) = shaper.next_wakeup_us(*now_us) {
        assert!(
            wakeup >= *now_us,
            "next_wakeup_us({now}) returned past timestamp {wakeup}",
            now = *now_us
        );
        if wakeup > until_us {
            break;
        }
        *now_us = wakeup;
        let emitted = shaper.tick(*now_us);
        if emitted.is_empty() {
            if last_tick_ts == *now_us {
                same_ts_empty_ticks += 1;
                assert!(
                    same_ts_empty_ticks <= 3,
                    "busy-spin detected in StormShaper::next_wakeup_us at t={now_us}"
                );
            } else {
                same_ts_empty_ticks = 1;
            }
        } else {
            same_ts_empty_ticks = 0;
        }
        last_tick_ts = *now_us;

        for tx in &emitted {
            if is_multihop_bcast_tx(tx) {
                btt_log.push(*now_us);
                let indep_active = btt_log
                    .iter()
                    .filter(|&&ts| now_us.saturating_sub(ts) < BTT_WINDOW_US)
                    .count();
                assert!(
                    indep_active <= BTT_MAX_ACTIVE,
                    "BTT window cap violated at t={now_us}: independent count {indep_active} > {BTT_MAX_ACTIVE}"
                );
            }
            assert!(
                shaper.active_btt_count(*now_us) <= BTT_MAX_ACTIVE,
                "active_btt_count({}) = {} > {BTT_MAX_ACTIVE}",
                *now_us,
                shaper.active_btt_count(*now_us)
            );
            shaper_bank.apply_scheduled(tx);
            if let ScheduledTx::Unicast(u) = tx {
                if u.ack_request {
                    let _ = shaper.on_aps_data_ack_at(
                        u.dst_addr,
                        u.aps_counter,
                        u.cluster_id,
                        u.dst_ep,
                        u.src_ep,
                        *now_us,
                    );
                }
            }
        }
    }
    *now_us = (*now_us).max(until_us);
}

#[test]
fn storm_shaper_differential_idempotent_600_cmd_stream_matches_bulb_bank_and_btt_cap() {
    const G1: u16 = 0x1001;
    const G2: u16 = 0x1002;
    const G1_BULBS: [u16; 4] = [0x2001, 0x2002, 0x2003, 0x2004];
    const G2_BULBS: [u16; 4] = [0x2011, 0x2012, 0x2013, 0x2014];
    let all_bulbs: Vec<u16> = G1_BULBS.iter().chain(G2_BULBS.iter()).copied().collect();

    let cfg = StormShaperConfig {
        max_broadcast_queue: 128,
        max_unicast_queue: 256,
        state_ttl_us: 0, // disable stale-cache dedup so reference model & shaper stay strictly equivalent
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);
    shaper.register_group(G1, G1_BULBS);
    shaper.register_group(G2, G2_BULBS);

    let mut ref_bank = SimulatedBulbBank::new(&[(G1, &G1_BULBS), (G2, &G2_BULBS)]);
    let mut shaper_bank = SimulatedBulbBank::new(&[(G1, &G1_BULBS), (G2, &G2_BULBS)]);
    let mut rng = SplitMix64::new(0x570A_54A9_ED01_2026);
    let mut now_us = 0u64;
    let mut btt_log = Vec::new();
    let mut tsn = 1u8;

    // 600 seeded random idempotent commands (On, MoveToLevel, MoveToLevelWithOnOff(>0),
    // MoveToHue, MoveToSaturation, MoveToHueAndSaturation, MoveToColor, MoveToColorTemp)
    // across unicasts, multi-bulb bursts, direct groupcasts, plus interleaved MTORR & LinkStatus.
    for step in 0..600usize {
        let dt = (rng.next_u64() % 45_000) + 1_000;
        let next_t = now_us + dt;
        step_shaper_until(
            &mut shaper,
            &mut shaper_bank,
            &mut now_us,
            next_t,
            &mut btt_log,
        );

        let kind = rng.next_usize(12);
        tsn = tsn.wrapping_add(1);
        match kind {
            0..=1 => {
                // Full-group On burst (coalesces into GroupcastOnOff)
                let (gid, members) = if rng.next_bool() {
                    (G1, &G1_BULBS[..])
                } else {
                    (G2, &G2_BULBS[..])
                };
                for &b in members {
                    assert!(shaper.enqueue_light_on_off(b, true, now_us));
                }
                let zcl = build_zcl_on_off(tsn, OnOffCmd::On);
                ref_bank.apply_groupcast(gid, CLUSTER_ON_OFF, &zcl);
            }
            2 => {
                // Single-bulb MoveToLevelWithOnOff (level > 0)
                let b = all_bulbs[rng.next_usize(all_bulbs.len())];
                let lvl = (rng.next_u8() % 254) + 1;
                let zcl = build_zcl_cluster_cmd(
                    true,
                    tsn,
                    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
                    &[lvl, 0x05, 0x00],
                );
                assert!(shaper.enqueue_unicast(
                    b,
                    1,
                    1,
                    CLUSTER_LEVEL_CONTROL,
                    PROFILE_HA,
                    zcl.clone()
                ));
                ref_bank.apply_unicast(b, 1, CLUSTER_LEVEL_CONTROL, &zcl);
            }
            3 => {
                // Direct groupcast MoveToLevelWithOnOff (level > 0, DDR=1)
                let gid = if rng.next_bool() { G1 } else { G2 };
                let lvl = (rng.next_u8() % 254) + 1;
                let zcl = build_zcl_cluster_cmd(
                    true,
                    tsn,
                    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
                    &[lvl, 0x0A, 0x00],
                );
                let cnt = shaper.alloc_aps_counter();
                assert!(shaper.enqueue_broadcast_at(
                    build_groupcast_bcast(gid, CLUSTER_LEVEL_CONTROL, cnt, &zcl),
                    now_us,
                ));
                ref_bank.apply_groupcast(gid, CLUSTER_LEVEL_CONTROL, &zcl);
            }
            4 => {
                // Direct groupcast MoveToLevel (without On/Off, DDR=1)
                let gid = if rng.next_bool() { G1 } else { G2 };
                let lvl = (rng.next_u8() % 254) + 1;
                let zcl = build_zcl_cluster_cmd(
                    true,
                    tsn,
                    ZCL_CMD_LEVEL_MOVE_TO_LEVEL,
                    &[lvl, 0x02, 0x00],
                );
                let cnt = shaper.alloc_aps_counter();
                assert!(shaper.enqueue_broadcast_at(
                    build_groupcast_bcast(gid, CLUSTER_LEVEL_CONTROL, cnt, &zcl),
                    now_us,
                ));
                ref_bank.apply_groupcast(gid, CLUSTER_LEVEL_CONTROL, &zcl);
            }
            5 => {
                // Direct groupcast MoveToHue (orthogonal axis)
                let gid = if rng.next_bool() { G1 } else { G2 };
                let hue = rng.next_u8();
                let zcl = build_zcl_cluster_cmd(
                    true,
                    tsn,
                    ZCL_CMD_COLOR_MOVE_TO_HUE,
                    &[hue, 0x00, 0x05, 0x00],
                );
                let cnt = shaper.alloc_aps_counter();
                assert!(shaper.enqueue_broadcast_at(
                    build_groupcast_bcast(gid, CLUSTER_COLOR_CONTROL, cnt, &zcl),
                    now_us,
                ));
                ref_bank.apply_groupcast(gid, CLUSTER_COLOR_CONTROL, &zcl);
            }
            6 => {
                // Direct groupcast MoveToSaturation (orthogonal axis)
                let gid = if rng.next_bool() { G1 } else { G2 };
                let sat = rng.next_u8();
                let zcl = build_zcl_cluster_cmd(
                    true,
                    tsn,
                    ZCL_CMD_COLOR_MOVE_TO_SATURATION,
                    &[sat, 0x05, 0x00],
                );
                let cnt = shaper.alloc_aps_counter();
                assert!(shaper.enqueue_broadcast_at(
                    build_groupcast_bcast(gid, CLUSTER_COLOR_CONTROL, cnt, &zcl),
                    now_us,
                ));
                ref_bank.apply_groupcast(gid, CLUSTER_COLOR_CONTROL, &zcl);
            }
            7 => {
                // Direct groupcast MoveToHueAndSaturation
                let gid = if rng.next_bool() { G1 } else { G2 };
                let hue = rng.next_u8();
                let sat = rng.next_u8();
                let zcl = build_zcl_cluster_cmd(
                    true,
                    tsn,
                    ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION,
                    &[hue, sat, 0x05, 0x00],
                );
                let cnt = shaper.alloc_aps_counter();
                assert!(shaper.enqueue_broadcast_at(
                    build_groupcast_bcast(gid, CLUSTER_COLOR_CONTROL, cnt, &zcl),
                    now_us,
                ));
                ref_bank.apply_groupcast(gid, CLUSTER_COLOR_CONTROL, &zcl);
            }
            8 => {
                // Full-group ZCL Color XY burst via enqueue_light_zcl
                let (gid, members) = if rng.next_bool() {
                    (G1, &G1_BULBS[..])
                } else {
                    (G2, &G2_BULBS[..])
                };
                let x = rng.next_u16();
                let y = rng.next_u16();
                let mut body = [0u8; 8];
                body[0..2].copy_from_slice(&x.to_le_bytes());
                body[2..4].copy_from_slice(&y.to_le_bytes());
                body[4..6].copy_from_slice(&5u16.to_le_bytes());
                let cmd = CoalescedZclCmd {
                    cluster_id: CLUSTER_COLOR_CONTROL,
                    cmd_id: ZCL_CMD_COLOR_MOVE_TO_COLOR,
                    payload: body,
                    payload_len: 6,
                };
                for &b in members {
                    assert!(shaper.enqueue_light_zcl(b, 1, cmd, now_us));
                }
                let zcl = build_zcl_cluster_cmd(true, tsn, ZCL_CMD_COLOR_MOVE_TO_COLOR, &body[..6]);
                ref_bank.apply_groupcast(gid, CLUSTER_COLOR_CONTROL, &zcl);
            }
            9 => {
                // Direct groupcast MoveToColorTemperature
                let gid = if rng.next_bool() { G1 } else { G2 };
                let ct = 153 + (rng.next_u16() % 350);
                let mut body = [0u8; 4];
                body[0..2].copy_from_slice(&ct.to_le_bytes());
                body[2..4].copy_from_slice(&5u16.to_le_bytes());
                let zcl = build_zcl_cluster_cmd(
                    true,
                    tsn,
                    ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
                    &body,
                );
                let cnt = shaper.alloc_aps_counter();
                assert!(shaper.enqueue_broadcast_at(
                    build_groupcast_bcast(gid, CLUSTER_COLOR_CONTROL, cnt, &zcl),
                    now_us,
                ));
                ref_bank.apply_groupcast(gid, CLUSTER_COLOR_CONTROL, &zcl);
            }
            10 => {
                // Interleaved MTORR broadcast (General class, coalesces with queued MTORR)
                let mtorr = build_mtorr_cmd((step & 0xFF) as u8, true);
                assert!(shaper.enqueue_broadcast_at(
                    BroadcastTx {
                        dst_addr: NWK_BROADCAST_ROUTERS,
                        is_nwk_command: true,
                        radius: 30,
                        payload: mtorr,
                    },
                    now_us,
                ));
            }
            _ => {
                // Interleaved 1-hop LinkStatus (exempt from 9 s BTT cap)
                let ls = build_link_status_cmd(
                    &[LinkStatusEntry {
                        neighbor_addr: 0x2001,
                        incoming_cost: 1,
                        outgoing_cost: 1,
                    }],
                    true,
                    true,
                );
                assert!(shaper.enqueue_broadcast_at(
                    BroadcastTx {
                        dst_addr: NWK_BROADCAST_ROUTERS,
                        is_nwk_command: true,
                        radius: 1,
                        payload: ls,
                    },
                    now_us,
                ));
            }
        }
    }

    // Drain completely to idle strictly via next_wakeup_us().
    let drain_until = now_us + 600_000_000;
    step_shaper_until(
        &mut shaper,
        &mut shaper_bank,
        &mut now_us,
        drain_until,
        &mut btt_log,
    );
    assert_eq!(
        shaper.next_wakeup_us(now_us),
        None,
        "shaper must drain to idle"
    );
    assert_eq!(shaper.queued_broadcast_count(), 0);
    assert_eq!(shaper.queued_unicast_count(), 0);
    assert_eq!(shaper.in_flight_count(), 0);

    // Final observable bulb state MUST match reference model across EVERY bulb!
    for &b in &all_bulbs {
        assert_eq!(
            shaper_bank.bulbs[&b].visible_state(),
            ref_bank.bulbs[&b].visible_state(),
            "final observable state mismatch on bulb 0x{b:04X}"
        );
    }
    assert!(
        shaper.stats().deduped_commands > 0 || shaper.stats().coalesced_groupcasts > 0,
        "shaper should have performed coalescing/dedup on the 600-cmd storm"
    );
}

#[test]
fn storm_shaper_differential_non_coalesceable_zero_drops_and_exact_ordering() {
    const G1: u16 = 0x1001;
    const G2: u16 = 0x1002;
    const G1_BULBS: [u16; 3] = [0x2101, 0x2102, 0x2103];
    const G2_BULBS: [u16; 3] = [0x2201, 0x2202, 0x2203];
    let all_bulbs: Vec<u16> = G1_BULBS.iter().chain(G2_BULBS.iter()).copied().collect();

    let cfg = StormShaperConfig {
        max_broadcast_queue: 256,
        max_unicast_queue: 256,
        state_ttl_us: 0,
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);
    shaper.register_group(G1, G1_BULBS);
    shaper.register_group(G2, G2_BULBS);

    let mut ref_bank = SimulatedBulbBank::new(&[(G1, &G1_BULBS), (G2, &G2_BULBS)]);
    let mut shaper_bank = SimulatedBulbBank::new(&[(G1, &G1_BULBS), (G2, &G2_BULBS)]);
    let mut rng = SplitMix64::new(0x00C0_A1E5_CE00_5555);
    let mut now_us = 0u64;
    let mut btt_log = Vec::new();
    let mut tsn = 1u8;

    for step in 0..550usize {
        let dt = (rng.next_u64() % 30_000) + 500;
        let next_t = now_us + dt;
        step_shaper_until(
            &mut shaper,
            &mut shaper_bank,
            &mut now_us,
            next_t,
            &mut btt_log,
        );
        tsn = tsn.wrapping_add(1);

        let kind = rng.next_usize(14);
        match kind {
            0 => {
                // DDR=0 unicast On/Off (MUST NOT be dropped or coalesced)
                let b = all_bulbs[rng.next_usize(all_bulbs.len())];
                let cmd_id = u8::from(rng.next_bool());
                let zcl = build_zcl_cluster_cmd(false, tsn, cmd_id, &[]);
                assert!(shaper.enqueue_unicast(b, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl.clone()));
                ref_bank.apply_unicast(b, 1, CLUSTER_ON_OFF, &zcl);
            }
            1 => {
                // DDR=0 groupcast Level (MUST NOT be dropped or coalesced)
                let gid = if rng.next_bool() { G1 } else { G2 };
                let lvl = (rng.next_u8() % 254) + 1;
                let zcl = build_zcl_cluster_cmd(
                    false,
                    tsn,
                    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
                    &[lvl, 0x01, 0x00],
                );
                let cnt = shaper.alloc_aps_counter();
                assert!(shaper.enqueue_broadcast_at(
                    build_groupcast_bcast(gid, CLUSTER_LEVEL_CONTROL, cnt, &zcl),
                    now_us,
                ));
                ref_bank.apply_groupcast(gid, CLUSTER_LEVEL_CONTROL, &zcl);
            }
            2 => {
                // Unicast Toggle (0x02)
                let b = all_bulbs[rng.next_usize(all_bulbs.len())];
                let zcl = build_zcl_cluster_cmd(true, tsn, 0x02, &[]);
                assert!(shaper.enqueue_unicast(b, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl.clone()));
                ref_bank.apply_unicast(b, 1, CLUSTER_ON_OFF, &zcl);
            }
            3 => {
                // Groupcast Toggle (0x02) - acts as ordering barrier for that group!
                let gid = if rng.next_bool() { G1 } else { G2 };
                let zcl = build_zcl_cluster_cmd(true, tsn, 0x02, &[]);
                let cnt = shaper.alloc_aps_counter();
                assert!(shaper.enqueue_broadcast_at(
                    build_groupcast_bcast(gid, CLUSTER_ON_OFF, cnt, &zcl),
                    now_us,
                ));
                ref_bank.apply_groupcast(gid, CLUSTER_ON_OFF, &zcl);
            }
            4 => {
                // Unicast OnWithTimedOff (0x42)
                let b = all_bulbs[rng.next_usize(all_bulbs.len())];
                let zcl = build_zcl_cluster_cmd(true, tsn, 0x42, &[0x00, 0x0A, 0x00, 0x00, 0x00]);
                assert!(shaper.enqueue_unicast(b, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl.clone()));
                ref_bank.apply_unicast(b, 1, CLUSTER_ON_OFF, &zcl);
            }
            5 => {
                // Unicast & Groupcast Step (0x02) / StepWithOnOff (0x06)
                let step_cmd = if rng.next_bool() { 0x02 } else { 0x06 };
                let dir = u8::from(rng.next_bool());
                let size = (rng.next_u8() % 20) + 1;
                let zcl = build_zcl_cluster_cmd(true, tsn, step_cmd, &[dir, size, 0x02, 0x00]);
                if rng.next_bool() {
                    let b = all_bulbs[rng.next_usize(all_bulbs.len())];
                    assert!(shaper.enqueue_unicast(
                        b,
                        1,
                        1,
                        CLUSTER_LEVEL_CONTROL,
                        PROFILE_HA,
                        zcl.clone()
                    ));
                    ref_bank.apply_unicast(b, 1, CLUSTER_LEVEL_CONTROL, &zcl);
                } else {
                    let gid = if rng.next_bool() { G1 } else { G2 };
                    let cnt = shaper.alloc_aps_counter();
                    assert!(shaper.enqueue_broadcast_at(
                        build_groupcast_bcast(gid, CLUSTER_LEVEL_CONTROL, cnt, &zcl),
                        now_us,
                    ));
                    ref_bank.apply_groupcast(gid, CLUSTER_LEVEL_CONTROL, &zcl);
                }
            }
            6 => {
                // Groups cluster (0x0004): AddGroup (0x00), RemoveGroup (0x03), RemoveAllGroups (0x04)
                let b = all_bulbs[rng.next_usize(all_bulbs.len())];
                let aux_gid: u16 = 0x3000 + (rng.next_u16() % 4);
                let zcl = match rng.next_usize(3) {
                    0 => {
                        let mut body = aux_gid.to_le_bytes().to_vec();
                        body.push(0); // empty name
                        build_zcl_cluster_cmd(true, tsn, 0x00, &body)
                    }
                    1 => build_zcl_cluster_cmd(true, tsn, 0x03, &aux_gid.to_le_bytes()),
                    _ => build_zcl_cluster_cmd(true, tsn, 0x04, &[]),
                };
                assert!(shaper.enqueue_unicast(b, 1, 1, CLUSTER_GROUPS, PROFILE_HA, zcl.clone()));
                ref_bank.apply_unicast(b, 1, CLUSTER_GROUPS, &zcl);
            }
            7 => {
                // Scenes cluster (0x0005): RecallScene (0x05) via unicast or groupcast
                let gid = if rng.next_bool() { G1 } else { G2 };
                let scene_id = rng.next_u8();
                let mut body = gid.to_le_bytes().to_vec();
                body.push(scene_id);
                let zcl = build_zcl_cluster_cmd(true, tsn, 0x05, &body);
                if rng.next_bool() {
                    let b = all_bulbs[rng.next_usize(all_bulbs.len())];
                    assert!(shaper.enqueue_unicast(
                        b,
                        1,
                        1,
                        CLUSTER_SCENES,
                        PROFILE_HA,
                        zcl.clone()
                    ));
                    ref_bank.apply_unicast(b, 1, CLUSTER_SCENES, &zcl);
                } else {
                    let cnt = shaper.alloc_aps_counter();
                    assert!(shaper.enqueue_broadcast_at(
                        build_groupcast_bcast(gid, CLUSTER_SCENES, cnt, &zcl),
                        now_us,
                    ));
                    ref_bank.apply_groupcast(gid, CLUSTER_SCENES, &zcl);
                }
            }
            8 => {
                // Manufacturer-specific ZCL command (5-byte header, MUST NEVER be coalesced)
                let b = all_bulbs[rng.next_usize(all_bulbs.len())];
                let zcl = build_zcl_mfr_cmd(0x115F, true, tsn, 0x00, &[0x42]);
                assert!(shaper.enqueue_unicast(b, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl.clone()));
                ref_bank.apply_unicast(b, 1, CLUSTER_ON_OFF, &zcl);
            }
            9 => {
                // EP11 On/Off or Level (must not collide with EP1 coalescing)
                let b = all_bulbs[rng.next_usize(all_bulbs.len())];
                let cmd_id = u8::from(rng.next_bool());
                let zcl = build_zcl_cluster_cmd(true, tsn, cmd_id, &[]);
                assert!(shaper.enqueue_unicast(b, 11, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl.clone()));
                ref_bank.apply_unicast(b, 11, CLUSTER_ON_OFF, &zcl);
            }
            10..=11 => {
                // Coalesceable DDR=1 Priority Off/On groupcast interleaved with barriers!
                let gid = if rng.next_bool() { G1 } else { G2 };
                let zcl = build_zcl_on_off(
                    tsn,
                    if rng.next_bool() {
                        OnOffCmd::On
                    } else {
                        OnOffCmd::Off
                    },
                );
                let cnt = shaper.alloc_aps_counter();
                assert!(shaper.enqueue_broadcast_at(
                    build_groupcast_bcast(gid, CLUSTER_ON_OFF, cnt, &zcl),
                    now_us,
                ));
                ref_bank.apply_groupcast(gid, CLUSTER_ON_OFF, &zcl);
            }
            12 => {
                // MTORR
                let mtorr = build_mtorr_cmd((step & 0xFF) as u8, true);
                assert!(shaper.enqueue_broadcast_at(
                    BroadcastTx {
                        dst_addr: NWK_BROADCAST_ROUTERS,
                        is_nwk_command: true,
                        radius: 30,
                        payload: mtorr,
                    },
                    now_us,
                ));
            }
            _ => {
                // LinkStatus 1-hop
                let ls = build_link_status_cmd(&[], true, true);
                assert!(shaper.enqueue_broadcast_at(
                    BroadcastTx {
                        dst_addr: NWK_BROADCAST_ROUTERS,
                        is_nwk_command: true,
                        radius: 1,
                        payload: ls,
                    },
                    now_us,
                ));
            }
        }
    }

    let drain_until = now_us + 900_000_000;
    step_shaper_until(
        &mut shaper,
        &mut shaper_bank,
        &mut now_us,
        drain_until,
        &mut btt_log,
    );
    assert_eq!(shaper.next_wakeup_us(now_us), None);

    // 1. ZERO drops of non-coalesceable commands!
    assert_eq!(
        shaper_bank.non_coalesce_log.len(),
        ref_bank.non_coalesce_log.len(),
        "non-coalesceable command count mismatch: shaper={} vs ref={}",
        shaper_bank.non_coalesce_log.len(),
        ref_bank.non_coalesce_log.len()
    );

    // 2. EXACT FIFO ordering per target (unicast addr or group_id) for all non-coalesceable cmds!
    let group_by_target = |log: &[NonCoalesceRecord]| {
        let mut by_target: BTreeMap<(bool, u16), Vec<NonCoalesceRecord>> = BTreeMap::new();
        for rec in log {
            by_target
                .entry((rec.target_is_group, rec.target_id))
                .or_default()
                .push(rec.clone());
        }
        by_target
    };
    assert_eq!(
        group_by_target(&shaper_bank.non_coalesce_log),
        group_by_target(&ref_bank.non_coalesce_log),
        "non-coalesceable command ordering violated for at least one target"
    );

    // 3. Exact EP11 state & Groups membership equivalence across all bulbs!
    for &b in &all_bulbs {
        let sb = &shaper_bank.bulbs[&b];
        let rb = &ref_bank.bulbs[&b];
        assert_eq!(sb.ep11_on, rb.ep11_on, "EP11 on mismatch on 0x{b:04X}");
        assert_eq!(
            sb.ep11_level, rb.ep11_level,
            "EP11 level mismatch on 0x{b:04X}"
        );
        assert_eq!(
            sb.groups, rb.groups,
            "Groups membership mismatch on 0x{b:04X}"
        );
    }
}

#[test]
fn storm_shaper_next_wakeup_us_never_misses_due_event_or_busy_spins_across_all_gears() {
    let cfg = StormShaperConfig {
        verification_sweep_enabled: true,
        ..StormShaperConfig::default()
    };
    let mut shaper = StormShaper::new(cfg);
    shaper.register_group(0x1001, [0x2001, 0x2002, 0x2003]);

    // Trigger coalescing window + Gear 1 + Gear 2 + Slot 7 settle + Priority + LinkStatus +
    // General BTT cap + unicast pacing + APS retry timeout + verification sweep.
    let mut now_us = 100_000u64;
    assert!(shaper.enqueue_light_on_off(0x2001, true, now_us));
    assert!(shaper.enqueue_light_on_off(0x2002, true, now_us));
    assert!(shaper.enqueue_light_on_off(0x2003, true, now_us));

    // Enqueue 5 General broadcasts, 3 Interactive Level groupcasts, 1 Priority Off, 1 LinkStatus,
    // and 2 unicasts (1 will not be ACKed so it exercises retry timeouts).
    for i in 0..5u8 {
        assert!(shaper.enqueue_broadcast_at(
            BroadcastTx {
                dst_addr: 0xFFFC,
                is_nwk_command: false,
                radius: 30,
                payload: vec![0xD0, i],
            },
            now_us,
        ));
    }
    for i in 0..3u8 {
        let zcl = build_zcl_cluster_cmd(
            true,
            i + 1,
            ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
            &[100 + i * 20, 0x05, 0x00],
        );
        let cnt = shaper.alloc_aps_counter();
        assert!(shaper.enqueue_broadcast_at(
            build_groupcast_bcast(0x1002 + u16::from(i), CLUSTER_LEVEL_CONTROL, cnt, &zcl),
            now_us,
        ));
    }
    assert!(shaper.enqueue_broadcast_at(
        BroadcastTx {
            dst_addr: NWK_BROADCAST_ROUTERS,
            is_nwk_command: true,
            radius: 1,
            payload: build_link_status_cmd(&[], true, true),
        },
        now_us,
    ));
    let _ = shaper.enqueue_unicast_with_options(
        0x2999,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        true,
        30,
        build_zcl_on_off(77, OnOffCmd::On),
    );

    let mut btt_log = Vec::new();
    let mut steps = 0usize;
    let mut same_ts_empty = 0u32;
    let mut prev_ts = u64::MAX;

    while let Some(wakeup) = shaper.next_wakeup_us(now_us) {
        steps += 1;
        assert!(steps < 500, "possible livelock/busy-spin in next_wakeup_us");
        assert!(wakeup >= now_us);

        // Verify 1 us before wakeup emits NOTHING (next_wakeup_us never overshoots a due event!).
        if wakeup > now_us {
            let early = shaper.tick(wakeup - 1);
            assert!(
                early.is_empty(),
                "next_wakeup_us({now_us}) = {wakeup} missed due event at {}! emitted={early:?}",
                wakeup - 1
            );
        }

        now_us = wakeup;
        let emitted = shaper.tick(now_us);
        if emitted.is_empty() {
            if prev_ts == now_us {
                same_ts_empty += 1;
                assert!(
                    same_ts_empty <= 3,
                    "busy-spin at t={now_us} in next_wakeup_us"
                );
            } else {
                same_ts_empty = 1;
            }
        } else {
            same_ts_empty = 0;
        }
        prev_ts = now_us;

        for tx in &emitted {
            if is_multihop_bcast_tx(tx) {
                btt_log.push(now_us);
                let active = btt_log
                    .iter()
                    .filter(|&&ts| now_us.saturating_sub(ts) < BTT_WINDOW_US)
                    .count();
                assert!(active <= BTT_MAX_ACTIVE);
            }
            assert!(shaper.active_btt_count(now_us) <= BTT_MAX_ACTIVE);
            // ACK verification probes (not 0x2999 so 0x2999 exercises full retry exhaustion)
            if let ScheduledTx::Unicast(UnicastTx {
                dst_addr,
                aps_counter,
                cluster_id,
                dst_ep,
                src_ep,
                ack_request: true,
                ..
            }) = tx
            {
                if *dst_addr != 0x2999 {
                    let _ = shaper.on_aps_data_ack_at(
                        *dst_addr,
                        *aps_counter,
                        *cluster_id,
                        *dst_ep,
                        *src_ep,
                        now_us,
                    );
                }
            }
        }
    }

    assert_eq!(shaper.stats().aps_tx_failures, 1);
    assert_eq!(shaper.stats().aps_retries_sent, 3);
    assert_eq!(shaper.pending_verifications(), 0);
}

// ============================================================================
// AREA 3: ZCL Foundation Differential Fuzzer (07-5123-08 §2.4–§2.6 Table 2-11)
// ============================================================================

/// All Table 2-11 ZCL data types supported by `parse_zcl_value` (for direct differential
/// parity testing between `scan_zcl_*_on_off` and `parse_zcl_*`).
const PARSEABLE_TYPES: &[u8] = &[
    ZCL_TYPE_DATA8,
    ZCL_TYPE_DATA16,
    ZCL_TYPE_DATA32,
    ZCL_TYPE_BOOL,
    ZCL_TYPE_BITMAP8,
    ZCL_TYPE_BITMAP16,
    ZCL_TYPE_BITMAP32,
    ZCL_TYPE_UINT8,
    ZCL_TYPE_UINT16,
    ZCL_TYPE_UINT24,
    ZCL_TYPE_UINT32,
    ZCL_TYPE_UINT40,
    ZCL_TYPE_UINT48,
    ZCL_TYPE_UINT56,
    ZCL_TYPE_UINT64,
    ZCL_TYPE_INT8,
    ZCL_TYPE_INT16,
    ZCL_TYPE_INT24,
    ZCL_TYPE_INT32,
    ZCL_TYPE_INT64,
    ZCL_TYPE_ENUM8,
    ZCL_TYPE_ENUM16,
    ZCL_TYPE_SINGLE_FLOAT,
    ZCL_TYPE_OCTET_STRING,
    ZCL_TYPE_CHAR_STRING,
    ZCL_TYPE_IEEE_ADDR,
];

/// Full Table 2-11 ZCL data types including fixed 1–16 B, NoData/Unknown, Long strings,
/// and containers (Array 0x48, Struct 0x4C, Set 0x50, Bag 0x51).
const ALL_TABLE_2_11_TYPES: &[u8] = &[
    0x00, // NoData (0 B)
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, // data8..data64 (1..8 B)
    0x10, // Bool (1 B)
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, // map8..map64 (1..8 B)
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, // uint8..uint64 (1..8 B)
    0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, // int8..int64 (1..8 B)
    0x30, 0x31, // enum8, enum16
    0x38, 0x39, 0x3A, // semi/single/double float (2, 4, 8 B)
    0x41, 0x42, // octet/char string (1 B len, 0xFF non-value)
    0x43, 0x44, // long octet/char string (2 B len, 0xFFFF non-value)
    0x48, // Array
    0x4C, // Struct
    0x50, // Set
    0x51, // Bag
    0xE0, 0xE1, 0xE2, // ToD, Date, UTCTime (4 B)
    0xE8, 0xE9, // ClusterId, AttrId (2 B)
    0xEA, // BACnet OID (4 B)
    0xF0, // IEEE addr (8 B)
    0xF1, // 128-bit security key (16 B)
    0xFF, // Unknown (0 B)
];

fn encode_random_zcl_value(
    rng: &mut SplitMix64,
    data_type: u8,
    depth: u8,
    max_depth: u8,
    out: &mut Vec<u8>,
) {
    match data_type {
        0x00 | 0xFF => {}
        0x08..=0x0F => {
            let n = usize::from(data_type - 0x08) + 1;
            for _ in 0..n {
                out.push(rng.next_u8());
            }
        }
        0x10 => out.push(u8::from(rng.next_bool())),
        0x30 => out.push(rng.next_u8()),
        0x18..=0x1F => {
            let n = usize::from(data_type - 0x18) + 1;
            for _ in 0..n {
                out.push(rng.next_u8());
            }
        }
        0x20..=0x27 => {
            let n = usize::from(data_type - 0x20) + 1;
            for _ in 0..n {
                out.push(rng.next_u8());
            }
        }
        0x28..=0x2F => {
            let n = usize::from(data_type - 0x28) + 1;
            for _ in 0..n {
                out.push(rng.next_u8());
            }
        }
        0x31 | 0x38 | 0xE8 | 0xE9 => {
            out.push(rng.next_u8());
            out.push(rng.next_u8());
        }
        0x39 | 0xE0..=0xE2 | 0xEA => {
            for _ in 0..4 {
                out.push(rng.next_u8());
            }
        }
        0x3A | 0xF0 => {
            for _ in 0..8 {
                out.push(rng.next_u8());
            }
        }
        0xF1 => {
            for _ in 0..16 {
                out.push(rng.next_u8());
            }
        }
        0x41 | 0x42 => {
            if rng.next_usize(4) == 0 {
                out.push(0xFF); // non-value (0 bytes follow)
            } else {
                let len = rng.next_usize(12) as u8;
                out.push(len);
                for _ in 0..len {
                    out.push(rng.next_u8());
                }
            }
        }
        0x43 | 0x44 => {
            if rng.next_usize(4) == 0 {
                out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // non-value
            } else {
                let len = rng.next_usize(16) as u16;
                out.extend_from_slice(&len.to_le_bytes());
                for _ in 0..len {
                    out.push(rng.next_u8());
                }
            }
        }
        0x48 | 0x50 | 0x51 => {
            let elem_type = if depth + 1 >= max_depth {
                // Leaf type when at max_depth
                0x20 + (rng.next_u8() % 8)
            } else {
                ALL_TABLE_2_11_TYPES[rng.next_usize(ALL_TABLE_2_11_TYPES.len())]
            };
            out.push(elem_type);
            if rng.next_usize(5) == 0 {
                out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // invalid/empty
            } else {
                let count = rng.next_usize(3) as u16;
                out.extend_from_slice(&count.to_le_bytes());
                for _ in 0..count {
                    encode_random_zcl_value(rng, elem_type, depth + 1, max_depth, out);
                }
            }
        }
        0x4C => {
            if rng.next_usize(5) == 0 {
                out.extend_from_slice(&0xFFFFu16.to_le_bytes());
            } else {
                let count = rng.next_usize(3) as u16;
                out.extend_from_slice(&count.to_le_bytes());
                for _ in 0..count {
                    let elem_type = if depth + 1 >= max_depth {
                        0x20 + (rng.next_u8() % 8)
                    } else {
                        ALL_TABLE_2_11_TYPES[rng.next_usize(ALL_TABLE_2_11_TYPES.len())]
                    };
                    out.push(elem_type);
                    encode_random_zcl_value(rng, elem_type, depth + 1, max_depth, out);
                }
            }
        }
        _ => unreachable!(),
    }
}

fn scan_report_last_bool(bytes: &[u8]) -> Option<bool> {
    let mut last = None;
    scan_zcl_report_on_off(bytes, |b| last = Some(b));
    last
}

fn scan_read_rsp_last_bool(bytes: &[u8]) -> Option<bool> {
    let mut last = None;
    scan_zcl_read_attr_rsp_on_off(bytes, |b| last = Some(b));
    last
}

#[test]
fn zcl_differential_fuzzer_scan_vs_parse_exact_parity_report_and_read_rsp() {
    let mut rng = SplitMix64::new(0x0751_2308_D1FF_0001);

    for case in 0..600usize {
        let is_read_rsp = (case & 1) == 1;
        let is_mfr = rng.next_usize(6) == 0;
        let hdr = ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: if is_mfr { Some(0x115F) } else { None },
            direction: ZclDirection::ServerToClient,
            disable_default_response: rng.next_bool(),
            tsn: rng.next_u8(),
            cmd_id: if is_read_rsp {
                ZCL_CMD_READ_ATTRIBUTES_RESPONSE
            } else {
                ZCL_CMD_REPORT_ATTRIBUTES
            },
        };
        let mut frame = hdr.encode();

        let prefix_count = rng.next_usize(6);
        for _ in 0..prefix_count {
            let attr_id = if rng.next_usize(5) == 0 {
                ZCL_ATTR_ON_OFF
            } else {
                (rng.next_u16() % 0x0100) + 1
            };
            frame.extend_from_slice(&attr_id.to_le_bytes());
            if is_read_rsp {
                let status = if rng.next_usize(3) == 0 {
                    0x86 // UNSUPPORTED_ATTRIBUTE
                } else {
                    ZCL_STATUS_SUCCESS
                };
                frame.push(status);
                if status != ZCL_STATUS_SUCCESS {
                    continue;
                }
            }
            let dt = PARSEABLE_TYPES[rng.next_usize(PARSEABLE_TYPES.len())];
            frame.push(dt);
            encode_random_zcl_value(&mut rng, dt, 0, 0, &mut frame);
        }

        // Append trailing OnOff (0x0000) Bool record
        let trailing_on = rng.next_bool();
        frame.extend_from_slice(&ZCL_ATTR_ON_OFF.to_le_bytes());
        if is_read_rsp {
            frame.push(ZCL_STATUS_SUCCESS);
        }
        frame.push(ZCL_TYPE_BOOL);
        frame.push(u8::from(trailing_on));

        if is_read_rsp {
            let (parsed_hdr, records) =
                parse_zcl_read_attributes_response(&frame).expect("valid ReadAttributesResponse");
            let parsed_last = if parsed_hdr.manufacturer_code.is_some() {
                None
            } else {
                records
                    .iter()
                    .filter_map(|r| {
                        if r.attr_id == ZCL_ATTR_ON_OFF && r.status == ZCL_STATUS_SUCCESS {
                            match r.value {
                                Some(ZclValue::Bool(b)) => Some(b),
                                _ => None,
                            }
                        } else {
                            None
                        }
                    })
                    .next_back()
            };
            let scanned_last = scan_read_rsp_last_bool(&frame);
            assert_eq!(
                scanned_last, parsed_last,
                "ReadAttributesResponse parity mismatch at case={case}, is_mfr={is_mfr}"
            );
            assert_eq!(scanned_last, if is_mfr { None } else { Some(trailing_on) });
        } else {
            let (parsed_hdr, reports) =
                parse_zcl_report_attributes(&frame).expect("valid ReportAttributes");
            let parsed_last = if parsed_hdr.manufacturer_code.is_some() {
                None
            } else {
                reports
                    .iter()
                    .filter_map(|r| {
                        if r.attr_id == ZCL_ATTR_ON_OFF {
                            match r.value {
                                ZclValue::Bool(b) => Some(b),
                                _ => None,
                            }
                        } else {
                            None
                        }
                    })
                    .next_back()
            };
            let scanned_last = scan_report_last_bool(&frame);
            assert_eq!(
                scanned_last, parsed_last,
                "ReportAttributes parity mismatch at case={case}, is_mfr={is_mfr}"
            );
            assert_eq!(scanned_last, if is_mfr { None } else { Some(trailing_on) });
        }
    }
}

#[test]
fn zcl_foundation_fuzzer_all_table_2_11_types_nested_containers_depth_15_and_truncations() {
    let mut rng = SplitMix64::new(0x0751_2308_AB11_0015);

    // 1. 400 seeded frames with EVERY Table 2-11 type (including 0xFF/0xFFFF non-value strings,
    //    16-byte Key128, nested Array/Struct/Set/Bag up to depth 15, mixed error statuses,
    //    3B vs 5B mfr-specific headers) followed by OnOff (0x0000).
    for case in 0..400usize {
        let is_read_rsp = (case & 1) == 1;
        let is_mfr = rng.next_usize(8) == 0;
        let hdr = ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: if is_mfr { Some(0x1234) } else { None },
            direction: ZclDirection::ServerToClient,
            disable_default_response: true,
            tsn: rng.next_u8(),
            cmd_id: if is_read_rsp {
                ZCL_CMD_READ_ATTRIBUTES_RESPONSE
            } else {
                ZCL_CMD_REPORT_ATTRIBUTES
            },
        };
        let mut frame = hdr.encode();

        let prefix_count = (rng.next_usize(5)) + 1;
        for _ in 0..prefix_count {
            let attr_id = (rng.next_u16() % 0x0500) + 1; // non-zero so only trailing OnOff matches
            frame.extend_from_slice(&attr_id.to_le_bytes());
            if is_read_rsp {
                let status = if rng.next_usize(4) == 0 {
                    0x86
                } else {
                    ZCL_STATUS_SUCCESS
                };
                frame.push(status);
                if status != ZCL_STATUS_SUCCESS {
                    continue;
                }
            }
            let dt = ALL_TABLE_2_11_TYPES[rng.next_usize(ALL_TABLE_2_11_TYPES.len())];
            frame.push(dt);
            encode_random_zcl_value(&mut rng, dt, 0, 5, &mut frame);
        }

        let expected_on = rng.next_bool();
        frame.extend_from_slice(&ZCL_ATTR_ON_OFF.to_le_bytes());
        if is_read_rsp {
            frame.push(ZCL_STATUS_SUCCESS);
        }
        frame.push(ZCL_TYPE_BOOL);
        frame.push(u8::from(expected_on));

        let expected = if is_mfr { None } else { Some(expected_on) };
        let got = if is_read_rsp {
            scan_read_rsp_last_bool(&frame)
        } else {
            scan_report_last_bool(&frame)
        };
        assert_eq!(
            got, expected,
            "Table 2-11 scanner failed at case={case}, is_read_rsp={is_read_rsp}, is_mfr={is_mfr}"
        );

        // Exhaustive truncation fuzzing on first 80 cases (every single prefix 0..=frame.len()):
        if case < 80 {
            for cut in 0..=frame.len() {
                let slice = &frame[..cut];
                if is_read_rsp {
                    let s = scan_read_rsp_last_bool(slice);
                    if let Ok((ph, recs)) = parse_zcl_read_attributes_response(slice) {
                        let p = if ph.manufacturer_code.is_some() {
                            None
                        } else {
                            recs.iter()
                                .filter_map(|r| {
                                    if r.attr_id == ZCL_ATTR_ON_OFF
                                        && r.status == ZCL_STATUS_SUCCESS
                                    {
                                        match r.value {
                                            Some(ZclValue::Bool(b)) => Some(b),
                                            _ => None,
                                        }
                                    } else {
                                        None
                                    }
                                })
                                .next_back()
                        };
                        assert_eq!(s, p, "truncated ReadAttrRsp parity mismatch at cut={cut}");
                    }
                } else {
                    let s = scan_report_last_bool(slice);
                    if let Ok((ph, reps)) = parse_zcl_report_attributes(slice) {
                        let p = if ph.manufacturer_code.is_some() {
                            None
                        } else {
                            reps.iter()
                                .filter_map(|r| {
                                    if r.attr_id == ZCL_ATTR_ON_OFF {
                                        match r.value {
                                            ZclValue::Bool(b) => Some(b),
                                            _ => None,
                                        }
                                    } else {
                                        None
                                    }
                                })
                                .next_back()
                        };
                        assert_eq!(s, p, "truncated ReportAttrs parity mismatch at cut={cut}");
                    }
                }
            }
        }
    }

    // 2. Exact nesting depth boundary test: depth == 15 succeeds, depth == 16 is safely rejected!
    let build_nested_struct_frame = |nesting_levels: usize, trailing_on: bool| {
        let hdr = ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: None,
            direction: ZclDirection::ServerToClient,
            disable_default_response: true,
            tsn: 1,
            cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
        };
        let mut frame = hdr.encode();
        frame.extend_from_slice(&0x0001u16.to_le_bytes()); // attr_id = 0x0001
        for _ in 0..nesting_levels {
            frame.push(0x4C); // Struct
            frame.extend_from_slice(&1u16.to_le_bytes()); // count = 1
        }
        // Leaf uint8 at depth = nesting_levels
        frame.push(ZCL_TYPE_UINT8);
        frame.push(0x42);
        // Trailing OnOff = trailing_on
        frame.extend_from_slice(&ZCL_ATTR_ON_OFF.to_le_bytes());
        frame.push(ZCL_TYPE_BOOL);
        frame.push(u8::from(trailing_on));
        frame
    };

    // Depth 15 (15 nested Structs -> leaf Uint8 at depth 15) MUST skip cleanly and find OnOff!
    let depth15 = build_nested_struct_frame(15, true);
    assert_eq!(scan_report_last_bool(&depth15), Some(true));

    // Depth 16 (exceeds MAX_DEPTH = 15) MUST stop safely without panic/stack overflow!
    let depth16 = build_nested_struct_frame(16, true);
    assert_eq!(scan_report_last_bool(&depth16), None);
}
